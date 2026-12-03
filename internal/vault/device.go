package vault

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
)

// Device is this vault's identity for sync: its id and the public halves of its keys.
type Device struct {
	ID            string
	X25519Public  []byte
	Ed25519Public []byte
}

// DeviceKeys are the private halves: X25519 receives group keys, Ed25519 signs.
type DeviceKeys struct {
	X25519  *ecdh.PrivateKey
	Ed25519 ed25519.PrivateKey
}

const (
	metaDeviceID        = "device_id"
	metaDeviceX25519    = "device_x25519_public"
	metaDeviceEd25519   = "device_ed25519_public"
	metaDeviceX25519Key = "device_x25519_private"
	metaDeviceEdKey     = "device_ed25519_private"
)

func deviceKeySlot(metaKey string) slot { return slot{"meta", metaKey, "value"} }

// ensureDevice creates the device id and keypairs once; the private halves are sealed like every secret.
func (o ops) ensureDevice(ctx context.Context) error {
	if _, err := getMeta(ctx, o.q, metaDeviceID); !errors.Is(err, ErrNotFound) {
		return err
	}
	dev, keys, err := NewDeviceIdentity()
	if err != nil {
		return err
	}
	return o.writeDevice(ctx, dev, keys)
}

// NewDeviceIdentity makes a device id and keypairs in memory; nothing is stored.
func NewDeviceIdentity() (Device, DeviceKeys, error) {
	exchange, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return Device{}, DeviceKeys{}, fmt.Errorf("generate device key: %w", err)
	}
	signPublic, signPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Device{}, DeviceKeys{}, fmt.Errorf("generate device key: %w", err)
	}
	return Device{ID: newUUID(), X25519Public: exchange.PublicKey().Bytes(), Ed25519Public: signPublic},
		DeviceKeys{X25519: exchange, Ed25519: signPrivate}, nil
}

// AdoptDevice makes dev, made by NewDeviceIdentity, this vault's identity; the old id stays one of its own.
func (t *Tx) AdoptDevice(ctx context.Context, dev Device, keys DeviceKeys) error {
	old, err := t.deviceID(ctx)
	if err != nil {
		return err
	}
	former, err := t.FormerDeviceIDs(ctx)
	if err != nil {
		return err
	}
	data, _ := json.Marshal(append(former, old))
	if err := setMeta(ctx, t.q, metaFormerDeviceIDs, string(data)); err != nil {
		return err
	}
	return t.writeDevice(ctx, dev, keys)
}

// Ops is the op log in the order this vault appended it, read inside the transaction.
func (t *Tx) Ops(ctx context.Context) ([]Op, error) { return t.loadOps(ctx) }

func (o ops) writeDevice(ctx context.Context, dev Device, keys DeviceKeys) error {
	sealedExchange, err := o.seal(deviceKeySlot(metaDeviceX25519Key), base64.StdEncoding.EncodeToString(keys.X25519.Bytes()))
	if err != nil {
		return err
	}
	sealedSign, err := o.seal(deviceKeySlot(metaDeviceEdKey), base64.StdEncoding.EncodeToString(keys.Ed25519.Seed()))
	if err != nil {
		return err
	}
	for key, value := range map[string]string{
		metaDeviceID:        dev.ID,
		metaDeviceX25519:    base64.StdEncoding.EncodeToString(dev.X25519Public),
		metaDeviceEd25519:   base64.StdEncoding.EncodeToString(dev.Ed25519Public),
		metaDeviceX25519Key: sealedExchange,
		metaDeviceEdKey:     sealedSign,
	} {
		if err := setMeta(ctx, o.q, key, value); err != nil {
			return err
		}
	}
	return nil
}

func (o ops) deviceID(ctx context.Context) (string, error) {
	id, err := getMeta(ctx, o.q, metaDeviceID)
	if errors.Is(err, ErrNotFound) {
		return "", fmt.Errorf("%w: the vault has no device id", ErrCorrupt)
	}
	return id, err
}

// Device returns this vault's device id and public keys.
func (s *Store) Device(ctx context.Context) (Device, error) {
	id, err := s.deviceID(ctx)
	if err != nil {
		return Device{}, err
	}
	dev := Device{ID: id}
	for key, dest := range map[string]*[]byte{metaDeviceX25519: &dev.X25519Public, metaDeviceEd25519: &dev.Ed25519Public} {
		raw, err := getMeta(ctx, s.q, key)
		if err != nil {
			return Device{}, err
		}
		if *dest, err = base64.StdEncoding.DecodeString(raw); err != nil {
			return Device{}, fmt.Errorf("%w: a device public key is malformed", ErrCorrupt)
		}
	}
	return dev, nil
}

// DeviceKeys opens this device's private keys. They never leave the process.
func (s *Store) DeviceKeys(ctx context.Context) (DeviceKeys, error) {
	exchange, err := s.openDeviceKey(ctx, metaDeviceX25519Key)
	if err != nil {
		return DeviceKeys{}, err
	}
	seed, err := s.openDeviceKey(ctx, metaDeviceEdKey)
	if err != nil {
		return DeviceKeys{}, err
	}
	private, err := ecdh.X25519().NewPrivateKey(exchange)
	if err != nil || len(seed) != ed25519.SeedSize {
		return DeviceKeys{}, fmt.Errorf("%w: a device private key is malformed", ErrCorrupt)
	}
	return DeviceKeys{X25519: private, Ed25519: ed25519.NewKeyFromSeed(seed)}, nil
}

func (s *Store) openDeviceKey(ctx context.Context, metaKey string) ([]byte, error) {
	sealed, err := getMeta(ctx, s.q, metaKey)
	if err != nil {
		return nil, err
	}
	encoded, err := s.open(deviceKeySlot(metaKey), sealed)
	if err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(encoded)
}
