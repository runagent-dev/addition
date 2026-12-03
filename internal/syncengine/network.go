package syncengine

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"github.com/runagent-dev/addition/internal/mailbox"
	"github.com/runagent-dev/addition/internal/vault"
)

// Label is how the chain names a mailbox: a folder is only "folder", since each device has its own path to
// it; a network mailbox or a bucket is its location, which every device uses alike.
func Label(location string) string {
	if mailbox.KindOf(location) == mailbox.KindFolder {
		return MailboxFolder
	}
	return location
}

// InviteLocation is the mailbox an invite code names: "" for a folder, whose path each device knows itself.
func InviteLocation(code string) (string, error) {
	invite, err := parseInvite(code)
	return invite.location, err
}

// credentials are what this engine's requests to a network mailbox carry: this device's signature, the
// recovery key's while a recovery or takeover runs, and a pending join's invite token.
func (e *Engine) credentials(ctx context.Context) (mailbox.Credentials, error) {
	id, err := e.identity(ctx)
	if err != nil {
		return mailbox.Credentials{}, err
	}
	creds := mailbox.Credentials{Device: id.device.ID, DeviceKey: id.keys.Ed25519, Recovery: e.recoverySigner, Invite: e.inviteToken}
	if creds.Invite == nil && e.pinned != nil { // only the join the mailbox was opened for, never a later one
		if e.pinned.Joining != nil {
			creds.Invite = e.pinned.Joining.Token
		}
	} else if creds.Invite == nil {
		if cfg, found, err := loadRawConfig(ctx, e.store); err == nil && found && cfg.Joining != nil {
			creds.Invite = cfg.Joining.Token
		}
	}
	return creds, nil
}

// withRecovery signs this engine's mailbox requests with the recovery key too, until the returned func runs.
func (e *Engine) withRecovery(signer ed25519.PrivateKey) func() {
	e.recoverySigner = signer
	return func() { e.recoverySigner = nil }
}

type storedCredentials struct {
	Location string                `json:"location"`
	S3       mailbox.S3Credentials `json:"s3"`
}

// credentialsKey is the sync-state row of one location's credentials: one row each, so saving one never
// rewrites another's.
func credentialsKey(location string) string {
	sum := sha256.Sum256([]byte(location))
	return "mailbox-credentials/" + hex.EncodeToString(sum[:])
}

// SaveMailboxCredentials keeps this device's own bucket credentials for location, sealed in its vault's sync
// state, which never leaves the device.
func SaveMailboxCredentials(ctx context.Context, store *vault.Store, location string, creds mailbox.S3Credentials) error {
	return putJSON(ctx, store, credentialsKey(location), storedCredentials{Location: location, S3: creds})
}

// ErrNoMailboxCredentials is a bucket this device holds no credentials for.
var ErrNoMailboxCredentials = errors.New("this device has no credentials for that bucket; run the command again where it asks for them")

// MailboxCredentials are this device's bucket credentials for location.
func MailboxCredentials(ctx context.Context, store *vault.Store, location string) (mailbox.S3Credentials, error) {
	var c storedCredentials
	found, err := getJSON(ctx, store, credentialsKey(location), &c)
	if err != nil {
		return mailbox.S3Credentials{}, err
	}
	if !found || c.Location != location {
		return mailbox.S3Credentials{}, ErrNoMailboxCredentials
	}
	return c.S3, nil
}
