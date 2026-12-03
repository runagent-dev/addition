package syncengine

import (
	"context"
	"crypto/ed25519"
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
	if creds.Invite == nil {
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

const keyMailboxCredentials = "mailbox-credentials"

type storedCredentials struct {
	Location string                `json:"location"`
	S3       mailbox.S3Credentials `json:"s3"`
}

// SaveMailboxCredentials keeps this device's own bucket credentials for location, sealed in its vault's sync
// state, which never leaves the device.
func SaveMailboxCredentials(ctx context.Context, store *vault.Store, location string, creds mailbox.S3Credentials) error {
	var all []storedCredentials
	if _, err := getJSON(ctx, store, keyMailboxCredentials, &all); err != nil {
		return err
	}
	kept := all[:0]
	for _, c := range all {
		if c.Location != location {
			kept = append(kept, c)
		}
	}
	return putJSON(ctx, store, keyMailboxCredentials, append(kept, storedCredentials{Location: location, S3: creds}))
}

// ErrNoMailboxCredentials is a bucket this device holds no credentials for.
var ErrNoMailboxCredentials = errors.New("this device has no credentials for that bucket; run the command again where it asks for them")

// MailboxCredentials are this device's bucket credentials for location.
func MailboxCredentials(ctx context.Context, store *vault.Store, location string) (mailbox.S3Credentials, error) {
	var all []storedCredentials
	if _, err := getJSON(ctx, store, keyMailboxCredentials, &all); err != nil {
		return mailbox.S3Credentials{}, err
	}
	for _, c := range all {
		if c.Location == location {
			return c.S3, nil
		}
	}
	return mailbox.S3Credentials{}, ErrNoMailboxCredentials
}
