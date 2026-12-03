package service

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/runagent-dev/addition/internal/mailbox"
	"github.com/runagent-dev/addition/internal/syncengine"
	"github.com/runagent-dev/addition/internal/syncrypto"
	"github.com/runagent-dev/addition/internal/vault"
)

// MailboxOptions say where the mailbox is and, for a bucket, where this device's credentials come from.
type MailboxOptions struct {
	Mailbox string
	// S3Credentials is an AWS shared-credentials file to read the bucket credentials from, with S3Profile
	// its section ("default" when empty). Without it they come from AWS_ACCESS_KEY_ID and
	// AWS_SECRET_ACCESS_KEY, or are asked for at the terminal.
	S3Credentials string
	S3Profile     string
}

// mailboxLocation checks a mailbox location and returns it in canonical form: a folder's absolute path, a
// network mailbox's address, a bucket's s3:// location.
func (s *Service) mailboxLocation(ctx context.Context, location string) (string, error) {
	switch mailbox.KindOf(location) {
	case mailbox.KindFolder:
		return s.mailboxFolder(ctx, location)
	case mailbox.KindServe:
		r, err := mailbox.OpenRemote(location, mailbox.RemoteOptions{})
		if err != nil {
			return "", syncError(err)
		}
		return r.Location(), nil
	case mailbox.KindS3:
		loc, err := mailbox.ParseS3(location)
		if err != nil {
			return "", &Error{Code: "invalid-mailbox", Exit: ExitUsage, Message: mailbox.ErrBadS3Location.Error() + "; the endpoint must be https, or http on loopback"}
		}
		return loc.String(), nil
	}
	return "", syncError(mailbox.ErrBadLocation)
}

// openMailbox opens the mailbox at location with this device's own credentials for it; setup is a
// `mailbox serve` setup code, for creating a group there.
func (s *Service) openMailbox(ctx context.Context, st *vault.Store, location, setup string) (mailbox.Mailbox, error) {
	if s.d.OpenMailbox != nil {
		return s.d.OpenMailbox(ctx, location)
	}
	switch mailbox.KindOf(location) {
	case mailbox.KindFolder:
		return mailbox.OpenFolderContext(ctx, location)
	case mailbox.KindServe:
		return mailbox.OpenRemote(location, mailbox.RemoteOptions{Setup: setup, Now: s.now})
	case mailbox.KindS3:
		creds, err := s.currentBucketCredentials(ctx, st, location)
		if err != nil {
			return nil, err
		}
		return mailbox.OpenS3(location, creds, mailbox.S3Options{Now: s.now})
	}
	return nil, mailbox.ErrBadLocation
}

// currentBucketCredentials are this device's bucket credentials: AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY
// (with AWS_SESSION_TOKEN) when the environment sets them, which also replace the sealed copy so a renewed
// session token outlives this command; otherwise the sealed copy.
func (s *Service) currentBucketCredentials(ctx context.Context, st *vault.Store, location string) (mailbox.S3Credentials, error) {
	if given, ok := s.givenBucket.Load(location); ok {
		return given.(mailbox.S3Credentials), nil
	}
	if env, ok := s.environmentBucketCredentials(); ok {
		if stored, err := syncengine.MailboxCredentials(ctx, st, location); err != nil || stored != env {
			if err := syncengine.SaveMailboxCredentials(ctx, st, location, env); err != nil {
				return env, err
			}
		}
		return env, nil
	}
	return syncengine.MailboxCredentials(ctx, st, location)
}

func (s *Service) environmentBucketCredentials() (mailbox.S3Credentials, bool) {
	lookup := s.d.Env.LookupEnv
	if lookup == nil {
		return mailbox.S3Credentials{}, false
	}
	id, _ := lookup("AWS_ACCESS_KEY_ID")
	secret, _ := lookup("AWS_SECRET_ACCESS_KEY")
	session, _ := lookup("AWS_SESSION_TOKEN")
	creds := mailbox.S3Credentials{AccessKeyID: id, SecretAccessKey: secret, SessionToken: session}
	return creds, creds.Valid()
}

// prepareMailbox gets what this device needs to reach a mailbox before it is first used: a bucket's
// credentials, stored sealed in the vault, or a `mailbox serve` setup code when creating is the point.
func (s *Service) prepareMailbox(ctx context.Context, tty io.Writer, st *vault.Store, o MailboxOptions, location string, creating bool) (string, error) {
	switch mailbox.KindOf(location) {
	case mailbox.KindS3:
		creds, err := s.bucketCredentials(tty, o)
		if err != nil {
			return "", err
		}
		if o.S3Credentials != "" {
			s.givenBucket.Store(location, creds)
		}
		if err := syncengine.SaveMailboxCredentials(ctx, st, location, creds); err != nil {
			return "", vaultError(err)
		}
	case mailbox.KindServe:
		if creating {
			_, _ = fmt.Fprint(tty, "Setup code (`addition mailbox serve` printed it on its terminal): ")
			code, err := s.d.Prompter.ReadSecret()
			if err != nil {
				return "", &Error{Code: "no-terminal", Exit: ExitPolicyDenied, Message: "could not read the setup code"}
			}
			return strings.TrimSpace(code), nil
		}
	}
	return "", nil
}

// bucketCredentials reads this device's bucket credentials from the file named, the environment, or the
// terminal, in that order. They are never echoed.
func (s *Service) bucketCredentials(tty io.Writer, o MailboxOptions) (mailbox.S3Credentials, error) {
	if o.S3Credentials != "" {
		creds, err := readSharedCredentials(o.S3Credentials, o.S3Profile)
		if err != nil {
			return creds, &Error{Code: "no-mailbox-credentials", Exit: ExitUsage, Message: err.Error()}
		}
		return creds, nil
	}
	if creds, ok := s.environmentBucketCredentials(); ok {
		return creds, nil
	}
	_, _ = fmt.Fprint(tty, "This device's access key id for the bucket: ")
	id, err := s.readLine()
	if err != nil {
		return mailbox.S3Credentials{}, &Error{Code: "no-terminal", Exit: ExitPolicyDenied, Message: "could not read the access key id"}
	}
	_, _ = fmt.Fprint(tty, "Its secret access key: ")
	secret, err := s.d.Prompter.ReadSecret()
	if err != nil {
		return mailbox.S3Credentials{}, &Error{Code: "no-terminal", Exit: ExitPolicyDenied, Message: "could not read the secret access key"}
	}
	creds := mailbox.S3Credentials{AccessKeyID: strings.TrimSpace(id), SecretAccessKey: strings.TrimSpace(secret)}
	if !creds.Valid() {
		return creds, &Error{Code: "no-mailbox-credentials", Exit: ExitUsage, Message: "both the access key id and the secret are needed"}
	}
	return creds, nil
}

// readSharedCredentials reads one profile of an AWS shared-credentials file.
func readSharedCredentials(path, profile string) (mailbox.S3Credentials, error) {
	if profile == "" {
		profile = "default"
	}
	f, err := os.Open(path)
	if err != nil {
		return mailbox.S3Credentials{}, errors.New("cannot read the credentials file")
	}
	defer f.Close()
	var creds mailbox.S3Credentials
	section := ""
	sc := bufio.NewScanner(io.LimitReader(f, 1<<20))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(strings.TrimPrefix(strings.Trim(line, "[]"), "profile "))
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || section != profile {
			continue
		}
		switch strings.TrimSpace(strings.ToLower(k)) {
		case "aws_access_key_id":
			creds.AccessKeyID = strings.TrimSpace(v)
		case "aws_secret_access_key":
			creds.SecretAccessKey = strings.TrimSpace(v)
		case "aws_session_token":
			creds.SessionToken = strings.TrimSpace(v)
		}
	}
	if !creds.Valid() {
		return creds, fmt.Errorf("the credentials file has no access key id and secret under [%s]", profile)
	}
	return creds, nil
}

// MoveOptions are `sync move`'s: a new mailbox, or --resume / --abandon of an unfinished move.
type MoveOptions struct {
	MailboxOptions
	Resume  bool
	Abandon bool
}

// MoveResult is `sync move`'s output; the new recovery kit goes only to the terminal.
type MoveResult struct {
	State   string `json:"state"`
	Group   string `json:"group,omitempty"`
	Mailbox string `json:"mailbox,omitempty"`
	Device  string `json:"device,omitempty"`
	Pushed  int    `json:"pushed"`
	Next    string `json:"next,omitempty"`
}

const moveNext = "on each other device run `addition sync join` with an invite from `addition sync invite` here, then `addition sync approve`; keep the old mailbox until `addition sync devices` shows everyone back"

// SyncMove moves the group to another mailbox on the primary, for a person at a terminal: a new group with
// a new recovery kit, shown once before anything is written. Every other device rejoins it.
func (s *Service) SyncMove(ctx context.Context, o MoveOptions) (*MoveResult, error) {
	if err := s.RequireHuman("sync move"); err != nil {
		return nil, err
	}
	switch {
	case o.Resume && o.Abandon, (o.Resume || o.Abandon) && o.Mailbox != "", !o.Resume && !o.Abandon && o.Mailbox == "":
		return nil, usageError("name the new mailbox (`addition sync move <where>`), or give --resume or --abandon alone")
	}
	tty, closeTTY, err := s.terminal()
	if err != nil {
		return nil, err
	}
	defer closeTTY()
	ss, err := s.openSync(ctx)
	if err != nil {
		return nil, err
	}
	defer ss.Close()
	ctx, cancel := s.commandContext(ctx, false)
	defer cancel()
	if o.Resume || o.Abandon {
		return s.finishMove(ctx, tty, ss, o)
	}
	location, err := s.mailboxLocation(ctx, o.Mailbox)
	if err != nil {
		return nil, err
	}
	if location == ss.config.Location {
		return nil, usageError("the group already lives in that mailbox")
	}
	setup, err := s.prepareMailbox(ctx, tty, ss.store, o.MailboxOptions, location, true)
	if err != nil {
		return nil, err
	}
	to, err := s.openMailbox(ctx, ss.store, location, setup)
	if err != nil {
		return nil, syncError(err)
	}
	rk, err := syncrypto.NewRecoveryKey(rand.Reader)
	if err != nil {
		return nil, syncError(err)
	}
	show := func(group string) error {
		if _, err := fmt.Fprintf(tty, "The group is moving. Its NEW recovery kit, shown once; the old kit no longer brings it back:\n\n"+
			"    Recovery key:  %s\n    Group id:      %s\n    Mailbox:       %s\n\n", rk.Text(), group, location); err != nil {
			return &Error{Code: "no-terminal", Exit: ExitPolicyDenied, Message: "could not show the new recovery kit on the terminal; nothing was moved"}
		}
		return nil
	}
	moved, err := ss.engine.Move(ctx, to, location, rk, show)
	if failure, ok := errors.AsType[*Error](err); ok {
		return nil, failure
	}
	if err != nil {
		return nil, syncError(err)
	}
	return &MoveResult{State: "moved", Group: moved.Group, Mailbox: moved.Mailbox, Device: moved.Device, Pushed: moved.Pushed, Next: moveNext}, nil
}

func (s *Service) finishMove(ctx context.Context, tty io.Writer, ss *syncSession, o MoveOptions) (*MoveResult, error) {
	location, found, err := ss.engine.PendingMove(ctx)
	if err != nil {
		return nil, syncError(err)
	}
	if !found {
		return nil, syncError(syncengine.ErrNoMove)
	}
	if mailbox.KindOf(location) == mailbox.KindS3 && o.S3Credentials != "" { // a file given now wins, and is kept
		if _, err := s.prepareMailbox(ctx, tty, ss.store, o.MailboxOptions, location, false); err != nil {
			return nil, err
		}
	}
	to, err := s.openMailbox(ctx, ss.store, location, "")
	if err != nil {
		return nil, syncError(err)
	}
	if o.Abandon {
		err := ss.engine.AbandonMove(ctx, to)
		if errors.Is(err, mailbox.ErrOldVersionsRemain) {
			return &MoveResult{State: "abandoned", Mailbox: ss.config.Location, Next: err.Error()}, nil
		}
		if err != nil {
			return nil, syncError(err)
		}
		return &MoveResult{State: "abandoned", Mailbox: ss.config.Location}, nil
	}
	moved, err := ss.engine.ResumeMove(ctx, to)
	if errors.Is(err, mailbox.ErrDenied) && mailbox.KindOf(location) == mailbox.KindServe {
		setup, perr := s.prepareMailbox(ctx, tty, ss.store, o.MailboxOptions, location, true) // the group was never created there
		if perr != nil {
			return nil, perr
		}
		if to, err = s.openMailbox(ctx, ss.store, location, setup); err == nil {
			moved, err = ss.engine.ResumeMove(ctx, to)
		}
	}
	if err != nil {
		return nil, syncError(err)
	}
	return &MoveResult{State: "moved", Group: moved.Group, Mailbox: moved.Mailbox, Device: moved.Device, Pushed: moved.Pushed, Next: moveNext}, nil
}

// CheckMailboxDir refuses a `mailbox serve` directory that holds, or sits inside, addition's data dir.
func (s *Service) CheckMailboxDir(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return usageError("the mailbox directory cannot be resolved")
	}
	home, err := vault.ResolveHome(s.d.Env)
	if err != nil {
		return vaultError(err)
	}
	served, dataDir := realPath(abs), realPath(home)
	if within(served, dataDir) || within(dataDir, served) {
		return &Error{Code: "mailbox-in-data-dir", Exit: ExitUsage,
			Message: "the mailbox directory and addition's data dir must not contain each other; serve a directory outside the data dir"}
	}
	return nil
}
