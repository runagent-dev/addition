// Package mailbox stores the immutable blobs a sync group exchanges: put a blob, list blobs, get one.
// A blob is named by its content hash and never replaced, so a folder copied by Syncthing or Dropbox works:
// concurrent writers produce distinct blobs. A mailbox reads nothing: every blob is signed and, where it
// holds a secret, sealed before it gets here.
package mailbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
)

// MaxBlob bounds one blob; an op or a membership change is a few kilobytes.
const MaxBlob = 1 << 20

var (
	ErrNotFound = errors.New("no such blob in the mailbox")
	// ErrCorrupt is a blob whose content does not match its name.
	ErrCorrupt  = errors.New("a mailbox blob does not match its name")
	ErrTooLarge = errors.New("the blob is larger than a mailbox accepts")
	ErrBadName  = errors.New("not a group id or blob name")
)

// Mailbox is the one interface every backend implements.
type Mailbox interface {
	// Put stores blob in group and returns its name; storing the same blob again changes nothing.
	Put(ctx context.Context, group string, blob []byte) (string, error)
	// List returns the names of group's blobs after cursor and the cursor to pass next time. A backend
	// without an order returns every name and an empty cursor.
	List(ctx context.Context, group, cursor string) (names []string, next string, err error)
	// Get returns a blob, checked against its name.
	Get(ctx context.Context, group, name string) ([]byte, error)
}

var namePattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ValidName reports whether s is a blob name or group id: a hex SHA-256.
func ValidName(s string) bool { return namePattern.MatchString(s) }

// Name is the name a blob is stored under: hex(sha256(blob)).
func Name(blob []byte) string {
	sum := sha256.Sum256(blob)
	return hex.EncodeToString(sum[:])
}

// CheckedPutter is a mailbox whose put takes more than one request: check runs right before the write
// itself, and a failing check writes nothing.
type CheckedPutter interface {
	PutChecked(ctx context.Context, group string, blob []byte, check func(context.Context) error) (string, error)
}

// FreshLister is a mailbox whose List may go on from where a rate limit cut an earlier one short. Such a
// listing only fills a cache: before acting on what it read, a caller lists again from the beginning.
type FreshLister interface {
	// ListedFresh reports whether the last List started from the beginning.
	ListedFresh() bool
	// ListFresh lists every name from the beginning, whatever an earlier listing left to go on from.
	ListFresh(ctx context.Context, group string) ([]string, error)
}
