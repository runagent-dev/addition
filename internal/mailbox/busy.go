package mailbox

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// MaxRetryAfter caps how long a mailbox may ask a client to wait.
const MaxRetryAfter = 15 * time.Minute

// BusyError is a rate limit, with how long the mailbox asked the client to wait (zero when it did not say).
type BusyError struct{ RetryAfter time.Duration }

func (e *BusyError) Error() string { return ErrBusy.Error() }
func (e *BusyError) Unwrap() error { return ErrBusy }

// RetryAfter is the wait a rate limit asked for; ok is false for any other error.
func RetryAfter(err error) (wait time.Duration, ok bool) {
	var busy *BusyError
	if !errors.As(err, &busy) {
		return 0, false
	}
	return busy.RetryAfter, true
}

// busyFrom reads a 429's Retry-After, in seconds or as an HTTP date, never trusting more than MaxRetryAfter.
func busyFrom(h http.Header, now time.Time) *BusyError {
	raw := strings.TrimSpace(h.Get("Retry-After"))
	var wait time.Duration
	if secs, err := strconv.ParseInt(raw, 10, 64); err == nil {
		if secs > 0 {
			wait = time.Duration(min(secs, int64(MaxRetryAfter/time.Second))) * time.Second
		}
	} else if at, err := http.ParseTime(raw); err == nil && at.After(now) {
		wait = at.Sub(now)
	}
	return &BusyError{RetryAfter: min(wait, MaxRetryAfter)}
}

// waitOutBusy waits as long as a rate limit asked, within ctx. A wait that would outlast ctx's deadline is
// handed back at once as a BusyError, so the caller can wait it out itself.
func waitOutBusy(ctx context.Context, err error) error {
	wait, _ := RetryAfter(err)
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < wait {
		return &BusyError{RetryAfter: wait}
	}
	return pause(ctx, wait)
}

// NewClient is an HTTP client for one mailbox location that a long-running caller keeps across requests:
// idle connections close on their own after a while.
func NewClient() *http.Client {
	t := defaultTransport()
	t.IdleConnTimeout = 90 * time.Second
	return &http.Client{Transport: t}
}
