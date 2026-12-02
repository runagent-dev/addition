package vault

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// HLC is a hybrid logical clock time: Wall is Unix milliseconds, Logical orders writes within one.
type HLC struct {
	Wall    int64  `json:"wall"`
	Logical uint32 `json:"logical"`
}

func (h HLC) Less(o HLC) bool {
	if h.Wall != o.Wall {
		return h.Wall < o.Wall
	}
	return h.Logical < o.Logical
}

// successor is the least time after h; a full logical counter carries into the next millisecond.
func (h HLC) successor() HLC {
	if h.Logical == math.MaxUint32 {
		return HLC{Wall: h.Wall + 1}
	}
	return HLC{Wall: h.Wall, Logical: h.Logical + 1}
}

func (h HLC) String() string { return fmt.Sprintf("%d.%d", h.Wall, h.Logical) }

func parseHLC(s string) (HLC, error) {
	wall, logical, ok := strings.Cut(s, ".")
	w, errW := strconv.ParseInt(wall, 10, 64)
	l, errL := strconv.ParseUint(logical, 10, 32)
	if !ok || errW != nil || errL != nil {
		return HLC{}, fmt.Errorf("%w: the sync clock is not a valid time", ErrCorrupt)
	}
	return HLC{Wall: w, Logical: uint32(l)}, nil
}

const metaHLC = "sync_hlc"

func (o ops) lastHLC(ctx context.Context) (HLC, error) {
	raw, err := getMeta(ctx, o.q, metaHLC)
	if errors.Is(err, ErrNotFound) {
		return HLC{}, nil
	}
	if err != nil {
		return HLC{}, err
	}
	return parseHLC(raw)
}

// tickHLC returns a time after every one this vault has issued or observed, and persists it,
// so it keeps rising across restarts and a clock set back.
func (o ops) tickHLC(ctx context.Context) (HLC, error) {
	last, err := o.lastHLC(ctx)
	if err != nil {
		return HLC{}, err
	}
	next := HLC{Wall: o.now().UnixMilli()}
	if !last.Less(next) {
		next = last.successor()
	}
	return next, setMeta(ctx, o.q, metaHLC, next.String())
}

// observeHLC moves the clock past a time seen in another device's op.
func (o ops) observeHLC(ctx context.Context, seen HLC) error {
	last, err := o.lastHLC(ctx)
	if err != nil || !last.Less(seen) {
		return err
	}
	return setMeta(ctx, o.q, metaHLC, seen.String())
}

// newUUID returns a random (version 4) UUID.
func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // never fails
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
