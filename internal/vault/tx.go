package vault

import (
	"context"
	"database/sql"
)

// Tx is a write transaction holding the database lock; it offers the same operations as Store.
type Tx struct {
	ops
	settled bool
}

// Settle declares that the work from here on must finish even if ctx is cancelled, because it records
// something already done outside the database. It returns the context to run the remaining statements
// with, and the transaction then commits whatever ctx says.
func (t *Tx) Settle(ctx context.Context) context.Context {
	t.settled = true
	return context.WithoutCancel(ctx)
}

// WithImmediateTx runs fn inside BEGIN IMMEDIATE, so concurrent writers, in this or
// other processes, run one at a time. fn's error or ctx's cancellation rolls it back, unless fn settled it.
func (s *Store) WithImmediateTx(ctx context.Context, fn func(*Tx) error) error {
	tx, err := beginInterruptibleWriterTx(ctx, s.db)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	handle := &Tx{ops: ops{q: thinClientGuard{tx}, key: s.key, vaultID: s.vaultID, now: s.now, journal: newJournal()}}
	if s.guard != nil {
		if err := s.guard(ctx, handle); err != nil {
			return err
		}
	}
	if err := fn(handle); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil && !handle.settled {
		return err
	}
	if err := handle.commitJournal(context.WithoutCancel(ctx)); err != nil {
		return err
	}
	return tx.Commit()
}

// Guarded is s with guard run under the writer lock before every write made through it, its single
// statements included (each then runs in a transaction of its own); a guard's error refuses the write.
// Reads are unchanged. Closing either closes both.
func (s *Store) Guarded(guard func(context.Context, *Tx) error) *Store {
	g := *s
	g.guard = guard
	g.ops.q = guardedWrites{querier: s.db, store: &g}
	return &g
}

// guardedWrites runs each statement that writes inside its store's guarded writer transaction.
type guardedWrites struct {
	querier
	store *Store
}

func (w guardedWrites) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	var res sql.Result
	err := w.store.WithImmediateTx(ctx, func(tx *Tx) error {
		var err error
		res, err = tx.q.ExecContext(ctx, query, args...)
		return err
	})
	return res, err
}

// ReadView is s seen through one read transaction: every read through it sees the same moment, so values
// another process commits meanwhile never mix with older ones. It must not write. done ends it.
func (s *Store) ReadView(ctx context.Context) (view *Store, done func(), err error) {
	if s.inView {
		return s, func() {}, nil // already one moment: a nested view is the same one
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, nil, err
	}
	v := *s
	v.ops.q = tx
	v.inView = true
	return &v, func() { _ = tx.Rollback() }, nil
}
