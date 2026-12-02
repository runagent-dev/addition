package vault

import (
	"context"
	"database/sql"
)

// ChangeWatcher tells whether anyone committed to the vault since it last looked, without reading any row.
// It holds one connection of its own, so every commit, by any process or pool connection, counts.
type ChangeWatcher struct {
	conn    *sql.Conn
	version int64
}

// WatchChanges starts a ChangeWatcher; close it before the store.
func (s *Store) WatchChanges(ctx context.Context) (*ChangeWatcher, error) {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	w := &ChangeWatcher{conn: conn}
	if w.version, err = w.dataVersion(ctx); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return w, nil
}

// Changed reports whether a commit landed since the previous call.
func (w *ChangeWatcher) Changed(ctx context.Context) (bool, error) {
	version, err := w.dataVersion(ctx)
	if err != nil {
		return false, err
	}
	changed := version != w.version
	w.version = version
	return changed, nil
}

func (w *ChangeWatcher) Close() error { return w.conn.Close() }

func (w *ChangeWatcher) dataVersion(ctx context.Context) (int64, error) {
	var version int64
	err := w.conn.QueryRowContext(ctx, "PRAGMA data_version").Scan(&version)
	return version, err
}
