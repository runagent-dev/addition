package vault

import (
	"context"
	"database/sql"
	"errors"
)

func homeRefreshSlot(connectionID string) slot {
	return slot{"home_refresh_tokens", connectionID, "token_encrypted"}
}

// parkHomeRefreshToken keeps a refresh token that stays on this device under its connection, apart from the
// account row; any other credential clears what the connection had parked.
func (o ops) parkHomeRefreshToken(ctx context.Context, connectionID string, c Credential) error {
	if c.Kind == KindAPIKey || c.RefreshToken == "" || c.RefreshPortable {
		_, err := o.q.ExecContext(ctx, `DELETE FROM home_refresh_tokens WHERE connection_id = ?`, connectionID)
		return err
	}
	sealed, err := o.seal(homeRefreshSlot(connectionID), c.RefreshToken)
	if err != nil {
		return err
	}
	_, err = o.q.ExecContext(ctx, `
		INSERT INTO home_refresh_tokens (connection_id, issuer_client_id, token_encrypted) VALUES (?, ?, ?)
		ON CONFLICT (connection_id) DO UPDATE SET issuer_client_id = excluded.issuer_client_id, token_encrypted = excluded.token_encrypted`,
		connectionID, c.IssuerClientID, sealed)
	return err
}

// homeRefreshToken returns the refresh token parked for the connection, only if the same client issued it.
func (o ops) homeRefreshToken(ctx context.Context, connectionID, issuer string) (string, bool, error) {
	var parkedIssuer, sealed string
	err := o.q.QueryRowContext(ctx, `SELECT issuer_client_id, token_encrypted FROM home_refresh_tokens WHERE connection_id = ?`, connectionID).
		Scan(&parkedIssuer, &sealed)
	if errors.Is(err, sql.ErrNoRows) || err == nil && parkedIssuer != issuer {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	token, err := o.open(homeRefreshSlot(connectionID), sealed)
	return token, err == nil, err
}

func (o ops) parkedRefreshTokens(ctx context.Context) ([]string, error) {
	rows, err := o.q.QueryContext(ctx, `SELECT connection_id, token_encrypted FROM home_refresh_tokens`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var connection, sealed string
		if err := rows.Scan(&connection, &sealed); err != nil {
			return nil, err
		}
		token, err := o.open(homeRefreshSlot(connection), sealed)
		if err != nil {
			return nil, err
		}
		out = append(out, token)
	}
	return out, rows.Err()
}
