package vault

import "context"

// The Store's writes each run in a transaction of their own, so the op they append commits with them.

func (s *Store) PutOAuthClient(ctx context.Context, c OAuthClient) error {
	return s.WithImmediateTx(ctx, func(tx *Tx) error { return tx.PutOAuthClient(ctx, c) })
}

func (s *Store) CreateAccount(ctx context.Context, a Account) (created Account, err error) {
	err = s.WithImmediateTx(ctx, func(tx *Tx) error {
		created, err = tx.CreateAccount(ctx, a)
		return err
	})
	return created, err
}

func (s *Store) UpdateAccount(ctx context.Context, a Account) (updated Account, err error) {
	err = s.WithImmediateTx(ctx, func(tx *Tx) error {
		updated, err = tx.UpdateAccount(ctx, a)
		return err
	})
	return updated, err
}

func (s *Store) RemoveAccount(ctx context.Context, provider, alias string) error {
	return s.WithImmediateTx(ctx, func(tx *Tx) error { return tx.RemoveAccount(ctx, provider, alias) })
}

func (s *Store) SetDefaultAccount(ctx context.Context, provider, alias string) error {
	return s.WithImmediateTx(ctx, func(tx *Tx) error { return tx.SetDefaultAccount(ctx, provider, alias) })
}

func (s *Store) PutCredential(ctx context.Context, accountID int64, c Credential) error {
	return s.WithImmediateTx(ctx, func(tx *Tx) error { return tx.PutCredential(ctx, accountID, c) })
}

func (s *Store) RefreshCredential(ctx context.Context, accountID int64, c Credential) error {
	return s.WithImmediateTx(ctx, func(tx *Tx) error { return tx.RefreshCredential(ctx, accountID, c) })
}
