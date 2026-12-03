package vault

import (
	"context"
	"testing"
)

func TestInspectReadsTheRemoteMarkAndItsLoginFromOneState(t *testing.T) {
	ctx := context.Background()
	home := t.TempDir() + "/addition"
	env := Env{LookupEnv: func(key string) (string, bool) {
		value, found := map[string]string{"ADDITION_HOME": home}[key]
		return value, found
	}}
	if _, err := Init(ctx, env, InitOptions{KeyFile: true}); err != nil {
		t.Fatal(err)
	}
	s, err := Open(ctx, env)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	login := func(value string) {
		t.Helper()
		err := s.WithImmediateTx(ctx, func(tx *Tx) error {
			if err := tx.SetBrokerValue(ctx, BrokerState, "remote", value); err != nil {
				return err
			}
			return tx.SetRemoteLogin(ctx, true)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	login("first")
	first, _, err := s.SealedBrokerValue(ctx, BrokerState, "remote")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { afterRemoteMarkRead = func() {} })
	afterRemoteMarkRead = func() { login("second") }

	state, err := Inspect(ctx, env)

	if err != nil || !state.RemoteMarked || state.RemoteLogin != first {
		t.Errorf("state = %+v %v, want the login that was stored with the mark", state, err)
	}
}
