package mailbox_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/runagent-dev/addition/internal/mailbox"
)

var group = strings.Repeat("ab", 32)

func TestFolderPutListGet(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	box, err := mailbox.OpenFolder(dir)
	if err != nil {
		t.Fatal(err)
	}
	if names, _, err := box.List(ctx, group, ""); err != nil || len(names) != 0 {
		t.Fatalf("empty list = %v, %v", names, err)
	}
	a, err := box.Put(ctx, group, []byte("first blob"))
	if err != nil || a != mailbox.Name([]byte("first blob")) {
		t.Fatalf("Put = %s, %v", a, err)
	}
	again, err := box.Put(ctx, group, []byte("first blob"))
	if err != nil || again != a {
		t.Fatalf("a second Put of the same blob = %s, %v", again, err)
	}
	b, _ := box.Put(ctx, group, []byte("second blob"))
	_ = os.WriteFile(filepath.Join(dir, group, ".tmp-partial"), []byte("half"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, group, "notes.txt"), []byte("x"), 0o600)
	names, cursor, err := box.List(ctx, group, "")
	want := []string{a, b}
	slices.Sort(want)
	if err != nil || !slices.Equal(names, want) || cursor != "" {
		t.Errorf("List = %v, %q, %v", names, cursor, err)
	}
	data, err := box.Get(ctx, group, a)
	if err != nil || string(data) != "first blob" {
		t.Errorf("Get = %q, %v", data, err)
	}
	if _, err := box.Get(ctx, group, strings.Repeat("0", 64)); !errors.Is(err, mailbox.ErrNotFound) {
		t.Errorf("missing blob: %v", err)
	}
}

func TestFolderRefusesTamperedBlobsAndBadNames(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	box, _ := mailbox.OpenFolder(dir)
	name, _ := box.Put(ctx, group, []byte("original"))
	if err := os.WriteFile(filepath.Join(dir, group, name), []byte("forged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := box.Get(ctx, group, name); !errors.Is(err, mailbox.ErrCorrupt) {
		t.Errorf("a blob whose content does not match its name: %v", err)
	}
	for _, bad := range []string{"../escape", "", strings.Repeat("A", 64), strings.Repeat("a", 63)} {
		if _, err := box.Put(ctx, bad, []byte("x")); !errors.Is(err, mailbox.ErrBadName) {
			t.Errorf("Put to group %q: %v", bad, err)
		}
		if _, err := box.Get(ctx, group, bad); !errors.Is(err, mailbox.ErrBadName) {
			t.Errorf("Get of %q: %v", bad, err)
		}
	}
	if _, err := box.Put(ctx, group, make([]byte, mailbox.MaxBlob+1)); !errors.Is(err, mailbox.ErrTooLarge) {
		t.Errorf("oversized blob: %v", err)
	}
	if _, err := mailbox.OpenFolder(filepath.Join(dir, "missing")); !errors.Is(err, mailbox.ErrNoFolder) {
		t.Errorf("missing folder: %v", err)
	}
}

func TestFolderNamesGroupsOnlyByTheirIds(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	box, _ := mailbox.OpenFolder(dir)
	other := strings.Repeat("cd", 32)
	_, _ = box.Put(ctx, group, []byte("one"))
	_, _ = box.Put(ctx, other, []byte("two"))
	entries, _ := os.ReadDir(dir)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{group, other}) {
		t.Errorf("top level = %v", names)
	}
	if got, _, _ := box.List(ctx, other, ""); len(got) != 1 {
		t.Errorf("groups mix: %v", got)
	}
}
