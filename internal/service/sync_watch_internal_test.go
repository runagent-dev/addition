package service

import "testing"

// A moved change's mailbox is signed by another device: only its kind and host are shown.
func TestAMovedMailboxIsShownOnlyByKindAndHost(t *testing.T) {
	for raw, want := range map[string]string{
		"https://box.tailnet.ts.net/prefix?x=1":       "https://box.tailnet.ts.net",
		"https://user:pw@evil.example/x":              "another mailbox",
		"https://box.example/\x1b[31mred":             "https://box.example",
		"https://bo\x1bx.example/":                    "another mailbox",
		"s3://my-bucket/addition?region=eu-central-1": "s3://my-bucket",
		"folder":                             "a shared folder",
		"/home/someone/Sync\nInjected: line": "another mailbox",
		"gopher://elsewhere":                 "another mailbox",
	} {
		if got := locationText(raw); got != want {
			t.Errorf("locationText(%q) = %q, want %q", raw, got, want)
		}
	}
}
