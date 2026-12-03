package service

import (
	"context"
	"errors"
	"math/rand/v2"
	"strings"
	"testing"
)

func appears(t *testing.T, m *secretMatcher, text string) bool {
	t.Helper()
	found, err := m.appearsIn(context.Background(), []byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func TestAppearsInStopsDecodingWhereRedactDoes(t *testing.T) {
	matcher := newSecretMatcher([]string{"abcdefgh%"})
	const text = "%2561bcdefgh%"
	if matcher.redact(text) != text {
		t.Fatalf("redact found a secret in %q", text)
	}
	if appears(t, matcher, text) {
		t.Errorf("appearsIn decoded the cut escape of %q further than redact", text)
	}
}

func TestAppearsInStopsWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	text := []byte(strings.Repeat("%41", 1<<20))

	if _, err := newSecretMatcher([]string{"a-secret-not-there"}).appearsIn(ctx, text); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
}

func TestDecodersRestOncePastAnEscape(t *testing.T) {
	m := newSecretMatcher([]string{"a-secret-not-there"})
	found := false
	root := newLayer(m.exact, decodeDepth, &found)
	for _, c := range []byte(`one %41 escape 
 then plain text`) {
		root.write(c)
	}
	if root.decoding() {
		t.Error("decoders kept running over plain text")
	}
}

func TestAppearsInFindsWhatRedactFinds(t *testing.T) {
	const secret = "ya29.tok/en+0001 é😀"
	matcher := newSecretMatcher([]string{secret})
	for _, text := range []string{
		secret, "x" + secret + "y", "ya29.tok%2Fen%2B0001+%C3%A9%F0%9F%98%80", `ya29.tok\/en+0001 é😀`,
		"ya29%252Etok/en+0001 é😀", `ya29\\u002etok/en+0001 é😀`, `ya29%5Cu002etok/en+0001 é😀`, `ya29%2etok/en+0001 é😀`,
		"ya29.tok/en+0001 é😀%", secret + `\u00`,
	} {
		if matcher.redact(text) == text {
			t.Fatalf("the case %q is not one redact finds", text)
		}
		if !appears(t, matcher, text) {
			t.Errorf("appearsIn missed %q", text)
		}
	}

	pieces := []string{"ya29.", "tok", "/en+0001", " é😀", "%", "%2", "5", "C", `\`, `\u00`, `\u`, "2e", "2F", "d83d", `\ude00`, "u", `"`, "z"}
	random := rand.New(rand.NewPCG(1, 2))
	found := 0
	for range 20000 {
		var b strings.Builder
		for range 1 + random.IntN(14) {
			if random.IntN(4) == 0 {
				b.WriteString([]string{secret, "ya29%2Etok/en+0001 é😀", `ya29.tok/en+0001 é😀`, "ya29%252etok/en+0001 é😀"}[random.IntN(4)])
			}
			b.WriteString(pieces[random.IntN(len(pieces))])
		}
		text := b.String()
		want := matcher.redact(text) != text
		if want {
			found++
		}
		if got := appears(t, matcher, text); got != want {
			t.Fatalf("appearsIn(%q) = %v, redact found %v", text, got, want)
		}
	}
	mixedEscapesAgree(t, random)
	if found < 1000 {
		t.Errorf("only %d random texts held the secret", found)
	}
}

// mixedEscapesAgree compares the two matchers where escapes chain, are cut, and are part of a secret.
func mixedEscapesAgree(t *testing.T, random *rand.Rand) {
	t.Helper()
	matcher := newSecretMatcher([]string{"abcab%", `ab\ncab`, "cabcab", "bc%41", `a\u00`})
	pieces := []string{"a", "b", "c", "ab", "ca", "%", "%2", "%25", "%61", "%5C", "%5c", "%75", "u", "n", "0", "00", "61", `\`, `\u`, `\u00`,
		`\u0025`, `\u005c`, `\u0061`, `\n`, "4", "1", "d83d", " ", " plain filler "}
	found := 0
	for range 200000 {
		var b strings.Builder
		for range 1 + random.IntN(16) {
			b.WriteString(pieces[random.IntN(len(pieces))])
		}
		text := b.String()
		want := matcher.redact(text) != text
		if want {
			found++
		}
		if got := appears(t, matcher, text); got != want {
			t.Fatalf("appearsIn(%q) = %v, redact found %v", text, got, want)
		}
	}
	if found < 1000 {
		t.Errorf("only %d mixed texts held a secret", found)
	}
}
