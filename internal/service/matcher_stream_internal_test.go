package service

import (
	"math/rand/v2"
	"strings"
	"testing"
)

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
		if !matcher.appearsIn([]byte(text)) {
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
		if got := matcher.appearsIn([]byte(text)); got != want {
			t.Fatalf("appearsIn(%q) = %v, redact found %v", text, got, want)
		}
	}
	if found < 1000 {
		t.Errorf("only %d random texts held the secret", found)
	}
}
