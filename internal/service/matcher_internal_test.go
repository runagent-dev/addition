package service

import (
	"context"
	"fmt"
	"math/rand/v2"
	"strconv"
	"strings"
	"testing"
	"unicode/utf16"
	"unicode/utf8"
)

// encodeLayer spells each character of s literally, percent-encoded or as a JSON escape, at random among
// the ways allowed. A literal %, \ or " is never written, so one decoding pass gives s back.
func encodeLayer(rng *rand.Rand, s string, ways []int) string {
	hex := func(format string, v int) string {
		if rng.IntN(2) == 0 {
			format = strings.ToUpper(format)
		}
		return fmt.Sprintf(format, v)
	}
	var b strings.Builder
	for _, r := range s {
		way := ways[rng.IntN(len(ways))]
		if way == 0 && strings.ContainsRune(`%\"`, r) {
			way = ways[len(ways)-1]
		}
		switch way {
		case 0:
			b.WriteRune(r)
		case 1:
			for _, c := range []byte(string(r)) {
				b.WriteString("%" + hex("%02x", int(c)))
			}
		default:
			if strings.ContainsRune(`/\"`, r) && rng.IntN(2) == 0 {
				b.WriteString(`\` + string(r))
				continue
			}
			for _, unit := range utf16.Encode([]rune{r}) {
				b.WriteString(`\u` + hex("%04x", int(unit)))
			}
		}
	}
	return b.String()
}

// decodeOnce is the test's own reading of one layer of percent and JSON escapes.
func decodeOnce(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(v))
				i += 2
				continue
			}
		}
		if s[i] == '\\' && i+1 < len(s) {
			if strings.IndexByte(`/\"`, s[i+1]) >= 0 {
				b.WriteByte(s[i+1])
				i++
				continue
			}
			if s[i+1] == 'u' && i+5 < len(s) {
				if v, err := strconv.ParseUint(s[i+2:i+6], 16, 16); err == nil {
					r := rune(v)
					i += 5
					if utf16.IsSurrogate(r) && i+6 < len(s) && s[i+1:i+3] == `\u` {
						low, _ := strconv.ParseUint(s[i+3:i+7], 16, 16)
						r = utf16.DecodeRune(r, rune(low))
						i += 6
					}
					b.WriteRune(r)
					continue
				}
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// recoverable returns a fragment of secret, of at least minSecretFragment bytes, that text shows as written
// or after up to two layers of decoding.
func recoverable(text, secret string) string {
	for range 3 {
		for i := 0; i+minSecretFragment <= len(secret); i++ {
			if f := secret[i : i+minSecretFragment]; strings.Contains(text, f) {
				return f
			}
		}
		text = decodeOnce(text)
	}
	return ""
}

func TestNoRandomEncodingOfASecretSurvivesWholeOrCut(t *testing.T) {
	t.Parallel()
	for n, secret := range []string{
		"ya29.A0fake-Token_value.0123456789",
		"1//0fake/refresh+token==zz",
		`fk-pass word%41\n"quoted"/é€😀-end`,
	} {
		s, _, _ := internalVault(t, secret)
		ctx := context.Background()
		redact, err := s.Redactor(ctx)
		if err != nil {
			t.Fatal(err)
		}
		trim, err := s.SecretTailTrimmer(ctx)
		if err != nil {
			t.Fatal(err)
		}
		rng := rand.New(rand.NewPCG(uint64(n), 75))
		const before, after = `{"id":"m1","note":"see `, ` then","ok":true}`
		failures := 0
		for i := range 1500 {
			ways := [][]int{{0, 1}, {0, 2}, {0, 1, 2}, {1}, {2}}
			encoded := secret
			for range 1 + rng.IntN(2) {
				encoded = encodeLayer(rng, encoded, ways[rng.IntN(len(ways))])
			}
			if got := redact(before + encoded + after); got != before+redacted+after {
				t.Errorf("secret %d case %d whole: %q became %q", n, i, encoded, got)
				failures++
			}
			cut := rng.IntN(len(encoded) + 1)
			for cut > 0 && cut < len(encoded) && !utf8.RuneStart(encoded[cut]) {
				cut--
			}
			text := before + encoded[:cut]
			got := trim(redact(text))
			if f := recoverable(got, secret); f != "" {
				t.Errorf("secret %d case %d cut at %d: %q leaves %q recoverable as %q", n, i, cut, text, f, got)
				failures++
			}
			if !strings.HasPrefix(got, before[:len(before)-minSecretFragment]) {
				t.Errorf("secret %d case %d cut at %d: the text before the secret was lost: %q", n, i, cut, got)
				failures++
			}
			if failures > 4 {
				t.FailNow()
			}
		}
	}
}

func TestACutTextLosesItsIncompleteEscape(t *testing.T) {
	t.Parallel()
	s, _, _ := internalVault(t, "ya29.fake-token")
	trim, err := s.SecretTailTrimmer(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, tail := range []string{`%`, `%4`, `\`, `\u`, `\u00e`, `\ud83d`, `\ud83d\u`, `\ud83d\ude0`,
		`%252`, `%5Cu00`, `\u00254`, `\\u00`} {
		if got := trim("plain text " + tail); got != "plain text " {
			t.Errorf("a text cut at %q kept it: %q", tail, got)
		}
	}
	for _, text := range []string{"100% sure", `a\nb`, `\ud83d\ude00`, "%41"} {
		if got := trim(text); got != text {
			t.Errorf("trim changed %q to %q", text, got)
		}
	}
}

func TestABodyCappedThroughAnEncodedSecretKeepsNoneOfIt(t *testing.T) {
	t.Parallel()
	const secret = "ya29.A0fake-Token_value.0123456789"
	m := newSecretMatcher([]string{secret})
	encoded := encodeLayer(rand.New(rand.NewPCG(1, 2)), secret, []int{1})
	for _, before := range []int{MaxLoggedBody - 40, MaxLoggedBody - 3, MaxLoggedBody + redactLookahead - 20} {
		data := []byte(strings.Repeat("x", before) + encoded + strings.Repeat("y", redactLookahead))
		body := recordBytes(data, "text/plain", m, true)
		if f := recoverable(body.Text, secret); f != "" || !body.Truncated || len(body.Text) > MaxLoggedBody || body.Bytes != int64(len(data)) {
			t.Errorf("secret at %d: kept %q recoverable, truncated %v, %d of %d bytes", before, f, body.Truncated, len(body.Text), body.Bytes)
		}
	}
}
