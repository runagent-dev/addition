package bundle

import (
	"crypto/rand"
	"encoding/base32"
	"errors"
	"math"
	"strings"
	"unicode"
)

// ErrWeakPassphrase refuses a chosen passphrase estimated below MinPassphraseBits.
var ErrWeakPassphrase = errors.New("passphrase too weak")

const (
	MinPassphraseBits   = 80
	minPassphraseLength = 16
	generatedBytes      = 20
)

// GeneratePassphrase returns 160 random bits as base32 in groups of four, e.g. ABCD-EFGH-….
func GeneratePassphrase() (string, error) {
	raw := make([]byte, generatedBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	text := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
	var groups []string
	for len(text) > 0 {
		n := min(4, len(text))
		groups = append(groups, text[:n])
		text = text[n:]
	}
	return strings.Join(groups, "-"), nil
}

// CheckPassphrase estimates a chosen passphrase's strength: a stretch seen earlier, runs, keyboard rows and
// common words count as one character each, and what is left counts at the size of the character classes it uses.
func CheckPassphrase(p string) error {
	if len([]rune(p)) < minPassphraseLength || estimateBits(p) < MinPassphraseBits {
		return ErrWeakPassphrase
	}
	return nil
}

var commonWords = []string{"password", "passphrase", "qwerty", "letmein", "welcome", "admin", "secret", "hunter", "dragon", "monkey", "iloveyou"}

var keyboardRows = []string{"qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"}

func estimateBits(p string) float64 {
	text := strings.ToLower(p)
	for _, w := range commonWords {
		text = strings.ReplaceAll(text, w, "\x00")
	}
	effective := 0
	runes := []rune(text)
	for i := 0; i < len(runes); {
		if n := repeatedEarlier(runes, i); n > 0 {
			effective++
			i += n
			continue
		}
		if i == 0 || !continuesRun(runes[i-1], runes[i]) {
			effective++
		}
		i++
	}
	return float64(effective) * math.Log2(float64(poolSize(p)))
}

// repeatedEarlier returns the length of the longest stretch at i, three runes or more, that already occurred before i.
func repeatedEarlier(runes []rune, i int) int {
	earlier := string(runes[:i])
	longest := 0
	for n := 3; i+n <= len(runes); n++ {
		if !strings.Contains(earlier, string(runes[i:i+n])) {
			break
		}
		longest = n
	}
	return longest
}

// continuesRun reports whether b follows a as a repeat, an alphabetic or numeric step, or a keyboard neighbour.
func continuesRun(a, b rune) bool {
	if a == b || b == a+1 || b == a-1 {
		return true
	}
	for _, row := range keyboardRows {
		i := strings.IndexRune(row, a)
		if i >= 0 && ((i+1 < len(row) && rune(row[i+1]) == b) || (i > 0 && rune(row[i-1]) == b)) {
			return true
		}
	}
	return false
}

func poolSize(p string) int {
	var lower, upper, digit, other bool
	for _, r := range p {
		switch {
		case unicode.IsLower(r):
			lower = true
		case unicode.IsUpper(r):
			upper = true
		case unicode.IsDigit(r):
			digit = true
		default:
			other = true
		}
	}
	size := 0
	for _, class := range []struct {
		used bool
		n    int
	}{{lower, 26}, {upper, 26}, {digit, 10}, {other, 33}} {
		if class.used {
			size += class.n
		}
	}
	return max(size, 2)
}
