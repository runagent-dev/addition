package service

import (
	"bytes"
	"slices"
	"strings"
	"sync"
	"unicode/utf16"
	"unicode/utf8"
)

// minSecretFragment is the shortest end of a text taken for the start of a secret cut off by the end.
const minSecretFragment = 6

// decodeDepth is how many layers of escaping are undone, such as percent-encoding inside a JSON string.
const decodeDepth = 2

// The escapes one decoding pass reads.
const (
	percentEscapes = 1 << iota
	jsonEscapes
)

// secretMatcher finds secrets in a text however it spells them: as written, or behind layers of percent and
// JSON string escapes mixed with literal characters. A form's space and + match each other. A nil one matches nothing.
type secretMatcher struct {
	secrets    []string
	exact      *automaton
	foldedOnce sync.Once
	folded     *automaton
}

func newSecretMatcher(secrets []string) *secretMatcher {
	unique := slices.Clone(secrets)
	slices.Sort(unique)
	unique = slices.DeleteFunc(slices.Compact(unique), func(s string) bool { return s == "" })
	if len(unique) == 0 {
		return nil
	}
	return &secretMatcher{secrets: unique, exact: newAutomaton(unique, false)}
}

// redact replaces every part of text that spells a secret.
func (m *secretMatcher) redact(text string) string {
	if m == nil {
		return text
	}
	return apply(text, m.exact.find(text).spans, len(text))
}

// redactName is redact whatever case the text was given in, as header names are re-cased.
func (m *secretMatcher) redactName(name string) string {
	if m == nil {
		return name
	}
	m.foldedOnce.Do(func() { m.folded = newAutomaton(m.secrets, true) })
	return apply(name, m.folded.find(name).spans, len(name))
}

// trim drops from the end of text what a cut left of a secret, in any spelling; with cut, an escape the cut
// split is dropped too.
func (m *secretMatcher) trim(text string, cut bool) string {
	var found findings
	if m == nil {
		found = findings{fragment: len(text), escape: incompleteAt(text)}
	} else {
		found = m.exact.find(text)
	}
	end := found.fragment
	if cut {
		end = min(end, found.escape)
	}
	return apply(text, found.spans, end)
}

// incompleteAt is where an escape the end of text split begins, or the length of text.
func incompleteAt(text string) int {
	_, at := decode(original(text), percentEscapes|jsonEscapes)
	if at < 0 {
		return len(text)
	}
	return at
}

// apply writes text up to end with each span replaced; a span reaching past end is still marked.
func apply(text string, spans []span, end int) string {
	if len(spans) == 0 {
		return text[:end]
	}
	slices.SortFunc(spans, func(a, b span) int { return a.from - b.from })
	var b strings.Builder
	done := 0
	for i := 0; i < len(spans) && spans[i].from < end; {
		from, to := spans[i].from, spans[i].to
		for i++; i < len(spans) && spans[i].from < to; i++ {
			to = max(to, spans[i].to)
		}
		b.WriteString(text[done:from])
		b.WriteString(redacted)
		done = to
	}
	if done < end {
		b.WriteString(text[done:end])
	}
	return b.String()
}

// span is a part of the original text.
type span struct{ from, to int }

// findings are the parts of a text that spell secrets, where a fragment of one begins at its end, and where
// an escape split by its end begins; the last two are the length of the text when there is none.
type findings struct {
	spans            []span
	fragment, escape int
}

// stream is a text after decoding, with the part of the original each byte came from; nil offsets are the original.
type stream struct {
	text     []byte
	from, to []int32
}

func original(text string) stream { return stream{text: []byte(text)} }

func (s stream) start(i int) int {
	if s.from == nil {
		return i
	}
	return int(s.from[i])
}

func (s stream) end(i int) int {
	if s.to == nil {
		return i + 1
	}
	return int(s.to[i])
}

func (s stream) prefix(n int) stream {
	p := stream{text: s.text[:n]}
	if s.from != nil {
		p.from, p.to = s.from[:n], s.to[:n]
	}
	return p
}

// decode undoes one layer of the given escapes. at is where, in the result, an escape split by the end of s
// begins, or -1; the split escape is copied as written.
func decode(s stream, escapes int) (out stream, at int) {
	n := len(s.text)
	out = stream{text: make([]byte, 0, n), from: make([]int32, 0, n), to: make([]int32, 0, n)}
	at = -1
	var buf [utf8.UTFMax]byte
	for i := 0; i < n; {
		value, size, split := buf[:0], 0, false
		switch c := s.text[i]; {
		case at >= 0:
		case c == '%' && escapes&percentEscapes != 0:
			value, size, split = percentEscape(s.text[i:], buf[:0])
		case c == '\\' && escapes&jsonEscapes != 0:
			value, size, split = jsonEscape(s.text[i:], buf[:0])
		}
		if split {
			at = len(out.text)
		}
		if size == 0 {
			value, size = append(buf[:0], s.text[i]), 1
		}
		for _, b := range value {
			out.text = append(out.text, b)
			out.from = append(out.from, int32(s.start(i)))
			out.to = append(out.to, int32(s.end(i+size-1)))
		}
		i += size
	}
	return out, at
}

// percentEscape reads %XX at the start of in; split is an escape the end of in cut.
func percentEscape(in, out []byte) (value []byte, size int, split bool) {
	if len(in) < 3 {
		return out, 0, len(in) < 2 || isHex(in[1:])
	}
	v, ok := hexValue(in[1:3])
	if !ok {
		return out, 0, false
	}
	return append(out, byte(v)), 3, false
}

// jsonEscape reads one JSON string escape, a surrogate pair as one, at the start of in; split is an escape
// the end of in cut.
func jsonEscape(in, out []byte) (value []byte, size int, split bool) {
	if len(in) < 2 {
		return out, 0, true
	}
	if i := strings.IndexByte(`"\/bfnrt`, in[1]); i >= 0 {
		return append(out, "\"\\/\b\f\n\r\t"[i]), 2, false
	}
	if in[1] != 'u' {
		return out, 0, false
	}
	if len(in) < 6 {
		return out, 0, isHex(in[2:])
	}
	v, ok := hexValue(in[2:6])
	if !ok {
		return out, 0, false
	}
	r := rune(v)
	if !utf16.IsSurrogate(r) {
		return utf8.AppendRune(out, r), 6, false
	}
	if r >= 0xdc00 {
		return out, 0, false
	}
	rest := in[6:]
	if len(rest) < 6 {
		return out, 0, startsLowSurrogate(rest)
	}
	low, ok := hexValue(rest[2:6])
	pair := utf16.DecodeRune(r, rune(low))
	if !ok || rest[0] != '\\' || rest[1] != 'u' || pair == utf8.RuneError {
		return out, 0, false
	}
	return utf8.AppendRune(out, pair), 12, false
}

// startsLowSurrogate reports whether in, shorter than an escape, can begin the second half of a surrogate pair.
func startsLowSurrogate(in []byte) bool {
	for i, c := range in {
		switch {
		case i == 0 && c != '\\', i == 1 && c != 'u', i == 2 && c|0x20 != 'd', i > 2 && !isHex(in[i:i+1]):
			return false
		}
	}
	return true
}

func isHex(in []byte) bool {
	_, ok := hexValue(in)
	return ok
}

func hexValue(in []byte) (v int, ok bool) {
	for _, c := range in {
		switch {
		case c >= '0' && c <= '9':
			v = v<<4 | int(c-'0')
		case c|0x20 >= 'a' && c|0x20 <= 'f':
			v = v<<4 | int(c|0x20-'a'+10)
		default:
			return 0, false
		}
	}
	return v, true
}

// automaton is an Aho-Corasick matcher over the secrets: one pass over a text finds every occurrence, and its
// last state is the longest end of the text that begins a secret.
type automaton struct {
	fold  [256]byte
	root  [256]int32
	nodes []acNode
}

type acNode struct {
	edges []acEdge
	// fail is the state of the longest proper suffix of this one; match is the longest secret ending here.
	fail, depth, match int32
}

type acEdge struct {
	b  byte
	to int32
}

func newAutomaton(secrets []string, foldCase bool) *automaton {
	a := &automaton{nodes: make([]acNode, 1)}
	for i := range a.fold {
		a.fold[i] = byte(i)
		if foldCase && i >= 'A' && i <= 'Z' {
			a.fold[i] = byte(i - 'A' + 'a')
		}
	}
	a.fold[' '] = '+'
	for _, secret := range secrets {
		state := int32(0)
		for i := range len(secret) {
			b := a.fold[secret[i]]
			next := a.child(state, b)
			if next == 0 {
				next = int32(len(a.nodes))
				a.nodes = append(a.nodes, acNode{depth: a.nodes[state].depth + 1})
				a.nodes[state].edges = append(a.nodes[state].edges, acEdge{b, next})
			}
			state = next
		}
		a.nodes[state].match = a.nodes[state].depth
	}
	a.link()
	return a
}

func (a *automaton) child(state int32, b byte) int32 {
	for _, e := range a.nodes[state].edges {
		if e.b == b {
			return e.to
		}
	}
	return 0
}

// link sets each node's failure state, breadth first.
func (a *automaton) link() {
	queue := []int32{}
	for _, e := range a.nodes[0].edges {
		a.root[e.b] = e.to
		queue = append(queue, e.to)
	}
	for i := 0; i < len(queue); i++ {
		parent := queue[i]
		for _, e := range a.nodes[parent].edges {
			fail := a.step(a.nodes[parent].fail, e.b)
			a.nodes[e.to].fail = fail
			if a.nodes[e.to].match == 0 {
				a.nodes[e.to].match = a.nodes[fail].match
			}
			queue = append(queue, e.to)
		}
	}
}

// step is the state after reading the folded byte b.
func (a *automaton) step(state int32, b byte) int32 {
	for state != 0 {
		if next := a.child(state, b); next != 0 {
			return next
		}
		state = a.nodes[state].fail
	}
	return a.root[b]
}

// fragment is the length of the longest end of the text read that begins, without completing, a secret.
func (a *automaton) fragment(state int32) int {
	for ; state != 0; state = a.nodes[state].fail {
		if n := a.nodes[state]; int(n.depth) >= minSecretFragment && len(n.edges) > 0 {
			return int(n.depth)
		}
	}
	return 0
}

// find reads text as written and through every combination of up to decodeDepth decodings.
func (a *automaton) find(text string) findings {
	f := findings{fragment: len(text), escape: len(text)}
	a.search(&f, original(text), -1, decodeDepth)
	return f
}

// search scans one stream, whose split escape begins at at, then each decoding of it that changes something.
func (a *automaton) search(f *findings, s stream, at, depth int) {
	a.scan(f, s, at)
	if at >= 0 {
		s = s.prefix(at)
	}
	if depth == 0 {
		return
	}
	percent, slash := bytes.IndexByte(s.text, '%') >= 0, bytes.IndexByte(s.text, '\\') >= 0
	var tried []stream
	for _, escapes := range []int{percentEscapes, jsonEscapes, percentEscapes | jsonEscapes} {
		if (escapes&percentEscapes != 0 && !percent) || (escapes&jsonEscapes != 0 && !slash) {
			continue
		}
		out, split := decode(s, escapes)
		if split >= 0 && s.from == nil {
			f.escape = min(f.escape, out.start(split))
		}
		same := func(o stream) bool { return bytes.Equal(o.text, out.text) }
		if split < 0 {
			if same(s) || slices.ContainsFunc(tried, same) {
				continue
			}
			tried = append(tried, out)
		}
		a.search(f, out, split, depth-1)
	}
}

// scan records every secret in s, and a fragment of one at its end or just before its split escape.
func (a *automaton) scan(f *findings, s stream, at int) {
	state := int32(0)
	tail := func(read int) {
		if n := a.fragment(state); n > 0 {
			f.fragment = min(f.fragment, s.start(read-n))
		}
	}
	for i, c := range s.text {
		if i == at {
			tail(i)
		}
		state = a.step(state, a.fold[c])
		if n := int(a.nodes[state].match); n > 0 {
			f.spans = append(f.spans, span{s.start(i - n + 1), s.end(i)})
		}
	}
	tail(len(s.text))
}
