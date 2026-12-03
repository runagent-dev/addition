package mailbox

import (
	"fmt"
	"strings"
	"testing"
)

// A cut-short listing carries over only so much: past its caps the next listing starts over.
func TestACarriedListingIsBounded(t *testing.T) {
	group := strings.Repeat("ab", 32)
	savedNames, savedPages := maxResumeNames, maxResumePages
	maxResumeNames, maxResumePages = 3, 2
	t.Cleanup(func() { maxResumeNames, maxResumePages = savedNames, savedPages })

	var r S3ListResume
	r.keep(group, "page-2", []string{"a", "b"})
	if token, _ := r.take(group); token != "page-2" {
		t.Fatalf("a small listing was not carried over: %q", token)
	}
	r.keep(group, "page-3", []string{"a", "b", "c", "d"})
	if token, names := r.take(group); token != "" || names != nil {
		t.Errorf("a listing past the name cap was carried over: %q, %d names", token, len(names))
	}
	for i := range 3 {
		r.keep(group, fmt.Sprintf("page-%d", i+2), []string{"a"})
	}
	if token, _ := r.take(group); token != "" {
		t.Errorf("a listing carried past the page cap: %q", token)
	}
}
