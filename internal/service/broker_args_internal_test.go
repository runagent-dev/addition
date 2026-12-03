package service

import (
	"errors"
	"strings"
	"testing"
)

func TestOversizedArgumentListsAreRefusedBeforeTheyAreDecoded(t *testing.T) {
	// The trailing number is only reported by a decoder that read the whole list.
	list := "[" + strings.Repeat(`"",`, 1<<20) + "5]"
	for name, args := range map[string]struct {
		into bounded
		raw  string
	}{
		"query":   {&callArgs{}, `{"app":"gmail","query":` + list + `}`},
		"headers": {&callArgs{}, `{"app":"gmail","headers":` + list + `}`},
		"refs":    {&checkArgs{}, `{"refs":` + list + `}`},
	} {
		if err := decodeArgs([]byte(args.raw), args.into); !errors.Is(err, errLongArgument) {
			t.Errorf("%s: %v", name, err)
		}
	}

	var fits callArgs
	longest := `{"query":["` + strings.Repeat(`a`, maxArgumentText) + `"]}`
	if err := decodeArgs([]byte(longest), &fits); err != nil || len(fits.Query) != 1 {
		t.Errorf("the longest escaped argument: %v", err)
	}
}
