package bash

import (
	"slices"
	"testing"
)

// Held is read from the command, where quoting still is: the word a segment
// keeps has lost its quotes, so `"a'$(x)'b"` and `'$(x)'` leave one token,
// `a'$(x)'b`, for two different readings.
func TestHeldIsReadFromTheCommand(t *testing.T) {
	for _, tc := range []struct {
		command string
		stage   int
		want    []string
	}{
		{`a | b "$(c >&2)"`, 1, []string{"c >&2"}},
		{`a | b "x'$(c)'y"`, 1, []string{"c"}},
		{"a | b `c`", 1, []string{"c"}},
		{"a | b \"`c d`\"", 1, []string{"c d"}},
		{`a | b "$(c; d)" e`, 1, []string{"c; d"}},
		{`a | b "$(c)$(d)"`, 1, []string{"c", "d"}},
		{`a | b "$(( $(c) ))"`, 1, []string{"$(( $(c) ))"}},
		{`a | b "$(( '$(c)' ))"`, 1, []string{"$(( '$(c)' ))"}},
		// Inside an unquoted body, which is split out ahead of its stage.
		{`a | b $(c "$(d)")`, 1, []string{"d"}},
		{`a | b '$(c)'`, 1, nil},
		{"a | b '`c`'", 1, nil},
		{`a | b $'$(c)'`, 1, nil},
		{`a | b "\$(c)"`, 1, nil},
		{`a | b "$((1+2))"`, 1, nil},
		{`a | b $(c)`, 1, nil},
		{`a # "$(c)"`, 0, nil},
	} {
		segs, err := Segments(tc.command)
		if err != nil {
			t.Fatalf("Segments(%q): %v", tc.command, err)
		}
		if got := segs[tc.stage].Held; !slices.Equal(got, tc.want) {
			t.Errorf("Segments(%q)[%d].Held = %q, want %q", tc.command, tc.stage, got, tc.want)
		}
	}
}

// A string that already carries the mark cannot be marked, so every word
// holding an expansion is held whole, which a reader refusing one refuses.
func TestHeldFailsClosedOnAMarkedString(t *testing.T) {
	segs, err := Segments("a | b \x1e0\x1e \"$(c)\"")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := segs[1].Held, []string{"$(c)"}; !slices.Equal(got, want) {
		t.Errorf("Held = %q, want %q", got, want)
	}
}
