package bash

import (
	"strconv"
	"strings"
)

// heldMark brackets the index of a held substitution in a marked string. It is
// internal/hook's substMark, for the same measured reason: no real command
// carries one.
const heldMark = "\x1e"

// withHeld is segments with each segment's Held filled in.
func withHeld(cmd string, stripHeredocs bool) ([]Segment, error) {
	segs, err := segments(cmd, stripHeredocs)
	if err != nil || len(segs) == 0 {
		return segs, err
	}
	if stripHeredocs {
		cmd = StripHeredocBodies(cmd, nil, false)
	}
	setHeld(StripComments(cmd), segs)
	return segs, nil
}

// setHeld fills Held by replacing each held substitution in text with a marked
// word, segmenting the result, and reading which segment each mark landed in.
// A held substitution is one the segmenter keeps inside a word, so trading it
// for another word moves no boundary and the two readings align.
//
// Where they do not, or text already carries the mark, every word holding a
// `$(` or a backtick becomes a Held entry itself, which a caller that refuses
// an expansion inside a body refuses.
func setHeld(text string, segs []Segment) {
	var bodies []string
	marked, ok := markHeld(text, &bodies)
	if ok && len(bodies) == 0 {
		return
	}
	var again []Segment
	if ok && !strings.Contains(text, heldMark) {
		again, _ = segments(marked, false)
	}
	if !aligned(segs, again) {
		for i := range segs {
			for _, tok := range segs[i].Tokens {
				if strings.Contains(tok, "$(") || strings.Contains(tok, "`") {
					segs[i].Held = append(segs[i].Held, tok)
				}
			}
		}
		return
	}
	for i, s := range again {
		for _, tok := range s.Tokens {
			parts := strings.Split(tok, heldMark)
			for j := 1; j < len(parts); j += 2 {
				if n, err := strconv.Atoi(parts[j]); err == nil && n < len(bodies) {
					segs[i].Held = append(segs[i].Held, bodies[n])
				}
			}
		}
	}
}

// markHeld replaces each held substitution in text with a marked word,
// appending its body to bodies. An unquoted `$(…)` is split out by the
// segmenter rather than held, so its body is marked in place and the segments
// it becomes carry their own. A quoted `$((…))` is held only when it holds a
// substitution, and its whole text is the body, which holds that `$`.
func markHeld(text string, bodies *[]string) (string, bool) {
	var b strings.Builder
	last := 0
	for _, sub := range substitutionSpans(text, true, true) {
		b.WriteString(text[last:sub.Start])
		last = sub.End
		whole := text[sub.Start:sub.End]
		open, closer := "$(", ")"
		if sub.Arithmetic {
			open, closer = "$((", "))"
		}
		switch {
		case sub.Arithmetic && sub.Quoted && !strings.Contains(sub.Body, "`") &&
			!strings.Contains(strings.ReplaceAll(sub.Body, "$((", ""), "$("):
			b.WriteString(whole)
		case sub.Quoted || whole[0] == '`':
			body := sub.Body
			if sub.Arithmetic {
				body = whole
			}
			b.WriteString(heldMark + strconv.Itoa(len(*bodies)) + heldMark)
			*bodies = append(*bodies, body)
		default:
			inner, ok := markHeld(sub.Body, bodies)
			if !ok || whole != open+sub.Body+closer {
				return "", false
			}
			b.WriteString(open + inner + closer)
		}
	}
	b.WriteString(text[last:])
	return b.String(), true
}

// aligned reports whether two segmentations have the same segments with the
// same number of words in each.
func aligned(a, b []Segment) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if len(a[i].Tokens) != len(b[i].Tokens) {
			return false
		}
	}
	return true
}
