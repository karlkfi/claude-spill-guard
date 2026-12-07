package bash

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// matchWord matches `[A-Za-z_][A-Za-z0-9_]*` at i, returning the word and the
// index just past it, or ok=false when i is not a word start.
//
// The Python calls a compiled regexp with a start offset. Go's regexp has no
// anchored-at-offset match, and slicing to hand it a substring would allocate
// on every byte of every scan, so this is the one place the port writes out
// what the pattern says.
func matchWord(text string, i int) (word string, end int, ok bool) {
	if i >= len(text) {
		return "", i, false
	}
	c := text[i]
	if !(c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
		return "", i, false
	}
	end = i + 1
	for end < len(text) {
		c := text[end]
		if c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') {
			end++
			continue
		}
		break
	}
	return text[i:end], end, true
}

// scanCasePattern scans a `case` pattern list from start to the `)` that ends
// it.
//
// Returns the index just past that `)`, or ok=false when the text runs out
// first. A leading `(` is bash's optional pattern opener and is consumed
// without nesting, so `(a)` and `a)` end at the same place; parens written
// INSIDE the pattern -- an extglob `@(a|b)` -- do nest.
func scanCasePattern(text string, start int) (int, bool) {
	i, n, depth := start, len(text), 0
	if i < n && text[i] == '(' {
		i++
	}
	inSingle, inDouble := false, false
	for i < n {
		c := text[i]
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			i++
			continue
		}
		if inDouble {
			if c == '\\' {
				i += 2
				continue
			}
			if c == '"' {
				inDouble = false
			}
			i++
			continue
		}
		if end := ansiCEnd(text, i); end > 0 {
			i = end
			continue
		}
		switch {
		case c == '\\':
			i += 2
			continue
		case c == '\'':
			inSingle = true
		case c == '"':
			inDouble = true
		case c == '(':
			depth++
		case c == ')':
			if depth == 0 {
				return i + 1, true
			}
			depth--
		}
		i++
	}
	return 0, false
}

// scanDollarParen scans a `$(` body from start (just past the `$(`) to its
// matching `)`.
//
// Returns the inner substring and the index just past the close, or ok=false if
// no balanced terminator is found. Paren nesting, single and double quotes, and
// backslash escapes inside the body are tracked so a `)` inside a quoted string
// or a nested `(…)`/`$(…)` does not close early. Quote tracking is flat (it does
// not recurse into nested substitutions); on the exotic input where that
// mis-locates the close, the body handed to the lexer is unbalanced and
// analysis defers for it -- fail-safe.
//
// A `case` clause is tracked too, because its pattern's `)` needs no opener: in
// `$(case $x in a) cmd;; esac)` the first `)` ends the pattern and only the last
// closes the substitution. Untracked, the body came back as `case $x in` and
// nothing the clause ran was ever scanned (Q81). Only bash 3.2 agrees with that
// reading; 5.x and zsh run the clause. The parenthesised form `(a)` already
// worked, since its opener balanced the terminator, which is what kept the gap
// to the bare form.
//
// A heredoc body is stepped over rather than read (Q109). It is data to bash,
// so an apostrophe in one is text -- read as syntax it opened a quoted run that
// never closed, and the scan ran off the end and returned no substitution at
// all. StripHeredocBodies does not always get there first: inside a `case`
// clause its own context tracking ends the substitution at the pattern's `)`,
// so the `<<` is never reached. A `<<<` here-string arms nothing, and `((…))` is
// stepped over whole so a shift is not mistaken for a redirection.
//
// Only a body whose terminator line is actually present is stepped over, and
// that is load-bearing rather than tidy. Callers run StripHeredocBodies first,
// so by the time this sees a `<<WORD` the body is usually already gone and the
// operator is all that is left; eating to end of input there -- which is what
// bash does to a genuinely unterminated body -- would swallow the `)` that
// closes the substitution and lose it entirely. Declining leaves the scan where
// it was, so the close is still found.
//
// `case` counts only in command position, so the operand in `echo case` stays
// an operand -- mistaking one for the keyword would swallow the real close and
// drop a substitution that reads fine today. A `)` at depth 0 still closes
// whatever the clause state says, which keeps a missed `esac` costing nothing.
// `esac` likewise, so `echo esac` in a clause ends no clause. Command position
// reopens after `!` and `{` and after a closer -- `}`, `fi`, `done`, `esac` --
// as well as after the words in cmdPosKeywords: missed there, the `case` in
// `$( ! case a in a) cmd;; esac )` was an operand and its pattern's `)` closed
// the substitution before `cmd`.
func scanDollarParen(text string, start int) (string, int, bool) {
	i, n, depth := start, len(text), 0
	inSingle, inDouble := false, false
	cmdPos := true               // bash reads a command just past the `$(`
	var clauses []string         // one entry per open `case`: "in" | "pat" | "body"
	var pending []pendingHeredoc // delimiters armed, awaiting their bodies
	for i < n {
		c := text[i]
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			i++
			continue
		}
		if inDouble {
			if c == '\\' {
				i += 2
				continue
			}
			if c == '"' {
				inDouble = false
			}
			i++
			continue
		}
		if c == ' ' || c == '\t' || c == '\n' {
			i++
			if c == '\n' {
				cmdPos = true
				for len(pending) > 0 && i < n { // bodies start after this line
					p := pending[0]
					pending = pending[1:]
					end, closed := consumeHeredocBody(text, i, p.delim, p.stripTabs)
					if !closed {
						break // see the doc comment -- not ours to eat
					}
					i = end
				}
			}
			continue
		}
		if len(clauses) > 0 && clauses[len(clauses)-1] == "pat" {
			if word, end, ok := matchWord(text, i); ok && word == "esac" {
				clauses = clauses[:len(clauses)-1] // `case $x in esac` -- no clauses
				cmdPos = true
				i = end
				continue
			}
			end, ok := scanCasePattern(text, i)
			if !ok {
				return "", start, false
			}
			clauses[len(clauses)-1] = "body"
			cmdPos = true
			i = end
			continue
		}
		if c == '\\' {
			i += 2
			continue
		}
		if end := ansiCEnd(text, i); end > 0 {
			cmdPos = false
			i = end
			continue
		}
		if c == '\'' {
			inSingle = true
			cmdPos = false
			i++
			continue
		}
		if c == '"' {
			inDouble = true
			cmdPos = false
			i++
			continue
		}
		if c == ';' {
			cmdPos = true
			if len(clauses) > 0 && clauses[len(clauses)-1] == "body" {
				matched := false
				for _, term := range []string{";;&", ";;", ";&"} { // longest first
					if strings.HasPrefix(text[i:], term) {
						clauses[len(clauses)-1] = "pat"
						i += len(term)
						matched = true
						break
					}
				}
				if !matched {
					i++
				}
				continue
			}
			i++
			continue
		}
		if word, end, ok := matchWord(text, i); ok {
			state := ""
			if len(clauses) > 0 {
				state = clauses[len(clauses)-1]
			}
			switch {
			case state == "in":
				if word == "in" {
					clauses[len(clauses)-1] = "pat"
				}
			case word == "esac":
				if state == "body" && cmdPos {
					clauses = clauses[:len(clauses)-1]
				}
			case word == "case" && cmdPos:
				clauses = append(clauses, "in")
			}
			cmdPos = cmdPos && (cmdPosKeywords[word] || closeKeywords[word])
			i = end
			continue
		}
		if c == '(' && i+1 < n && text[i+1] == '(' {
			i = skipBalancedParens(text, i) // `((…))` / `$((…))` arithmetic
			cmdPos = false
			continue
		}
		if c == '(' {
			depth++
			cmdPos = true
			i++
			continue
		}
		if c == ')' {
			if depth == 0 {
				return text[start:i], i + 1, true
			}
			depth--
			cmdPos = true
			i++
			continue
		}
		if c == '<' && i+1 < n && text[i+1] == '<' {
			if i+2 < n && text[i+2] == '<' { // `<<<` here-string, not heredoc
				i += 3
				continue
			}
			delim, stripTabs, _, end := scanHeredocDelim(text, i+2)
			i = end
			if delim != "" {
				pending = append(pending, pendingHeredoc{delim: delim, stripTabs: stripTabs})
			}
			cmdPos = false
			continue
		}
		// only standing alone in command position: `echo {` and `!case` are words
		alone := i+1 >= n || text[i+1] == ' ' || text[i+1] == '\t' || text[i+1] == '\n'
		cmdPos = c == '&' || c == '|' || (cmdPos && strings.IndexByte(punctKeywords, c) >= 0 && alone)
		i++
	}
	return "", start, false
}

// scanBackticks scans a backtick body from start (just past the opening
// backtick) to the next unescaped backtick. Reports ok=false when the body is
// unterminated.
func scanBackticks(text string, start int) (string, int, bool) {
	for i, n := start, len(text); i < n; {
		switch text[i] {
		case '\\':
			i += 2
		case '`':
			return text[start:i], i + 1, true
		default:
			i++
		}
	}
	return "", start, false
}

// ansiCEnd reports the index just past the ANSI-C string `$'…'` opening at
// text[i], or -1 when text[i] opens none or it never closes.
//
// Inside one a backslash escapes the next character, `'` included, so a
// backslash-apostrophe pair is one apostrophe to bash and does not close the
// string. Callers check this only where bash would: outside double quotes,
// which leave `$'` literal (claude-bouncer Q225).
func ansiCEnd(text string, i int) int {
	if !strings.HasPrefix(text[i:], "$'") {
		return -1
	}
	for i, n := i+2, len(text); i < n; {
		switch text[i] {
		case '\\':
			i += 2
		case '\'':
			return i + 1
		default:
			i++
		}
	}
	return -1
}

var ansiCSimple = map[byte]string{'a': "\a", 'b': "\b", 'e': "\x1b", 'E': "\x1b", 'f': "\f",
	'n': "\n", 'r': "\r", 't': "\t", 'v': "\v", '\\': `\`,
	'\'': "'", '"': `"`, '?': "?"}

var ansiCNumeric = []struct {
	letter byte
	width  int
}{{'x', 2}, {'u', 4}, {'U', 8}}

// ansiCDecode is the string bash makes of the inside of `$'…'`: `\n`, `\x41`,
// `\101`, `é` and `\cA` decode, an unknown escape keeps its backslash,
// and `\0` ends the string. Driven upstream on bash 5.3.15.
//
// An octal or `\x` escape is written as the one byte it names, where upstream
// writes the codepoint and Python encodes it as UTF-8 -- bash writes the byte,
// so `$'\351'` names a different file there than here, and here is bash's.
// `\u` and `\U` are UTF-8 on both sides, as bash writes them in a UTF-8 locale.
func ansiCDecode(body string) string {
	var out []byte
	for i, n := 0, len(body); i < n; {
		c := body[i]
		if c != '\\' || i+1 >= n {
			out = append(out, c)
			i++
			continue
		}
		e := body[i+1]
		if s, ok := ansiCSimple[e]; ok {
			out = append(out, s...)
			i += 2
			continue
		}
		if e >= '0' && e <= '7' {
			j := i + 1
			for j < n && j < i+4 && body[j] >= '0' && body[j] <= '7' {
				j++
			}
			code, _ := strconv.ParseUint(body[i+1:j], 8, 32)
			if code == 0 {
				break
			}
			out = append(out, byte(code&0xff))
			i = j
			continue
		}
		if e == 'c' && i+2 < n {
			out = append(out, byte(unicode.ToUpper(rune(body[i+2])))^0x40)
			i += 3
			continue
		}
		numeric := false
		for _, num := range ansiCNumeric {
			if e != num.letter {
				continue
			}
			numeric = true
			j := i + 2
			for j < n && j < i+2+num.width && isHexDigit(body[j]) {
				j++
			}
			if j == i+2 { // `\x` with no digits is text
				out = append(out, c, e)
				i += 2
				break
			}
			code, _ := strconv.ParseUint(body[i+2:j], 16, 32)
			if code == 0 {
				return string(out)
			}
			if e == 'x' {
				out = append(out, byte(code))
			} else {
				out = utf8.AppendRune(out, rune(min(code, unicode.MaxRune)))
			}
			i = j
			break
		}
		if !numeric {
			out = append(out, c, e)
			i += 2
		}
	}
	return string(out)
}

func isHexDigit(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// braceEnd reports the index just past the `}` closing the `${` at text[i], or
// -1 when it never closes.
//
// Driven upstream on bash 5.3.15: quotes inside one quote a `}`, outer double
// quotes or not (`"${x:-'}'}"` prints `'}'`), and a nested `${`, `$(` or
// backtick holds its own. A bare `{` does not nest -- `${x:-{a}` ends at the
// first `}`.
func braceEnd(text string, i int) int {
	inDouble := false
	for i, n := i+2, len(text); i < n; {
		c := text[i]
		if c == '\\' {
			i += 2
			continue
		}
		if c == '"' {
			inDouble = !inDouble
			i++
			continue
		}
		end := -1
		if !inDouble {
			end = ansiCEnd(text, i)
		}
		switch {
		case end > 0:
		case c == '\'' && !inDouble:
			end = strings.IndexByte(text[i+1:], '\'')
			if end >= 0 {
				end += i + 2
			}
		case strings.HasPrefix(text[i:], "$(("):
			end = skipBalancedParens(text, i+1)
		case strings.HasPrefix(text[i:], "$("):
			if _, e, ok := scanDollarParen(text, i+2); ok {
				end = e
			}
		case strings.HasPrefix(text[i:], "${"):
			end = braceEnd(text, i)
		case c == '`':
			if _, e, ok := scanBackticks(text, i+1); ok {
				end = e
			}
		case c == '}' && !inDouble:
			return i + 1
		default:
			i++
			continue
		}
		if end < 0 {
			return -1
		}
		i = end
	}
	return -1
}

// dqExpansionEnd reports the index just past the `$(…)`, backtick span or
// `${…}` opening at text[i] inside double quotes, or -1 when none opens or
// closes there.
//
// bash parses each on its own, so a `"` inside one does not close the outer
// string: `"$(echo '"')"` is one word (claude-bouncer Q257). `$((…))` is left to the
// caller.
func dqExpansionEnd(text string, i int) int {
	rest := text[i:]
	switch {
	case strings.HasPrefix(rest, "$(("):
		return -1
	case strings.HasPrefix(rest, "$("):
		if _, end, ok := scanDollarParen(text, i+2); ok {
			return end
		}
	case strings.HasPrefix(rest, "${"):
		return braceEnd(text, i)
	case strings.HasPrefix(rest, "`"):
		if _, end, ok := scanBackticks(text, i+1); ok {
			return end
		}
	}
	return -1
}

// CommandSubstitutions extracts the command-substitution bodies bash would
// evaluate in text.
//
// Returns the inner command string of each `$(…)` and backtick substitution
// appearing in an UNQUOTED or DOUBLE-QUOTED context -- the two contexts where
// bash performs command substitution. A substitution inside single quotes is a
// literal and is skipped, matching bash.
//
// A `$((…))` body expands the way an unquoted heredoc body does, so its
// substitutions are returned with quotes read as text: driven on bash 5.3.15,
// `echo "$(( $(cmd) ))"` and a backtick in an unquoted `$((…))` both run cmd
// (Q286, upstream's Q362).
//
// Scans the RAW command string, never the tokens: the lexer strips the quotes,
// losing the single-versus-double distinction that decides whether a `$(…)` even
// substitutes. Only the OUTERMOST substitutions are returned -- a nested
// `$(… $(…) …)` is found by re-scanning the returned body, and the caller
// recurses -- with a depth cap of its own, which is the caller's because the
// recursion is. A substitution with no balanced terminator before end of input
// contributes nothing: fail-safe, a possible missed offender rather than a
// fabricated one.
//
// With quotes false a `'` or `"` is ordinary text and every substitution is
// live. That is how bash reads an unquoted heredoc body -- quoting does not
// apply inside one -- so the apostrophe in a `don't` must not switch the scanner
// off for the rest of the body (Q50). Backslash still escapes the next
// character, matching the body's own rule that a backslash quotes a following
// `$`, backtick, backslash, or newline.
//
// The Python defaults quotes to true. Go has no default argument, so every
// caller says which reading it wants. It takes a `spans` list to fill as well,
// which is the second thing Go has no idiom for; CommandSubstitutionSpans is
// that reading and this is the scan, so the two cannot disagree about what they
// found.
func CommandSubstitutions(text string, quotes bool) []string {
	subs := CommandSubstitutionSpans(text, quotes)
	if len(subs) == 0 {
		return nil
	}
	bodies := make([]string, len(subs))
	for i, sub := range subs {
		bodies[i] = sub.Body
	}
	return bodies
}

// A Substitution is one command substitution: the inner command bash would run,
// and the half-open [Start, End) span the WHOLE construct occupies in the text
// that was scanned -- the `$` or the opening backtick through the closing `)`
// or backtick.
//
// The span covers the construct and not the body so a caller can replace the
// whole thing, which is what keeps a body out of a tokenizer that would
// otherwise read its text as the enclosing command's own.
type Substitution struct {
	Body  string
	Start int
	End   int
	// Quoted is a substitution inside double quotes, which the segmenter
	// leaves in its word rather than splitting out.
	Quoted bool
	// Arithmetic is a `$((…))`, which only substitutionSpans reports, with
	// Body its inner expression.
	Arithmetic bool
}

// CommandSubstitutionSpans is CommandSubstitutions with each body's position,
// and carries that function's whole reading -- what counts as a substitution,
// which contexts they are live in, and what an unterminated one contributes.
//
// A caller that must know which directory was in force where a body sat needs a
// position and cannot get one from the body: the text alone cannot say, and two
// identical bodies written at different points in one string are
// indistinguishable without it (Q147, upstream's Q169).
func CommandSubstitutionSpans(text string, quotes bool) []Substitution {
	return substitutionSpans(text, quotes, false)
}

// substitutionSpans is CommandSubstitutionSpans, reporting each arithmetic
// expansion as well when arith is set, which a reader of the substitutions an
// expression holds needs and the queue of bodies to run does not.
func substitutionSpans(text string, quotes, arith bool) []Substitution {
	var bodies []Substitution
	inSingle, inDouble := false, false
	for i, n := 0, len(text); i < n; {
		c := text[i]
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			i++
			continue
		}
		if c == '\\' { // escapes next byte (not in '')
			i += 2
			continue
		}
		if quotes && !inDouble {
			if end := ansiCEnd(text, i); end > 0 {
				i = end
				continue
			}
		}
		if quotes && c == '\'' && !inDouble {
			inSingle = true
			i++
			continue
		}
		if quotes && c == '"' {
			inDouble = !inDouble
			i++
			continue
		}
		if c == '$' && i+1 < n && text[i+1] == '(' {
			if i+2 < n && text[i+2] == '(' {
				end := arithEnd(text, i)
				closed := end > 0 && end-2 > i+3 && strings.HasSuffix(text[:end], "))")
				if end < 0 {
					end = n
				}
				switch {
				case closed && arith:
					bodies = append(bodies, Substitution{Body: text[i+3 : end-2], Start: i, End: end,
						Quoted: inDouble, Arithmetic: true})
				case closed:
					for _, sub := range substitutionSpans(text[i+3:end-2], false, false) {
						sub.Start += i + 3
						sub.End += i + 3
						sub.Quoted = inDouble
						bodies = append(bodies, sub)
					}
				}
				i = end
				continue
			}
			body, end, ok := scanDollarParen(text, i+2)
			if !ok {
				break // unterminated -> stop
			}
			bodies = append(bodies, Substitution{Body: body, Start: i, End: end, Quoted: inDouble})
			i = end
			continue
		}
		if c == '`' {
			body, end, ok := scanBackticks(text, i+1)
			if !ok {
				break // unterminated -> stop
			}
			bodies = append(bodies, Substitution{Body: body, Start: i, End: end, Quoted: inDouble})
			i = end
			continue
		}
		i++
	}
	return bodies
}

// arithEnd reports the index just past the paren closing the `$((` at text[i],
// or -1 when nothing closes it.
//
// A nested `$(…)` or backtick body is stepped over by its own scanner, so a
// quoted paren in it is not counted: `"$(( $(echo ')'; cat f) ))"` runs cat
// under bash 5.3.15, and counting every paren ended the span at the `')'`.
func arithEnd(text string, i int) int {
	depth := 0
	for j := i + 1; j < len(text); {
		switch c := text[j]; {
		case c == '\\':
			j += 2
		case strings.HasPrefix(text[j:], "$(("):
			if j = arithEnd(text, j); j < 0 {
				return -1
			}
		case strings.HasPrefix(text[j:], "$("):
			_, end, ok := scanDollarParen(text, j+2)
			if !ok {
				return -1
			}
			j = end
		case c == '`':
			_, end, ok := scanBackticks(text, j+1)
			if !ok {
				return -1
			}
			j = end
		case c == '(':
			depth++
			j++
		case c == ')':
			depth--
			j++
			if depth == 0 {
				return j
			}
		default:
			j++
		}
	}
	return -1
}

// UnstrippedSubstBodies swaps each substitution body in subs for its text in
// the raw cmd.
//
// subs comes from the heredoc-stripped string, which is the only scan that
// reads Q35 and Q50 right: a `<<'EOF'` body is literal, so a `$(…)` in one must
// not be found, and an apostrophe in an expanded body must not hide a real
// `$(…)` after it. Stripping leaves the `<<WORD` operator behind, though, and a
// body carrying a disarmed one is mis-read when the recursion strips it a
// second time -- the operator re-arms, its terminator line is long gone, and
// everything after the newline is swallowed as an unterminated body, so
// `echo "$(cat <<EOF … EOF … cat /outside)"` lost the read entirely (Q113).
//
// The raw text still has its terminator, so the recursion strips it correctly.
// A raw body is matched to a stripped one by stripping it back down, which is
// what keeps the two scans' disagreements out: a body only the RAW scan finds
// (the `<<'EOF'` literal) has no stripped counterpart to replace, and one only
// the stripped scan finds has no raw match and is left as it is, since a false
// positive on heredoc data would be worse.
//
// The raw scan runs over an own-level strip rather than over cmd itself.
// Scanning the raw string flat, an apostrophe in an EARLIER top-level heredoc
// body opened a quoted run that swallowed the rest of it (the Q50 mechanism),
// so the scan returned nothing, no body had a counterpart to swap in, and the
// Q113 defect survived with the caller judging a substitution whose contents it
// never saw (Q119). Dropping the top-level bodies first removes that text while
// leaving each substitution's own heredocs -- the terminators the recursion
// needs -- in place.
func UnstrippedSubstBodies(cmd string, subs []string) []string {
	if !strings.Contains(cmd, "<<") {
		return subs
	}
	raw := make(map[string]string)
	for _, body := range CommandSubstitutions(StripHeredocBodies(cmd, nil, true), true) {
		key := StripHeredocBodies(body, nil, false)
		if _, seen := raw[key]; !seen { // the Python's setdefault: first wins
			raw[key] = body
		}
	}
	out := make([]string, len(subs))
	for i, b := range subs {
		if r, ok := raw[b]; ok {
			out[i] = r
		} else {
			out[i] = b
		}
	}
	return out
}
