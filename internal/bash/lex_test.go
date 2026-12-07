package bash

import (
	"fmt"
	"slices"
	"testing"
)

// tokenize is the whole token pipeline, as every caller runs it and as the
// upstream suite's own helper does.
func tokenize(t *testing.T, cmd string) []string {
	t.Helper()
	toks, qf, err := lex(cmd)
	if err != nil {
		t.Fatalf("lex(%q): %v", cmd, err)
	}
	toks, qf = splitOperatorRuns(toks, qf)
	toks, _ = glueDollarParen(toks, qf)
	return toks
}

func TestLex(t *testing.T) {
	for _, tc := range []struct {
		name, in string
		want     []string
	}{
		// From LexTests upstream.
		{"operators become their own tokens", "a && b | c",
			[]string{"a", "&&", "b", "|", "c"}},
		// `|&` split into `|` and `&` reads as a backgrounded command that
		// never ran. Only exit-status-guard's copy had it as one operator.
		{"pipe-both-streams is one operator", "a |& b", []string{"a", "|&", "b"}},
		{"a newline is a boundary, not whitespace", "a\nb", []string{"a", "\n", "b"}},

		// The runs shlex glues, which splitOperatorRuns has to take apart: a
		// run left whole matches no operator the group loop keys on, so the
		// command boundary is missed and two commands merge into one segment.
		{"a subshell close glued to a separator", "(cd x); echo done",
			[]string{"(", "cd", "x", ")", ";", "echo", "done"}},
		{"a doubled paren", "((echo hi))",
			[]string{"(", "(", "echo", "hi", ")", ")"}},
		{"longest-first, so the three-character operator wins", "a &>> b",
			[]string{"a", "&>>", "b"}},
		{"and the here-string operator beats the heredoc one", "a <<< b",
			[]string{"a", "<<<", "b"}},

		// Quoting. A word token holding an operator character is not an
		// operator run and is left intact.
		{"a quoted operator character stays in its word", `cat "a;b"`,
			[]string{"cat", "a;b"}},
		{"a quoted newline stays in its word", "cat 'a\nb'",
			[]string{"cat", "a\nb"}},
		{"an escaped space keeps one word", `cat a\ b`, []string{"cat", "a b"}},
		{"a backslash inside double quotes escapes only what it can", `echo "a\"b"`,
			[]string{"echo", `a"b`}},
		{"a backslash inside single quotes is literal", `echo 'a\b'`,
			[]string{"echo", `a\b`}},
		// A trailing backslash inside single quotes is literal too, so the
		// quote closes. Treating it as an escape swallows the closing `'`
		// and the parse errors instead.
		{"a backslash before the closing single quote", `cat 'a\'`,
			[]string{"cat", `a\`}},
		{"an empty quoted word is a token", "echo '' x", []string{"echo", "", "x"}},

		// glueDollarParen: without it `$(` tokenizes as a lone `$`, which
		// reads as a literal filename, and the substitution slips through.
		{"a substitution keeps its dollar attached to the paren", "echo $(id)",
			[]string{"echo", "$(", "(", "id", ")"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tokenize(t, tc.in); !equalStrings(got, tc.want) {
				t.Errorf("tokenize(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// bash 5.3.15 parses each body on its own and runs `id` after it, so the inner
// `"` does not close the outer string. Read as closing it, the real closing `"`
// was unbalanced and lex reported it. From LexTests upstream (claude-bouncer Q257), with the
// commit-message idiom Q202 was filed on added.
func TestAQuoteInASubstitutionInDoubleQuotesClosesNothing(t *testing.T) {
	for _, tc := range []struct{ in, word string }{
		{`echo "$(echo '"')" ; id`, `$(echo '"')`},
		{`echo "$(echo $'"')" ; id`, `$(echo $'"')`},
		{"echo \"`echo '\"'`\" ; id", "`echo '\"'`"},
		{`echo "$(printf '%s"' x)" ; id`, `$(printf '%s"' x)`},
		{`echo "$(case x in x) echo '"';; esac)" ; id`, `$(case x in x) echo '"';; esac)`},
		{`echo "$(printf 'a'"'"'s b')" ; id`, `$(printf 'a'"'"'s b')`},
		{`echo "${x:-'"'}" ; id`, `${x:-'"'}`},
		// The escape is the half requoteOnce adds and lex takes back out, so a
		// backslash in the body survives byte for byte.
		{`echo "$(printf '\n"')" ; id`, `$(printf '\n"')`},
	} {
		if got, want := tokenize(t, tc.in), []string{"echo", tc.word, ";", "id"}; !equalStrings(got, want) {
			t.Errorf("tokenize(%q) = %q, want %q", tc.in, got, want)
		}
	}
	// Where POSIX quoting reads the line anyway, it is read as before. A nested
	// body's command then spills into the outer words.
	if got, want := tokenize(t, `echo "$(echo \")" ; id`), []string{"echo", `$(echo ")`, ";", "id"}; !equalStrings(got, want) {
		t.Errorf("a line that lexes flat = %q, want %q", got, want)
	}
	if got := tokenize(t, `echo "$(echo "$(cat f)")"`); !slices.Contains(got, "cat") {
		t.Errorf("a nested body no longer spills: %q", got)
	}
	if got, want := tokenize(t, `echo "a$x" b`), []string{"echo", "a$x", "b"}; !equalStrings(got, want) {
		t.Errorf("a plain expansion = %q, want %q", got, want)
	}
}

// A command the lexer cannot read is one no caller should judge, so it reports
// rather than guessing at a token stream.
func TestLexUnbalanced(t *testing.T) {
	for _, in := range []string{
		// Holding the substitution does not rescue a string bash cannot close.
		`echo "$(echo a) b`,
		`echo "unclosed`,
		"echo 'unclosed",
		`echo trailing\`,
		// The other direction of the same rule: the `\` is literal, so the
		// `'` after it closes and the final `'` opens a quote nothing shuts.
		`echo 'x\'y'`,
	} {
		if _, _, err := lex(in); err == nil {
			t.Errorf("lex(%q) succeeded, want an error", in)
		}
	}
}

// lexOne is the lexer's answer for a single word: the stripped token and where
// quoting first appeared in it.
func lexOne(t *testing.T, word string) (string, int) {
	t.Helper()
	toks, qf, err := lex(word)
	if err != nil {
		t.Fatalf("lex(%q): %v", word, err)
	}
	if len(toks) != 1 {
		t.Fatalf("lex(%q) gave %d tokens, want 1: %q", word, len(toks), toks)
	}
	return toks[0], qf[0]
}

// Bash settles what a word IS before it removes the quotes, so quoting decides
// whether a word assigns a variable or names a program to run.
//
// The table is bash 5.3.15's own answer, driven 2026-09-09 rather than reasoned
// about, with `bash -c "<word>; printf '[%s]' \"${SP-UNSET}\""` -- the `${SP-}`
// form rather than a bare `$SP`, because `SP=”` assigns and prints nothing, so
// a bare probe cannot tell it from the ten words that assign nothing at all. Six
// rows set the variable and ten leave it unset, which is what says the drive can
// print either answer.
//
// The rule it establishes: quoting or escaping any character up to and including
// the `=` makes the word a command; quoting inside the VALUE leaves it an
// assignment. Escaping is the half a pass over `'` and `"` never reaches, and
// `SP\=/x` is the row that breaks a rule written as "quoting the name" -- the
// escaped character is the `=` itself, which is neither name nor value.
func TestQuotingDecidesWhetherAWordAssigns(t *testing.T) {
	for _, tc := range []struct {
		word string
		want bool // bash set SP
	}{
		{`SP=/x`, true},
		{`SP="/x"`, true},
		{`SP='/x'`, true},
		{`SP=x"y"`, true},
		{`SP='a b'`, true},
		{`SP=''`, true},

		// The append operator, driven the same way: `+=` assigns, and the
		// quoting boundary moves one byte right with it -- an escape ON the
		// `+` or on the `=` is still inside the operator, so both run a
		// program bash cannot find. `SP++=x` is not an operator at all.
		{`SP+=/x`, true},
		{`SP+='/x'`, true},
		{`SP+=`, true},
		{`SP=+x`, true},
		{`'SP+=/x'`, false},
		{`SP\+=/x`, false},
		{`SP+\=/x`, false},
		{`SP++=/x`, false},

		{`'SP=/x'`, false},
		{`"SP=/x"`, false},
		{`S'P'=/x`, false},
		{`S"P"=/x`, false},
		{`S''P=/x`, false},
		{`SP""=x`, false},
		{`SP"="/x`, false},
		{`SP\=/x`, false},
		{`\SP=/x`, false},
		{`S\P=/x`, false},
	} {
		t.Run(tc.word, func(t *testing.T) {
			tok, qf := lexOne(t, tc.word)
			if got := isAssignment(tok, qf); got != tc.want {
				t.Errorf("isAssignment(%q, %d) = %v, want %v (bash: %v)",
					tok, qf, got, tc.want, tc.want)
			}
		})
	}
}

// The same boundary at the neighbouring predicate, and blunter: a keyword has no
// `=` for the quoting to sit after, so quoting any part of it is enough.
//
// Driven the same day on 5.3.15 as `cd <dir> && bash -c "<word> cd sub; basename
// $PWD"`. `time` and `!` are the controls that make the table readable: written
// plainly they are reserved words whose `cd` really does persist -- neither
// forks -- and every quoted spelling of them runs a program bash cannot find, so
// the shell never leaves the directory it started in. `if` and `while` are not
// controls here: written plainly they are a syntax error without their `then` or
// `do`, which is why upstream reaches for `time` too.
func TestQuotingDecidesWhetherAWordIsAKeyword(t *testing.T) {
	for _, tc := range []struct {
		word string
		want bool // bash honoured the reserved word
	}{
		{`time`, true},
		{`!`, true},

		{`'time'`, false},
		{`'if'`, false},
		{`"if"`, false},
		{`i"f"`, false},
		{`\if`, false},
		{`'while'`, false},
	} {
		t.Run(tc.word, func(t *testing.T) {
			tok, qf := lexOne(t, tc.word)
			if got := isReservedWord(tok, qf); got != tc.want {
				t.Errorf("isReservedWord(%q, %d) = %v, want %v", tok, qf, got, tc.want)
			}
		})
	}
}

func TestStripEnvPrefix(t *testing.T) {
	for _, tc := range []struct {
		name     string
		in, want []string
	}{
		{"the prefix is peeled", []string{"A=1", "B=2", "cmd", "arg"},
			[]string{"cmd", "arg"}},
		{"a bare assignment is not a command", []string{"A=1"}, nil},
		{"a token that only looks like one is left", []string{"1=x", "cmd"},
			[]string{"1=x", "cmd"}},
		{"nothing to peel", []string{"cmd", "A=1"}, []string{"cmd", "A=1"}},
		// A subscripted prefix is peeled, because bash peels it and runs the
		// command behind it (Q175).
		{"a subscripted prefix is peeled", []string{"A[0]=1", "cmd", "arg"},
			[]string{"cmd", "arg"}},
		{"and one bash reads as a command name is not",
			[]string{"A[0]]=1", "cmd"}, []string{"A[0]]=1", "cmd"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := StripEnvPrefix(tc.in, Unquoted(len(tc.in))); !equalStrings(got, tc.want) {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestStripShKeywords(t *testing.T) {
	for _, tc := range []struct {
		name     string
		in, want []string
	}{
		{"a leading keyword is peeled", []string{"if", "cmd"}, []string{"cmd"}},
		{"several are", []string{"while", "!", "cmd"}, []string{"cmd"}},
		{"a keyword used as an operand is not", []string{"echo", "if"},
			[]string{"echo", "if"}},
		// Bash's order in a simple command is reserved word, then inline env
		// assignment, then the command name -- so the keywords come off first.
		{"and the env prefix comes off after", []string{"until", "LC_ALL=C", "grep"},
			[]string{"grep"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			qf := Unquoted(len(tc.in))
			k := ShKeywordPeel(tc.in, qf)
			got := StripEnvPrefix(tc.in[k:], qf[k:])
			if !equalStrings(got, tc.want) {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// A `coproc` is peeled as a keyword only ahead of the compound Segments scopes
// as its subshell; ahead of a simple command internal/readers takes it (Q260).
func TestShKeywordPeelTakesACoprocOnlyAheadOfACompound(t *testing.T) {
	for in, want := range map[string]int{
		"coproc { cd w":      2,
		"coproc N { cd w":    3,
		`coproc "N" { cd w`:  3,
		"coproc time if x":   3,
		"coproc case x in y": 2,
		"coproc cd w":        0,
		"coproc time cd w":   0,
		"coproc N cd w":      0,
		"coproc time -p { x": 0,
		"'coproc' { cd w":    0,
	} {
		tokens, quotedFrom, err := lex(in)
		if err != nil {
			t.Fatal(err)
		}
		if got := ShKeywordPeel(tokens, quotedFrom); got != want {
			t.Errorf("ShKeywordPeel(%q) = %d, want %d", in, got, want)
		}
	}
}

// zsh's `time` takes no options: `-p` is the command it runs, and the word
// after it is an argument, where a `;` ends the command (Q223).
func TestTimeTakesOptionsOnlyOutsideZsh(t *testing.T) {
	in := []string{"time", "-p", "--", "cat", "f"}
	for zsh, want := range map[bool]struct{ peel, segments int }{false: {3, 1}, true: {1, 2}} {
		t.Run(fmt.Sprintf("zsh=%v", zsh), func(t *testing.T) {
			IsZsh = func() bool { return zsh }
			t.Cleanup(func() { IsZsh = func() bool { return false } })
			if got := ShKeywordPeel(in, Unquoted(len(in))); got != want.peel {
				t.Errorf("ShKeywordPeel(%q) = %d, want %d", in, got, want.peel)
			}
			segs, err := Segments("time -p FOO[a;b]=x")
			if err != nil {
				t.Fatal(err)
			}
			if len(segs) != want.segments {
				t.Errorf("Segments = %d segments, want %d", len(segs), want.segments)
			}
			// A `time` inside one a `time` already times is /usr/bin/time to
			// zsh, a command rather than a keyword, so the peel stops at it.
			toks, qf, err := lex("time time -p cat f")
			if err != nil {
				t.Fatal(err)
			}
			if got, wantNested := ShKeywordPeel(toks, qf), map[bool]int{false: 3, true: 1}[zsh]; got != wantNested {
				t.Errorf("ShKeywordPeel(%q) = %d, want %d", toks, got, wantNested)
			}
		})
	}
}

// The name has to come off the token the way bash takes it off, because the
// `+` belongs to the operator. Splitting on the first `=` instead yields
// `SP+`, a name nothing ever reads -- so a tracker poisons `SP+` and leaves
// `SP` on the map at a value bash has already appended to.
//
// The value rows are the ones that keep the split from being done by a trim:
// `A+=b=c` has an `=` inside the value, and `A+=` has no value at all.
func TestSplitAssignment(t *testing.T) {
	for _, tc := range []struct {
		tok   string
		name  string
		form  AssignForm
		value string
	}{
		{"A=1", "A", AssignPlain, "1"},
		{"A+=1", "A", AssignAppend, "1"},
		{"A+=b=c", "A", AssignAppend, "b=c"},
		{"A=b=c", "A", AssignPlain, "b=c"},
		{"A+=", "A", AssignAppend, ""},
		{"A=", "A", AssignPlain, ""},
		{"A=+1", "A", AssignPlain, "+1"},
		// The subscript sits on the name's side of the `=` exactly as the `+`
		// does, so a Cut holds `A[0]` -- a name no read of `$A` will find.
		{"A[0]=1", "A", AssignSubscript, "1"},
		{"A[]=1", "A", AssignSubscript, "1"},
		{"A[b[0]]=1", "A", AssignSubscript, "1"},
		// A subscript whose own text holds an `=`: the Cut takes the first
		// one, which is inside the brackets, so the name survives only
		// because the `[` is what ends it.
		{"A[b=c]=1", "A", AssignSubscript, "c]=1"},
		// Subscripted AND appending. AssignSubscript wins: it is the stronger
		// refusal, and no caller wants the weaker one here.
		{"A[0]+=1", "A", AssignSubscript, "1"},
		// Outside the precondition, pinned rather than asserted as correct: a
		// caller comparing names would read this as an assignment to `A`.
		{"A", "A", AssignPlain, ""},
	} {
		t.Run(tc.tok, func(t *testing.T) {
			name, form, value := SplitAssignment(tc.tok)
			if name != tc.name || form != tc.form || value != tc.value {
				t.Errorf("SplitAssignment(%q) = (%q, %v, %q), want (%q, %v, %q)",
					tc.tok, name, form, value, tc.name, tc.form, tc.value)
			}
		})
	}
}

// An array subscript makes a word an assignment prefix, and bash runs the
// command behind it. `FOO[0]=x cat f` prints f: the shell peels the word as a
// prefix, fails to export it -- `FOO[0]: not a valid identifier` on stderr --
// and runs cat anyway. So a reader behind such a prefix opens its operands,
// and a peel that stops at the `[` reads the command name as `FOO[0]=x`,
// finds no reader row, and lets the file cross unscanned (Q175).
//
// Driven 2026-09-19 on bash 5.3.15 as `env -i bash --norc --noprofile -c
// '<word> cat f'` over a file holding one line, reading whether that line was
// printed. Six rows peel and five do not, which is what says the drive can
// print either answer -- and the five split three ways, so the table is not
// one rule wearing five hats: `FOO[a]b]=x` and `FOO[]]=x` report `command not
// found` and read nothing, `FOO[0=x` and `FOO[a[b]=x` die at parse time with
// `unexpected EOF while looking for matching ']'`, and `0FOO[0]=x` is not a
// name at all.
//
// The depth count is the half a regex cannot do, and both directions of it are
// here: `FOO[a[0]]=x` peels, so the first `]` does not always close, and
// `FOO[a]b]=x` does not, so the last one does not always close either.
func TestASubscriptedAssignmentIsOneBashPeels(t *testing.T) {
	for _, tc := range []struct {
		word string
		want bool // bash peeled it and ran the command behind it
	}{
		{`FOO[0]=x`, true},
		{`FOO[0]+=x`, true},
		{`FOO[]=x`, true},
		{`FOO[a]=x`, true},
		{`FOO[a[0]]=x`, true},
		{`FOO[0]="a b"`, true},

		{`FOO[a]b]=x`, false},
		{`FOO[]]=x`, false},
		{`FOO[0=x`, false},
		{`FOO[a[b]=x`, false},
		{`0FOO[0]=x`, false},
	} {
		t.Run(tc.word, func(t *testing.T) {
			tok, qf := lexOne(t, tc.word)
			if got := isAssignment(tok, qf); got != tc.want {
				t.Errorf("isAssignment(%q, %d) = %v, want %v (bash: %v)",
					tok, qf, got, tc.want, tc.want)
			}
		})
	}
}

// Quoting disarms a subscripted assignment the way it disarms a plain one, and
// the boundary is the same offset: everything up to and including the `=`.
//
// Driven the same day and the same way as the table above.
func TestQuotingDisarmsASubscriptedAssignment(t *testing.T) {
	for _, tc := range []struct {
		word string
		want bool // bash peeled it and ran the command behind it
	}{
		{`FOO[0]=x`, true},
		{`FOO[0]="a b"`, true},

		{`'FOO[0]=x'`, false},
		{`"FOO[0]=x"`, false},
		{`FOO\[0]=x`, false},
		{`F'O'O[0]=x`, false},
	} {
		t.Run(tc.word, func(t *testing.T) {
			tok, qf := lexOne(t, tc.word)
			if got := isAssignment(tok, qf); got != tc.want {
				t.Errorf("isAssignment(%q, %d) = %v, want %v (bash: %v)",
					tok, qf, got, tc.want, tc.want)
			}
		})
	}
}

// A subscript bash scans over the word as WRITTEN, which the lexer now hands
// over whole in command position (Q185, claude-bouncer Q217): whitespace, shell
// punctuation, quotes and expansions inside one no longer split the word or
// close it early. Every word below peels in bash 5.3.15 and prints the file
// behind it. Outside command position the same text is still split, as bash
// splits it: `echo FOO[a;b]` is two commands.
func TestASubscriptIsKeptWholeInCommandPosition(t *testing.T) {
	for _, word := range []string{
		`FOO[$((1+1))]=x`, `FOO[a b]=x`, `FOO["a]b"]=x`, `FOO[a\]b]=x`,
		`FOO['a b']=x`, `FOO[$(echo ])]=x`, `FOO[${y:-]}]=x`,
	} {
		t.Run(word, func(t *testing.T) {
			toks, qf, err := lex(word + " cat f")
			if err != nil {
				t.Fatalf("lex(%q): %v", word, err)
			}
			if len(toks) != 3 || toks[0] != word || !isAssignment(toks[0], qf[0]) {
				t.Errorf("lex(%q) = %q, want the subscript whole and read as an assignment", word+" cat f", toks)
			}
		})
	}
	for _, tc := range []struct{ in, word string }{
		{"echo FOO[a;b]=x", "FOO[a"},
		{"cat f FOO[a b]=x", "FOO[a"},
		{"diff <(true) FOO[a;b]=x", "FOO[a"},
		{"case FOO[a b] in x) :;; esac", "FOO[a"},
	} {
		if got := tokenize(t, tc.in); !slices.Contains(got, tc.word) {
			t.Errorf("tokenize(%q) = %q, want it split at %q as bash splits it", tc.in, got, tc.word)
		}
	}
}

// bash 5.3.15 runs a program named `-p` or `--`, then `b]=x`: `time` takes one
// unquoted `-p`, then one `--`, and nothing after either (Q259, claude-bouncer
// Q358). Read wider, the subscript stayed one word and the `cat` inside it was
// never a command. Where the options are `time`'s, the word is an assignment
// bash refuses and the subscript stays whole.
func TestATimeOptionOutOfPlaceIsTheCommand(t *testing.T) {
	for _, in := range []string{
		"time -- -p FOO[a;b]=x cat f", "time -p -p FOO[a;b]=x cat f",
		"time -- -- FOO[a;b]=x cat f", "time '-p' FOO[a;b]=x cat f",
	} {
		got := tokenize(t, in)
		if want := []string{"FOO[a", ";", "b]=x", "cat", "f"}; len(got) < 5 ||
			!equalStrings(got[len(got)-5:], want) {
			t.Errorf("tokenize(%q) = %q, want it to end %q", in, got, want)
		}
	}
	for _, in := range []string{
		"time FOO[a;b]=x cat f", "time -p FOO[a;b]=x cat f",
		"time -- FOO[a;b]=x cat f", "time -p -- FOO[a;b]=x cat f",
	} {
		if got := tokenize(t, in); !slices.Contains(got, "FOO[a;b]=x") {
			t.Errorf("tokenize(%q) = %q, want the subscript whole", in, got)
		}
	}
}

// `$'\”` is one apostrophe to bash (claude-bouncer Q225). Read raw, it closed
// a single-quoted run at the escaped quote and opened another at the real
// close, so the line no longer lexed and every reader in the call deferred.
// From AnsiCQuoteTests upstream, driven there under `env -i bash --norc
// --noprofile -c` (5.3.15).
func TestTheLexerReadsTheANSICWordBashDoes(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want []string
	}{
		{`echo $'\'' ; id`, []string{"echo", "'", ";", "id"}},
		{`x=$'a\'b' id`, []string{"x=a'b", "id"}},
		{`$'\x6bubectl' get`, []string{"kubectl", "get"}},
		{`echo "$'" ; id`, []string{"echo", "$'", ";", "id"}},
	} {
		if got := tokenize(t, tc.in); !equalStrings(got, tc.want) {
			t.Errorf("tokenize(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	// Quoting, so not an assignment: bash looks for a program `SP=x`.
	toks, qf, err := lex(`$'SP=x'`)
	if err != nil || isAssignment(toks[0], qf[0]) {
		t.Errorf("lex(`$'SP=x'`) = %q, %v, err %v; want a word that assigns nothing", toks, qf, err)
	}
}

// printf '<%s>' on each of these under bash 5.3.15, read through od -c,
// upstream. The last two are this port's: an octal or `\x` escape is the byte
// it names, where upstream's Python writes that codepoint as UTF-8.
func TestANSICEscapesDecodeAsBashDecodesThem(t *testing.T) {
	for _, tc := range []struct{ body, want string }{
		{`a\x41\101é\q`, "aAAé\\q"},
		{`\x`, `\x`},
		{`\'`, "'"},
		{`x\0yz`, "x"},
		{`\cA`, "\x01"},
		{`\e`, "\x1b"},
		{`\"\?`, `"?`},
		{`\351`, "\xe9"},
		{`\xe9`, "\xe9"},
	} {
		if got := ansiCDecode(tc.body); got != tc.want {
			t.Errorf("ansiCDecode(%q) = %q, want %q", tc.body, got, tc.want)
		}
	}
}

// bash parses a backtick body on its own, so neither its spaces nor its `;`
// split the word it sits in (claude-bouncer Q274). Split, each fragment reached
// the readers as a path or a command of its own.
func TestABacktickSubstitutionIsOneWord(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want []string
	}{
		{"cat `cat list.txt`", []string{"cat", "`cat list.txt`"}},
		{"echo `a; b` c", []string{"echo", "`a; b`", "c"}},
		{"echo a`b c`d e", []string{"echo", "a`b c`d", "e"}},
		{"echo `echo \"a b\"` c", []string{"echo", "`echo \"a b\"`", "c"}},
		{"echo `echo \\`x\\`` c", []string{"echo", "`echo \\`x\\``", "c"}},
		{"x=`date` cmd", []string{"x=`date`", "cmd"}},
		// Quoted or escaped, a backtick opens nothing, and one that never
		// closes is left as it was.
		{"cat 'a`b' c", []string{"cat", "a`b", "c"}},
		{"echo \\` a", []string{"echo", "`", "a"}},
		{"echo `a b", []string{"echo", "`a", "b"}},
	} {
		if got := tokenize(t, tc.in); !equalStrings(got, tc.want) {
			t.Errorf("tokenize(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	toks, qf, err := lex("x=`date` cmd")
	if err != nil || !isAssignment(toks[0], qf[0]) {
		t.Errorf("lex(\"x=`date` cmd\") = %q, %v, err %v; want an assignment first", toks, qf, err)
	}
}
