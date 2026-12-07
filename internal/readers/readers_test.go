package readers

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

// The cases Q62 names, plus the ones the divergence turns on. A spec entry
// naming the wrong argument position produces a scanner that reads the wrong
// file, reports clean, and looks like it ran -- so the table is checked by
// what it answers rather than by reading it.
func TestFiles(t *testing.T) {
	for _, tc := range []struct {
		name    string
		tokens  []string
		want    []string
		unknown bool
	}{
		{"cat takes every positional", []string{"cat", "a", "b"}, []string{"a", "b"}, false},
		{"grep's first positional is the pattern", []string{"grep", "pat", "f"}, []string{"f"}, false},
		{"grep -e moves the pattern off the positionals",
			[]string{"grep", "-e", "pat", "f"}, []string{"f"}, false},
		{"grep -f names a file and suppresses prog",
			[]string{"grep", "-f", "pats", "f"}, []string{"pats", "f"}, false},
		{"an inline long value is still the flag's file",
			[]string{"grep", "--file=pats", "f"}, []string{"pats", "f"}, false},
		{"a flag value is never an operand",
			[]string{"grep", "-m", "3", "pat", "f"}, []string{"f"}, false},
		{"-- ends the flags", []string{"cat", "--", "-weird"}, []string{"-weird"}, false},
		{"a bare - is a positional", []string{"cat", "-"}, []string{"-"}, false},
		{"jq's file is the second token of a two-token flag",
			[]string{"jq", "--rawfile", "v", "data.json", ".x", "in.json"},
			[]string{"data.json", "in.json"}, false},
		{"awk drops variable assignments",
			[]string{"awk", "prog", "v=1", "f"}, []string{"f"}, false},
		{"awk keeps a path whose basename holds an =",
			[]string{"awk", "prog", "dir/a=b"}, []string{"dir/a=b"}, false},
		{"an alias resolves to its row",
			[]string{"egrep", "pat", "f"}, []string{"f"}, false},
		{"a Homebrew g name resolves to its row",
			[]string{"ghead", "-n", "3", "f"}, []string{"f"}, false},
		{"ggrep's first positional is the pattern",
			[]string{"ggrep", "pat", "f"}, []string{"f"}, false},
		{"gbase64 -i takes nothing, as GNU reads it",
			[]string{"gbase64", "-i", "-w0", "f"}, []string{"f"}, false},
		{"base64 -i takes the input file, as BSD reads it",
			[]string{"base64", "-i", "in", "-o", "out"}, []string{"in"}, false},
		{"a path-qualified command still resolves",
			[]string{"/usr/bin/cat", "f"}, []string{"f"}, false},
		{"an unknown flag is assumed to take no argument",
			[]string{"cat", "--no-such-flag", "f"}, []string{"f"}, false},
		// The package comment's own example, pinned. `sed -i f` -- without a
		// script -- returns nothing, because `-i` is unknown to sed's row and
		// `f` becomes the script `prog: 1` eats. The claim about `-i` is true
		// and that spelling cannot show it, which is how the comment first
		// carried a refutation of itself.
		{"sed -i keeps its operand, because we scan reads",
			[]string{"sed", "-i", "s/a/b/", "f"}, []string{"f"}, false},
		{"sed --in-place likewise",
			[]string{"sed", "--in-place", "s/a/b/", "f"}, []string{"f"}, false},
		{"sed -i with no script has no operand to keep",
			[]string{"sed", "-i", "f"}, nil, false},
		{"sed -i takes an empty suffix, as BSD reads it",
			[]string{"sed", "-i", "", "s/a/b/", "f"}, []string{"f"}, false},
		{"sed -I likewise",
			[]string{"sed", "-I", "", "s/a/b/", "f"}, []string{"f"}, false},
		{"sed -i '' before -e leaves no script positional",
			[]string{"sed", "-i", "", "-e", "s/a/b/", "f"}, []string{"f"}, false},
		{"a non-empty token after -i may be GNU's script, so both stay",
			[]string{"sed", "-i", ".bak", "s/a/b/", "f"}, []string{"s/a/b/", "f"}, false},
		{"GNU's --debug prints the script-shaped token, so it stays",
			[]string{"sed", "--debug", "-i", "", "X", "f"}, []string{"X", "f"}, false},
		{"--debug after the operands still counts, as GNU permutes",
			[]string{"sed", "-i", "", "X", "f", "--debug"}, []string{"X", "f"}, false},
		{"an abbreviated --debug counts",
			[]string{"sed", "--deb", "-i", "", "X", "f"}, []string{"X", "f"}, false},
		{"--debug after -- is a file, not the option",
			[]string{"sed", "-i", "", "X", "--", "--debug"}, []string{"--debug"}, false},
		{"an empty token is consumed after -i and nowhere else",
			[]string{"cat", "-i", "", "f"}, []string{"", "f"}, false},

		// The divergence.
		{"uniq's second positional is written, not read",
			[]string{"uniq", "in", "out"}, []string{"in"}, false},
		{"xxd's second positional is written, not read",
			[]string{"xxd", "in", "out"}, []string{"in"}, false},
		{"sort -o names an output and is not an operand",
			[]string{"sort", "-o", "out", "in"}, []string{"in"}, false},
		{"base64 -i is a read and -o is not",
			[]string{"base64", "-i", "in", "-o", "out"}, []string{"in"}, false},
		{"a list-of-files flag returns the list itself",
			[]string{"wc", "--files0-from", "list"}, []string{"list"}, false},

		// Commands with no row.
		{"cp has no row here", []string{"cp", "a", "b"}, nil, true},
		{"mv has no row here", []string{"mv", "a", "b"}, nil, true},
		{"rm has no row here", []string{"rm", "a"}, nil, true},
		{"tee has no row here", []string{"tee", "a"}, nil, true},
		{"unlink goes with rm", []string{"unlink", "a"}, nil, true},
		{"a command nobody has a table for", []string{"curl", "https://x"}, nil, true},
		{"no tokens at all", nil, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, known := Files(tc.tokens)
			if known == tc.unknown {
				t.Fatalf("known = %v, want %v", known, !tc.unknown)
			}
			if !known {
				return
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("Files(%q) = %q, want %q", tc.tokens, got, tc.want)
			}
		})
	}
}

// firstOutput indexes into the positional run, which only lines up when the row
// contributes no flag-named files and takes no leading program token. Upstream
// says so in a comment; this is the assertion, because a later flag added to
// one of these rows would silently shift what gets dropped.
func TestOutputRowsHaveTheShapeFirstOutputAssumes(t *testing.T) {
	found := 0
	for name, s := range specs {
		if s.firstOutput < 0 {
			continue
		}
		found++
		if len(s.fileFlags) != 0 {
			t.Errorf("%q has firstOutput and %d file flag(s); the drop would "+
				"land on the wrong operand", name, len(s.fileFlags))
		}
		if s.prog != 0 {
			t.Errorf("%q has firstOutput and prog %d", name, s.prog)
		}
		if s.skipAssignments {
			t.Errorf("%q has firstOutput and skips assignments", name)
		}
	}
	if found == 0 {
		t.Fatal("no row carries firstOutput, so this test asserts nothing")
	}
}

// The read/write split is this repo's, and a row for a write command is how it
// would be lost -- silently, because a scanner that reports a `cp` destination
// as readable content just over-blocks and never says why.
func TestNoWriteCommandHasARow(t *testing.T) {
	for _, name := range []string{"cp", "mv", "tee", "rm", "unlink"} {
		if _, ok := lookup(name); ok {
			t.Errorf("%q has a row; upstream's write commands are not this "+
				"package's, and the package comment says why", name)
		}
	}
}

// Every alias has to land on a row, or it silently reports the command as one
// nobody has a table for -- which reads exactly like a command nobody ported.
func TestEveryAliasResolves(t *testing.T) {
	if len(aliases) == 0 {
		t.Fatal("no aliases, so this test asserts nothing")
	}
	for from, to := range aliases {
		if _, ok := specs[to]; !ok {
			t.Errorf("alias %q -> %q, which is not a row", from, to)
		}
	}
}

// A flag whose value is a file naming other files. Files returns the list,
// because the list is read; Indirect is what says the files it names are not
// in that return, so a caller can block rather than report a clean scan for
// every path inside it.
func TestIndirect(t *testing.T) {
	for _, tc := range []struct {
		name   string
		tokens []string
		want   []string
	}{
		{"sort --files0-from", []string{"sort", "--files0-from", "list"}, []string{"--files0-from"}},
		{"an inline value counts", []string{"wc", "--files0-from=list"}, []string{"--files0-from"}},
		{"gsort --files0-from", []string{"gsort", "--files0-from", "list"}, []string{"--files0-from"}},
		{"file -f", []string{"file", "-f", "list"}, []string{"-f"}},
		{"sort with no such flag", []string{"sort", "in"}, nil},
		{"a command with no indirect flags at all", []string{"cat", "a"}, nil},
		{"a command with no row", []string{"curl", "x"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := Indirect(tc.tokens); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("Indirect(%q) = %q, want %q", tc.tokens, got, tc.want)
			}
		})
	}
}

func TestIndirectLists(t *testing.T) {
	for _, tc := range []struct {
		name   string
		tokens []string
		want   []string
	}{
		{"an inline value", []string{"wc", "--files0-from=list", "x"}, []string{"list"}},
		{"a detached value", []string{"sort", "--files0-from", "list", "x"}, []string{"list"}},
		{"both of file's spellings", []string{"file", "-f", "a", "--files-from", "b", "x"}, []string{"a", "b"}},
		{"no such flag", []string{"wc", "x"}, nil},
		{"a command with no indirect flags at all", []string{"cat", "a"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := IndirectLists(tc.tokens); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("IndirectLists(%q) = %q, want %q", tc.tokens, got, tc.want)
			}
		})
	}
}

// Every command named in `indirect` must have a row, or the flags are named
// against nothing and Indirect silently returns empty for them.
func TestEveryIndirectCommandHasARow(t *testing.T) {
	if len(indirect) == 0 {
		t.Fatal("no indirect commands, so this test asserts nothing")
	}
	for name, flags := range indirect {
		s, ok := specs[name]
		if !ok {
			t.Errorf("%q is in indirect and has no row", name)
			continue
		}
		for _, flag := range flags {
			_, isFile := s.fileFlags[flag]
			_, isConsume := s.consume[flag]
			if !isFile && !isConsume {
				t.Errorf("%q's indirect flag %q is in neither fileFlags nor "+
					"consume, so splitArgs never records it as seen", name, flag)
			}
		}
	}
}

// getopt_long takes any unique prefix of a long option, so these are the flags
// they abbreviate (Q273). Before the prefix read each one was an unknown flag
// taking no value: the list and the program file went unread, and `--fil`
// left sed's and awk's program as the first positional, so the file after it
// was taken for the script.
func TestALongOptionPrefixIsReadAsTheFlag(t *testing.T) {
	for _, tc := range []struct {
		name     string
		tokens   []string
		files    []string
		indirect []string
	}{
		{"sort --files0=", []string{"sort", "--files0=list"}, []string{"list"}, []string{"--files0-from"}},
		{"gsort --files0-f", []string{"gsort", "--files0-f", "list"}, []string{"list"}, []string{"--files0-from"}},
		{"gwc --files0=", []string{"gwc", "--files0=list"}, []string{"list"}, []string{"--files0-from"}},
		{"file --files-f=", []string{"file", "--files-f=list"}, []string{"list"}, []string{"--files-from"}},
		{"sed --fil=", []string{"sed", "--fil=s.sed", "key"}, []string{"s.sed", "key"}, nil},
		{"awk --fil=", []string{"awk", "--fil=p.awk", "key"}, []string{"p.awk", "key"}, nil},
		{"a consumed flag's value is not an operand", []string{"sed", "--expr", "p", "--expr", "q", "key"}, []string{"key"}, nil},
		{"an exact name wins over a longer one", []string{"file", "--exclude", "x", "key"}, []string{"key"}, nil},
		// Ambiguous between --files0-from and --field-separator: gsort
		// refuses it, so nothing is resolved and nothing is read.
		{"an ambiguous prefix is not resolved", []string{"sort", "--fi=list", "in"}, []string{"in"}, nil},
		// --count as well as --check-chars, which only the tool's full list
		// knows; read as the second, it would take F for its value.
		{"ambiguous among flags the row does not act on", []string{"uniq", "--c", "F"}, []string{"F"}, nil},
		// jq takes no prefix, and --slurp is its own flag rather than
		// --slurpfile, which would take `.` and a.json and leave b.json as
		// the program.
		{"jq's --slurp is not --slurpfile", []string{"jq", "--slurp", ".", "a.json", "b.json"}, []string{"a.json", "b.json"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, _ := Files(tc.tokens); !reflect.DeepEqual(got, tc.files) {
				t.Errorf("Files(%q) = %q, want %q", tc.tokens, got, tc.files)
			}
			if got := Indirect(tc.tokens); !reflect.DeepEqual(got, tc.indirect) {
				t.Errorf("Indirect(%q) = %q, want %q", tc.tokens, got, tc.indirect)
			}
		})
	}
}

// The long spellings of a row's short flags, each beside its short control.
// Before Q283 the attached forms were unknown flags taking nothing: base64's
// file went unread, and awk took the file after `--source=PROG` for its
// program. macOS awk ignores --source and -e, and reads the file as program
// text rather than input, so this over-scans there.
func TestALongSpellingReadsAsItsShortFlag(t *testing.T) {
	for _, tc := range []struct {
		name   string
		tokens []string
		want   []string
	}{
		{"base64 -i", []string{"base64", "-i", "key"}, []string{"key"}},
		{"base64 --input=", []string{"base64", "--input=key"}, []string{"key"}},
		{"base64 --input", []string{"base64", "--input", "key"}, []string{"key"}},
		{"base64 --in=", []string{"base64", "--in=key"}, []string{"key"}},
		// macOS base64 resolves it; GNU's would refuse it as ambiguous.
		{"base64 --i=", []string{"base64", "--i=key"}, []string{"key"}},
		{"base64 -o is not read", []string{"base64", "-i", "in", "-o", "out"}, []string{"in"}},
		{"base64 --output is not read", []string{"base64", "-i", "in", "--output", "out"}, []string{"in"}},
		{"base64 --output= is not read", []string{"base64", "-i", "in", "--output=out"}, []string{"in"}},
		{"awk -f", []string{"awk", "-f", "p.awk", "key"}, []string{"p.awk", "key"}},
		{"awk --source=", []string{"awk", "--source=1", "key"}, []string{"key"}},
		{"awk --source", []string{"awk", "--source", "1", "key"}, []string{"key"}},
		{"awk --sou=", []string{"awk", "--sou=1", "key"}, []string{"key"}},
		{"awk -e", []string{"awk", "-e", "1", "key"}, []string{"key"}},
		{"gawk --source=", []string{"gawk", "--source=1", "key"}, []string{"key"}},
		{"awk with no flag keeps its program", []string{"awk", "1", "key"}, []string{"key"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, _ := Files(tc.tokens); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("Files(%q) = %q, want %q", tc.tokens, got, tc.want)
			}
		})
	}
}

// A marked row resolves against longs alone, so a long flag the row acts on
// and longs omits would never be reached by its own prefix, and an empty list
// resolves nothing at all.
func TestEveryPrefixRowListsItsOwnLongFlags(t *testing.T) {
	marked := 0
	for name, s := range specs {
		if !s.prefixes {
			if len(s.longs) != 0 {
				t.Errorf("%q lists longs and is not marked prefixes, so they are read by nothing", name)
			}
			continue
		}
		marked++
		var own []string
		for k := range s.consume {
			own = append(own, k)
		}
		for k := range s.fileFlags {
			own = append(own, k)
		}
		for _, k := range own {
			if strings.HasPrefix(k, "--") && !slices.Contains(s.longs, k) {
				t.Errorf("%q acts on %q and its longs do not list it", name, k)
			}
		}
	}
	if marked == 0 {
		t.Fatal("no row is marked prefixes, so this asserts nothing")
	}
}
