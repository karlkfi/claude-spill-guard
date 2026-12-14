package hook

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// A glob is expanded by bash before the command runs, against the filesystem
// this process reads, so the file set is settled here in a way a directory
// operand's never is: no reader flag alters an argv the shell computed. Q135
// measured 51 of 393 refusals on this arm in two days, every one a plain
// POSIX pattern, and the re-take on 2026-09-06 found 135 glob operands behind
// the reason and every one plain.
func TestAGlobOperandIsExpandedToTheFilesBashWouldSend(t *testing.T) {
	bashShell(t)
	dir, name := planted(t)
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, name), key, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "app", "[id]"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, literal := range []string{"x[1].env", "app/[id]/page.env"} {
		if err := os.WriteFile(filepath.Join(dir, literal), key, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, command := range []string{
		"cat *.env",
		"grep -n AWS *.env",
		"cat sub/*.env",
		"cat */" + name,
		"cat ?eploy.env",
		"cat [d]eploy.env",
		"cat [!x]eploy.env",
		"cd sub && cat *.env",
		"cat " + filepath.ToSlash(dir) + "/*.env",
		// The prefix takes effect after the operands are expanded, and `-euo
		// pipefail` carries no `f`: neither changes the set, driven.
		"GLOBIGNORE=x cat *.env",
		"set -euo pipefail; cat *.env",
		// A filename carrying a glob character. `[1]` and `[id]` are classes
		// to filepath.Glob and match nothing here; bash passes the unmatched
		// word through and opens the file. Found in review as a fail-open:
		// before the literal fallback these exited 0 with nothing scanned.
		"cat x[1].env",
		"cat 'x[1].env'",
		`cat x\[1\].env`,
		"cat app/[id]/page.env",
		"cat 'app/[id]/page.env'",
		// A queued body written BEFORE the shopt. It expands under the options
		// bash had when it ran the body, which the segment loop's end-of-string
		// flag cannot say -- the flag is the OR over the whole string, so a
		// pattern written first was recorded on a change that had not happened
		// yet (Q165). The two spellings Segments does not flatten, since an
		// unquoted `$(…)` is resolved by the in-order pass and never asks.
		"echo `cat *.env`; shopt -s dotglob",
		"echo \"$(cat *.env)\"; shopt -s dotglob",
	} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			reason := reasonOf(t, stdout)
			if !strings.Contains(reason, "aws-access-key-id") {
				t.Errorf("reason does not name the rule: %q", reason)
			}
			if !strings.Contains(reason, name) && !strings.Contains(reason, "[") {
				t.Errorf("reason does not name the file: %q", reason)
			}
		})
	}
}

// bash's default matches a leading `.` in a filename only against a literal
// `.` at the start of the pattern element -- `*`, `?` and `[.]` do not reach
// it, driven on 5.3.15 -- where filepath.Glob matches all three. So a hidden
// file the command would not receive is filtered out of the set, and a block
// on its content would be a block on bytes that never cross. The literal forms
// reach it, as they do in bash.
func TestAGlobDoesNotReachADotfileBashWouldNotSend(t *testing.T) {
	bashShell(t)
	dir, name := planted(t)
	hidden := "." + name
	if err := os.Rename(filepath.Join(dir, name), filepath.Join(dir, hidden)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "plain.env"), []byte("nothing here\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"cat *.env", "cat ?" + name, "cat [.]" + name} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			if code != 0 || stdout != "" || stderr != "" {
				t.Errorf("exit %d, stdout %q, stderr %q, want a silent 0", code, stdout, stderr)
			}
		})
	}
	for _, command := range []string{"cat .*.env", `cat \.` + name, "cat .[d]eploy.env"} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if reason := reasonOf(t, stdout); !strings.Contains(reason, hidden) {
				t.Errorf("reason does not name the hidden file: %q", reason)
			}
		})
	}
}

// The expansion assumes bash's default options, and anything in the string
// that could change them puts the pattern back where it was before this:
// recorded, and the call proceeds. Each shape here is one bash expands
// differently from the default, or one filepath.Glob reads differently from
// bash, driven on 5.3.15. None of them appears in the measured population --
// 0 `shopt`, 0 `set -f`, 0 GLOBIGNORE in 95 commands -- so the arm is a
// guard rather than a cost.
func TestAGlobBashWouldExpandDifferentlyIsRecorded(t *testing.T) {
	bashShell(t)
	dir, name := planted(t)
	for _, tc := range []struct{ name, command, says string }{
		{"dotglob set", "shopt -s dotglob; cat *.env", "changes how the shell expands"},
		{"any shopt", "shopt -u dotglob; cat *.env", "changes how the shell expands"},
		{"a shopt beside the reader in a subshell", "(shopt -s dotglob; cat *.env)", "changes how the shell expands"},
		{"noglob by flag", "set -f; cat *.env", "changes how the shell expands"},
		{"noglob by name", "set -o noglob; cat *.env", "changes how the shell expands"},
		{"GLOBIGNORE assigned", "GLOBIGNORE=x; cat *.env", "changes how the shell expands"},
		{"GLOBIGNORE exported", "export GLOBIGNORE=x; cat *.env", "changes how the shell expands"},
		// The subscripted spelling filters the glob exactly as the plain one
		// does, because `$GLOBIGNORE` is `${GLOBIGNORE[0]}` -- driven
		// 2026-09-19 on 5.3.15, where `GLOBIGNORE[0]='d/*.log'` drops
		// `d/b.log` from `d/*` and `GLOBIGNORE[1]` leaves it in. Read by name
		// rather than by a text prefix on `GLOBIGNORE=`, which this walks
		// past; an index other than 0 is over-recorded, which is the side to
		// be wrong on.
		{"GLOBIGNORE assigned at an index", "GLOBIGNORE[0]=x; cat *.env", "changes how the shell expands"},
		{"GLOBIGNORE assigned at another index", "GLOBIGNORE[1]=x; cat *.env", "changes how the shell expands"},
		{"after an eval", "eval x=1; cat *.env", "changes how the shell expands"},
		// Absolute, since a source also loses the directory (Q226).
		{"after a source", "source rc; cat " + filepath.ToSlash(dir) + "/*.env", "changes how the shell expands"},
		{"in a backtick body after a shopt", "shopt -s dotglob; echo `cat *.env`", "changes how the shell expands"},
		{"in a quoted body after a shopt", "shopt -s dotglob; echo \"$(cat *.env)\"", "changes how the shell expands"},
		{"a class Go cannot compile", "cat *.[env", "cannot expand"},
		{"a POSIX class", "cat [[:alpha:]]*.env", "cannot expand"},
		{"a step up after a wildcard", "cat */../" + name, "cannot expand"},
		{"a trailing separator", "cat */", "cannot expand"},
		{"a brace beside a wildcard", "cat *.{env,txt}", "brace expansion"},
		{"a brace alone", "cat {deploy,x}.env", "brace expansion"},
		{"a sequence brace", "cat deploy{1..2}.env", "brace expansion"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, tc.command, dir))
			reason := refusedUnsettled(t, code, stdout, stderr)
			if !strings.Contains(reason, tc.says) {
				t.Errorf("reason = %q, want it to say %q", reason, tc.says)
			}
		})
	}
}

// The lexer strips quotes and backslashes, so `cat "*.env"` and `cat \*.env`
// reach here as `*.env` and are expanded where bash would open one file named
// `*.env`. Q92's class, and in the precision direction: every file bash would
// send is in the set, and files it would not are too. Pinned so a lexer that
// keeps quote provenance reddens this and decides.
func TestAQuotedGlobExpandsWhereBashWouldNot(t *testing.T) {
	bashShell(t)
	dir, name := planted(t)
	for _, command := range []string{`cat "*.env"`, `cat '*.env'`, `cat \*.env`} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if reason := reasonOf(t, stdout); !strings.Contains(reason, name) {
				t.Errorf("reason does not name the file: %q", reason)
			}
		})
	}
	// The other half of the same class: a quoted literal beside a file its
	// pattern would match. bash sends `x[1].env` alone; this sends it and
	// `x1.env`, which is clean here, so the block names the literal.
	key, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "x[1].env"), key, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "x1.env"), []byte("nothing here\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{`cat 'x[1].env'`, `cat x\[1\].env`} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if reason := reasonOf(t, stdout); !strings.Contains(reason, "x[1].env") {
				t.Errorf("reason does not name the literal file: %q", reason)
			}
		})
	}
}

// globFixture is the tree the bash rows below were taken over: two plain
// files, a hidden one, a directory with a plain and a hidden file, a hidden
// directory, and three names that carry a space, a bracket and a `?`. Windows
// cannot create the `?` one, so it is left out there and bashSetHere drops it
// from the sets.
func globFixture(t *testing.T) string {
	t.Helper()
	// Physical, because a `..` row resolves through the links above it, and
	// macOS keeps the temp dir under /var -> /private/var.
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"d/sub", "d/.hid"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"a.txt", "b.txt", ".hidden.txt", "sub/c.md", "sub/.h.md", ".hid/x.md", "sp ace.txt", "x[1].txt", "q?.txt"} {
		if f == "q?.txt" && runtime.GOOS == "windows" {
			continue
		}
		if err := os.WriteFile(filepath.Join(root, "d", f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// bashSetHere is a row's bash set over the tree globFixture made on this
// platform: on Windows, without d/q?.txt, and the row that matches only that
// file is skipped.
func bashSetHere(t *testing.T, pattern string, set []string) []string {
	t.Helper()
	if runtime.GOOS != "windows" {
		return set
	}
	if pattern == "d/q?.txt" {
		t.Skip("d/q?.txt is a name Windows cannot create, and this row matches only that file")
	}
	return slices.DeleteFunc(slices.Clone(set), func(f string) bool { return strings.HasSuffix(f, "/q?.txt") })
}

// What `for x in <pattern>; do printf '%s\n' "$x"; done` printed under bash
// 5.3.15 with `--norc --noprofile`, over globFixture, on 2026-09-06. A pattern
// bash passes through unexpanded prints itself; where that literal names no
// file the row is the empty set, and where it does -- `d/x[1].txt` -- the row
// is the file, which is what expand's literal fallback is for. `refused` marks the rows this declines
// to expand, and for them the property is that the refusal is reached rather
// than an empty set returned: bash sends files for four of the six.
var bashGlobRows = []struct {
	pattern string
	bash    []string
	refused bool
}{
	{"d/*", []string{"d/a.txt", "d/b.txt", "d/q?.txt", "d/sp ace.txt", "d/sub", "d/x[1].txt"}, false},
	{"d/*.txt", []string{"d/a.txt", "d/b.txt", "d/q?.txt", "d/sp ace.txt", "d/x[1].txt"}, false},
	{"d/.*", []string{"d/.hid", "d/.hidden.txt"}, false},
	{"d/.*.txt", []string{"d/.hidden.txt"}, false},
	{"d/*/*.md", []string{"d/sub/c.md"}, false},
	{"d/*/.*.md", []string{"d/sub/.h.md"}, false},
	{"d/sub/*", []string{"d/sub/c.md"}, false},
	{"d/nomatch*", []string{}, false},
	{"d/[", []string{}, true},
	{"d/x[[]1].txt", []string{"d/x[1].txt"}, false},
	{"d/x[1].txt", []string{"d/x[1].txt"}, false},
	{"d/q?.txt", []string{"d/q?.txt"}, false},
	{"d/*/", []string{"d/sub"}, true},
	{"d/**", []string{"d/a.txt", "d/b.txt", "d/q?.txt", "d/sp ace.txt", "d/sub", "d/x[1].txt"}, false},
	{"d/{a,b}.txt", []string{"d/a.txt", "d/b.txt"}, true},
	{"d/a{1..2}.txt", []string{}, true},
	{"*/a.txt", []string{"d/a.txt"}, false},
	{"./d/*.txt", []string{"./d/a.txt", "./d/b.txt", "./d/q?.txt", "./d/sp ace.txt", "./d/x[1].txt"}, false},
	{"d/./*.txt", []string{"d/./a.txt", "d/./b.txt", "d/./q?.txt", "d/./sp ace.txt", "d/./x[1].txt"}, false},
	{"d/sub/../*.txt", []string{"d/sub/../a.txt", "d/sub/../b.txt", "d/sub/../q?.txt", "d/sub/../sp ace.txt", "d/sub/../x[1].txt"}, false},
	{"d/*.{txt,md}", []string{"d/a.txt", "d/b.txt", "d/q?.txt", "d/sp ace.txt", "d/x[1].txt"}, true},
	{"d/[ab].txt", []string{"d/a.txt", "d/b.txt"}, false},
	{"d/[!a]*.txt", []string{"d/b.txt", "d/q?.txt", "d/sp ace.txt", "d/x[1].txt"}, false},
	{"d/[^a]*.txt", []string{"d/b.txt", "d/q?.txt", "d/sp ace.txt", "d/x[1].txt"}, false},
	{"d/*[.]txt", []string{"d/a.txt", "d/b.txt", "d/q?.txt", "d/sp ace.txt", "d/x[1].txt"}, false},
	{"d/sp*", []string{"d/sp ace.txt"}, false},
	{"d/* ace.txt", []string{"d/sp ace.txt"}, false},
	{"d/*.TXT", []string{}, false},
	{"d/[.]hidden.txt", []string{}, false},
	{"d/[.h]*", []string{}, false},
	{"d/.hidden.txt", []string{"d/.hidden.txt"}, false},
	{"d/su*", []string{"d/sub"}, false},
	{"d/[a-b].txt", []string{"d/a.txt", "d/b.txt"}, false},
	{"d/.*/x.md", []string{"d/.hid/x.md"}, false},
	{"d/*/.h.md", []string{"d/sub/.h.md"}, false},
	{"d/sub/../.hidden.txt", []string{"d/sub/../.hidden.txt"}, false},
	{"d/**/*.md", []string{"d/sub/c.md"}, false},
}

// Both directions matter. A file here that bash would not send is a block on
// bytes that never cross; a file bash sends that is not here crosses
// unscanned. So the sets are compared whole, after cleaning, since `d/./a.txt`
// and `d/a.txt` are one file.
func TestTheExpansionAgreesWithBash(t *testing.T) {
	bashShell(t)
	root := globFixture(t)
	for _, row := range bashGlobRows {
		t.Run(row.pattern, func(t *testing.T) {
			bash := bashSetHere(t, row.pattern, row.bash)
			got, err := expand(row.pattern, root, false, false, false)
			if row.refused {
				if err == nil {
					t.Fatalf("expanded to %q, want a refusal", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("refused: %v; bash gave %q", err, bash)
			}
			want := make([]string, 0, len(bash))
			for _, b := range bash {
				want = append(want, filepath.Clean(b))
			}
			have := make([]string, 0, len(got))
			for _, g := range got {
				rel, err := filepath.Rel(root, g)
				if err != nil {
					t.Fatal(err)
				}
				have = append(have, filepath.Clean(rel))
			}
			slices.Sort(want)
			slices.Sort(have)
			if !slices.Equal(have, want) {
				t.Errorf("got %q, bash gave %q", have, want)
			}
		})
	}
}

// The same rows under a zsh tool shell. Driven with the same loop under zsh
// 5.9 with -f, over globFixture, on 2026-09-26: 30 of the 37 print what bash
// prints. Of the other seven, `d/[` and the brace row are refused here
// anyway; four -- `d/nomatch*`, `d/*.TXT`, `d/[.]hidden.txt`, `d/[.h]*` --
// read nothing in either shell, bash passing through a name no file has and
// zsh stopping on NOMATCH; and `d/x[1].txt` stops zsh too while bash reads
// the literal file, so the bash set is a superset there and costs precision
// rather than recall. So the property is that zsh gets bash's answer, except
// that `**` is refused -- `d/**/*.md` agrees only because globFixture is one
// level deep, and TestARecursiveGlobIsNotAllowedUnderAShellThatRecursesIt has
// the tree where it does not.
func TestTheExpansionAgreesUnderZsh(t *testing.T) {
	root := globFixture(t)
	for _, row := range bashGlobRows {
		t.Run(row.pattern, func(t *testing.T) {
			bashSetHere(t, row.pattern, row.bash)
			bashShell(t)
			want, wantErr := expand(row.pattern, root, false, false, false)
			shellNamed(t, "zsh")
			got, err := expand(row.pattern, root, false, false, false)
			if row.refused || strings.Contains(row.pattern, "**") {
				if err == nil {
					t.Fatalf("expanded to %q, want a refusal", got)
				}
				return
			}
			if err != nil || wantErr != nil {
				t.Fatalf("refused under zsh: %v, under bash: %v", err, wantErr)
			}
			slices.Sort(want)
			slices.Sort(got)
			if !slices.Equal(got, want) {
				t.Errorf("zsh got %q, bash got %q", got, want)
			}
		})
	}
}

// The same peel order, at the arm that decides whether a glob is expanded at
// all. `V=GLOBIGNORE=x; $V; cat *.env` looks for a program called
// `GLOBIGNORE=x`, fails to find one, and leaves globbing entirely alone --
// driven on bash 5.3.15, where the pattern expands to the default set. Read on
// the substituted copy, `$V` becomes `GLOBIGNORE=x`, the segment is all
// assignments, and the pattern goes on the record instead: a coverage failure
// on a call this could have scanned (Q167).
//
// Two controls, because a deny and a record are each consistent with more than
// one reading: the bare pattern says the files are found and matched, and the
// written-out `GLOBIGNORE=x` says the recording arm still fires when bash
// really would assign.
func TestAGlobIsNotRecordedForAnExpandedGLOBIGNORE(t *testing.T) {
	bashShell(t)
	dir, name := planted(t)
	t.Run("expanded, so bash assigns nothing", func(t *testing.T) {
		code, stdout, stderr := drive(t, bashCall(t, "V=GLOBIGNORE=x; $V; cat *.env", dir))
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
		}
		if reason := reasonOf(t, stdout); !strings.Contains(reason, name) {
			t.Errorf("reason = %q, want the pattern expanded and the file named", reason)
		}
	})
	t.Run("no prefix at all -- control", func(t *testing.T) {
		code, stdout, stderr := drive(t, bashCall(t, "cat *.env", dir))
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
		}
		if reason := reasonOf(t, stdout); !strings.Contains(reason, name) {
			t.Errorf("reason = %q, want the file named", reason)
		}
	})
	t.Run("written out, so it is recorded -- control", func(t *testing.T) {
		code, stdout, stderr := drive(t, bashCall(t, "GLOBIGNORE=x; cat *.env", dir))
		if reason := refusedUnsettled(t, code, stdout, stderr); !strings.Contains(reason, "changes how the shell expands") {
			t.Errorf("reason = %q, want the record", reason)
		}
	})
}
