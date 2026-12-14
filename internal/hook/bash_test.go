package hook

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// bashCall builds a PreToolUse Bash payload with a working directory, which is
// what a relative operand resolves against.
func bashCall(t *testing.T, command, cwd string) string {
	t.Helper()
	return `{"hook_event_name":"PreToolUse","tool_name":"Bash","cwd":` +
		quote(t, cwd) + `,"tool_input":{"command":` + quote(t, command) + `}}`
}

// planted writes a file carrying the fixture key and returns its directory and
// base name.
func planted(t *testing.T) (dir, name string) {
	t.Helper()
	dir = t.TempDir()
	name = "deploy.env"
	if err := os.WriteFile(filepath.Join(dir, name),
		[]byte("AWS_ACCESS_KEY_ID="+secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, name
}

// The half of the Bash surface Q50 left: the command string carries no secret
// and the file it names does. Before internal/readers there was nothing to
// tell `secrets.env` from `pat`, and this call went through with the file
// unscanned -- measured against a live Claude Code, not supposed.
func TestAReaderSOperandIsOpenedAndScanned(t *testing.T) {
	dir, name := planted(t)
	for _, command := range []string{
		"cat " + name,
		"grep AWS " + name,
		"head -n 5 " + name,
		"sed -n 1p " + name,
		"egrep AWS " + name,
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
			if !strings.Contains(reason, name) {
				t.Errorf("reason does not name the file: %q", reason)
			}
		})
	}
}

// A substitution inside `$((…))` runs, quoted or not, and bash 5.3.15 puts what
// it read in the arithmetic error (Q286). Unquoted, the segmenter has already
// split a `$(…)` out of the word, so the body is read twice; the finding must
// still be reported as often as a plain read reports it.
func TestASubstitutionInArithmeticIsScanned(t *testing.T) {
	dir, name := planted(t)
	_, plain, _ := drive(t, bashCall(t, "cat "+name, dir))
	want := strings.Count(reasonOf(t, plain), "aws-access-key-id")
	for _, command := range []string{
		`echo "$(( $(cat ` + name + `) ))"`,
		"echo \"$(( `cat " + name + "` ))\"",
		"echo $(( `cat " + name + "` ))",
		`echo $(( $(cat ` + name + `) ))`,
		`echo "$(( $(( $(cat ` + name + `) )) + 1 ))"`,
		`x=$(( '$(cat ` + name + `)' ))`,
		`echo "$(( $(echo ')' >/dev/null; cat ` + name + `) ))"`,
		`echo "$(( $(echo '(' >/dev/null; cat ` + name + `) ))"`,
		`echo "$(( $(cat ` + name + `; echo ")") ))"`,
	} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if got := strings.Count(reasonOf(t, stdout), "aws-access-key-id"); got != want {
				t.Errorf("the rule is named %d times, want %d: %q", got, want, stdout)
			}
		})
	}
	for _, command := range []string{
		`echo "$(( 1 + 2 ))"`,
		`echo "$(( \$(cat ` + name + `) ))"`,
	} {
		t.Run(command, func(t *testing.T) {
			if code, stdout, _ := drive(t, bashCall(t, command, dir)); code != 0 || stdout != "" {
				t.Errorf("got exit %d and %q, want no verdict", code, stdout)
			}
		})
	}
}

// Q215's four rows. BSD sed takes the empty token after -i as the backup
// suffix, and reading it as the script made `'s/a/${X}/'` an operand that
// expands at run time, so the call was deferred and recorded. Each row must
// block over a planted file and stay silent over a clean one: the first half
// is what proves the file is still read once the script stops being one.
//
// Both readings were driven on 2026-11-09. BSD sed (macOS 26) edits f with the
// script after the suffix. GNU sed 4.9 (debian:stable-slim) reads the empty
// token as the script: `sed -i "" X f` exits 0 having edited X and f and
// printed nothing, and `sed -i 'w /dev/stdout' X` prints X, which is why only
// an empty token is consumed.
func TestAnInPlaceSedReadsItsFileAndNotItsScript(t *testing.T) {
	for _, form := range []string{
		"sed -i '' 's/a/b/' %s",
		"sed -i '' 's/a/${X}/' %s",
		"sed -i.bak 's/a/${X}/' %s",
		"sed 's/a/${X}/' %s",
	} {
		t.Run(form, func(t *testing.T) {
			dir, name := planted(t)
			code, stdout, stderr := drive(t, bashCall(t, fmt.Sprintf(form, name), dir))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if reason := reasonOf(t, stdout); !strings.Contains(reason, name) {
				t.Errorf("reason = %q, want the planted file blocked", reason)
			}

			clean := t.TempDir()
			if err := os.WriteFile(filepath.Join(clean, "f.txt"), []byte("a\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			code, stdout, stderr = drive(t, bashCall(t, fmt.Sprintf(form, "f.txt"), clean))
			if code != 0 || stdout != "" || stderr != "" {
				t.Errorf("clean file: code %d, stdout %q, stderr %q; want silent", code, stdout, stderr)
			}
		})
	}

	// GNU's --debug prints every input line even under the empty script, so
	// the token after the empty one is read again: GNU sed 4.9 printed the
	// key from it in each of these shapes (#256's review).
	for _, form := range []string{
		"sed --debug -i '' %s f.txt",
		"sed -i '' --debug %s f.txt",
		"sed -i '' %s --debug f.txt",
		"sed --d -i '' %s f.txt",
	} {
		t.Run(form, func(t *testing.T) {
			dir, name := planted(t)
			code, stdout, stderr := drive(t, bashCall(t, fmt.Sprintf(form, name), dir))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if reason := reasonOf(t, stdout); !strings.Contains(reason, name) {
				t.Errorf("reason = %q, want the planted file blocked", reason)
			}
		})
	}
}

// The pattern is not a path. Opening it would be the wrong-argument-position
// failure pointed the other way -- and if `pat` happened to exist, the scanner
// would read a file the command never touches.
func TestAPatternIsNotOpened(t *testing.T) {
	dir, name := planted(t)
	// A file named for the pattern, carrying nothing. If the spec mistook the
	// pattern for a path, this is what it would read instead of the operand.
	if err := os.WriteFile(filepath.Join(dir, "AWS"), []byte("nothing here\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, _ := drive(t, bashCall(t, "grep AWS "+name, dir))
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	if reason := reasonOf(t, stdout); !strings.Contains(reason, name) {
		t.Errorf("reason = %q, want the operand rather than the pattern", reason)
	}
}

// A substitution's operands are inside the command string as text and its
// FILES are not, which is why the recursion exists at all.
func TestAnOperandInsideACommandSubstitutionIsFound(t *testing.T) {
	dir, name := planted(t)
	code, stdout, stderr := drive(t, bashCall(t, "echo $(cat "+name+")", dir))
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if reason := reasonOf(t, stdout); !strings.Contains(reason, name) {
		t.Errorf("reason = %q, want the file inside the substitution", reason)
	}
}

// Heredoc bodies need no case of their own, because the command string is
// scanned whole and a body is literal text inside it. That is a property of
// how Q50 scans rather than of anything internal/readers does, so it is pinned
// here: a change to what the Bash target holds would take it away in silence.
func TestAHeredocBodyIsScanned(t *testing.T) {
	command := "cat <<EOF\nAWS_ACCESS_KEY_ID=" + secret + "\nEOF\n"
	code, stdout, stderr := drive(t, bashCall(t, command, t.TempDir()))
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if reason := reasonOf(t, stdout); !strings.Contains(reason, "aws-access-key-id") {
		t.Errorf("reason = %q, want the key in the heredoc body", reason)
	}
}

// An operand of a command known to read files, whose path cannot be settled.
//
// Each defers: no verdict, and a coverage record naming what could not be
// resolved. It blocked until 2026-09-05, and the measurement that changed it is
// in coverage.go -- this class was 94.3% of every block this hook wrote, and
// the session read the same tree another way within four calls 99.2% of the
// time, so the block bought a turn's delay and no coverage at all.
func TestAnOperandThatCannotBeResolvedDefers(t *testing.T) {
	bashShell(t)
	dir := t.TempDir()
	for _, tc := range []struct {
		name    string
		command string
		says    string
	}{
		{"a variable", "cat $SECRETS", "expands at run time"},
		// Segments splits an unquoted `$(` out as its own token, so a reader
		// with a substitution among its arguments has an operand that expands
		// -- which is the same refusal a `$VAR` gets, reached differently.
		{"a substitution among the operands", "cat $(echo hi) f", "expands at run time"},
		// A pattern expands now -- glob_test.go -- so what is left on this
		// arm is one filepath.Glob cannot compile.
		{"a glob this cannot expand", "cat *.[env", "cannot expand"},
		{"another user's home", "cat ~someone/.aws/credentials", "another user's home"},
		// The moves the tracker cannot follow. A literal target is followed
		// now -- TestARelativeOperandAfterALiteralCdIsResolved -- so these are
		// the shapes with nothing to follow: bash's `cd -` reads OLDPWD, and
		// the directory stack `pushd` and `popd` rotate is not tracked here,
		// as it is not upstream.
		{"relative after cd -", "cd - && cat deploy.env", "cannot follow"},
		{"relative after a bare pushd", "pushd && cat deploy.env", "cannot follow"},
		{"relative after a popd", "popd && cat deploy.env", "cannot follow"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, tc.command, dir))
			reason := refusedUnsettled(t, code, stdout, stderr)
			if !strings.Contains(reason, tc.says) {
				t.Errorf("coverage reason = %q, want it to say %q", reason, tc.says)
			}
		})
	}
}

// The words after a substitution are the command's own, so the file among them
// gets its verdict. Segments used to end the command at the `(`, which left the
// file a command name with no reader row, and the call crossed with at most a
// record for the substitution. Each opens the file under bash 5.3.15.
func TestAnOperandAfterASubstitutionIsScanned(t *testing.T) {
	dir, name := planted(t)
	for _, command := range []string{
		"cat $(echo a) " + name,
		"cat $(pwd)/a " + name,
		"cat p$(echo a)q " + name,
		"cat $(echo a)$(echo b) " + name,
		"cat $(cat $(echo a)) " + name,
		"cat $((1+1)) " + name,
		"cat ${X:-$(echo a)} " + name,
		"cat $(echo a) cat " + name,
		"cat `echo a` " + name,
		"cat \"$(echo a)\" " + name,
		"cat $(echo a) 2>/dev/null " + name,
		"cat <(echo a) " + name,
		"diff <(echo a) " + name,
		// In an assignment it is the value, and the command is what follows.
		"X=<(echo a) cat " + name,
		"X=>(cat) cat " + name,
		"X+=<(echo a) cat " + name,
		"X[0]=<(echo a) cat " + name,
		"Y=1 X=<(echo a) cat " + name,
		"X=$(echo a)<(echo b) cat " + name,
		"a=b<(echo a) cat " + name,
		"env X=<(echo a) cat " + name,
		"time X=<(echo a) cat " + name,
		"(X=<(echo a) cat " + name + ")",
		"X=<(echo a); cat " + name,
		"X=<(echo a) && cat " + name,
		// A cost: bash runs the pipe here and opens no file.
		"X=1 <(echo a) cat " + name,
		"head -1 $(echo a) " + name,
		"head -n $(echo 1) " + name,
		"head -n $((1+1)) " + name,
		"grep AWS $(echo a) " + name,
		"grep AWS <(echo a) " + name,
		"grep -f $(echo a) " + name,
		"grep -e $(echo AWS) " + name,
		// Which word is the pattern: one word from the substitution leaves the
		// file an operand, and that is the only reading in which it is read.
		"grep $(echo AWS) " + name,
		"sed -n $(echo 1p) " + name,
		"awk $(echo 1) " + name,
		"tail -n1 $(echo a) " + name + " | wc -c",
		"cat $(echo a) < " + name,
		// A wrapper whose grammar the substitution lost still runs the reader.
		"timeout $(echo 5) cat " + name,
		"nice -n $(echo 5) cat " + name,
		"sudo -u $(whoami) cat " + name,
		"env X=$(echo a) cat " + name,
		"timeout $(echo 5) grep -c AWS " + name,
		// A prefix: this runs cat when the substitution makes no words.
		"$(true) cat " + name,
		"$(true) nice cat " + name,
		"$(true) $(true) cat " + name,
		"${X:-$(true)} cat " + name,
		"timeout 5 $(echo) cat " + name,
		"env FOO=1 $(echo) cat " + name,
		"$(true) nice $(true) cat " + name,
		"time -p $(true) cat " + name,
		"$X$(true) cat " + name,
		// `env` runs the cd, which moves nothing in the shell.
		"env FOO=1 $(true) cd sub && cat " + name,
		// A quoted word is no prefix, so the cd is an argument to it.
		"'$(' cd sub; echo `cat " + name + "`",
		// A substitution glued ahead of the name still runs that name.
		"$(echo /bin)/cat " + name,
		"$(echo /usr/bin)/grep AWS " + name,
		// Arithmetic among a wrapper's words is read past the same way.
		"timeout $((5)) cat " + name,
		"nice -n $((5)) cat " + name,
		// `time` takes these as part of the keyword.
		"time -p cat " + name,
		"time -- cat " + name,
		"time -p -- cat " + name,
		// A process substitution holds its word, so the file is no pattern.
		"grep -v <(echo a) " + name,
		"grep <(echo a) " + name,
		"awk <(echo 1) " + name,
	} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if reason := reasonOf(t, stdout); !strings.Contains(reason, name) {
				t.Errorf("reason = %q, want the file after the substitution", reason)
			}
		})
	}
}

// The other direction of the same split: the words after a substitution are not
// a command, so nothing here runs what they spell. Each read as one before, and
// the first two blocked a call that opens no file and dumps no environment.
func TestAWordAfterASubstitutionIsNotACommand(t *testing.T) {
	dir, name := planted(t)
	for _, command := range []string{
		"echo $(date) cat " + name,
		"echo $(date) env",
		"echo <(date) cat " + name,
		// Bash runs a program named by the second option here, and opens nothing.
		"time -- -p cat " + name,
		"time -p -p cat " + name,
		"time -- -- cat " + name,
		"time -p -- -p cat " + name,
		"time -p -- -- cat " + name,
		// Bash runs the pipe here, and a quoted word assigns nothing.
		"<(echo a) cat " + name,
		"'X=1' <(echo a) cat " + name,
		// A word the substitution is glued to is not the file it ends in: this
		// opens whatever `a` plus the name spells.
		"echo $(echo a)" + name,
	} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			if code != 0 || stdout != "" {
				t.Errorf("exit %d, stdout %q, want a silent 0 (stderr: %q)", code, stdout, stderr)
			}
		})
	}
	// The program here is `nothing`, so the words after it open no file, and the
	// directory it runs from is the substitution's to say.
	for _, command := range []string{"$(pwd)/nothing cat " + name, "$(pwd)/nothing head " + name} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			if reason := deferred(t, code, stdout, stderr); !strings.Contains(reason, "stands where") {
				t.Errorf("coverage reason = %q, want it to say the substitution stands where the name does", reason)
			}
		})
	}
}

// A `cd` behind a prefix runs only if the prefix makes no command of its own, so
// the file below it is a path this cannot settle. Key beside the call and a
// clean file of the same name under sub: read as followed, this allows silently,
// and read as not followed it blocks. Neither is what a record says.
func TestACdBehindASubstitutionLosesTheDirectory(t *testing.T) {
	bashShell(t)
	dir, name := planted(t)
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub", name), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{
		"$(true) cd sub && cat " + name,
		"$(true) cd sub; echo `cat " + name + "`",
		"$(true) $(true) cd sub && cat " + name,
		"$(true) $(true) cd sub; echo `cat " + name + "`",
		"${X:-$(true)} cd sub; echo `cat " + name + "`",
	} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			if reason := refusedUnsettled(t, code, stdout, stderr); !strings.Contains(reason, "cannot follow") {
				t.Errorf("coverage reason = %q, want the move it cannot follow", reason)
			}
		})
	}
}

func TestTheWordGluedToASubstitutionIsNotOpened(t *testing.T) {
	bashShell(t)
	dir, name := planted(t)
	code, stdout, stderr := drive(t, bashCall(t, "cat $(echo a)"+name, dir))
	if reason := refusedUnsettled(t, code, stdout, stderr); !strings.Contains(reason, "expands at run time") {
		t.Errorf("coverage reason = %q, want the word to be the unresolved operand", reason)
	}
}

// The path refusal reads the same operands.
func TestAGuardedPathAfterASubstitutionIsRefused(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("NAME=value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"cat $(echo a) .env", "cat <(echo a) .env", "$(true) $(true) cat .env", "X=<(echo a) cat .env"} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if reason := reasonOf(t, stdout); !strings.Contains(reason, ".env") {
				t.Errorf("reason = %q, want the path refused", reason)
			}
		})
	}
	// Still the careful form: a stage after it is what the refusal turns on.
	// The `$(echo a)` it carries is an operand nothing settles, so it is
	// refused toward the filter, and never for the path (Q205).
	code, stdout, stderr := drive(t, bashCall(t, "cat $(echo a) .env | cut -d= -f1", dir))
	if reason := refusedUnsettled(t, code, stdout, stderr); strings.Contains(reason, "dotenv") {
		t.Errorf("reason = %q, want no refusal of the piped form for its path", reason)
	}
}

// What the substitution itself leaves unsettled stays on the record.
func TestASubstitutionKeepsItsCoverageRecord(t *testing.T) {
	bashShell(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "plain.txt"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ command, says string }{
		{"cat $(echo a) plain.txt", "expands at run time"},
		// Each of these opens key.env under bash 5.3.15 once the substitution's
		// output splits, though no operand here holds it.
		{"grep $(echo x key.env) plain.txt", "several words"},
		{"head -n $(echo 1 key.env) plain.txt", "several words"},
		{"awk $(echo 1 key.env) plain.txt", "several words"},
		{"grep $( (echo x key.env) ) plain.txt", "several words"},
		{"grep $((echo x key.env) ) plain.txt", "several words"},
		// What runs is the substitution's to say, so no reading of the words
		// after it settles what opens: these print key.env if it makes `cat`.
		{"$(echo cat) key.env", "stands where"},
		{"$(echo ca)t key.env", "stands where"},
		{"\"$(echo cat)\" key.env", "stands where"},
		{"$((5)) plain.txt", "stands where"},
		{"$(true)", "stands where"},
		{"$(true) cat plain.txt", "stands where"},
		{"timeout 5 $(echo) cat plain.txt", "stands where"},
		{"nice $(echo /bin)/cat plain.txt", "stands where"},
		{"timeout 5 $(echo /bin)/cat plain.txt", "stands where"},
		{"$(echo /bin)/cat plain.txt", "stands where"},
		{"$(echo /usr/bin)/python3 plain.txt", "stands where"},
		// The note a wrapper's grammar leaves survives the arm that reads past it.
		{"timeout $(echo 5) cat plain.txt", "command wrapper"},
		{"timeout $((5)) cat plain.txt", "command wrapper"},
		{"xargs env FOO=1 $(echo) cat plain.txt", "command wrapper"},
	} {
		t.Run(tc.command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, tc.command, dir))
			if reason := gapReason(t, code, stdout, stderr); !strings.Contains(reason, tc.says) {
				t.Errorf("coverage reason = %q, want it to say %q", reason, tc.says)
			}
		})
	}
	// Nothing is left unsettled here: arithmetic is one word, a process
	// substitution is the file its body writes, and a grep -c prints no line.
	for _, command := range []string{
		"head -n $((1+1)) plain.txt",
		"cat <(echo a) plain.txt",
		"grep -c $(echo x) plain.txt",
		"grep -r x <(echo a)",
	} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			if code != 0 || stdout != "" || stderr != "" {
				t.Errorf("exit %d, stdout %q, stderr %q, want a silent 0", code, stdout, stderr)
			}
		})
	}
}

// The arms where the operand list itself is what is unsettled. The literals on
// the line are still files the command opens -- bash 5.3.15 prints the key for
// each of these -- so they get their verdict, with the record beside it (Q254).
func TestAnUnsettledOperandListStillReadsALiteral(t *testing.T) {
	bashShell(t)
	dir, name := planted(t)
	for _, command := range []string{
		"echo a | xargs cat " + name,
		"timeout $T cat " + name,
		"timeout \"$(echo 5)\" cat " + name,
		"nice -n $N cat " + name,
		"for f in $(echo a) " + name + "; do cat \"$f\"; done",
		"for f in {a,b} " + name + "; do cat \"$f\"; done",
	} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			if code != 0 || !strings.Contains(reasonOf(t, stdout), name) {
				t.Errorf("exit %d, stdout %q, want a block naming %s (stderr: %q)", code, stdout, name, stderr)
			}
		})
	}
	// A clean literal beside the same gap is no reason to block.
	if err := os.WriteFile(filepath.Join(dir, "plain.txt"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{
		"echo a | xargs cat plain.txt",
		"timeout $T cat plain.txt",
		"for f in $(echo a) plain.txt; do cat \"$f\"; done",
	} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			if reason := gapReason(t, code, stdout, stderr); strings.Contains(reason, unsettledItem) {
				t.Errorf("coverage reason = %q, want it to name the operand", reason)
			}
		})
	}
}

// The list itself is read, because GNU wc and sort and `file -f` print each name
// in it they cannot open, so a key there crosses (review of #261, driven on
// coreutils 9.11). The record stays, since what the list names is not read.
func TestAFileListIsReadAndWhatItNamesIsNot(t *testing.T) {
	dir, name := planted(t)
	for _, command := range []string{
		"wc --files0-from=" + name,
		"sort --files0-from " + name,
		"file -f " + name,
		"wc --files0-from=- < " + name,
	} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			if code != 0 || !strings.Contains(reasonOf(t, stdout), name) {
				t.Errorf("exit %d, stdout %q, want a block naming %s (stderr: %q)", code, stdout, name, stderr)
			}
		})
	}
}

// What stays unread beside the record. GNU wc and sort refuse an operand beside
// --files0-from and BSD sort ignores one; the two substitutions took the
// directory and the command name.
func TestAnUnsettledOperandListLeavesTheseUnread(t *testing.T) {
	bashShell(t)
	dir, name := planted(t)
	for _, command := range []string{
		"wc --files0-from=list " + name,
		// Either could be `-C dir`, so the relative name is unsettled.
		"env $(echo) cat " + name,
		"env -X cat " + name,
		// The word a wrapper could not read took the command with it.
		"nice $(echo /bin)/cat " + name,
	} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			gapReason(t, code, stdout, stderr)
		})
	}
}

// A quoted word is one word, so what follows it is its argument: these look for
// a program called `$(` or named by the output, and reading them as a prefix
// would block a file nothing opens.
func TestAQuotedSubstitutionIsNotAPrefix(t *testing.T) {
	bashShell(t)
	dir, name := planted(t)
	for _, command := range []string{"'$(' cat " + name, "\"$(true)\" cat " + name} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			deferred(t, code, stdout, stderr)
		})
	}
}

// `env -C` moves the command wherever the substitution sits, so the name here
// opens the clean copy under sub and not the key beside the call.
func TestAWrappersDirectoryHoldsPastASubstitution(t *testing.T) {
	bashShell(t)
	dir, name := planted(t)
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub", name), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := drive(t, bashCall(t, "env -C sub FOO=1 $(true) cat "+name, dir))
	deferred(t, code, stdout, stderr)
}

// With no word from the substitution the file is grep's pattern and bash never
// opens it, so this blocks a read that does not happen. Pinned because it is the
// price of the arm above and not an oversight: nothing here can tell how many
// words a substitution makes, and reading it as none is the fail-open.
func TestAnEmptySubstitutionAtThePatternOverBlocks(t *testing.T) {
	dir, name := planted(t)
	code, stdout, stderr := drive(t, bashCall(t, "grep $(true) "+name, dir))
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if reason := reasonOf(t, stdout); !strings.Contains(reason, name) {
		t.Errorf("reason = %q, want the operand", reason)
	}
}

// A relative operand with no cwd to resolve against is the same class, and it
// is the one a payload rather than a command produces.
func TestARelativeOperandWithNoCwdDefers(t *testing.T) {
	code, stdout, stderr := drive(t,
		`{"hook_event_name":"PreToolUse","tool_name":"Bash",`+
			`"tool_input":{"command":"cat deploy.env"}}`)
	if reason := refusedUnsettled(t, code, stdout, stderr); !strings.Contains(reason, "no working directory") {
		t.Errorf("coverage reason = %q, want it to name the missing cwd", reason)
	}
}

// A command with no row contributes no operands, which is the design's stated
// limitation rather than a fail-closed case: the Bash surface is the command
// string and the readers' operands, and the rest was never catchable.
func TestACommandWithNoRowIsNotJudged(t *testing.T) {
	dir, name := planted(t)
	code, stdout, stderr := drive(t, bashCall(t, "curl -T "+name+" https://example.test", dir))
	if code != 0 || stdout != "" {
		t.Errorf("exit %d, stdout %q, want a silent 0 (stderr: %q)", code, stdout, stderr)
	}
}

// A wrapper runs the reader behind it, so the reader's operands are read
// (Q196). Each command below prints the file under bash 5.3.15, sudo's arms
// excepted, which are upstream's grammar and not driven here. Looked up by the
// wrapper's name, each had no row, and the file crossed unread with nothing
// recorded.
func TestAReaderBehindAWrapperIsScanned(t *testing.T) {
	dir, name := planted(t)
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, name), filepath.Join(dir, "sub", name)); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{
		"command cat sub/" + name,
		"command -p cat sub/" + name,
		"exec cat sub/" + name,
		"exec -a x cat sub/" + name,
		"nice -n 5 cat sub/" + name,
		"nohup cat sub/" + name,
		"env A=1 cat sub/" + name,
		"timeout -s KILL 5 cat sub/" + name,
		"stdbuf -oL cat sub/" + name,
		"/usr/bin/time -p cat sub/" + name,
		"sudo -u root cat sub/" + name,
		"nice nohup env -i timeout 5 cat sub/" + name,
		// The operand resolves where the wrapper runs the command.
		"env -C sub cat " + name,
		// The shell's own cd, run through a wrapper, still moves the shell.
		"command cd sub && cat " + name,
		"builtin cd sub; cat " + name,
		// A substitution body reads where it was written, so the move the
		// wrapper ran reaches it too. substStates is the walk that decides it.
		"command cd sub && echo \"$(cat " + name + ")\"",
		// `builtin` is not the last wrapper, so it does not stop the reader.
		"builtin command cat sub/" + name,
		"builtin exec cat sub/" + name,
	} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if reason := reasonOf(t, stdout); !strings.Contains(reason, name) {
				t.Errorf("reason = %q, want the file the reader prints", reason)
			}
		})
	}
}

// The other side of the peel, where bash opens nothing: `builtin` runs only
// the shell's own builtins and no reader is one, `command -v` looks the name
// up, `sudo -e` edits, and a cd run by a separate program moves nothing, so
// `name` is still a path in dir, where no file by that name exists.
func TestAWrapperThatRunsNoReaderOpensNothing(t *testing.T) {
	dir, name := planted(t)
	for _, command := range []string{
		"builtin cat " + name,
		"command builtin cat " + name,
		"command -v cat " + name,
		"command -V cat " + name,
		"sudo -e " + name,
	} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			if code != 0 || stdout != "" || stderr != "" {
				t.Errorf("exit %d, stdout %q, stderr %q, want a silent 0", code, stdout, stderr)
			}
		})
	}
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := drive(t, bashCall(t, "env cd sub; cat "+name, dir))
	if code != 0 || !strings.Contains(reasonOf(t, stdout), name) {
		t.Errorf("env cd moved the shell: exit %d, stdout %q (stderr: %q)", code, stdout, stderr)
	}
}

// `xargs` takes the reader's operands from its input, and a wrapper option
// off its row may have been anything, so the files the reader opens are not
// all on the line: what is missing is recorded, never resolved. A finding
// elsewhere in the call still blocks, and a grep that prints no matched text
// needs nothing. A recursive grep behind xargs searches what its input names,
// not `.`, so it is recorded rather than refused as a directory.
func TestAWrapperThatHidesOperandsDefers(t *testing.T) {
	dir, name := planted(t)
	for _, command := range []string{
		"echo " + name + " | xargs cat",
		"env -X cat",
		"nice -n $N cat",
		"echo . | xargs grep -r AWS",
	} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			if reason := deferred(t, code, stdout, stderr); !strings.Contains(reason, "wrapper") {
				t.Errorf("coverage reason = %q, want it to name the wrapper", reason)
			}
		})
	}
	code, stdout, stderr := drive(t, bashCall(t, "cat "+name+"; echo x | xargs cat", dir))
	if code != 0 || !strings.Contains(reasonOf(t, stdout), name) {
		t.Errorf("the finding before the xargs did not block: exit %d, stdout %q (stderr: %q)", code, stdout, stderr)
	}
	code, stdout, stderr = drive(t, bashCall(t, "echo "+name+" | xargs grep -l KEY", dir))
	if code != 0 || stdout != "" || stderr != "" {
		t.Errorf("a quiet grep behind xargs: exit %d, stdout %q, stderr %q, want a silent 0", code, stdout, stderr)
	}
}

// The write commands have no row, so a `cp` of a secret-bearing file sends
// nothing and is not judged. This is the read/write divergence reaching the
// hook, and it is the one place a reader can see it happen.
func TestAWriteCommandSendsNothing(t *testing.T) {
	dir, name := planted(t)
	code, stdout, stderr := drive(t, bashCall(t, "cp "+name+" copy.env", dir))
	if code != 0 || stdout != "" {
		t.Errorf("exit %d, stdout %q, want a silent 0 (stderr: %q)", code, stdout, stderr)
	}
}

// `sort -o OUT IN` writes OUT. Reading it would open a file the command has
// not written yet -- and the operand that matters is IN.
func TestAnOutputFlagIsNotOpened(t *testing.T) {
	dir, name := planted(t)
	code, stdout, stderr := drive(t, bashCall(t, "sort -o sorted.env "+name, dir))
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	reason := reasonOf(t, stdout)
	if !strings.Contains(reason, name) {
		t.Errorf("reason = %q, want the input operand", reason)
	}
	if strings.Contains(reason, "sorted.env") {
		t.Errorf("reason names the output file: %q", reason)
	}
}

// A file that is not there sends nothing, so the command's own error is more
// use than this one's -- the same reading a Read of an absent path gets.
func TestAnAbsentOperandIsNotAnError(t *testing.T) {
	dir := t.TempDir()
	code, stdout, stderr := drive(t, bashCall(t, "cat gone.env", dir))
	if code != 0 || stdout != "" {
		t.Errorf("exit %d, stdout %q, want a silent 0 (stderr: %q)", code, stderr, stdout)
	}
}

// A command string the segmenter cannot read is one whose operands are
// unknown. That is a coverage failure like any other, so it defers and records.
func TestACommandThatCannotBeSegmentedDefers(t *testing.T) {
	code, stdout, stderr := drive(t, bashCall(t, `cat "unbalanced`, t.TempDir()))
	if reason := deferred(t, code, stdout, stderr); !strings.Contains(reason, "could not be parsed") {
		t.Errorf("coverage reason = %q, want it to say the command could not be parsed", reason)
	}
}

// The cap is a backstop, so it has to be reachable to mean anything -- and
// hitting it records rather than silently stopping the walk, because the
// operands past it were never looked at.
func TestNestingPastTheSubstitutionCapDefers(t *testing.T) {
	command := "echo hi"
	for i := 0; i <= maxSubstDepth; i++ {
		command = "echo $(" + command + ")"
	}
	code, stdout, stderr := drive(t, bashCall(t, command, t.TempDir()))
	if reason := deferred(t, code, stdout, stderr); !strings.Contains(reason, "command substitutions") {
		t.Errorf("coverage reason = %q, want it to name the nesting cap", reason)
	}
}

// The two shapes Segments does not flatten, so the recursion is what reaches
// them. Measured: a backtick substitution comes back with the backticks still
// on its tokens, and a substitution inside a heredoc body is removed by the
// strip that runs before lexing.
func TestTheRecursionReachesWhatSegmentsDoesNot(t *testing.T) {
	dir, name := planted(t)
	for _, tc := range []struct{ name, command string }{
		{"a backtick substitution", "echo `cat " + name + "`"},
		{"a substitution inside a heredoc body", "cat <<EOF\n$(cat " + name + ")\nEOF\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, tc.command, dir))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if reason := reasonOf(t, stdout); !strings.Contains(reason, name) {
				t.Errorf("reason = %q, want the file the substitution reads", reason)
			}
		})
	}
}

// A `$(…)` inside single quotes is a literal to bash, and neither Segments nor
// CommandSubstitutions treats it as live. Nothing is read, so nothing blocks --
// the control on the test above, and the case that would over-block if the
// scan stopped being quote-aware.
func TestASingleQuotedSubstitutionIsNotFollowed(t *testing.T) {
	dir, name := planted(t)
	code, stdout, stderr := drive(t, bashCall(t, "echo '$(cat "+name+")'", dir))
	if code != 0 || stdout != "" {
		t.Errorf("exit %d, stdout %q, want a silent 0 (stderr: %q)", code, stdout, stderr)
	}
}

// A `"` inside a substitution in double quotes does not close the outer string,
// so the reader after it is reached (Q202). Driven against bash 5.3.15, each
// command reads the file. Read as closing it, the first five deferred on `no
// closing quotation` and the last two lost the `cat` to a comment the `#`
// started, which allowed it silently -- a different symptom of the one misread.
func TestAQuoteInsideADoubleQuotedSubstitutionClosesNothing(t *testing.T) {
	dir, name := planted(t)
	for _, head := range []string{
		`echo "$(printf 'a'"'"'s b')"`,
		`echo "$(echo '"')"`,
		"echo \"`echo '\"'`\"",
		`echo "${x:-'"'}"`,
		`echo "$(case x in x) echo '"';; esac)"`,
		`echo "$(echo "a # c")"`,
		"echo \"`echo \"a # c\"`\"",
	} {
		t.Run(head, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, head+"; cat "+name, dir))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if reason := reasonOf(t, stdout); !strings.Contains(reason, name) {
				t.Errorf("reason = %q, want the file cat reads", reason)
			}
		})
	}
}

// A `#` that bash reads as text starts no comment, so the reader after it is
// reached (Q210). Driven against bash 5.3.15, each command reads the file;
// read as a comment, the strip took the `cat` with it and the call was allowed
// silently. Ported from claude-bouncer Q254 (the first two) and Q264 (the last
// two).
func TestAHashBashReadsAsTextStartsNoComment(t *testing.T) {
	dir, name := planted(t)
	for _, head := range []string{
		"echo `true # c`",
		`echo ${x:- #}`,
		`echo $(true)#b`,
		`cat <(true)#b`,
	} {
		t.Run(head, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, head+" ; cat "+name, dir))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if reason := reasonOf(t, stdout); !strings.Contains(reason, name) {
				t.Errorf("reason = %q, want the file cat reads", reason)
			}
		})
	}
}

// An ANSI-C string is read as the word bash decodes it to (Q211). Driven
// against bash 5.3.15, each command reads the file. Read raw, the first two
// named no file and the rest no longer lexed, or hid what came after the
// string from the substitution and heredoc scanners: each deferred or was
// allowed silently. Ported from claude-bouncer Q225.
func TestAnANSICStringIsReadAsTheWordBashDecodes(t *testing.T) {
	dir, name := planted(t)
	for _, cmd := range []string{
		"cat $'" + name + "'",
		"cat $'\\x" + fmt.Sprintf("%02x", name[0]) + name[1:] + "'",
		"echo $'it\\'s'; cat " + name,
		"echo $'\\'' ; cat " + name,
		"echo $'\\' #' ; cat " + name,
		"echo $'\\'' \"$(cat " + name + ")\"",
		"cat <<$'EOF'\n$(echo SUB)\nEOF\ncat " + name,
	} {
		t.Run(cmd, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, cmd, dir))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if reason := reasonOf(t, stdout); !strings.Contains(reason, name) {
				t.Errorf("reason = %q, want the file cat reads", reason)
			}
		})
	}
}

// The list is read and what it names is not, so scanning the list alone would
// report a clean result for every path inside it.
func TestAnIndirectlyNamedFileDefers(t *testing.T) {
	dir := t.TempDir()
	code, stdout, stderr := drive(t, bashCall(t, "sort --files0-from list.txt", dir))
	if reason := deferred(t, code, stdout, stderr); !strings.Contains(reason, "named indirectly") {
		t.Errorf("coverage reason = %q, want it to name the indirection", reason)
	}
}

// `grep -rn pat docs/` is the whole of what this refusal meets in practice --
// 7.1% of the calls that carry a reader operand, measured over this machine's
// transcripts -- so it says "directory" rather than reporting the mode class,
// and it says what to do instead. Before the guard that refused it, the OS
// error said `is a directory`; one reason for every mode would have been less
// to go on than the tree already had.
//
// Pinned because the wording is the decision, and the decision is taken:
// walking the tree instead was measured and refused, because a walk reads a
// different file set from the one the command would send. bashTargets carries
// the argument. A change that made the reason generic again would close
// nothing and would read as tidying.
//
// The arms used to be grep's recursion spellings, because nothing parsed a
// recursion flag and all four reached this return. grep.go parses one now, and
// a recursive grep gets its own refusal (TestARecursiveGrepIsRefused...), so
// the arms here are the readers that still meet this reason: a grep with no
// recursion, two plain readers, and rg, whose walk is recursive by default and
// which is not yet offered the filter. Containment on "this scanner" is what
// holds the subject named, so the clause is not read as a claim about the
// command.
func TestADirectoryOperandSaysSoAndSaysWhatToDoInstead(t *testing.T) {
	for _, command := range []string{
		"grep -n pat sub", // no recursion at all
		"cat sub",
		"head -n 3 sub",
		"rg pat sub", // recursive, and not offered the filter
	} {
		t.Run(command, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
				t.Fatal(err)
			}
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			// A directory operand is a coverage failure, so this defers and
			// records rather than blocking. Everything the four arms assert
			// about the wording is unchanged -- the reason moved channel, not
			// content.
			reason := deferred(t, code, stdout, stderr)
			if !strings.Contains(reason, "names a directory") {
				t.Errorf("reason = %q, want it to name the directory case", reason)
			}
			if !strings.Contains(reason, "name the files instead") {
				t.Errorf("reason = %q, want it to carry the remedy", reason)
			}
			if !strings.Contains(reason, "this scanner") {
				t.Errorf("reason = %q, want the subject named, so the clause is not "+
					"read as a claim that the command does not walk", reason)
			}
			if strings.Contains(reason, "neither a file nor a directory") {
				t.Errorf("reason = %q, want the directory case told apart from a fifo", reason)
			}
		})
	}
}

// The reason a deny carries is read by the model, and verdict.go argues that
// naming SPILL_GUARD_OVERRIDE there hands it the bypass. The remedy above is
// the other kind: it says what to read, not how to skip reading. Pinned so
// that making a refusal more helpful cannot quietly cross that line.
//
// TestNoReasonNamesTheOverride is the neighbour and not the same test. That
// one crosses every lead with every body, which cannot reach this text at all:
// the bodies it carries are fixed, and an operand refusal's is written by
// bashTargets from the command in front of it. So this drives real payloads
// instead of composing reasons.
//
// The payloads are still a list somebody keeps -- driving does not change
// that, it only moves the hand-keeping from the reason to the call that
// produces it. What the list has to cover is one payload per surface that
// writes a refusal of its own, which is why the Read arm is here beside the
// three Bash ones: appending the hatch name to hook.go's directory reason
// left this whole package green until it was.
func TestADrivenRefusalDoesNotNameTheOverride(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	payloads := map[string]string{
		"a directory operand": bashCall(t, "grep -n pat sub", dir),
		"an unresolvable var": bashCall(t, "cat $HOME/x.env", dir),
		"a glob":              bashCall(t, "cat *.[env", dir),
		"a Read of a directory": `{"hook_event_name":"PreToolUse","tool_name":"Read",` +
			`"tool_input":{"file_path":` + quote(t, dir) + `}}`,
	}
	for name, payload := range payloads {
		t.Run(name, func(t *testing.T) {
			code, stdout, stderr := drive(t, payload)
			if reason := gapReason(t, code, stdout, stderr); strings.Contains(reason, overrideVar) {
				t.Errorf("the coverage reason names the hatch: %q", reason)
			}
		})
	}
}

// The other spelling of a reader pointed at a file. Segments takes a redirect
// target out of the tokens, so before Segment.Inputs this loop saw `cat` with
// no operand and the file crossed unread -- driven 2026-09-04 on a built
// binary, `cat < deploy.env` exit 0 silent where `cat deploy.env` blocked.
func TestAnInputRedirectIsOpenedAndScanned(t *testing.T) {
	dir, name := planted(t)
	for _, command := range []string{
		"cat < " + name,
		"cat <" + name,
		"head -n 20 < " + name,
		"grep -c AKIA < " + name,
		"wc -l < " + name,
		"cat 0< " + name,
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
			if !strings.Contains(reason, name) {
				t.Errorf("reason does not name the file: %q", reason)
			}
		})
	}
	// The negative control: the same shape over a file holding nothing.
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("nothing here\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := drive(t, bashCall(t, "cat < notes.txt", dir))
	if code != 0 || stdout != "" {
		t.Errorf("exit %d, stdout %q, want a silent 0 (stderr: %q)", code, stdout, stderr)
	}
}

// An input redirect joins the operands of a reader the table knows and no
// other command's. Over the week to 2026-09-04, 141 of the 360 input
// redirects in 28,187 Bash calls were on a command with no row, 77 of them
// `python3`, and those stay the design's stated limitation: what a script
// does with its stdin is not something the tokens say.
func TestAnInputRedirectOnACommandWithNoRowIsNotJudged(t *testing.T) {
	dir, name := planted(t)
	code, stdout, stderr := drive(t, bashCall(t, "python3 - < "+name, dir))
	if code != 0 || stdout != "" {
		t.Errorf("exit %d, stdout %q, want a silent 0 (stderr: %q)", code, stdout, stderr)
	}
}

// `<(cmd)` reaches Segments as `<` and `(`, and the paren is not a file. A
// file literally named `(` holding the key is what would be opened if it were
// taken for one, so that is the fixture -- 49 of the 219 input redirects on a
// known reader in the week to 2026-09-04 were process substitutions.
func TestAProcessSubstitutionIsNotAnInput(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "("),
		[]byte("AWS_ACCESS_KEY_ID="+secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := drive(t, bashCall(t, "cat <(echo hi)", dir))
	if code != 0 || stdout != "" {
		t.Errorf("exit %d, stdout %q, want a silent 0 (stderr: %q)", code, stdout, stderr)
	}
}

// A process substitution's body is a command of its own, so its pattern is no
// operand of the reader outside it. Read as one, a `$` or a glob in it deferred
// the whole call (Q216). The same three with the key behind them still block.
func TestAProcessSubstitutionsPatternIsNotTheReadersOperand(t *testing.T) {
	bashShell(t)
	dir, name := planted(t)
	if err := os.WriteFile(filepath.Join(dir, "p.md"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, shape := range []string{
		"diff <(cat %[1]s) %[1]s",
		"diff <(sed -e '$a\\' %[1]s) %[1]s",
		"diff <(grep -E '^[+-]' %[1]s) %[1]s",
	} {
		t.Run(shape, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, fmt.Sprintf(shape, "p.md"), dir))
			if code != 0 || stdout != "" || stderr != "" {
				t.Errorf("exit %d, stdout %q, stderr %q, want a silent 0", code, stdout, stderr)
			}
			code, stdout, stderr = drive(t, bashCall(t, fmt.Sprintf(shape, name), dir))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if reason := reasonOf(t, stdout); !strings.Contains(reason, name) {
				t.Errorf("reason = %q, want the file", reason)
			}
		})
	}
}

// A literal `cd` target is a path this process can compute, so the relative
// operand after it gets a verdict instead of a coverage record. The key is
// planted in a directory the payload's cwd is not, so each arm blocks only if
// the tracker followed the move: resolved against the payload's cwd the file
// is absent, which allows silently.
func TestARelativeOperandAfterALiteralCdIsResolved(t *testing.T) {
	dir, name := planted(t)
	parent, base := filepath.Dir(dir), filepath.Base(dir)
	for _, command := range []string{
		"cd " + base + " && cat " + name,
		"cd " + dir + " && cat " + name,
		"cd -- " + base + " && cat " + name,
		"cd -L " + base + " && cat " + name,
		"pushd " + base + " && cat " + name,
		"cd " + base + "; cat " + name,
		"cd ./" + base + "/. && cat " + name,
		// An absolute target is followed even after a move that lost the
		// directory, which is what `cd -` does.
		"cd - && cd " + dir + " && cat " + name,
	} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, parent))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if reason := reasonOf(t, stdout); !strings.Contains(reason, name) {
				t.Errorf("reason = %q, want the file under the cd target", reason)
			}
		})
	}
}

// A substitution body runs in the directory in force where it was WRITTEN, so
// the operand inside it gets a verdict for the same reason the operand beside
// it does. Before the marking a body found in a string that moved at all
// inherited an unknown directory, so `cd sub && echo $(cat x)` recorded where
// `cd sub && cat x` blocked (Q147).
//
// Every arm plants the key where only the right directory finds it, so an arm
// that resolved against the other one allows silently rather than failing on a
// path.
func TestASubstitutionBodyResolvesWhereItWasWritten(t *testing.T) {
	dir, name := planted(t)
	parent, base := filepath.Dir(dir), filepath.Base(dir)
	// Written after a move the tracker followed: resolved against the payload's
	// cwd the file is absent, so only the followed directory finds it.
	for _, command := range []string{
		"cd " + base + " && echo $(cat " + name + ")",
		"cd " + base + " && echo `cat " + name + "`",
		"cd " + base + "; echo \"$(cat " + name + ")\"",
		// A body inside a body. The outer one is placed, and the inner is
		// placed within it by the same walk one pass down.
		"cd " + base + " && echo $(echo `cat " + name + "`)",
	} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, parent))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if reason := reasonOf(t, stdout); !strings.Contains(reason, name) {
				t.Errorf("reason = %q, want the file under the cd target", reason)
			}
		})
	}
	// Written BEFORE the move, which is the half a body inheriting the string's
	// end state gets wrong in the other direction: the entry directory is the
	// one bash reads it in, and the move after it changes nothing.
	t.Run("before the move", func(t *testing.T) {
		code, stdout, stderr := drive(t, bashCall(t,
			"echo $(cat "+name+") && cd "+base, dir))
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
		}
		if reason := reasonOf(t, stdout); !strings.Contains(reason, name) {
			t.Errorf("reason = %q, want the file under the entry directory", reason)
		}
	})
	// Two bodies written identically at two points in one string. Keying the
	// directory on body text would collapse them onto one answer; a position
	// cannot. The clean file is what makes the wrong answer silent.
	t.Run("two identical bodies", func(t *testing.T) {
		root := t.TempDir()
		for _, sub := range []string{"a", "b"} {
			if err := os.Mkdir(filepath.Join(root, sub), 0o755); err != nil {
				t.Fatal(err)
			}
			body := "nothing here\n"
			if sub == "b" {
				body = "AWS_ACCESS_KEY_ID=" + secret + "\n"
			}
			if err := os.WriteFile(filepath.Join(root, sub, "deploy.env"), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		// `;` and not `&&`: a `cd` reached through `&&` after a command is
		// tentative to the and-or list, and the statement end that follows
		// drops it -- which is that rule and not this one.
		code, stdout, stderr := drive(t, bashCall(t,
			"cd a; echo $(cat deploy.env); cd ../b; echo $(cat deploy.env)", root))
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
		}
		if reason := reasonOf(t, stdout); !strings.Contains(reason, rendered(filepath.Join("b", "deploy.env"))) {
			t.Errorf("reason = %q, want the file under b", reason)
		}
	})
	// The marker is a bare word with no `$` in it, so a variable map built over
	// the MARKED tokens reads `SP=$(pwd)` as a literal assignment where the
	// walk in bashTargets poisons the name -- and the `cd $SP` after it then
	// resolves against a directory bash is not in, silently. Restoring before
	// anything reads the tokens is what keeps the two walks agreeing. The key
	// is in `a`, which is where bash reads it and where neither walk can say it
	// is, so the arm that gets this wrong scans the clean file in `b` and
	// allows.
	t.Run("a substitution assigned to a name is poisoned in this walk too", func(t *testing.T) {
		root := t.TempDir()
		for _, sub := range []string{"a", "b"} {
			if err := os.Mkdir(filepath.Join(root, sub), 0o755); err != nil {
				t.Fatal(err)
			}
			body := "nothing here\n"
			if sub == "a" {
				body = "AWS_ACCESS_KEY_ID=" + secret + "\n"
			}
			if err := os.WriteFile(filepath.Join(root, sub, "deploy.env"), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		// A backtick body, because a `$(…)` one is flattened into the in-order
		// pass as well and that pass records the operand on its own.
		code, stdout, stderr := drive(t, bashCall(t,
			"cd a; SP=$(pwd); cd ../b; cd $SP; echo `cat deploy.env`", root))
		if reason := refusedUnsettled(t, code, stdout, stderr); !strings.Contains(reason, "cannot follow") {
			t.Errorf("coverage reason = %q, want the move unfollowed", reason)
		}
	})
	// A body found inside a heredoc body is the one the marking cannot place:
	// the strip lifted it out of the string before there was anything to mark,
	// so it keeps the inheritance every body had before. Named here rather than
	// beside the unfollowed moves because what leaves it unsettled is the strip
	// and not the `cd`.
	t.Run("a body inside a heredoc body keeps the inheritance", func(t *testing.T) {
		code, stdout, stderr := drive(t, bashCall(t,
			"cd "+base+" && cat <<EOF\n$(cat "+name+")\nEOF\n", parent))
		if reason := refusedUnsettled(t, code, stdout, stderr); !strings.Contains(reason, "cannot follow") {
			t.Errorf("coverage reason = %q, want the move unfollowed", reason)
		}
	})
	// The sentinel the marker is built from cannot appear in a command Claude
	// Code sends, and a string carrying one anyway is left unmarked rather than
	// mismarked. What it falls back to is what every body inherited before the
	// marking, so the arm is the pre-Q147 answer rather than a new one.
	//
	// A backtick body, for the reason the arm two above gives: a `$(…)` one is
	// flattened into the in-order pass, which follows the `cd` and reads the
	// key where bash would, and that finding blocks whatever the re-walk of
	// the body then fails on (Q204).
	t.Run("a string carrying the sentinel is left unmarked", func(t *testing.T) {
		code, stdout, stderr := drive(t, bashCall(t,
			"cd "+base+" && echo \x1e && echo `cat "+name+"`", parent))
		if reason := refusedUnsettled(t, code, stdout, stderr); !strings.Contains(reason, "cannot follow") {
			t.Errorf("coverage reason = %q, want the move unfollowed", reason)
		}
	})
}

// A quoted target is one token to the lexer, and the space is the case that
// tells a tracker reading tokens from one re-splitting the string.
func TestACdToAQuotedTargetIsFollowed(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "my dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "my dir", "deploy.env"),
		[]byte("AWS_ACCESS_KEY_ID="+secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := drive(t, bashCall(t, "cd 'my dir' && cat deploy.env", root))
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if reason := reasonOf(t, stdout); !strings.Contains(reason, "deploy.env") {
		t.Errorf("reason = %q, want the file under the quoted target", reason)
	}
}

// The directory advances through the segments in order, so two operands with
// the same name resolve against two directories. The key is in one of them
// and the other holds a clean file of the same name; a tracker stuck on the
// first move would read the clean file twice and allow.
func TestEachSegmentResolvesAgainstItsOwnDirectory(t *testing.T) {
	for _, planted := range []string{"a", "b"} {
		t.Run("key in "+planted, func(t *testing.T) {
			root := t.TempDir()
			for _, sub := range []string{"a", "b"} {
				if err := os.Mkdir(filepath.Join(root, sub), 0o755); err != nil {
					t.Fatal(err)
				}
				body := "nothing here\n"
				if sub == planted {
					body = "AWS_ACCESS_KEY_ID=" + secret + "\n"
				}
				if err := os.WriteFile(filepath.Join(root, sub, "deploy.env"), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			command := "cd a && cat deploy.env && cd ../b && cat deploy.env"
			code, stdout, stderr := drive(t, bashCall(t, command, root))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if reason := reasonOf(t, stdout); !strings.Contains(reason, rendered(filepath.Join(planted, "deploy.env"))) {
				t.Errorf("reason = %q, want the file under %s", reason, planted)
			}
		})
	}
}

// The two substitutions a target may carry and still be followed, because
// their value is computable here without running anything: `$(pwd)` is the
// tracked directory and `$(git rev-parse --show-toplevel)` is its nearest
// ancestor holding a `.git` entry. The quoted form is the one the global
// working agreement tells sessions to write, and it is the one that arrives
// as a single token -- unquoted, Segments splits the body out and the target
// is `$(`, which stays unfollowed.
func TestAWhitelistedSubstitutionCdIsFollowed(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{".git", "sub"} {
		if err := os.Mkdir(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "deploy.env"),
		[]byte("AWS_ACCESS_KEY_ID="+secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(root, "sub")
	for _, command := range []string{
		`cd "$(git rev-parse --show-toplevel)" && cat deploy.env`,
		`cd "$( git  rev-parse   --show-toplevel )" && cat deploy.env`,
		`pushd "$(git rev-parse --show-toplevel)" && cat deploy.env`,
		`cd "$(pwd)" && cat ../deploy.env`,
	} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, sub))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if reason := reasonOf(t, stdout); !strings.Contains(reason, "deploy.env") {
				t.Errorf("reason = %q, want the file at the toplevel", reason)
			}
		})
	}
	// Two ways the toplevel is not computable here: no `.git` boundary above
	// the cwd, and a git-discovery variable that would move git's own answer.
	// Either way the move is unfollowed rather than guessed at.
	t.Run("no .git boundary", func(t *testing.T) {
		if err := os.Remove(filepath.Join(root, ".git")); err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr := drive(t, bashCall(t,
			`cd "$(git rev-parse --show-toplevel)" && cat deploy.env`, sub))
		if reason := refusedUnsettled(t, code, stdout, stderr); !strings.Contains(reason, "cannot follow") {
			t.Errorf("coverage reason = %q, want the move unfollowed", reason)
		}
	})
	t.Run("GIT_DIR set", func(t *testing.T) {
		if err := os.Mkdir(filepath.Join(root, ".git"), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GIT_DIR", filepath.Join(root, "elsewhere.git"))
		code, stdout, stderr := drive(t, bashCall(t,
			`cd "$(git rev-parse --show-toplevel)" && cat deploy.env`, sub))
		if reason := refusedUnsettled(t, code, stdout, stderr); !strings.Contains(reason, "cannot follow") {
			t.Errorf("coverage reason = %q, want the move unfollowed", reason)
		}
	})
}

// A move inside a subshell reaches the commands inside it and stops at its
// close (Q201), which is upstream's enter_shell. Before it the tracker lost
// the directory at any subshell move, so `(cd tools && go mod graph | grep x)`
// recorded where the same command without the parens got a verdict -- 87 of
// the 120 replay-confirmed "cannot follow" records from 2026-09-07 to
// 2026-10-01 carried one.
//
// Every row plants the key in the one file bash 5.3.15 reads, driven with
// `env -i bash --norc --noprofile -c` over the same tree, and a clean file
// everywhere else, so a row resolved against the wrong directory allows
// silently rather than failing on a path. The last two halves of the nested
// row and the closing half of the first are the restore: a subshell that
// leaked its move would scan the clean file inside it.
func TestAMoveInASubshellReachesTheCommandsInsideIt(t *testing.T) {
	for _, tc := range []struct{ command, key string }{
		{"(cd w && cat x)", "w/x"},
		{"(cd w; cat x); cat x", "x"},
		{"(cd w) && cat x", "x"},
		{"(cd a; cd b; cat x)", "a/b/x"},
		{"(cd w; (cd v; cat x); cat x); cat x", "w/v/x"},
		{"(cd w; (cd v; cat x); cat x); cat x", "w/x"},
		{"(cd w; (cd v; cat x); cat x); cat x", "x"},
		{"echo $(cd w; cat x)", "w/x"},
		// A pattern's `)` is pattern syntax. Read as a close, it ended the
		// subshell early and the `cat` after the `esac` read the clean file
		// outside.
		{"(cd w; case q in z) :;; q) :;; esac; cat x)", "w/x"},
		{"(cd w; case q in (q) :;; esac; cat x)", "w/x"},
		// A process substitution's `)` closes its own shell and not the one
		// around it.
		{"(cd w; echo <(:) >/dev/null; cat x)", "w/x"},
		// A subshell piped as a whole is still one shell.
		{"(cd w) | cat; cat x", "x"},
	} {
		t.Run(tc.command+" reads "+tc.key, func(t *testing.T) {
			root := t.TempDir()
			for _, f := range []string{"x", "w/x", "w/v/x", "a/b/x"} {
				path := filepath.Join(root, filepath.FromSlash(f))
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				body := "nothing here\n"
				if f == tc.key {
					body = "AWS_ACCESS_KEY_ID=" + secret + "\n"
				}
				if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			code, stdout, stderr := drive(t, bashCall(t, tc.command, root))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if stdout == "" {
				t.Fatalf("allowed with no verdict, want a block naming %s (stderr: %q)", tc.key, stderr)
			}
			if reason := reasonOf(t, stdout); !strings.Contains(reason, rendered(filepath.Join(root, filepath.FromSlash(tc.key)))) {
				t.Errorf("reason = %q, want the file at %s", reason, tc.key)
			}
		})
	}
}

// A compound piped or backgrounded as a whole runs in a subshell, and a
// function body runs only when called (Q212), which are upstream's Q272 and
// Q265. Before it both were read as the current shell, so a `cd` in either
// moved the operands after it and `{ cd w; cat x; } | cat; cat x` scanned
// `w/x` twice where bash reads `x` the second time.
//
// Each row is driven on bash 5.3.15 the way the subshell test above is, the
// key in the file bash reads and clean text everywhere else. The block rows
// are the scopes; the deferred rows are where bash's move cannot be followed --
// a call to a function whose body moves, and a last stage `lastpipe` runs in
// this shell -- and each plants the key where bash reads it, so a row resolved
// against the wrong directory allows silently instead of deferring.
func TestACompoundInAPipelineOrAFunctionBodyKeepsItsMove(t *testing.T) {
	tree := func(t *testing.T, key string) string {
		root := t.TempDir()
		for _, f := range []string{"x", "w/x"} {
			path := filepath.Join(root, filepath.FromSlash(f))
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			body := "nothing here\n"
			if f == key {
				body = "AWS_ACCESS_KEY_ID=" + secret + "\n"
			}
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return root
	}
	for _, tc := range []struct{ command, key string }{
		{"{ cd w; cat x; } | cat; cat x", "x"},
		{"{ cd w; cat x; } | cat; cat x", "w/x"},
		{"cat x | { cd w; cat x; }; cat x", "w/x"},
		{"cat /dev/null | { true; cd w; }; cat x", "x"},
		{"{ cd w; } & wait; cat x", "x"},
		{"{ { cd w; }; } | cat; cat x", "x"},
		{"if true; then cd w; fi | cat; cat x", "x"},
		{"for i in 1; do cd w; done & wait; cat x", "x"},
		{"case a in a) cd w;; esac | cat; cat x", "x"},
		{"f() { cd w; cat x; }; f", "w/x"},
		{"if true; then f() { cd w; cat x; }; fi; f", "w/x"},
		// A substitution written in the body is read with it, and the
		// body's own definition does not arm what the body runs.
		{`f() { cd w; echo "$(cat x)"; }; f`, "w/x"},
		// A body in a subshell moves nothing its caller runs, so the call
		// keeps the directory.
		{"f() ( cd w ); f; cat x", "x"},
		// A coprocess is a subshell (Q260).
		{"coproc { cd w; cat x; }; wait; cat x", "x"},
		{"coproc { cd w; cat x; }; wait; cat x", "w/x"},
		{"coproc N { :; cd w; }; wait; cat x", "x"},
		{`coproc "N" { :; cd w; }; wait; cat x`, "x"},
		{"coproc time if true; then cd w; fi; wait; cat x", "x"},
		{"coproc time cd w; wait; cat x", "x"},
		// Unpiped, a compound is the current shell, and its move stands.
		{"while false; do :; done; { cd w; }; cat x", "w/x"},
	} {
		t.Run(tc.command+" reads "+tc.key, func(t *testing.T) {
			root := tree(t, tc.key)
			code, stdout, stderr := drive(t, bashCall(t, tc.command, root))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if stdout == "" {
				t.Fatalf("allowed with no verdict, want a block naming %s (stderr: %q)", tc.key, stderr)
			}
			if reason := reasonOf(t, stdout); !strings.Contains(reason, rendered(filepath.Join(root, filepath.FromSlash(tc.key)))) {
				t.Errorf("reason = %q, want the file at %s", reason, tc.key)
			}
		})
	}
	for _, command := range []string{
		// Past a moving definition nothing is followed, called or not:
		// TestAMoveThroughAWordTheHookCannotNameIsNotFollowed says why.
		"f() { cd w; }; cat x",
		"function f { cd w; }; cat x",
		"f() { cd w; }; (f; cat x); cat x",
		"f() { cd w; }; f; cat x",
		"function f { cd w; }; f; cat x",
		"f() { cd w; }; g() { f; }; g; cat x",
		// A backtick body is not flattened into the parent's segments, so
		// only the set it inherits knows f moves.
		"f() { cd w; }; echo `f; cat x`",
		"shopt -s lastpipe; true | { cd w; }; cat x",
		"shopt -s lastpipe; f() { true | { cd w; }; }; f; cat x",
	} {
		t.Run(command+" defers", func(t *testing.T) {
			root := tree(t, "w/x")
			code, stdout, stderr := drive(t, bashCall(t, command, root))
			if reason := refusedUnsettled(t, code, stdout, stderr); !strings.Contains(reason, "cannot follow") {
				t.Errorf("coverage reason = %q, want the move unfollowed", reason)
			}
		})
	}
}

// A moving function can be run by a word that does not name it -- `eval f`,
// `${g:-f}`, `${ f; }` in an argument, a sourced file, a DEBUG trap,
// `mapfile -C`, `compgen -F` -- and a function can take the name `cd` itself,
// after which `cd w` runs the body and not the builtin. Review of Q212 found
// these in two rounds, so no path is enumerated: past a moving definition
// every operand after it defers, which is pastDefinition's rule.
//
// Each row is driven on bash 5.3.15 as the test above is, with the key in the
// file bash reads, so a row resolved against the directory the tracker would
// have kept allows silently instead of deferring. ROOT is the tree. The
// controls are the same words with no moving function defined, which still
// block where bash reads.
func TestAMoveThroughAWordTheHookCannotNameIsNotFollowed(t *testing.T) {
	tree := func(t *testing.T, key string) string {
		// Not t.TempDir, whose path carries the subtest's name -- `(`, `{`
		// and all -- so `cd ROOT` would not be a literal the tracker follows.
		root, err := os.MkdirTemp("", "spill-guard-q212-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(root) })
		for _, f := range []string{"x", "w/x", "v/x", "s.sh", "l.txt"} {
			path := filepath.Join(root, filepath.FromSlash(f))
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			body := "nothing here\n"
			switch {
			case f == key:
				body = "AWS_ACCESS_KEY_ID=" + secret + "\n"
			case f == "s.sh":
				body = "f\n"
			}
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return root
	}
	for _, tc := range []struct{ command, key string }{
		{"f() { cd w; }; eval f; cat x", "w/x"},
		{"f() { cd w; }; eval 'f'; cat x", "w/x"},
		{"f() { cd w; }; builtin eval f; cat x", "w/x"},
		{"f() { cd w; }; command eval f; cat x", "w/x"},
		{"f() { cd w; }; ${g:-f}; cat x", "w/x"},
		{"f() { cd w; }; `echo f`; cat x", "w/x"},
		{`f() { cd w; }; "$(echo f)"; cat x`, "w/x"},
		{"f() { cd w; }; . ./s.sh; cat x", "w/x"},
		{"f() { cd w; }; source ./s.sh; cat x", "w/x"},
		{"f() { cd w; }; trap f DEBUG; cat x", "w/x"},
		{"f() { cd w; }; mapfile -C f -c 1 a < l.txt; cat x", "w/x"},
		{"f() { cd w; }; g() { eval f; }; g; cat x", "w/x"},
		{"cd() { :; }; cd w; cat x", "x"},
		{"function cd { :; }; cd w; cat x", "x"},
		{"cd() { builtin cd v; }; cd w; cat x", "v/x"},
		{"pushd() { :; }; pushd w >/dev/null; cat x", "x"},
		{`cd() { :; }; echo "$(cd w; cat x)"`, "x"},
		{`cd() { :; }; cd w; echo "$(cat x)"`, "x"},
		{"f() { cd w; }; compgen -F f x >/dev/null 2>&1; cat x", "w/x"},
		{"cd () ( : ); cd w; cat x", "x"},
		{"function cd ( : ); cd w; cat x", "x"},
		{"pushd () ( : ); pushd w >/dev/null; cat x", "x"},
		// No path is asked about, so these defer too, where bash reads
		// the file the tracker would have reached: the cost of the rule.
		// A substitution is placed past the definition, and a body that
		// follows a move of its own still inherits the rule.
		{`f() { cd w; }; eval f; echo "$(cat x)"`, "w/x"},
		{`f() { cd w; }; echo "$(cd ROOT; eval f; cat x)"`, "w/x"},
		// A later pass of a loop runs what sits before the definition in
		// the text, so the outermost loop around it is where it counts from.
		{"for i in 1 2; do eval f 2>/dev/null; cat x; f() { cd w; }; done", "w/x"},
		{"i=0; while [ $i -lt 2 ]; do eval f 2>/dev/null; cat x; f() { cd w; }; i=$((i+1)); done", "w/x"},
		{"i=0; until [ $i -ge 2 ]; do eval f 2>/dev/null; cat x; f() { cd w; }; i=$((i+1)); done", "w/x"},
		{`select i in a; do eval f 2>/dev/null; cat x; f() { cd w; }; [ -n "$d" ] && break; d=1; done <<< $'1\n1'`, "w/x"},
		{"for i in 1 2; do eval f 2>/dev/null; cat x; for j in 1; do f() { cd w; }; done; done", "w/x"},
		{"for i in 1 2; do f() { cd w; }; done; cat x", "x"},
		{"if true; then f() { cd w; }; fi; cat x", "x"},
		{"if false; then :; else f() { cd w; }; fi; cat x", "x"},
		{"{ f() { cd w; }; }; cat x", "x"},
		{"! f() { cd w; }; cat x", "x"},
		{"time f() { cd w; }; cat x", "x"},
		{"time -p f() { cd w; }; cat x", "x"},
		{"time -- f() { cd w; }; cat x", "x"},
		{"time -p -- f() { cd w; }; cat x", "x"},
		{"! f() { cd w; }; eval f; cat x", "w/x"},
		{"! ! f() { cd w; }; eval f; cat x", "w/x"},
		{"if f() { cd w; }; then :; fi; cat x", "x"},
		{"if ! f() { cd w; }; then :; fi; cat x", "x"},
		{"if false; then :; elif f() { cd w; }; then :; fi; cat x", "x"},
		{"while f() { cd w; }; do break; done; cat x", "x"},
		{"while ! f() { cd w; }; do :; done; cat x", "x"},
		{"until f() { cd w; }; do :; done; cat x", "x"},
		{"f() { cd w; }; cd ROOT; cat x", "x"},
		{"cd() { :; }; builtin cd w; cat x", "w/x"},
		{"f() { cd w; }; builtin f; cat x", "x"},
	} {
		t.Run(tc.command+" defers", func(t *testing.T) {
			root := tree(t, tc.key)
			command := strings.ReplaceAll(tc.command, "ROOT", root)
			code, stdout, stderr := drive(t, bashCall(t, command, root))
			if reason := refusedUnsettled(t, code, stdout, stderr); !strings.Contains(reason, "cannot follow") {
				t.Errorf("coverage reason = %q, want the move unfollowed", reason)
			}
		})
	}
	for _, tc := range []struct{ command, key string }{
		// The cd goes first: one after an eval or a source is lost anyway,
		// since either may have assigned CDPATH. An eval of literal words that
		// move nothing keeps the directory.
		{"cd w; eval true; cat x", "w/x"},
		{"cd w; eval echo hi; cat x", "w/x"},
		{"trap 'rm -f t' EXIT; cat x", "x"},
		{"trap - DEBUG; cat x", "x"},
		{"trap -p; cat x", "x"},
		{"eval cd w | cat; cat x", "x"},
		{"mapfile -t a < l.txt; cat x", "x"},
		{"cd w; ${g:-true}; cat x", "w/x"},
		{"f() { :; }; cd w; eval f; cat x", "w/x"},
		{"cd w; eval -- true; cat x", "w/x"},
		{"cd w; f() { eval true; }; f; cat x", "w/x"},
		{"f() { trap 'rm -f t' EXIT; }; cd w; f; cat x", "w/x"},
		// A loop that ends before the definition is not reached by it.
		{"for i in 1; do cat x; done; f() { cd w; }", "x"},
		// A definition that does not move arms nothing.
		{"f() { :; }; cd w; f; cat x", "w/x"},
		{"f() ( cd v ); cd w; f; cat x", "w/x"},
	} {
		t.Run(tc.command+" blocks", func(t *testing.T) {
			root := tree(t, tc.key)
			code, stdout, stderr := drive(t, bashCall(t, tc.command, root))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if stdout == "" {
				t.Fatalf("allowed with no verdict, want a block naming %s (stderr: %q)", tc.key, stderr)
			}
			if reason := reasonOf(t, stdout); !strings.Contains(reason, rendered(filepath.Join(root, filepath.FromSlash(tc.key)))) {
				t.Errorf("reason = %q, want the file at %s", reason, tc.key)
			}
		})
	}
	// With no function defined at all, a word that runs code in this shell can
	// still move it, and a bash 5.3 `${ …; }` body is code in this shell that
	// the segmenter does not lex (Q226, Q228). Each reads w/x on bash 5.3.15.
	for _, tc := range []struct{ command, says string }{
		{"eval cd w; cat x", "cannot follow"},
		{"eval 'cd w'; cat x", "cannot follow"},
		{"builtin eval cd w; cat x", "cannot follow"},
		{"command eval cd w; cat x", "cannot follow"},
		{"eval eval cd w; cat x", "cannot follow"},
		{"eval $X; cat x", "cannot follow"},
		{"eval -- cd w; cat x", "cannot follow"},
		{"source ./s.sh; cat x", "cannot follow"},
		{". ./s.sh; cat x", "cannot follow"},
		{"cd w; . ./s.sh 2>/dev/null; cat x", "cannot follow"},
		{"trap 'cd w' DEBUG; cat x", "cannot follow"},
		{"trap -- 'cd w' RETURN INT; cat x", "cannot follow"},
		{"mapfile -C 'cd w;:' -c 1 a < l.txt; cat x", "cannot follow"},
		{"readarray -tC 'cd w;:' -c 1 a < l.txt; cat x", "cannot follow"},
		{"f() { eval cd w; }; f; cat x", "cannot follow"},
		{"f() { source ./s.sh; }; f; cat x", "cannot follow"},
		{"f() { trap 'cd w' DEBUG; }; f; cat x", "cannot follow"},
		// A substitution body is placed where it was written, past the move.
		{`eval cd w; echo "$(cat x)"`, "cannot follow"},
		{"echo ${ cd w; }; cat x", "${ …; }"},
		{"echo ${| cd w; }; cat x", "${ …; }"},
		{"x=${ cd w; }; cat x", "${ …; }"},
		{"cat ${ cd w; } x", "${ …; }"},
		{`echo "${ cd w; }"; cat x`, "${ …; }"},
		// Tokens arrive dequoted, so the backslash left of `\\${` is a literal.
		{`echo \\${ cd w; }; cat x`, "${ …; }"},
		{"f() { echo ${ cd w; }; }; f; cat x", "${ …; }"},
		{"f() { cd w; }; echo ${ f; }; cat x", "${ …; }"},
		{"f() { cd w; }; echo ${| f; }; cat x", "${ …; }"},
	} {
		t.Run(tc.command+" defers", func(t *testing.T) {
			root := tree(t, "w/x")
			code, stdout, stderr := drive(t, bashCall(t, tc.command, root))
			reason := gapReason(t, code, stdout, stderr)
			// A refusal names the reader's operand rather than the first gap
			// beside it, which says the move went unfollowed as surely.
			if strings.Contains(reason, unsettledMark) {
				if !strings.Contains(reason, "cannot follow") && !strings.Contains(reason, "expands at run time") {
					t.Errorf("reason = %q, want the operand unsettled", reason)
				}
			} else if !strings.Contains(reason, tc.says) {
				t.Errorf("coverage reason = %q, want it to say %q", reason, tc.says)
			}
		})
	}
	// The body of one is not read either, so a reader there is recorded rather
	// than crossing with nothing said.
	// bash reads w/x here, so the key in x is one it never opens: a body
	// resolved where the string started would block on it.
	t.Run("a body after a funsub is not placed where the string started", func(t *testing.T) {
		root := tree(t, "x")
		code, stdout, stderr := drive(t, bashCall(t, `echo ${ cd w; }; echo "$(cat x)"`, root))
		refusedUnsettled(t, code, stdout, stderr)
	})
	t.Run("a reader inside a funsub body defers", func(t *testing.T) {
		root := tree(t, "x")
		code, stdout, stderr := drive(t, bashCall(t, "echo ${ cat x; }", root))
		if reason := deferred(t, code, stdout, stderr); !strings.Contains(reason, "${ …; }") {
			t.Errorf("coverage reason = %q, want it to name the funsub", reason)
		}
	})
}

// The moves whose destination is not the literal, or not a literal at all.
// Each leaves the directory unknown and the relative operand after it
// recorded rather than resolved -- which is also what every one of them did
// before the tracker, so this is the arm that has to stay where it is.
//
// The first five are upstream's own "unknown" answers. The rest are this
// port's, each in the direction that records: a move in a pipeline stage does
// not reach the commands after it, and upstream keeps the directory there; `-P` resolves `..`
// through symlinks where the tracker reads it lexically; `pushd -n` rotates
// the stack without moving; a target that is not a directory leaves the shell
// where it was under `;`; a CDPATH turns a relative target into a search; a
// relative target after a lost directory has nothing to join to; and a
// substitution body is queued with no position relative to the cd, so after
// any move it inherits a lost directory rather than the payload's cwd.
//
// A substitution body is not in that class any more. It is placed where it was
// written and gets the directory in force there, which
// TestASubstitutionBodyResolvesWhereItWasWritten holds; what still leaves one
// unsettled is a move the tracker could not follow, which is the last two rows
// below and is this list's own rule rather than a second one.
func TestACdThisCannotFollowLeavesTheOperandUnsettled(t *testing.T) {
	dir, name := planted(t)
	parent, base := filepath.Dir(dir), filepath.Base(dir)
	for _, tc := range []struct{ name, command string }{
		{"bare cd", "cd && cat " + name},
		{"cd -", "cd - && cat " + name},
		{"a $ target", "cd $D && cat " + name},
		{"another user's home", "cd ~someone && cat " + name},
		{"pushd +N", "pushd +1 && cat " + name},
		{"a move in a pipeline stage", "cd " + base + " | cat " + name},
		// Segments read only `|` as a pipe, so before isPipe this move was
		// followed and the operand resolved under a directory bash never
		// entered.
		{"a move in a |& pipeline stage", "true |& cd " + base + "; cat " + name},
		{"a physical cd", "cd -P " + base + " && cat " + name},
		{"pushd -n", "pushd -n " + base + " && cat " + name},
		{"a target that is not there", "cd nowhere; cat " + name},
		{"a target that is a file", "cd " + base + "/" + name + "; cat " + name},
		{"a CDPATH in the same segment", "CDPATH=/tmp cd " + base + " && cat " + name},
		{"a relative target after a lost directory", "cd - && cd " + base + " && cat " + name},
		{"a move reached through ||", "false || cd " + base + "; cat " + name},
		{"a move reached through && after a command, in the next statement", "true && cd " + base + "; cat " + name},
		// A substitution body is placed where it was written now
		// (TestASubstitutionBodyResolvesWhereItWasWritten), so a move the
		// tracker cannot follow is what still leaves one unsettled.
		{"a $(…) body after a move this cannot follow", "cd $D && echo $(cat " + name + ")"},
		{"a backtick body after a move this cannot follow", "cd $D && echo `cat " + name + "`"},
		// And a move the shell may never have reached, with a substitution
		// body after it. The value runs a command, so the `&&` is tentative
		// and the statement end drops the move -- which the walk that places
		// the body has to see too. It reads a marked string, where the
		// backtick that unsettles the list has been replaced by a bare word,
		// so this is the one rule a marker reaches by looking like ordinary
		// text rather than by being missed. Found in review of #153. Only the
		// two spellings Segments does not flatten can show it: an unquoted
		// `$(…)` is resolved by the in-order pass as well, which is right
		// about the move.
		{"a value that runs a command, before a move, then a quoted body",
			"SP=`false` && cd " + base + " ; echo \"$(cat " + name + ")\""},
		{"a value that runs a command, before a move, then a backtick body",
			"SP=`false` && cd " + base + " ; echo `cat " + name + "`"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, tc.command, parent))
			if reason := refusedUnsettled(t, code, stdout, stderr); !strings.Contains(reason, "cannot follow") {
				t.Errorf("coverage reason = %q, want the move unfollowed", reason)
			}
		})
	}
	// CDPATH from the environment reaches every relative target, and an
	// absolute one is what it does not reach.
	t.Run("a CDPATH in the environment", func(t *testing.T) {
		t.Setenv("CDPATH", "/tmp")
		code, stdout, stderr := drive(t, bashCall(t, "cd "+base+" && cat "+name, parent))
		if reason := refusedUnsettled(t, code, stdout, stderr); !strings.Contains(reason, "cannot follow") {
			t.Errorf("coverage reason = %q, want the move unfollowed", reason)
		}
		code, stdout, stderr = drive(t, bashCall(t, "cd "+dir+" && cat "+name, parent))
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
		}
		if reason := reasonOf(t, stdout); !strings.Contains(reason, name) {
			t.Errorf("reason = %q, want the absolute move followed", reason)
		}
	})
}

// A variable the same command string assigns a literal is one bash and this
// hook read off the same text, so the operand it appears in gets a verdict
// instead of a coverage record. The key is planted where only the resolved
// path finds it.
func TestAnOperandFromALiteralAssignmentIsResolved(t *testing.T) {
	dir, name := planted(t)
	slashed := filepath.ToSlash(dir)
	for _, command := range []string{
		"SP=" + slashed + "; cat $SP/" + name,
		"SP=" + slashed + "; cat \"$SP/" + name + "\"",
		"SP=" + slashed + "; cat ${SP}/" + name,
		"export SP=" + slashed + "; cat $SP/" + name,
		"SP=" + slashed + "\ncat $SP/" + name,
		"A=" + slashed + "; SP=$A; cat $SP/" + name,
		// The shape Q136 measured: a scratchpad path written down once, a
		// redirect through it, and a reader of the result.
		"SP=" + slashed + "; python3 -c pass > \"$SP/unit.log\" 2>&1; rc=$?; tail -30 \"$SP/" + name + "\"",
		// The cd tracker sees the substituted target.
		"D=" + slashed + "; cd $D && cat " + name,
		// An input redirect is an operand now (#121), and it is substituted too.
		"SP=" + slashed + "; cat < $SP/" + name,
		// Reached through &&, after segments certain to have run: an
		// assignment, and a cd the tracker followed. The shape the week's
		// 220 `cd "$(git rev-parse --show-toplevel)" && SP=…` calls take.
		"X=1 && SP=" + slashed + "; cat $SP/" + name,
		"cd " + slashed + " && SP=" + slashed + "; cat $SP/" + name,
		// And within its own list after a command: the cat runs only if the
		// assignment did.
		"true && SP=" + slashed + " && cat $SP/" + name,
		// A queued body, which is the only shape that reads the map by
		// position rather than in order (Q165). Backticks and a quoted `$(…)`
		// are the two spellings Segments does not flatten into this pass, so
		// they are the two that exercise the seed at all.
		"SP=" + slashed + "; echo `cat $SP/" + name + "`",
		"SP=" + slashed + "; echo \"$(cat $SP/" + name + ")\"",
		// A body inside a body: the seed the outer marker was recorded with is
		// what the inner walk starts from, which is upstream's `inherited`.
		"SP=" + slashed + "; echo \"$(echo `cat $SP/" + name + "`)\"",
		// Reassigned AFTER the body. This is where the port is wider than
		// upstream rather than narrower: `stable_vars` drops a name assigned
		// twice anywhere in the string, so upstream resolves nothing here,
		// while the snapshot holds the value bash had where the body sits --
		// and bash ran the body before the second assignment. The row in the
		// unresolved test beside it is the same string with the FIRST
		// assignment removed, which is what keeps this from resolving to /b.
		"SP=" + slashed + "; echo `cat $SP/" + name + "`; SP=/b",
	} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, t.TempDir()))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			// The rule and not the name: a refusal toward the filter quotes the
			// command, so it names the file whether or not $SP resolved.
			if reason := reasonOf(t, stdout); !strings.Contains(reason, "aws-access-key-id") {
				t.Errorf("reason = %q, want the finding in the file the variable names", reason)
			}
		})
	}
}

// What stays unresolved, each because bash would not have used the literal
// the string shows: a value the string does not settle, an assignment that
// cannot persist, a name a builtin may have rewritten, a prefix assignment on
// the reading command itself, and a variable the string never assigns. The
// port poisons rather than guesses, so all of these are the record they were
// before it.
func TestAnAssignmentThePortCannotTrustLeavesTheOperandUnresolved(t *testing.T) {
	dir, name := planted(t)
	slashed := filepath.ToSlash(dir)
	for _, tc := range []struct{ name, command string }{
		{"never assigned", "cat $SP/" + name},
		{"a substitution value", "SP=$(mktemp -d); cat $SP/" + name},
		{"a variable value", "SP=$HOME/x; cat $SP/" + name},
		{"a value with a space", "SP='" + slashed + " x'; cat $SP/" + name},
		{"a glob value", "SP=" + slashed + "*; cat $SP/" + name},
		{"assigned in a subshell", "(SP=" + slashed + "); cat $SP/" + name},
		{"assigned in a pipeline stage", "SP=" + slashed + " | cat $SP/" + name},
		{"assigned in a |& pipeline stage", "true |& SP=" + slashed + "; cat $SP/" + name},
		{"assigned in the background", "SP=" + slashed + " & cat $SP/" + name},
		{"a prefix on the reader", "SP=" + slashed + " cat $SP/" + name},
		{"reached through && after a command, in the next statement", "true && SP=" + slashed + "; cat $SP/" + name},
		{"reached through ||", "false || SP=" + slashed + "; cat $SP/" + name},
		{"tentative, then a ||", "false && SP=" + slashed + " || cat $SP/" + name},
		{"rewritten by read", "SP=" + slashed + "; read -r SP; cat $SP/" + name},
		{"rewritten by eval", "SP=" + slashed + "; eval x=1; cat $SP/" + name},
		{"reassigned to a substitution", "SP=" + slashed + "; SP=$(pwd); cat $SP/" + name},
		{"appended to", "SP=" + slashed + "; SP+=/x; cat $SP/" + name},
		{"after an IFS change", "SP=" + slashed + "; IFS=/; cat $SP/" + name},
		{"an expansion operator", "SP=" + slashed + "; cat ${SP%/}/" + name},
		// A queued body reads the map its own position was reached with, so
		// an assignment written AFTER it is one bash had not run when it
		// expanded the body. The direction that must stay unresolved, and the
		// one an end-of-string map gets wrong: this is Q165's defect inverted.
		{"assigned after a queued backtick body", "echo `cat $SP/" + name + "`; SP=" + slashed},
		{"assigned after a queued quoted body", "echo \"$(cat $SP/" + name + ")\"; SP=" + slashed},
		// A substitution runs in a subshell, so an assignment inside one does
		// not reach the parent -- driven on 5.3.15, `echo "$(SP2=/leak)"`
		// leaves SP2 unset. The seeded map must not learn it either. It holds
		// because marking replaces the body with a bare word, so this segment
		// is an `echo` command and never an assignment group; nothing else
		// asserts that, and the seed is what made it load-bearing.
		{"assigned inside a substitution", "echo $(SP=" + slashed + "); cat $SP/" + name},
		{"assigned inside a backtick substitution", "echo `SP=" + slashed + "`; cat $SP/" + name},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, tc.command, t.TempDir()))
			if reason := refusedUnsettled(t, code, stdout, stderr); !strings.Contains(reason, "expands at run time") {
				t.Errorf("coverage reason = %q, want the operand unresolved", reason)
			}
		})
	}
}

// The same boundary arriving in the resolver, which is where Q92's divergence
// reached after the literal-assignment resolver landed. bash reads `'SP=…'` as a
// command name and assigns nothing, so `$SP/f` is an operand this cannot settle
// -- a coverage failure, which defers with a record (#117) rather than resolving
// to a file bash would open only if SP already held that path.
//
// The unquoted control is what says the resolver still works: the same string
// without the quotes resolves and denies, so the deferral above is the quoting
// and not the resolver having stopped reading assignments.
func TestAQuotedAssignmentDoesNotResolve(t *testing.T) {
	dir, name := planted(t)
	slashed := filepath.ToSlash(dir)
	for _, command := range []string{
		"'SP=" + slashed + "'; cat $SP/" + name,
		"\"SP=" + slashed + "\"; cat $SP/" + name,
		"SP\\=" + slashed + "; cat $SP/" + name,
	} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, t.TempDir()))
			if reason := refusedUnsettled(t, code, stdout, stderr); !strings.Contains(reason, "expands at run time") {
				t.Errorf("coverage reason = %q, want the operand unresolved", reason)
			}
		})
	}
	t.Run("the unquoted control still resolves", func(t *testing.T) {
		command := "SP=" + slashed + "; cat $SP/" + name
		code, stdout, stderr := drive(t, bashCall(t, command, t.TempDir()))
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
		}
		// The rule and not the name: a refusal toward the filter quotes the
		// command, so it names the file whether or not $SP resolved.
		if reason := reasonOf(t, stdout); !strings.Contains(reason, "aws-access-key-id") {
			t.Errorf("reason = %q, want the finding in the file the variable names", reason)
		}
	})
}

// loopFixture is the tree the `for` tests iterate: a planted file, a clean one
// beside it, a `.bak` beside that, and the same pair one level down. Which file
// a reason names is what says which candidate was opened.
func loopFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for rel, body := range map[string]string{
		"clean.env":      "PORT=8080\n",
		"deploy.env":     "AWS_ACCESS_KEY_ID=" + secret + "\n",
		"deploy.env.bak": "AWS_ACCESS_KEY_ID=" + secret + "\n",
		"d1/c.env":       "PORT=8080\n",
		"d2/c.env":       "AWS_ACCESS_KEY_ID=" + secret + "\n",
	} {
		path := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// A `$f` bound to a `for f in <list>` is one path per value bash iterates, and
// the loop body reads all of them, so all of them are scanned (Q149). Each row
// plants the key in exactly one candidate, so a reason naming that file is the
// port having opened it rather than having stopped at the first.
//
// The list is bash's, driven 2026-09-07 on 5.3.15 over the same tree: each of
// these read the file the row expects, and the glob rows skipped a `.hidden.env`
// beside them, which is the default globFiles already models.
func TestALoopVariableResolvesToTheFilesBashIterates(t *testing.T) {
	bashShell(t)
	dir := loopFixture(t)
	for _, tc := range []struct{ name, command, wants string }{
		{"the first item", `for f in deploy.env clean.env; do cat "$f"; done`, "deploy.env"},
		{"a later item", `for f in clean.env deploy.env; do cat "$f"; done`, "deploy.env"},
		{"a glob item", `for f in *.env; do cat "$f"; done`, "deploy.env"},
		// The candidate is the pattern, and what makes that sound here is that
		// it goes on to expand: `*.env` + `.bak` matches every file bash reads.
		{"a glob item under a suffix", `for f in *.env; do cat "$f".bak; done`, "deploy.env.bak"},
		{"a literal item under a suffix", `for f in deploy; do cat "$f".env; done`, "deploy.env"},
		{"an item from a literal assignment", `SP=d2; for f in "$SP"/c.env; do cat "$f"; done`, "d2/c.env"},
		{"a nested loop over the outer variable", `for d in d1 d2; do for f in "$d"/c.env; do cat "$f"; done; done`, "d2/c.env"},
		{"a loop in a pipeline", `for f in deploy.env; do cat "$f"; done | head -1`, "deploy.env"},
		// bash leaves f at the last item, so the port's candidate set is a
		// superset here -- it scans clean.env too. Both are files the same call
		// already read inside the loop, which is what bounds the superset.
		{"a use after the loop", `for f in clean.env deploy.env; do :; done; cat "$f"`, "deploy.env"},
		{"an input redirect", `for f in clean.env deploy.env; do cat < "$f"; done`, "deploy.env"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, tc.command, dir))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			reason := reasonOf(t, stdout)
			if !strings.Contains(reason, rendered(filepath.FromSlash(tc.wants))) {
				t.Errorf("reason = %q, want the candidate %q opened", reason, tc.wants)
			}
		})
	}
}

// The lists the port declines, each because bash would iterate something this
// cannot compute, or because the header sits where the segments reading it are
// not. Every one records the operand, as it was recorded before loop binding
// existed -- so nothing here is a new refusal.
//
// The last four are the divergence from upstream, which binds regardless: there
// a candidate bash never took only adds a prompt, here it decides which file
// gets opened. andOr.binds carries the argument.
func TestALoopListThePortCannotExpandRecordsTheOperand(t *testing.T) {
	dir := loopFixture(t)
	for _, tc := range []struct{ name, command string }{
		{"a brace item", `for f in {clean,deploy}.env; do cat "$f"; done`},
		{"an unset variable", `for f in $X; do cat "$f"; done`},
		{"an environment variable", `for f in $HOME/deploy.env; do cat "$f"; done`},
		{"a substitution item", "for f in `echo deploy.env`; do cat \"$f\"; done"},
		{"no list at all", `for f; do cat "$f"; done`},
		{"an empty list", `for f in; do cat "$f"; done`},
		{"the arithmetic form", `for ((i=0;i<1;i++)); do cat "$f"; done`},
		{"rewritten by read", `for f in deploy.env; do :; done; read -r f; cat "$f"`},
		{"rewritten by eval", `for f in deploy.env; do :; done; eval x=1; cat "$f"`},
		{"reassigned as a scalar to a substitution", `for f in deploy.env; do :; done; f=$(pwd); cat "$f"`},
		{"a header in a subshell", `(for f in deploy.env; do cat "$f"; done)`},
		{"a header in a pipeline stage", `echo x | for f in deploy.env; do cat "$f"; done`},
		{"a header reached through ||", `false || for f in deploy.env; do cat "$f"; done`},
		{"a header reached through && after a command", `mkdir -p x && for f in deploy.env; do cat "$f"; done`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, tc.command, dir))
			if reason := refusedUnsettled(t, code, stdout, stderr); !strings.Contains(reason, "expands at run time") {
				t.Errorf("coverage reason = %q, want the operand unresolved", reason)
			}
		})
	}
}

// Over the cap the name poisons and the token records; neither enumerates
// anything. The two limbs are separate because they fail at different places --
// the list as it is built, the token before a single candidate is materialised
// -- and the second is the one that would otherwise be 289 paths to stat for a
// reader that reads two files.
//
// The list's length is derived from the cap, so raising the constant is not a
// mutation that can break this: the fixture grows with it and stays one item
// past. What breaks it is deleting the guard, which is how it was driven.
func TestALoopOverTheCandidateCapIsNotEnumerated(t *testing.T) {
	dir := loopFixture(t)
	var many []string
	for i := 0; i <= maxLoopCandidates; i++ {
		many = append(many, fmt.Sprintf("f%d.env", i))
	}
	t.Run("a list over the cap", func(t *testing.T) {
		command := "for f in " + strings.Join(many, " ") + `; do cat "$f"; done`
		code, stdout, stderr := drive(t, bashCall(t, command, dir))
		if reason := refusedUnsettled(t, code, stdout, stderr); !strings.Contains(reason, "expands at run time") {
			t.Errorf("coverage reason = %q, want the operand unresolved", reason)
		}
	})
	t.Run("a token whose cross product is over the cap", func(t *testing.T) {
		var items []string
		for i := 0; i < 17; i++ { // 17*17 = 289
			items = append(items, fmt.Sprintf("d%d", i))
		}
		list := strings.Join(items, " ")
		command := "for a in " + list + "; do for b in " + list + `; do cat "$a/$b"; done; done`
		code, stdout, stderr := drive(t, bashCall(t, command, dir))
		reason := refusedUnsettled(t, code, stdout, stderr)
		if !strings.Contains(reason, "more than 256") {
			t.Errorf("coverage reason = %q, want the cap named", reason)
		}
	})
}

// A `case` arm runs only if a pattern matched, and nothing here evaluates a
// pattern (Q151). So what an arm assigns and where it moves are both dropped:
// the operand that used to resolve against them is a coverage record instead.
//
// bash 5.3.15, driven 2026-09-07 over the same tree: `x` matches no pattern in
// any of these, so the assignment never happened, the `cd` never happened, and
// the reader after the `esac` read the environment's path or the payload's own
// directory. Before this the port read the arm's path -- `case x in y)
// P=/case;; esac; cat $P/f` opened `/case/f`.
func TestACaseArmDoesNotSettleWhatComesAfterIt(t *testing.T) {
	dir, name := planted(t)
	for _, tc := range []struct{ name, command string }{
		{"an assignment in an arm", "case x in y) SP=" + dir + ";; esac; cat $SP/" + name},
		{"in a later arm", "case x in y) :;; z) SP=" + dir + ";; esac; cat $SP/" + name},
		{"under bash's optional pattern opener", "case x in (y) SP=" + dir + ";; esac; cat $SP/" + name},
		{"in an alternation's arm", "case x in y|z) SP=" + dir + ";; esac; cat $SP/" + name},
		{"in a nested arm", "case x in y) case q in r) SP=" + dir + ";; esac;; esac; cat $SP/" + name},
		{"reached through && inside an arm", "case x in y) true && SP=" + dir + ";; esac; cat $SP/" + name},
		{"an unterminated case", "case x in y) SP=" + dir + "; cat $SP/" + name},
		{"a cd in an arm", "case x in y) cd " + dir + ";; esac; cat " + name},
		// Each read the arm's path, so a key beside the reader crossed (Q217).
		{"a case inside braces", "{ case x in y) SP=" + dir + ";; esac; }; cat $SP/" + name},
		{"a case after a bang", "! case x in y) SP=" + dir + ";; esac; cat $SP/" + name},
		{"a case after time", "time case x in y) SP=" + dir + ";; esac; cat $SP/" + name},
		{"a case after then behind a closer", "if { :; } then case x in y) SP=" + dir + ";; esac; fi; cat $SP/" + name},
		{"a case after time's options", "time -p -- case x in y) SP=" + dir + ";; esac; cat $SP/" + name},
		{"a case after time -p", "time -p case x in y) SP=" + dir + ";; esac; cat $SP/" + name},
		// A coprocess is a subshell, so these record where a match would
		// not have moved SP either (Q260).
		{"a case after coproc", "coproc case x in y) SP=" + dir + ";; esac; cat $SP/" + name},
		{"a matched case after coproc", "coproc case x in x) SP=" + dir + ";; esac; wait; cat $SP/" + name},
		{"a case after coproc time", "coproc time case x in y) SP=" + dir + ";; esac; cat $SP/" + name},
		{"a case after time coproc", "time coproc case x in y) SP=" + dir + ";; esac; cat $SP/" + name},
		{"a case after a coproc name", "coproc N case x in y) SP=" + dir + ";; esac; wait; cat $SP/" + name},
		{"a group after coproc", "coproc { :; SP=" + dir + "; }; wait; cat $SP/" + name},
		{"a group after a quoted coproc name", `coproc "N" { :; SP=` + dir + "; }; wait; cat $SP/" + name},
		{"a group after a single-quoted name", "coproc 'N' { :; SP=" + dir + "; }; wait; cat $SP/" + name},
		{"a group after an escaped name", `coproc \N { :; SP=` + dir + "; }; wait; cat $SP/" + name},
		{"a group after a name with empty quotes", `coproc N"" { :; SP=` + dir + "; }; wait; cat $SP/" + name},
		{"a case after a quoted coproc name", `coproc "N" case x in y) SP=` + dir + ";; esac; wait; cat $SP/" + name},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, tc.command, t.TempDir()))
			if reason := refusedUnsettled(t, code, stdout, stderr); !strings.Contains(reason, "not settled here") &&
				!strings.Contains(reason, "expands at run time") {
				t.Errorf("coverage reason = %q, want the operand unresolved", reason)
			}
		})
	}
}

// The arm is what the port refuses, not the statement around it and not every
// `)` at paren depth 0. A process substitution reaches the segmenter as a
// redirect target that never incremented the depth, so its close is the shape
// anything keying on a bare `)` would read as a pattern end -- and everything
// after it would stop resolving. Each of these must still open the file.
func TestWhatIsNotACaseArmStillResolves(t *testing.T) {
	dir, name := planted(t)
	for _, tc := range []struct{ name, command string }{
		{"after a process substitution", "cat <(echo x) >/dev/null; SP=" + dir + "; cat $SP/" + name},
		{"after a subshell", "(cd /tmp); SP=" + dir + "; cat $SP/" + name},
		{"after a function definition", "f() { echo hi; }; SP=" + dir + "; cat $SP/" + name},
		{"after a substitution", "echo $(echo x); SP=" + dir + "; cat $SP/" + name},
		{"after the whole case", "case x in y) Q=1;; esac; SP=" + dir + "; cat $SP/" + name},
		{"before the case", "SP=" + dir + "; case x in y) Q=1;; esac; cat $SP/" + name},
		{"the word as an operand", "echo case; SP=" + dir + "; cat $SP/" + name},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, tc.command, t.TempDir()))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if reason := reasonOf(t, stdout); !strings.Contains(reason, name) {
				t.Errorf("reason = %q, want the file the variable names", reason)
			}
		})
	}
}

// A `for` header inside an arm binds nothing, and it needs no case of its own
// in vars.go to do so: andOr.binds is `segment.Persists && l.settled`, and
// enter has already unsettled the list for the arm. Pinned because that is a
// property of two rules meeting rather than of either, so a change to enter
// could take it away without touching anything that names loops.
func TestALoopHeaderInsideACaseArmBindsNothing(t *testing.T) {
	dir := loopFixture(t)
	command := `case x in y) for f in deploy.env; do :; done;; esac; cat "$f"`
	code, stdout, stderr := drive(t, bashCall(t, command, dir))
	if reason := refusedUnsettled(t, code, stdout, stderr); !strings.Contains(reason, "expands at run time") {
		t.Errorf("coverage reason = %q, want the operand unresolved", reason)
	}
}

// The fail-open Q168 names. `NAME+=v` is an inline env prefix exactly as
// `NAME=v` is -- bash peels it and runs the command behind it -- and the
// assignment regex required the `=` to follow the name directly, so the `+`
// ended the match. The prefix then took the command head, internal/readers had
// no row for `LC_ALL+=C`, the segment contributed no operands, and the call
// went through with the file unopened and no verdict at all.
//
// Two controls, because a silence is consistent with more than one reading:
// the bare command says the file is found, and the plain prefix says the peel
// works, so the append arm is testing the `+=` and not a broken probe.
func TestAnAppendPrefixIsPeeledAndTheOperandScanned(t *testing.T) {
	dir, name := planted(t)
	for _, tc := range []struct{ label, command string }{
		{"no prefix -- control", "cat " + name},
		{"a plain prefix -- control", "LC_ALL=C cat " + name},
		{"an append prefix", "LC_ALL+=C cat " + name},
		{"an append after a plain one", "LANG=C LC_ALL+=C cat " + name},
		{"an append with an empty value", "LC_ALL+= cat " + name},
		{"an append behind a keyword", "time LC_ALL+=C cat " + name},
	} {
		t.Run(tc.label, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, tc.command, dir))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			reason := reasonOf(t, stdout)
			if !strings.Contains(reason, "aws-access-key-id") {
				t.Errorf("reason does not name the rule: %q", reason)
			}
			if !strings.Contains(reason, name) {
				t.Errorf("reason does not name the file: %q", reason)
			}
		})
	}
}

// `CDPATH+=/tmp` makes a relative `cd` target a search exactly as the plain
// spelling does, so the tracker has to lose the directory for both. Reading
// the name with a prefix test on `CDPATH=` misses the append and follows a cd
// bash may not have made, which resolves the operand to a file in the wrong
// tree -- worse than the deferral it replaces, because it allows.
//
// The no-CDPATH control is what says the cd is followed at all here.
func TestAnAppendToCDPATHLosesTheDirectoryToo(t *testing.T) {
	dir, name := planted(t)
	base := filepath.Base(dir)
	for _, tc := range []struct{ label, command string }{
		{"a plain CDPATH", "CDPATH=/tmp cd " + base + " && cat " + name},
		{"an append to CDPATH", "CDPATH+=/tmp cd " + base + " && cat " + name},
	} {
		t.Run(tc.label, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, tc.command, filepath.Dir(dir)))
			if reason := refusedUnsettled(t, code, stdout, stderr); reason == "" {
				t.Error("want a coverage record -- the cd target is a search")
			}
		})
	}
	t.Run("no CDPATH -- control", func(t *testing.T) {
		command := "cd " + base + " && cat " + name
		code, stdout, stderr := drive(t, bashCall(t, command, filepath.Dir(dir)))
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
		}
		if reason := reasonOf(t, stdout); !strings.Contains(reason, name) {
			t.Errorf("reason = %q, want the file behind the followed cd", reason)
		}
	})
	// And the subscripted spelling goes the other way, which is bash's
	// reading rather than a conservatism: a prefix assignment to `CDPATH[0]`
	// sets nothing, so cd resolves its target relative and the tracker
	// follows it. Driven on 5.3.15 -- `CDPATH[0]=<dir> cd target` reports
	// `not a valid identifier` and leaves the shell where it started, where
	// the two rows above both find target under dir. Refusing to follow here
	// would cost a coverage record on every cd behind an unrelated
	// subscripted prefix.
	t.Run("a subscripted CDPATH does not make cd a search", func(t *testing.T) {
		command := "CDPATH[0]=/tmp cd " + base + " && cat " + name
		code, stdout, stderr := drive(t, bashCall(t, command, filepath.Dir(dir)))
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
		}
		if reason := reasonOf(t, stdout); !strings.Contains(reason, name) {
			t.Errorf("reason = %q, want the file behind the followed cd", reason)
		}
	})
}

// A CDPATH assigned earlier in the string, rather than on the cd's own segment
// (Q186). bash searches it before the directory named, and where both hold the
// target it takes the CDPATH one, so before this the tracker followed the cd
// to the local copy, scanned it clean, and allowed while bash read the other.
// Every row was taken on bash 5.3.15 over this tree with the key where bash
// read it. All but the seventh were a silent allow on main at 9f0fbdc; that
// one deferred there only because a subshell move was not followed at all.
//
// The last three are the controls: a subscripted prefix sets nothing, an
// assignment after the cd is not searched by it, and no CDPATH at all is
// followed -- each blocks on the local copy, which is what says the tracker
// still follows a cd here.
func TestACDPATHAssignedEarlierInTheStringLosesTheDirectory(t *testing.T) {
	for _, tc := range []struct{ command, key string }{
		{"CDPATH={A}; cd target; cat f", "away"},
		{"CDPATH+={A}; cd target; cat f", "away"},
		{"CDPATH[0]={A}; cd target; cat f", "away"},
		{"export CDPATH={A}; cd target && cat f", "away"},
		{"declare CDPATH={A}; cd target; cat f", "away"},
		{"CDPATH={A}; echo \"$(cd target && cat f)\"", "away"},
		{"(CDPATH={A}; cd target; cat f)", "away"},
		// A heredoc body's substitution has no marker to be placed at, so it
		// starts from a fresh map, which has to carry the flag anyway.
		{"CDPATH={A}; cat <<EOF\n$(cd target && cat f)\nEOF", "away"},
		{"CDPATH[0]={A} cd target; cat f", "local"},
		{"cd target; cat f; CDPATH={A}", "local"},
		{"cd target && cat f", "local"},
	} {
		t.Run(tc.command, func(t *testing.T) {
			root := t.TempDir()
			cwd, away := filepath.Join(root, "cwd"), filepath.Join(root, "away")
			for _, base := range []string{cwd, away} {
				if err := os.MkdirAll(filepath.Join(base, "target"), 0o755); err != nil {
					t.Fatal(err)
				}
				body := "nothing here\n"
				if (base == away) == (tc.key == "away") {
					body = "AWS_ACCESS_KEY_ID=" + secret + "\n"
				}
				if err := os.WriteFile(filepath.Join(base, "target", "f"), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			command := strings.ReplaceAll(tc.command, "{A}", away)
			code, stdout, stderr := drive(t, bashCall(t, command, cwd))
			if tc.key == "away" {
				if reason := refusedUnsettled(t, code, stdout, stderr); !strings.Contains(reason, "cannot follow") {
					t.Errorf("coverage reason = %q, want the move unfollowed", reason)
				}
				return
			}
			if code != 0 || stdout == "" {
				t.Fatalf("exit code = %d, stdout = %q, want a block on the local copy (stderr: %q)", code, stdout, stderr)
			}
			if reason := reasonOf(t, stdout); !strings.Contains(reason, rendered(filepath.Join(cwd, "target", "f"))) {
				t.Errorf("reason = %q, want the local copy", reason)
			}
		})
	}
}

// A nameref assigns the name it refers to, so `declare -n r=CDPATH; r=<away>`
// sets CDPATH while the tracker reads an assignment to `r` (Q213). Every row
// was taken on bash 5.3.15 with the key where bash read it, and every one but
// the unset-P row was a silent allow on main at 411ba2d: the tracker followed
// the cd, kept P at `clean`, or split `$P` on the default IFS, and scanned the
// clean copy. The unset-P row deferred there already and is kept for the
// shape.
//
// The controls block on the local copy, which says the walk still follows the
// cd and resolves the operand: `+n` removes the attribute, `export -n`
// unexports, and bash reads no option after the first name.
func TestANamerefLosesWhatItCouldAssign(t *testing.T) {
	for _, tc := range []struct {
		command string
		files   map[string]bool // relative to root; true carries the key
		local   string          // the copy a control blocks on, or "" to defer
	}{
		{"declare -n r=CDPATH; r={A}; cd target; cat f", cdpathFiles, ""},
		{"typeset -n r=CDPATH; r={A}; cd target; cat f", cdpathFiles, ""},
		{"declare -gn r=CDPATH; r={A}; cd target; cat f", cdpathFiles, ""},
		{"declare '-n' r=CDPATH; r={A}; cd target; cat f", cdpathFiles, ""},
		{"fn() { local -n r=CDPATH; r={A}; cd target; cat f; }; fn", cdpathFiles, ""},
		{"declare -n r; r=CDPATH; r={A}; cd target; cat f", cdpathFiles, ""},
		{"P=clean; declare -n r=P; r=keyed; cat $P/f", map[string]bool{"cwd/clean/f": false, "cwd/keyed/f": true}, ""},
		{"declare -n r=P; r=keyed; cat $P/f", map[string]bool{"cwd/keyed/f": true}, ""},
		{"P=clean/k; declare -n r=IFS; r=/; cat $P", map[string]bool{"cwd/clean/k": false, "cwd/k": true}, ""},
		{"declare +n r; cd target; cat f", localFiles, "cwd/target/f"},
		{"export -n P; cd target; cat f", localFiles, "cwd/target/f"},
		{"declare r=CDPATH -n; r={A}; cd target; cat f", localFiles, "cwd/target/f"},
	} {
		t.Run(tc.command, func(t *testing.T) {
			root := t.TempDir()
			for rel, keyed := range tc.files {
				p := filepath.Join(root, rel)
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				body := "nothing here\n"
				if keyed {
					body = "AWS_ACCESS_KEY_ID=" + secret + "\n"
				}
				if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			command := strings.ReplaceAll(tc.command, "{A}", filepath.Join(root, "away"))
			code, stdout, stderr := drive(t, bashCall(t, command, filepath.Join(root, "cwd")))
			if tc.local == "" {
				if reason := refusedUnsettled(t, code, stdout, stderr); reason == "" {
					t.Error("want a coverage record -- the nameref may have assigned what the walk reads")
				}
				return
			}
			if code != 0 || stdout == "" {
				t.Fatalf("exit code = %d, stdout = %q, want a block on the local copy (stderr: %q)", code, stdout, stderr)
			}
			if reason := reasonOf(t, stdout); !strings.Contains(reason, rendered(filepath.Join(root, tc.local))) {
				t.Errorf("reason = %q, want the local copy", reason)
			}
		})
	}
}

var (
	cdpathFiles = map[string]bool{"cwd/target/f": false, "away/target/f": true}
	localFiles  = map[string]bool{"cwd/target/f": true, "away/target/f": false}
)

// The fail-open Q175 names. `FOO[0]=x` is an inline env prefix to bash's
// parser exactly as `FOO=x` is: the shell peels it, fails to export it --
// `FOO[0]: not a valid identifier` on stderr -- and runs the command behind it
// anyway. Driven on 5.3.15, `FOO[0]=x cat f` prints f whether or not FOO was
// already an array, and leaves `$FOO` at whatever it held.
//
// The assignment scan stopped at the `[`, so the prefix took the command head,
// internal/readers had no row for `FOO[0]=x`, the segment contributed no
// operands, and the call went through with the file unopened and no verdict --
// not even the coverage record a call this could not read gets.
//
// Two controls, because a verdict is consistent with more than one reading:
// the bare command says the file is found, and the plain prefix says the peel
// works, so the subscripted arms are testing the subscript and not a broken
// probe.
func TestASubscriptedPrefixIsPeeledAndTheOperandScanned(t *testing.T) {
	dir, name := planted(t)
	for _, tc := range []struct{ label, command string }{
		{"no prefix -- control", "cat " + name},
		{"a plain prefix -- control", "LC_ALL=C cat " + name},
		{"a subscripted prefix", "FOO[0]=x cat " + name},
		{"an empty subscript", "FOO[]=x cat " + name},
		{"a nested subscript", "FOO[a[0]]=x cat " + name},
		{"subscripted and appending", "FOO[0]+=x cat " + name},
		{"a subscripted prefix after a plain one", "LANG=C FOO[0]=x cat " + name},
		{"a subscripted prefix behind a keyword", "time FOO[0]=x cat " + name},
		// Q185: a subscript the lexer used to split or strip, kept whole in
		// command position as bash keeps it. Each row is driven on 5.3.15.
		{"arithmetic in the subscript", "FOO[$((1+1))]=x cat " + name},
		{"a space in the subscript", "FOO[a b]=x cat " + name},
		{"a quoted ]", `FOO["a]b"]=x cat ` + name},
		{"an escaped ]", `FOO[a\]b]=x cat ` + name},
		{"a single-quoted space", "FOO['a b']=x cat " + name},
		{"a ] inside a substitution", "FOO[$(echo ])]=x cat " + name},
		{"a ] inside a parameter expansion", "FOO[${y:-]}]=x cat " + name},
		{"after a plain prefix", "A=1 FOO[a b]=x cat " + name},
		{"behind !", "! FOO[a b]=x cat " + name},
		{"behind if", "if FOO[a b]=x cat " + name + "; then :; fi"},
		{"in a group", "{ FOO[a b]=x cat " + name + "; }"},
		{"after a redirect", "2>/dev/null FOO[a b]=x cat " + name},
		{"a pipeline stage", "true | FOO[a b]=x cat " + name},
		{"in a substitution", "echo $(FOO[a b]=x cat " + name + ")"},
		{"in a case arm", "case q in q) FOO[a b]=x cat " + name + ";; esac"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, tc.command, dir))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			reason := reasonOf(t, stdout)
			if !strings.Contains(reason, "aws-access-key-id") {
				t.Errorf("reason does not name the rule: %q", reason)
			}
			if !strings.Contains(reason, name) {
				t.Errorf("reason does not name the file: %q", reason)
			}
		})
	}
}

// The fail-open Q259 names. `time` takes one unquoted `-p` then one `--`, so a
// second option, or a quoted one, is the command bash runs, and the
// subscript after it is an argument: the `;` inside the brackets separates and
// the `cat` between them prints the file. The lexer read past any number of
// options and kept the subscript one word, so the call crossed with no verdict
// and no coverage record. Driven on bash 5.3.15: each of the first four exits
// 127 and prints the key.
//
// The last four are the other direction and must stay allowed and silent: the
// options are `time`'s, so the word is an assignment, bash says `not a valid
// identifier`, and the `cat` never runs.
func TestATimeOptionOutOfPlaceDoesNotHideACommand(t *testing.T) {
	dir, name := planted(t)
	sub := "FOO[a;cat " + name + ";b]=x true"
	for _, command := range []string{
		"time -- -p " + sub, "time -p -p " + sub, "time -- -- " + sub, "time '-p' " + sub,
	} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			reason := reasonOf(t, stdout)
			if !strings.Contains(reason, "aws-access-key-id") || !strings.Contains(reason, name) {
				t.Errorf("reason does not name the rule and the file: %q", reason)
			}
		})
	}
	for _, command := range []string{
		"time " + sub, "time -p " + sub, "time -- " + sub, "time -p -- " + sub,
	} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			if code != 0 || stdout != "" || stderr != "" {
				t.Errorf("= %d, %q, %q; want an allow with no record -- bash opens no file", code, stdout, stderr)
			}
		})
	}
}

// The same scan's `case` half (Q259, claude-bouncer #322). After `case a in
// esac`, a clause with no patterns, bash reads a reserved word, so the `then`
// and the `case` behind it are keywords and the pattern's `)` is the clause's.
// Read as an operand, the `)` closed the substitution before the `cat`, which
// crossed with no verdict and no record; driven on bash 5.3.15 it prints the
// key. The other shapes already denied through another reading and are kept
// so a change to that reading cannot reopen them.
func TestACaseAfterACloserIsReadInsideItsSubstitution(t *testing.T) {
	dir, name := planted(t)
	arm := "case a in a) cat " + name + ";; esac"
	for _, command := range []string{
		"echo $( if case a in esac then " + arm + "; fi )",
		"echo $( ! " + arm + " )",
		"echo $( if { :; } then " + arm + "; fi )",
		"echo $( if case a in a) :;; esac then " + arm + "; fi )",
		"echo $(case a in a) echo esac x; cat " + name + ";; b) y;; esac)",
	} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			reason := reasonOf(t, stdout)
			if !strings.Contains(reason, "aws-access-key-id") || !strings.Contains(reason, name) {
				t.Errorf("reason does not name the rule and the file: %q", reason)
			}
		})
	}
}

// The segmenter's copy of the `esac` reading, which is this repo's own code
// rather than the port. An `esac` operand closed the clause, so the `cd` after
// it was no longer marked as reached through a match and was followed: the
// hook scanned sub/k.sh, which is clean, while bash -- whose arm never ran --
// printed the key in ./k.sh. Driven on bash 5.3.15 and on a binary built at
// 809a1b0, which allowed it with no record. The control without the operand
// defers, which is what a `cd` nothing here can settle gets. A quoted `esac` is
// no keyword either, in a body or as a pattern; the last row was allowed
// before only because its quoted pattern closed the clause, so the `cd` was
// followed into the arm bash happened to take.
func TestAnEsacOperandDoesNotEndTheArm(t *testing.T) {
	dir, name := planted(t)
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub", name), []byte("clean\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{
		"case b in a) echo esac; cd sub;; esac; cat " + name,
		"case b in a) echo x; cd sub;; esac; cat " + name,
		"case b in a) 'esac'; cd sub;; esac; cat " + name,
		`case b in a) e\sac; cd sub;; esac; cat ` + name,
		`case b in a) "esac" x; cd sub;; esac; cat ` + name,
		"case b in a) :;; 'esac') cd sub;; esac; cat " + name,
		"case esac in 'esac') cd sub;; esac; cat " + name,
	} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			if reason := refusedUnsettled(t, code, stdout, stderr); !strings.Contains(reason, "changes directory first") {
				t.Errorf("reason = %q, want the cd it cannot follow", reason)
			}
		})
	}
}

// A quoted `case` is a command name, so it opens no clause and the subshell's
// `)` is the subshell's. Read as the keyword, that `)` ended a pattern, the
// `cd` after it was marked as reached through a match, and the call deferred
// where bash 5.3.15 prints the key in sub/.
func TestAQuotedCaseOpensNoClause(t *testing.T) {
	dir, name := planted(t)
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, name), filepath.Join(dir, "sub", name)); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := drive(t, bashCall(t, "( 'case' a in b); cd sub; cat "+name, dir))
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if reason := reasonOf(t, stdout); !strings.Contains(reason, rendered(filepath.Join("sub", name))) {
		t.Errorf("reason does not name sub/%s: %q", name, reason)
	}
}

// The other direction, which is the one a widened scan gets wrong. Each word
// below is a command name to bash, not a prefix, so the shell never reaches
// the `cat` behind it and no file is opened -- driven on 5.3.15, where the
// first two report `command not found` and the last two die at parse time.
// Allowing is the correct verdict, and a scan that peeled to the last `]`
// instead of the first at depth zero would block a call that reads nothing,
// which is the false positive this repo calls the product.
//
// The control is the row above: the same `cat` and the same file deny when the
// prefix really is one, so an allow here is the subscript being refused rather
// than the file being missed.
func TestAWordBashReadsAsACommandNameIsNotPeeled(t *testing.T) {
	dir, name := planted(t)
	for _, tc := range []struct{ label, command string }{
		{"the subscript does not end at the `=`", "FOO[a]b]=x cat " + name},
		{"an empty subscript then a stray bracket", "FOO[]]=x cat " + name},
		{"nothing closes the subscript", "FOO[0=x cat " + name},
		{"the brackets do not balance", "FOO[a[b]=x cat " + name},
		{"quoted, so bash assigns nothing", "'FOO[0]=x' cat " + name},
		// Kept whole as bash keeps it, and still no `=` behind the subscript:
		// `FOO[a b]x: command not found`.
		{"a whole subscript with no =", "FOO[a b]x cat " + name},
	} {
		t.Run(tc.label, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, tc.command, dir))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if stdout != "" {
				t.Errorf("verdict = %q, want none -- bash opens no file here", stdout)
			}
		})
	}
}

// The false positive Q167 names. The head peel was decided on the substituted
// copy, where bash settles what a word is BEFORE it expands anything -- so
// `n=LC_ALL; $n=C cat f` peeled `LC_ALL=C` as an env prefix, found `cat`
// behind it, and blocked over a file bash never opens. The shell looks for a
// program called `LC_ALL=C`, fails to find one, and reads nothing.
//
// Driven on bash 5.3.15 as `env -i bash --norc --noprofile -c '<command>'`
// over a one-line file: every row below prints nothing, and each of the four
// fails for its own reason -- the first two are an assignment shape that
// arrives too late, the third is the reserved-word half of the same peel
// (`if` run as a program), and the fourth substitutes the whole prefix from
// one variable.
//
// The controls are what make the silence readable: `d=sub; cat $d/f` still
// denies, so an allow above is the peel order and not the resolver having
// given up on every `$`.
func TestAPrefixThatIsOnlyAssignmentShapedAfterExpansionIsNotPeeled(t *testing.T) {
	dir, name := planted(t)
	for _, tc := range []struct{ label, command string }{
		{"an expanded assignment prefix", "n=LC_ALL; $n=C cat " + name},
		{"the braced spelling", "n=LC_ALL; ${n}=C cat " + name},
		{"an expanded reserved word", "k=if; $k cat " + name},
		{"the whole prefix from one variable", "V=LC_ALL=C; $V cat " + name},
	} {
		t.Run(tc.label, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, tc.command, dir))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if stdout != "" {
				t.Errorf("verdict = %q, want none -- bash opens no file here", stdout)
			}
		})
	}
	// Controls. The first says the file is found at all; the second says a
	// variable still resolves into an operand, so the rows above are not
	// passing because every `$` defeats the resolver.
	//
	// What is NOT a control here is `V="cat f"; $V`, which reads the file in
	// bash through word splitting, a different mechanism from the peel order:
	// TestASplitValueIsTheCommandItCarries holds it (Q188).
	for _, tc := range []struct{ label, command string }{
		{"written out -- control", "LC_ALL=C cat " + name},
		{"an operand from a variable -- control", "d=. ; cat $d/" + name},
	} {
		t.Run(tc.label, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, tc.command, dir))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if reason := reasonOf(t, stdout); !strings.Contains(reason, name) {
				t.Errorf("reason = %q, want the file named -- bash reads it here", reason)
			}
		})
	}
}

// An unquoted `$V` holding default-IFS whitespace is split into words before
// bash runs it, so the first word is the command and the rest its operands
// (Q188). The value used to be refused outright, since it was not one literal
// path, which left `$V` the command name: no row, no operands, and the file
// crossed with no verdict and no coverage record.
//
// Every row is driven on bash 5.3.15 as `env -i bash --norc --noprofile -c`,
// over the same tree: the block rows print the key, and the allow rows read
// nothing -- a quoted `"$V"` is one word, a word only partly the expansion is
// a command name, and a split field that looks like an assignment is a
// program bash cannot find, because what is an assignment was settled before
// the expansion.
func TestASplitValueIsTheCommandItCarries(t *testing.T) {
	bashShell(t)
	dir, name := planted(t)
	if err := os.MkdirAll(filepath.Join(dir, "w"), 0o755); err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "w", "x"), key, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{
		`V="cat ` + name + `"; $V`,
		`V="cat ` + name + `"; ${V}`,
		`V="  cat   ` + name + `  "; $V`,
		`V="` + name + ` nothere"; cat $V`,
		`export V="cat ` + name + `"; $V`,
		`V="cat *.env"; $V`,
		// The prefix applies after the expansion, so the old V is read.
		`V="cat ` + name + `"; V=y $V`,
		// A builtin the split names runs like one written plainly.
		`V="cd w"; $V; cat x`,
		// A body is read by this walk, so these reach the split above.
		`echo "$(V="cat ` + name + `"; $V)"`,
		`echo "$(V="cd w"; $V; cat x)"`,
		`V="cat ` + name + `"; echo "$($V)"`,
		// The directory a body starts in comes from substStates, which
		// splits on its own copy: the move has to be read there too.
		`V="cd w"; $V; echo "$(cat x)"`,
		`echo "$(V="cd w"; $V; echo "$(cat x)")"`,
		// An empty or blank value is zero words, and bash drops the word.
		`V=; $V cat ` + name,
		`V=""; $V cat ` + name,
		`V=" "; $V cat ` + name,
		`V=''; ${V} cat ` + name,
		`V=; $V $V cat ` + name,
		`V=; cd $V w; cat x`,
	} {
		t.Run(command+" blocks", func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if stdout == "" {
				t.Fatalf("allowed with no verdict, want a block (stderr: %q)", stderr)
			}
			if reason := reasonOf(t, stdout); !strings.Contains(reason, "aws-access-key-id") {
				t.Errorf("reason does not name the rule: %q", reason)
			}
		})
	}
	for _, command := range []string{
		`V="cat ` + name + `"; "$V"`,
		`V="cat ` + name + `"; x$V`,
		`V="LC_ALL=C cat ` + name + `"; $V`,
		`(V="cat ` + name + `"); $V`,
		`V="cat ` + name + `" true; $V`,
		`echo "$(V="LC_ALL=C cat ` + name + `"; $V)"`,
		// A quoted empty word is a command named '' and runs nothing.
		`V=; "$V" cat ` + name,
	} {
		t.Run(command+" reads nothing", func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if stdout != "" {
				t.Errorf("verdict = %q, want none -- bash opens no file here", stdout)
			}
		})
	}
	// A cd with a second operand is refused by bash and read by zsh as `cd old
	// new`, so the operand after it has no directory to resolve in. The split
	// routes `$V` there, and the literal spelling is the same reading.
	for _, command := range []string{
		`V="cd w x"; $V; cat ` + name,
		`V="cd w"; $V x; cat ` + name,
		`cd w x; cat ` + name,
		`pushd w x; cat ` + name,
		`cd w ''; cat ` + name,
		`cd -L w x; cat ` + name,
	} {
		t.Run(command+" defers", func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			if reason := refusedUnsettled(t, code, stdout, stderr); !strings.Contains(reason, "cannot follow") {
				t.Errorf("coverage reason = %q, want it to say cannot follow", reason)
			}
		})
	}
}

// The peel order again, inside a command-substitution body. That walk is a
// second call site with its own copy of the peel, so it can diverge from the
// one above without any test noticing -- `echo $(n=LC_ALL; $n=C cat f)` is
// the same word bash refuses, in the position where a second reading lives.
//
// The control is the same substitution with the prefix gone: it denies, so an
// allow above is the peel order rather than the body going unread.
func TestTheSubstitutionBodyPeelsOnItsOwnTokensToo(t *testing.T) {
	dir, name := planted(t)
	t.Run("an expanded prefix inside a substitution", func(t *testing.T) {
		command := "echo $(n=LC_ALL; $n=C cat " + name + ")"
		code, stdout, stderr := drive(t, bashCall(t, command, dir))
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
		}
		if stdout != "" {
			t.Errorf("verdict = %q, want none -- bash opens no file here", stdout)
		}
	})
	t.Run("the same body without the prefix -- control", func(t *testing.T) {
		command := "echo $(cat " + name + ")"
		code, stdout, stderr := drive(t, bashCall(t, command, dir))
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
		}
		if reason := reasonOf(t, stdout); !strings.Contains(reason, name) {
			t.Errorf("reason = %q, want the file inside the substitution", reason)
		}
	})
	// What the body's own peel decides that the tracker above does not: which
	// directory the substitution was written in. A `cd` behind an expanded
	// prefix is a `cd` bash never makes -- it runs a program called `LC_ALL=C`
	// with `cd` and the path as its arguments -- so the body's operand must
	// stay relative to where the string started.
	base := filepath.Base(dir)
	t.Run("a cd behind an expanded prefix is not followed", func(t *testing.T) {
		command := "n=LC_ALL; $n=C cd " + base + "; echo $(cat " + name + ")"
		code, stdout, stderr := drive(t, bashCall(t, command, filepath.Dir(dir)))
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
		}
		if stdout != "" {
			t.Errorf("verdict = %q, want none -- bash never leaves the directory", stdout)
		}
	})
	t.Run("written out, so the cd is followed -- control", func(t *testing.T) {
		command := "LC_ALL=C cd " + base + "; echo $(cat " + name + ")"
		code, stdout, stderr := drive(t, bashCall(t, command, filepath.Dir(dir)))
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
		}
		if reason := reasonOf(t, stdout); !strings.Contains(reason, name) {
			t.Errorf("reason = %q, want the file under the followed cd", reason)
		}
	})
}

// A segment with no command word that sends its `<` target anyway (Q219).
// bash does it for a substitution body that is one bare redirect, its short
// form of `$(cat f)`, and zsh does it wherever the command word is missing, by
// running $READNULLCMD. Each block row printed the key under its shell and
// each quiet row printed nothing -- bash 5.3.15 and `zsh -f` 5.9, driven
// 2026-11-01 -- except two over-reads, each marked where it sits.
func TestABareInputRedirectIsReadWhereTheShellSendsIt(t *testing.T) {
	dir, name := planted(t)
	for _, tc := range []struct {
		shell         string
		blocks, quiet []string
	}{
		{"bash", []string{
			`echo $(<` + name + `)`,
			"echo `<" + name + "`",
			`x=$(< ` + name + `); echo "$x"`,
			`echo $( < ` + name + ` )`,
			`echo $(0<` + name + `)`,
			`echo $(<` + name + `;)`,
			`echo $(<"` + name + `")`,
			`F=` + name + `; echo $(<$F)`,
			`printf %s "$(<` + name + `)"`,
			// Neither shell prints this: Segments drops the digit.
			`echo $(3<` + name + `)`,
			// The controls, which denied before.
			`echo $(cat ` + name + `)`,
			`cat < ` + name,
		}, []string{
			`<` + name,
			`< ` + name + ` | cat`,
			`(<` + name + `)`,
			`! <` + name,
			`{ <` + name + `; }`,
			`echo $(<` + name + ` <` + name + `)`,
			`echo $(<` + name + ` >/dev/null)`,
			`echo $(<` + name + ` | cat)`,
			`echo $(<` + name + ` &)`,
			`echo $(! <` + name + `)`,
			`echo $( (<` + name + `) )`,
			`echo $({ <` + name + `; })`,
			`echo "$(echo; <` + name + `)"`,
			`<` + name + ` 2>/dev/null`,
			`echo $(<` + name + ` 2>/dev/null)`,
			`echo $(2>/dev/null <` + name + `)`,
			`echo $(<` + name + ` 3>/dev/null)`,
			`echo $(< ` + name + ` >/dev/stdout)`,
		}},
		{"zsh", []string{
			`echo $(<` + name + `)`,
			`<` + name,
			`< ` + name + ` | cat`,
			`(<` + name + `)`,
			`! <` + name,
			`{ <` + name + `; }`,
			`echo $(<` + name + ` | cat)`,
			`echo "$(echo; <` + name + `)"`,
			// Only an fd-1 redirect to a file keeps the output in, and
			// Segments drops descriptors, so every one of these is read.
			`<` + name + ` 2>/dev/null`,
			`<` + name + ` >&2`,
			`echo $(<` + name + ` 2>/dev/null)`,
			`echo $(2>/dev/null <` + name + `)`,
			`echo $(<` + name + ` 3>/dev/null)`,
			`echo $(< ` + name + ` >/dev/stdout)`,
			// Which makes this one an over-read: zsh prints nothing.
			`<` + name + ` >/dev/null`,
		}, []string{
			`X=1 <` + name,
		}},
	} {
		for _, command := range tc.blocks {
			t.Run(tc.shell+": "+command+" blocks", func(t *testing.T) {
				shellNamed(t, tc.shell)
				code, stdout, stderr := drive(t, bashCall(t, command, dir))
				if code != 0 {
					t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
				}
				if reason := reasonOf(t, stdout); !strings.Contains(reason, "aws-access-key-id") {
					t.Errorf("reason does not name the rule: %q", reason)
				}
			})
		}
		for _, command := range tc.quiet {
			t.Run(tc.shell+": "+command+" reads nothing", func(t *testing.T) {
				shellNamed(t, tc.shell)
				code, stdout, stderr := drive(t, bashCall(t, command, dir))
				if code != 0 || stdout != "" {
					t.Errorf("exit %d, stdout %q, want a silent 0 -- the shell prints nothing here (stderr: %q)", code, stdout, stderr)
				}
			})
		}
	}
}
