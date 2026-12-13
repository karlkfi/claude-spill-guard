package hook

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// shellNamed points the ladder at a file of this name in a temporary
// directory, made executable, so the pin holds on a machine that has no
// /bin/bash and cannot be moved by one that does. Both variables are written
// on every call: leaving SHELL to the machine is what made this suite depend
// on the login shell of whoever ran it.
func shellNamed(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLAUDE_CODE_SHELL", path)
	t.Setenv("SHELL", path)
	return path
}

// bashShell pins the tool shell to bash, for a test about the expansion
// rather than about the shell. Measured on this change: without it 83
// subtests across seven tests pass under a bash login shell and fail under a
// zsh one, and a GitHub runner sets SHELL=/bin/bash -- so CI would have gone
// green while the machine, not the test, decided what was asserted.
func bashShell(t *testing.T) { shellNamed(t, "bash") }

// The ladder Claude Code picks the Bash tool's shell with, read for the one
// bit the expansion turns on. Q163 drove the harness's own steps; what is
// asserted here is this reading of them, including the two places it is
// deliberately narrower than the harness.
func TestTheToolShellIsBashOnlyWhenSomethingNamesBash(t *testing.T) {
	for _, tc := range []struct {
		name  string
		sub   string // a directory to put it under, for a path-versus-base row
		shell string // the file made, and pointed at by the variable below
		as    string // which variable names it; the other is emptied
		taken bool   // whether the harness's substring test accepts the path
		want  bool
	}{
		{"CLAUDE_CODE_SHELL names bash", "", "bash", "CLAUDE_CODE_SHELL", true, true},
		{"CLAUDE_CODE_SHELL names zsh", "", "zsh", "CLAUDE_CODE_SHELL", true, false},
		{"SHELL names bash", "", "bash", "SHELL", true, true},
		// The 96 tool shells Q163 recovered from this machine's transcripts
		// are this row: a zsh login shell and no setting.
		{"SHELL names zsh", "", "zsh", "SHELL", true, false},
		// Accepted by the harness's substring test over the whole path, and
		// spawned, and it is not bash: the base name is what says how it globs.
		{"a path holding bash whose program is not", "bash-builds", "sh", "CLAUDE_CODE_SHELL", true, false},
		// The same substring, the other way: the harness takes it because the
		// path holds zsh, and it is bash, so it globs like bash.
		{"a bash under a directory named for zsh", "zsh-builds", "bash", "CLAUDE_CODE_SHELL", true, true},
		// Named by neither variable's test, so the harness falls past it --
		// and this falls with it rather than reading the name.
		{"a shell the ladder does not name", "", "fish", "SHELL", false, false},
		// The decoy, and the sharpest case for reading the base name: the
		// harness takes this path on the substring and spawns fish, which
		// recurses `**` as zsh does. Answering bash off the substring would
		// expand the glob and allow -- reintroducing, in the fix for it, the
		// under-scan this whole item exists to close. Both spellings driven
		// against the built binary.
		{"a fish under a directory named for bash", "opt-bashful-bin", "fish", "CLAUDE_CODE_SHELL", true, false},
		{"a fish under a directory named for zsh", "home-zshaw-bin", "fish", "CLAUDE_CODE_SHELL", true, false},
		// And at the other rung: the substring is tested on SHELL too, and an
		// executable hit there is unshifted ahead of every fallback candidate,
		// so the harness spawns this one as well.
		{"a decoy named by SHELL rather than the setting", "opt-bashful-bin", "fish", "SHELL", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.sub != "" {
				dir = filepath.Join(dir, tc.sub)
				if err := os.Mkdir(dir, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			path := filepath.Join(dir, tc.shell)
			if err := os.WriteFile(path, nil, 0o755); err != nil {
				t.Fatal(err)
			}
			// t.TempDir names the directory after the subtest, so a row
			// whose answer turns on the path holding neither word would be
			// decided by what the subtest is called. Asserting the harness's
			// own step separately is what keeps a rename from silently
			// moving a row to a different case.
			if got := shellNames(path); got != tc.taken {
				t.Fatalf("fixture: shellNames(%q) = %v, want %v -- this row is not the case it names", path, got, tc.taken)
			}
			t.Setenv("CLAUDE_CODE_SHELL", "")
			t.Setenv("SHELL", "")
			t.Setenv(tc.as, path)
			if got := toolShellIsBash(); got != tc.want {
				t.Errorf("toolShellIsBash() = %v, want %v for %s=%s", got, tc.want, tc.as, path)
			}
		})
	}
}

// CLAUDE_CODE_SHELL is read first and SHELL only after it, so a setting that
// names zsh is not repaired by a login shell that names bash. The reverse row
// is what this machine runs.
func TestTheSettingIsReadBeforeTheLoginShell(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"bash", "zsh"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		setting, login string
		want           bool
	}{
		{"zsh", "bash", false},
		{"bash", "zsh", true},
	} {
		t.Run(tc.setting+" over "+tc.login, func(t *testing.T) {
			t.Setenv("CLAUDE_CODE_SHELL", filepath.Join(dir, tc.setting))
			t.Setenv("SHELL", filepath.Join(dir, tc.login))
			if got := toolShellIsBash(); got != tc.want {
				t.Errorf("toolShellIsBash() = %v, want %v", got, tc.want)
			}
		})
	}
}

// The harness's acceptance test reads the whole path and this reads the base
// name, and the two are not the same reading: a setting naming a `sh` under a
// directory called `bash-builds` is a shell the harness takes and spawns, so
// the bash that SHELL names is never reached. Reading the base for acceptance
// as well would fall past the setting and answer bash for a shell the harness
// is not going to run.
func TestAPathTheHarnessTakesIsNotOvertakenByTheLoginShell(t *testing.T) {
	dir := t.TempDir()
	builds := filepath.Join(dir, "bash-builds")
	if err := os.Mkdir(builds, 0o755); err != nil {
		t.Fatal(err)
	}
	spawned := filepath.Join(builds, "sh")
	login := filepath.Join(dir, "bash")
	for _, p := range []string{spawned, login} {
		if err := os.WriteFile(p, nil, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("CLAUDE_CODE_SHELL", spawned)
	t.Setenv("SHELL", login)
	if toolShellIsBash() {
		t.Errorf("toolShellIsBash() = true, want false: the harness spawns %q, not %q",
			spawned, login)
	}
	if got := toolShell(); got != spawned {
		t.Errorf("toolShell() = %q, want %q -- the record names the shell that runs", got, spawned)
	}
}

// access(2) agrees with the mode bits on every case reachable without an ACL,
// so this pins the contract rather than why access(2) is preferred, which is
// in shell_unix.go. shell_windows_test.go has the Windows contract.
func TestAFileIsExecutableOrTheShellCannotBeSpawned(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no execute bit to refuse a shell by")
	}
	dir := t.TempDir()
	for _, tc := range []struct {
		mode fs.FileMode
		want bool
	}{
		{0o755, true},
		{0o700, true},
		{0o111, true},
		{0o644, false},
		{0o000, false},
	} {
		t.Run(tc.mode.String(), func(t *testing.T) {
			path := filepath.Join(dir, fmt.Sprintf("sh%o", tc.mode))
			if err := os.WriteFile(path, nil, tc.mode); err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if got := executableBy(path, info.Mode()); got != tc.want {
				t.Errorf("executableBy(%s) = %v, want %v", tc.mode, got, tc.want)
			}
		})
	}
}

// A variable naming a file the harness could not spawn is not the shell, and
// the ladder moves on to the next one. The executable test is the harness's
// own, reproduced with access(2).
func TestAShellTheHarnessCouldNotSpawnIsNotTheShell(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no execute bit to refuse a shell by")
	}
	dir := t.TempDir()
	unreadable := filepath.Join(dir, "bash")
	if err := os.WriteFile(unreadable, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	zsh := filepath.Join(dir, "zsh")
	if err := os.WriteFile(zsh, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name           string
		setting, login string
		wantBash       bool
		wantShellNamed string
	}{
		// The bash the setting names cannot be run, so the zsh beside it is
		// the shell -- the arm that makes this a ladder rather than a lookup.
		{"a bash that is not executable falls to SHELL", unreadable, zsh, false, zsh},
		// Nothing names a shell at all. The harness walks a fixed list that
		// tries zsh first; this refuses the step instead and says so with an
		// empty path, which is the reason's other arm.
		{"nothing names a shell", "", "", false, ""},
		// The base-name test belongs to the path the ladder SELECTS, not to
		// the variable. A dead bash path falls through, and the harness then
		// picks whatever exists -- zsh, on a machine with no bash -- so a
		// resolver reading the variable's base name answers bash for a zsh
		// tool shell. Unreachable on macOS, where /bin/bash ships; a minimal
		// Linux image with zsh and no bash is where it bites, and both Linux
		// targets ship. Driven on the built binary alongside its control, a
		// live bash at the same rung, which expands.
		{"a dead bash path names no shell", unreadable, "", false, ""},
		{"a relative path is not a path the harness took", "bin/bash", "", false, ""},
		{"a path that does not exist", filepath.Join(dir, "gone", "bash"), "", false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("CLAUDE_CODE_SHELL", tc.setting)
			t.Setenv("SHELL", tc.login)
			if got := toolShellIsBash(); got != tc.wantBash {
				t.Errorf("toolShellIsBash() = %v, want %v", got, tc.wantBash)
			}
			if got := toolShell(); got != tc.wantShellNamed {
				t.Errorf("toolShell() = %q, want %q", got, tc.wantShellNamed)
			}
		})
	}
}

// The defect, end to end on the fixture Q163 drove: zsh recurses `**` and
// bash does not, so a key below the level bash's expansion reaches crossed on
// a clean exit with nothing recorded. The controls are what say the silent arm
// was an allow over the bash file set rather than a call that did nothing.
func TestARecursiveGlobIsNotAllowedUnderAShellThatRecursesIt(t *testing.T) {
	dir := t.TempDir()
	deep := filepath.Join(dir, "sub", "deep")
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(path, body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	inert := "PORT=8080\n"
	key := "AWS_ACCESS_KEY_ID=" + secret + "\n"
	write(filepath.Join(dir, "top.env"), inert)
	write(filepath.Join(dir, "sub", "mid.env"), inert)
	write(filepath.Join(deep, "low.env"), key)

	t.Run("bash does not reach the key, and allows", func(t *testing.T) {
		bashShell(t)
		code, stdout, stderr := drive(t, bashCall(t, "cat **/*.env", dir))
		if code != 0 || stdout != "" {
			t.Fatalf("exit %d, stdout %q, want the allow this fix leaves alone (stderr: %q)",
				code, stdout, stderr)
		}
	})

	// The control for that allow: the same payload over a tree whose key sits
	// in the one file bash's expansion does reach. A deny here is what makes
	// the row above a considered allow over the bash file set.
	t.Run("bash reaches sub/mid.env, and denies", func(t *testing.T) {
		bashShell(t)
		write(filepath.Join(dir, "sub", "mid.env"), key)
		defer write(filepath.Join(dir, "sub", "mid.env"), inert)
		code, stdout, _ := drive(t, bashCall(t, "cat **/*.env", dir))
		if code != 0 {
			t.Fatalf("exit code = %d, want 0", code)
		}
		if reason := reasonOf(t, stdout); !strings.Contains(reason, "aws-access-key-id") {
			t.Errorf("reason = %q, want the rule named", reason)
		}
	})

	// The second control: the scanner can read the deep file, so the silence
	// above is the expansion and not the pipeline.
	t.Run("the deep file named directly denies", func(t *testing.T) {
		bashShell(t)
		code, stdout, _ := drive(t, bashCall(t, "cat sub/deep/low.env", dir))
		if code != 0 {
			t.Fatalf("exit code = %d, want 0", code)
		}
		if reason := reasonOf(t, stdout); !strings.Contains(reason, "aws-access-key-id") {
			t.Errorf("reason = %q, want the rule named", reason)
		}
	})

	t.Run("zsh reaches the key, so the call defers", func(t *testing.T) {
		zsh := shellNamed(t, "zsh")
		code, stdout, stderr := drive(t, bashCall(t, "cat **/*.env", dir))
		reason := refusedUnsettled(t, code, stdout, stderr)
		if !strings.Contains(reason, "recurses") {
			t.Errorf("coverage reason = %q, want it to say the shell recurses `**`", reason)
		}
		if !strings.Contains(reason, rendered(zsh)) {
			t.Errorf("coverage reason = %q, want it to name %q", reason, zsh)
		}
	})
}

// A glob zsh expands as bash does is scanned under zsh, which is Q194: until
// then every glob deferred there, so `cat *.env` over a key went from a deny
// on v0.4.1 to no verdict. Each command denies under both shells.
func TestAGlobZshExpandsAsBashDoesIsScanned(t *testing.T) {
	dir, name := planted(t)
	for _, command := range []string{
		"cat *.env",
		"grep -n AWS *.env",
		"cat " + filepath.ToSlash(filepath.Join(dir, "*.env")),
		"cat ?eploy.env",
		"cat deplo[xy].env",
		"cat " + name,
		// A quoted `(` is not a qualifier, and `options` as an argument
		// assigns nothing: the review of this change measured the first
		// deferring, which let the key cross.
		"echo 'docs(queue): x' && cat *.env",
		"grep -n options *.env",
	} {
		for _, shell := range []string{"zsh", "bash"} {
			t.Run(command+"/"+shell, func(t *testing.T) {
				shellNamed(t, shell)
				code, stdout, stderr := drive(t, bashCall(t, command, dir))
				if code != 0 {
					t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
				}
				if reason := reasonOf(t, stdout); !strings.Contains(reason, "aws-access-key-id") {
					t.Errorf("reason = %q, want the rule named", reason)
				}
			})
		}
	}
}

// What zsh reads differently still defers. Each command's file set under zsh
// holds `.env`, which bash's expansion of the same word never reaches -- a
// qualifier adds dotfiles or names a word outright, and an option changed
// earlier in the string puts dotfiles in `*`. Driven on zsh 5.9. The control
// is `cat *` alone, which leaves `.env` out under both shells and allows.
func TestAGlobZshReadsDifferentlyDefers(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		".env":  "AWS_ACCESS_KEY_ID=" + secret + "\n",
		"a.txt": "PORT=8080\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for command, cause := range map[string]string{
		"cat *(D)":                        "qualifier",
		"cat *.txt(P:.env:)":              "qualifier",
		"cat *\"\"(D)":                    "qualifier",
		"cat a.txt *(D)":                  "qualifier",
		"setopt globdots; cat *":          "changes how the shell expands",
		"set -o globdots; cat *":          "changes how the shell expands",
		"set -4; cat *":                   "changes how the shell expands",
		"emulate ksh; cat *":              "changes how the shell expands",
		"cd . && unsetopt nomatch; cat *": "changes how the shell expands",
		// Found by the review of this change, each a silent allow on its
		// first head: none is a segment whose head reads setopt.
		"options[globdots]=on; cat *":              "changes how the shell expands",
		"options+=(globdots on); cat *":            "changes how the shell expands",
		"builtin setopt globdots; cat *":           "changes how the shell expands",
		"function f { setopt globdots }; f; cat *": "changes how the shell expands",
		// The second review round, each a silent allow on the head before
		// this: a body has only its own text, a variable resolves the head,
		// and a head nothing resolves could be any command.
		`setopt globdots; echo "$(cat *)"`: "changes how the shell expands",
		"setopt globdots; echo `cat *`":    "changes how the shell expands",
		// Neither head reading reaches this one, so it is what holds the
		// option reading to the whole command rather than to each body.
		`builtin setopt globdots; echo "$(cat *)"`: "changes how the shell expands",
		"o=setopt; $o globdots; cat *":             "changes how the shell expands",
		"${:-setopt} globdots; cat *":              "changes how the shell expands",
		"cat *=(D)":                                "qualifier",
		// Third round: the head reading saw `builtin`, the whole-text one
		// the raw `$o`.
		"o=setopt; builtin $o globdots; cat *": "changes how the shell expands",
	} {
		t.Run(command, func(t *testing.T) {
			shellNamed(t, "zsh")
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			if reason := refusedUnsettled(t, code, stdout, stderr); !strings.Contains(reason, cause) {
				t.Errorf("coverage reason = %q, want it to name %q", reason, cause)
			}
		})
	}
	t.Run("control: `cat *` leaves .env out", func(t *testing.T) {
		shellNamed(t, "zsh")
		code, stdout, stderr := drive(t, bashCall(t, "cat *", dir))
		if code != 0 || stdout != "" || stderr != "" {
			t.Fatalf("exit %d, stdout %q, stderr %q, want a silent allow", code, stdout, stderr)
		}
	})
	// The bash half of the same peel, which was Q195: a silent allow on main.
	for _, command := range []string{
		"builtin shopt -s dotglob; cat *",
		"command shopt -s dotglob; cat *",
		"command -p shopt -s dotglob; cat *",
	} {
		t.Run(command+"/bash", func(t *testing.T) {
			bashShell(t)
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			if reason := refusedUnsettled(t, code, stdout, stderr); !strings.Contains(reason, "changes how the shell expands") {
				t.Errorf("coverage reason = %q, want the option change named", reason)
			}
		})
	}
	// A flag to `set` is counted under zsh alone. Under bash it changes
	// nothing a pattern expands to unless it is -f, and `set -e` before a glob
	// is common enough that counting it would record calls this can scan.
	t.Run("control: `set -e` under bash still scans", func(t *testing.T) {
		bashShell(t)
		if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("AWS_ACCESS_KEY_ID="+secret+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		code, stdout, _ := drive(t, bashCall(t, "set -e; cat *", dir))
		if code != 0 {
			t.Fatalf("exit code = %d, want 0", code)
		}
		if reason := reasonOf(t, stdout); !strings.Contains(reason, "aws-access-key-id") {
			t.Errorf("reason = %q, want the rule named", reason)
		}
	})
}

// Q184: words zsh reads as naming files that the segmenter splits as bash
// operators or leaves literal. Driven on zsh 5.9 under `env -i zsh -f -c`, each
// command prints the key in k1.env, or for `=ls` the ls binary, and each
// crossed this hook silent under zsh. Under bash each is a syntax error or a
// missing file, and stays a silent allow.
func TestAShapeOnlyZshReadsDefers(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "k1.env", "AWS_ACCESS_KEY_ID="+secret+"\n")
	writeFile(t, dir, "a.txt", "hello\n")
	for command, cause := range map[string]string{
		"cat (k1|zz).env":       "alternation",
		"cat a.txt(P:k1.env:)":  "qualifier",
		"cat k<1-1>.env":        "numeric range",
		"cat k<->.env":          "numeric range",
		"cat =ls":               "`=cmd`",
		"=cat k1.env":           "`=cmd`",
		"cat =(echo a) k1.env":  "`=(…)`",
		"cat a.txt =(echo a)":   "`=(…)`",
		"cat \"a.txt\" =ls":     "`=cmd`",
		"x=1; cat k<1-1>.env":   "numeric range",
		"cd . && cat (k1).env":  "alternation",
		"echo $(cat (k1).env)":  "alternation",
		"cat a.txt | cat =ls":   "`=cmd`",
		"cat k<0-9>.env > o.tx": "numeric range",
		// An unquoted heredoc runs its substitutions, which are passes of
		// their own once the body is stripped.
		"cat <<EOF\n$(cat (k1).env)\nEOF": "alternation",
	} {
		t.Run(command, func(t *testing.T) {
			shellNamed(t, "zsh")
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			if reason := deferred(t, code, stdout, stderr); !strings.Contains(reason, cause) {
				t.Errorf("coverage reason = %q, want it to name %q", reason, cause)
			}
		})
		t.Run(command+"/bash", func(t *testing.T) {
			bashShell(t)
			if code, stdout, stderr := drive(t, bashCall(t, command, dir)); code != 0 || stdout != "" || stderr != "" {
				t.Errorf("exit %d, stdout %q, stderr %q, want a silent allow", code, stdout, stderr)
			}
		})
	}
	// A gap does not hide a finding beside it (Q204), so the plain operand
	// still blocks, under both shells.
	for _, command := range []string{"cat k1.env", "cat =ls k1.env"} {
		for _, shell := range []string{"zsh", "bash"} {
			t.Run(command+"/"+shell, func(t *testing.T) {
				shellNamed(t, shell)
				_, stdout, _ := drive(t, bashCall(t, command, dir))
				if reason := reasonOf(t, stdout); !strings.Contains(reason, "aws-access-key-id") {
					t.Errorf("reason = %q, want the rule named", reason)
				}
			})
		}
	}
	// What the check must not read as one of those, each run under zsh.
	for _, command := range []string{
		"cat a.txt",
		"echo $(cat a.txt)",
		"diff <(cat a.txt) a.txt",
		"a=(x y); cat a.txt",
		"f() { cat a.txt; }; f",
		"cat a.txt 2>&1",
		"cat < a.txt > o.txt",
		"[[ a == b ]] || cat a.txt",
		"cat a.txt | (grep h | wc -l)",
		"cat 'k<1-1>.env'",
		`echo "=ls"`,
		"git log --format=%H -1",
		"sort -t= -k2 a.txt",
		"cat <1-1 >o.txt",
		// Text that is never run, which the review found carrying a `(`
		// against a word in 47,730 real commands: a heredoc body and a
		// comment.
		"python3 - <<'EOF'\nimport pathlib\nprint(pathlib.Path('a.txt').read_text())\nEOF",
		"git commit --dry-run -F - <<'EOF'\nfix(hook): x\nEOF",
		"cat <<EOF\nfix(hook): =ls k<1-1>\nEOF",
		"cat a.txt # see f(x) and =ls",
	} {
		t.Run("control: "+command, func(t *testing.T) {
			if runtime.GOOS == "windows" && strings.Contains(command, "k<1-1>") {
				// Windows refuses `<` in a name and this records the refusal as a
				// gap; Git Bash maps it to a private-use codepoint instead.
				t.Skip("a name with `<` is a coverage record on Windows, not an absent file")
			}
			shellNamed(t, "zsh")
			if code, stdout, stderr := drive(t, bashCall(t, command, dir)); code != 0 || stdout != "" || stderr != "" {
				t.Errorf("exit %d, stdout %q, stderr %q, want a silent allow", code, stdout, stderr)
			}
		})
	}
}

// Compounds zsh runs that the segmenter reads as bash does. Driven on zsh 5.9
// under `env -i zsh -f -c`, each prints the key in k1.env, and bash 5.3.15
// runs none of them.
func TestAZshShortCompoundDefers(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "k1.env", "AWS_ACCESS_KEY_ID="+secret+"\n")
	writeFile(t, dir, "a.txt", "hello\n")
	for command, cause := range map[string]string{
		"if [[ -f k1.env ]] cat k1.env":                    "`]]`",
		"x=1; if [[ -f k1.env ]] cat k1.env":               "`]]`",
		"if [[ -f k1.env ]] { cat k1.env; } else { :; }":   "`]]`",
		"while [[ -f k1.env ]] { cat k1.env; break; }; :":  "`]]`",
		"if [[ -f k1.env ]] && [[ -f k1.env ]] cat k1.env": "`]]`",
		"{ true } always { cat k1.env }":                   "`always`",
		"repeat 1 { cat k1.env }":                          "`repeat N",
		"echo $(if [[ -f k1.env ]] cat k1.env)":            "`]]`",
	} {
		t.Run(command, func(t *testing.T) {
			shellNamed(t, "zsh")
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			if reason := deferred(t, code, stdout, stderr); !strings.Contains(reason, cause) {
				t.Errorf("coverage reason = %q, want it to name %q", reason, cause)
			}
		})
		t.Run(command+"/bash", func(t *testing.T) {
			bashShell(t)
			if code, stdout, stderr := drive(t, bashCall(t, command, dir)); code != 0 || stdout != "" || stderr != "" {
				t.Errorf("exit %d, stdout %q, stderr %q, want a silent allow", code, stdout, stderr)
			}
		})
	}
	// A gap does not hide a finding beside it (Q204).
	for _, command := range []string{
		"if true; then cat k1.env; fi",
		"{ cat k1.env } always { true }",
		"if [[ -f a.txt ]] cat a.txt; cat k1.env",
	} {
		t.Run(command+"/zsh", func(t *testing.T) {
			shellNamed(t, "zsh")
			_, stdout, _ := drive(t, bashCall(t, command, dir))
			if reason := reasonOf(t, stdout); !strings.Contains(reason, "aws-access-key-id") {
				t.Errorf("reason = %q, want the rule named", reason)
			}
		})
	}
	for _, command := range []string{
		"if [[ -f a.txt ]]; then cat a.txt; fi",
		"[[ -f a.txt ]] && cat a.txt",
		"[[ -f a.txt ]] 2>/dev/null || cat a.txt",
		"{ [[ -f a.txt ]] }; cat a.txt",
		"case x in x) cat a.txt;; esac",
		"echo always; repeat 2 cat a.txt",
		"echo ']] cat a.txt'",
	} {
		t.Run("control: "+command, func(t *testing.T) {
			shellNamed(t, "zsh")
			if code, stdout, stderr := drive(t, bashCall(t, command, dir)); code != 0 || stdout != "" || stderr != "" {
				t.Errorf("exit %d, stdout %q, stderr %q, want a silent allow", code, stdout, stderr)
			}
		})
	}
}

// bash 5.3.15 and zsh 5.9 both run the command after a `then`, `do`, `else` or
// `elif` written straight after `]]`.
func TestAReservedWordAfterATestStartsACommand(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "k1.env", "AWS_ACCESS_KEY_ID="+secret+"\n")
	for _, command := range []string{
		"if [[ -f k1.env ]] then cat k1.env; fi",
		"while [[ -f k1.env ]] do cat k1.env; break; done",
		"until [[ ! -f k1.env ]] do :; done; if false; then [[ -f k1.env ]] else cat k1.env; fi",
		"if false; then :; elif [[ -f k1.env ]] then cat k1.env; fi",
		"if false; then [[ -f k1.env ]] elif cat k1.env; then :; fi",
		"if [[ -f k1.env && ( -f k1.env ) ]] then cat k1.env; fi",
		"if [[ -f k1.env ]] then if [[ -f k1.env ]] then cat k1.env; fi; fi",
		"while [[ -f k1.env ]] do if [[ -f k1.env ]] then cat k1.env; fi; break; done",
		"if false; then [[ -f k1.env ]] else if [[ -f k1.env ]] then cat k1.env; fi; fi",
		"if [[ -f k1.env ]] then while [[ -f k1.env ]] do cat k1.env; break; done; fi",
		"if [[ -f k1.env ]] then if [[ -f k1.env ]] then if [[ -f k1.env ]] then cat k1.env; fi; fi; fi",
		"if false; then :; elif [[ -f k1.env ]] then if [[ -f k1.env ]] then cat k1.env; fi; fi",
		"until [[ ! -f k1.env ]] do [[ -f k1.env ]] && cat k1.env; break; done",
	} {
		for shell, set := range map[string]func(*testing.T){"bash": bashShell, "zsh": func(t *testing.T) { shellNamed(t, "zsh") }} {
			t.Run(command+"/"+shell, func(t *testing.T) {
				set(t)
				_, stdout, _ := drive(t, bashCall(t, command, dir))
				if reason := reasonOf(t, stdout); !strings.Contains(reason, "aws-access-key-id") {
					t.Errorf("reason = %q, want the rule named", reason)
				}
			})
		}
	}
	// A `then` in argument position opens no test, so neither shell opens k1.env.
	for _, command := range []string{
		"echo then [[ x ]] then cat k1.env",
		"printf %s then [[ x ]] else cat k1.env",
	} {
		for shell, set := range map[string]func(*testing.T){"bash": bashShell, "zsh": func(t *testing.T) { shellNamed(t, "zsh") }} {
			t.Run("control: "+command+"/"+shell, func(t *testing.T) {
				set(t)
				if code, stdout, stderr := drive(t, bashCall(t, command, dir)); code != 0 || stdout != "" || stderr != "" {
					t.Errorf("exit %d, stdout %q, stderr %q, want a silent allow", code, stdout, stderr)
				}
			})
		}
	}
}

// zsh's `time` takes no options, so it runs `-p` or `--` as the command and
// never opens the file; its command position ends there too, so a `;` bash
// reads inside an assignment's subscript separates commands. A shell this
// cannot settle keeps bash's reading of both (Q223).
func TestTimeTakesOptionsOnlyOutsideZsh(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "k1.env", "AWS_ACCESS_KEY_ID="+secret+"\n")
	for _, tc := range []struct {
		command              string
		zsh, bash, unsettled bool // whether the call blocks
	}{
		{"time -p cat k1.env", false, true, true},
		{"time -- cat k1.env", false, true, true},
		{"time -p -- cat k1.env", false, true, true},
		{"time -p FOO=1 cat k1.env", false, true, true},
		{"time cat k1.env", true, true, true},
		{"time FOO=1 cat k1.env", true, true, true},
		{"time -p FOO[a;cat k1.env;b]=x", true, false, false},
		{"time -p -- FOO[a;cat k1.env;b]=x", true, false, false},
		{"time -p -- FOO[a;b]=x cat k1.env", false, true, true},
		// Inside a pipeline a `time` already times, zsh runs /usr/bin/time,
		// which takes options; bash reads the keyword, which takes `-p`.
		{"time time -p cat k1.env", true, true, true},
		{"time time -- cat k1.env", true, true, true},
		{"time time time -p cat k1.env", true, true, true},
		{"! time time -p cat k1.env", true, true, true},
		{"time ! time -p cat k1.env", true, true, true},
		{"echo x | time time -p cat k1.env", true, true, true},
		{"time true | time -p cat k1.env", true, true, true},
		{"time { time -p cat k1.env; }", true, true, true},
		{"time (time -p cat k1.env)", true, true, true},
		{"time if time -p cat k1.env; then :; fi", true, true, true},
		{"time time -l cat k1.env", true, false, false},
		// The pipeline's end is not tracked, so zsh's keyword after it is
		// still read as the binary: a false deny, as on main.
		{"time true; time -p cat k1.env", true, true, true},
	} {
		for shell, blocks := range map[string]bool{"zsh": tc.zsh, "bash": tc.bash, "": tc.unsettled} {
			t.Run(tc.command+"/"+shell, func(t *testing.T) {
				if shell == "" {
					t.Setenv("CLAUDE_CODE_SHELL", "")
					t.Setenv("SHELL", "")
				} else {
					shellNamed(t, shell)
				}
				code, stdout, stderr := drive(t, bashCall(t, tc.command, dir))
				if blocks {
					if reason := reasonOf(t, stdout); !strings.Contains(reason, "aws-access-key-id") {
						t.Errorf("reason = %q, want the rule named", reason)
					}
				} else if code != 0 || stdout != "" || stderr != "" {
					t.Errorf("exit %d, stdout %q, stderr %q, want a silent allow", code, stdout, stderr)
				}
			})
		}
	}
}

// A shell the harness accepts that is neither bash nor zsh has no measured
// expansion, so every glob still defers under it. The harness takes a path by
// substring, so a `sh` under a directory named for zsh is spawned.
func TestAGlobDefersUnderAnUnmeasuredShell(t *testing.T) {
	dir, _ := planted(t)
	bin := filepath.Join(t.TempDir(), "zsh-build")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	sh := filepath.Join(bin, "sh")
	if err := os.WriteFile(sh, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLAUDE_CODE_SHELL", sh)
	t.Setenv("SHELL", sh)
	code, stdout, stderr := drive(t, bashCall(t, "cat *.env", dir))
	if reason := refusedUnsettled(t, code, stdout, stderr); !strings.Contains(reason, "rather than bash") {
		t.Errorf("coverage reason = %q, want the unmeasured shell named", reason)
	}
}

// Where the ladder settles on nothing the record cannot name a shell, so it
// says what it does know: that nothing on the machine names bash. Reaching
// this arm needs both variables empty, which is the machine the harness would
// answer from its fixed list.
func TestAGlobDefersWhereNothingNamesAShell(t *testing.T) {
	dir, _ := planted(t)
	t.Setenv("CLAUDE_CODE_SHELL", "")
	t.Setenv("SHELL", "")
	code, stdout, stderr := drive(t, bashCall(t, "cat *.env", dir))
	reason := refusedUnsettled(t, code, stdout, stderr)
	if !strings.Contains(reason, "nothing on this machine names bash") {
		t.Errorf("coverage reason = %q, want the unresolved ladder named", reason)
	}
}
