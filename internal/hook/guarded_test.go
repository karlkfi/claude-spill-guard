package hook

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The class, in both directions, and the second table is the one that took the
// measurement.
//
// A sweep of 24,381 Bash calls and 521 Read calls over the seven days to
// 2026-09-04 found 29 reads of a `.claude/settings*.json` and 0 of every other
// member. So the entries below `settings` are not an oversight to be tidied up
// later: they are what a week of real sessions read, none of it a credential,
// and a build that refuses them is the one guarded.go argues against.
var (
	guardedPaths = []string{
		"/w/app/.env",
		"/w/app/.env.local",
		"/w/app/.env.production",
		"/home/k/.aws/credentials",
		"/home/k/.netrc",
		"/home/k/_netrc",
		"/home/k/.git-credentials",
		"/home/k/.docker/config.json",
		"/home/k/.kube/config",
		"/w/app/kubeconfig",
		"/w/app/staging.kubeconfig",
		// Every one of these opens the lowercase file on APFS.
		"/w/app/.ENV",
		"/w/app/.Env",
		"/w/app/.ENV.local",
		"/home/k/.AWS/credentials",
		"/home/k/.aws/Credentials",
		"/home/k/.NETRC",
		"/home/k/_NETRC",
		"/home/k/.Git-Credentials",
		"/home/k/.git-credentialſ",
		"/home/k/.Docker/config.json",
		"/home/k/.docker/Config.json",
		"/home/k/.KUBE/config",
		"/home/k/.Kube/config",
		"/home/k/.kube/Config",
		"/w/app/KUBECONFIG",
		"/w/app/staging.KUBECONFIG",
		"/home/k/.kube/conﬁg",
		"/w/app/kubeconﬁg",
		"/home/k/.docker/conﬁg.json",
		// İ has no fold, and APFS keeps it apart from i, so this is not
		// `.env.dist`.
		"/w/app/.env.dİst",
		// filepath.Dir cleans, so the parent is the one these land in.
		"/home/k/.aws/../.aws/credentials",
		"/home/k/.aws/./credentials",
		"/home/k/x/../.kube/config",
	}
	openPaths = []string{
		// Measured: 29 of 29 reads of these in a week, not one a credential.
		"/home/k/.claude/settings.json",
		"/w/app/.claude/settings.local.json",
		// Committed to hold placeholders.
		"/w/app/.env.example",
		"/w/app/.env.sample",
		"/w/app/.env.template",
		"/w/app/.env.dist",
		"/w/app/.env.EXAMPLE",
		"/w/app/.ENV.Sample",
		"/w/app/.env.diﬆ",
		// A suffix is a name somebody chose, not a convention.
		"/w/app/deploy.env",
		// Ordinary basenames that are only credentials under their own parent.
		"/w/app/credentials",
		"/w/app/config",
		"/w/app/config.json",
		"/w/app/notes.txt",
		// Spelled under a member's parent and landing outside it.
		"/home/k/.aws/../credentials",
		"/home/k/.docker/x/../../config.json",
	}
)

func TestTheGuardedClassIsExactlyTheseNames(t *testing.T) {
	for _, path := range guardedPaths {
		if class := guardedClass(path); class == "" {
			t.Errorf("guardedClass(%q) = \"\", want a class -- this path is "+
				"credentials by convention and a read of it is refused", path)
		}
	}
	for _, path := range openPaths {
		if class := guardedClass(path); class != "" {
			t.Errorf("guardedClass(%q) = %q, want \"\" -- refusing this path "+
				"fires on a read somebody meant to make", path, class)
		}
	}
}

// dotenv writes a file in the class holding nothing any rule matches, so a
// block over it can only be the path.
func dotenv(t *testing.T) (dir, name string) {
	t.Helper()
	dir = t.TempDir()
	name = ".env"
	if err := os.WriteFile(filepath.Join(dir, name), []byte("PORT=3000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, name
}

// The refusal, on both surfaces that open a file for themselves.
//
// The fixture holds `PORT=3000`, so nothing in it matches and the block cannot
// be a finding wearing a different hat. Before this the same call exited 0 in
// silence -- driven on a built binary against a fixture holding a real AWS
// secret access key, which no shipped rule matches either.
func TestAReadOfAGuardedPathIsRefusedOnItsShape(t *testing.T) {
	dir, name := dotenv(t)
	t.Run("Bash", func(t *testing.T) {
		code, stdout, stderr := drive(t, bashCall(t, "cat "+name, dir))
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
		}
		reason := reasonOf(t, stdout)
		if !strings.Contains(reason, "a dotenv file") {
			t.Errorf("the reason does not name the class: %q", reason)
		}
	})
	// `<>` opens fd 0 for reading, as `<` does.
	t.Run("Bash <>", func(t *testing.T) {
		code, stdout, stderr := drive(t, bashCall(t, "cat <>"+name, dir))
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
		}
		if reason := reasonOf(t, stdout); !strings.Contains(reason, "a dotenv file") {
			t.Errorf("the reason does not name the class: %q", reason)
		}
	})
	t.Run("Read", func(t *testing.T) {
		code, stdout, stderr := drive(t,
			`{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{"file_path":`+
				quote(t, filepath.Join(dir, name))+`}}`)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
		}
		reason := reasonOf(t, stdout)
		if !strings.Contains(reason, "a dotenv file") {
			t.Errorf("the reason does not name the class: %q", reason)
		}
	})
}

// The bar this had to clear, and the reason it is a pipeline property rather
// than a check on the path alone. A filter with a stage after it sends the
// names, so refusing it would fire on the careful form -- which shape.go
// measures as worse than no rule at all.
func TestAFilteredReadOfAGuardedPathIsNotRefused(t *testing.T) {
	dir, name := dotenv(t)
	// fd 2 carries none of the file, so where it goes changes nothing.
	for _, command := range []string{
		"cat " + name + " | cut -d= -f1",
		"cat " + name + " 2>err.log | cut -d= -f1",
		"cat " + name + " | sort 2>err.log | cut -d= -f1",
	} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if stdout != "" {
				t.Errorf("the filtered form was not allowed: %q", stdout)
			}
		})
	}
}

// A stage that copies the file around the filter is not the careful form, by
// shape.go's reading (Q258).
func TestAReadCopiedAroundTheFilterIsRefused(t *testing.T) {
	dir, name := dotenv(t)
	code, stdout, stderr := drive(t, bashCall(t, "cat "+name+" | tee /dev/stderr | cut -d= -f1", dir))
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if reason := reasonOf(t, stdout); !strings.Contains(reason, "a dotenv file") {
		t.Errorf("the reason does not name the class: %q", reason)
	}
}

// A group after the read is a stage like any other (Q275).
func TestAReadCopiedAroundTheFilterByAGroupIsRefused(t *testing.T) {
	dir, name := dotenv(t)
	for _, group := range []string{"{ tee /dev/stderr; }", "{ cat >&2; }"} {
		t.Run(group, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, "cat "+name+" | "+group+" | cut -d= -f1", dir))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if reason := reasonOf(t, stdout); !strings.Contains(reason, "a dotenv file") {
				t.Errorf("the reason does not name the class: %q", reason)
			}
		})
	}
}

// A read in a group of its own is judged as that group (Q284).
func TestAReadInAGroupCopiedAroundTheFilterIsRefused(t *testing.T) {
	dir, name := dotenv(t)
	for command, wantRefused := range map[string]bool{
		"{ cat " + name + "; } | { tee /dev/stderr; } | cut -d= -f1":           true,
		"true | { cat " + name + "; } | { cat >&2; } | cut -d= -f1":            true,
		"{ cat " + name + "; } | cut -d= -f1":                                  false,
		"true | { cat " + name + "; } | { cut -d= -f1; }":                      false,
		"{ ( cat " + name + " ) | tee /dev/stderr; } | cut -d= -f1":            true,
		"{ ( cat " + name + "; true ) | { tee /dev/stderr; }; } | cut -d= -f1": true,
		"( ( cat " + name + "; true ) | tee /dev/stderr ) | cut -d= -f1":       true,
		"{ ( cat " + name + "; true ) | cut -d= -f1; } | tee /dev/stderr":      false,
		"{ cat " + name + " |\ntee /dev/stderr; } | cut -d= -f1":               true,
		"{ echo $( cat " + name + " ) | tee /dev/stderr; } | cut -d= -f1":      true,
		"cat " + name + " |\ncut -d= -f1":                                      false,
		// A body is judged inside its substitution: an assignment, a `read`
		// or an error message takes the words somewhere a filter after the
		// group never sees.
		"echo $( cat " + name + " ) | cut -d= -f1":                                      true,
		"{ v=$( cat " + name + " ); echo \"$v\" >&2; } | cut -d= -f1":                   true,
		"{ v=$( cat " + name + " ); echo \"$v\" | tee /dev/stderr; } | cut -d= -f1":     true,
		"( v=$( cat " + name + " ); echo \"$v\" >&2 ) | cut -d= -f1":                    true,
		"true | { v=$( cat " + name + " ); echo \"$v\" >&2; } | cut -d= -f1":            true,
		"{ export v=$( cat " + name + " ); printenv v >&2; } | cut -d= -f1":             true,
		"{ declare v=$( cat " + name + " ); echo \"$v\" >&2; } | cut -d= -f1":           true,
		"{ read -r v < <( cat " + name + " ); echo \"$v\" >&2; } | cut -d= -f1":         true,
		"cat $( cat " + name + " ) | cut -d= -f1":                                       true,
		"{ v=$( cat " + name + " ); } | cut -d= -f1":                                    true,
		"{ v=$( cat " + name + " | cut -d= -f1 ); echo \"$v\" >&2; } | cut -d= -f1":     false,
		"{ echo $( cat " + name + " | cut -d= -f1 ) | tee /dev/stderr; } | cut -d= -f1": false,
		"{ cat " + name + "; } | { ( tee /dev/stderr ) | cut -d= -f1; }":                true,
		"cat " + name + " | { tee /dev/stderr | cut -d= -f1; }":                         true,
		"{ cat " + name + "; } | { cut -d= -f1 | sort; }":                               false,
	} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if refused := stdout != ""; refused != wantRefused {
				t.Errorf("refused = %v, want %v (stdout: %q)", refused, wantRefused, stdout)
			}
		})
	}
}

// A path is opened once and judged at every read of it (Q293).
func TestEveryReadOfAGuardedPathIsJudged(t *testing.T) {
	dir, name := dotenv(t)
	for command, wantRefused := range map[string]bool{
		"cat " + name + " | cut -d= -f1; cat " + name:                                                      true,
		"cat " + name + " | cut -d= -f1; cat " + name + " | tee /dev/stderr | cut -d= -f1":                 true,
		"true | { cat " + name + "; } | cut -d= -f1; ( cat " + name + " ) | tee /dev/stderr | cut -d= -f1": true,
		"cat " + name + " | cut -d= -f1; cat " + name + " | sort | cut -d= -f1":                            false,
		"cat " + name + " | cut -d= -f1; cat " + name + " | cut -d= -f1":                                   false,
		"{ cat " + name + "; } | cut -d= -f1; { cat " + name + "; } | cut -d= -f1":                         false,
	} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if refused := stdout != ""; refused != wantRefused {
				t.Errorf("refused = %v, want %v (stdout: %q)", refused, wantRefused, stdout)
			}
		})
	}
}

// Refused on a target the lexer reads as `>` rather than on the `>(…)` body,
// as the `env` twin is; pinned for the same reason (Q279).
func TestAReadIntoAProcessSubstitutionIsRefused(t *testing.T) {
	dir, name := dotenv(t)
	code, stdout, stderr := drive(t, bashCall(t, "cat "+name+" > >(cat >&2) | cut -d= -f1", dir))
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if reason := reasonOf(t, stdout); !strings.Contains(reason, "a dotenv file") {
		t.Errorf("the reason does not name the class: %q", reason)
	}
}

// A substitution on the filter reads the file too, as it reads the dump (Q274).
func TestAReadIntoASubstitutionOnTheFilterIsRefused(t *testing.T) {
	dir, name := dotenv(t)
	code, stdout, stderr := drive(t, bashCall(t, "cat "+name+` | cut -d"$(cat >&2)" -f1`, dir))
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if reason := reasonOf(t, stdout); !strings.Contains(reason, "a dotenv file") {
		t.Errorf("the reason does not name the class: %q", reason)
	}
}

// A copy to a file leaves the class behind it, absolute or relative: a later
// `cat copy.txt` is not a guarded path, and its contents match no rule (Q272).
func TestAReadCopiedToAFileIsRefused(t *testing.T) {
	dir, name := dotenv(t)
	for _, copy := range []string{filepath.Join(t.TempDir(), "copy.txt"), "copy.txt"} {
		t.Run(copy, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, "cat "+name+" | tee "+copy+" | cut -d= -f1", dir))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if reason := reasonOf(t, stdout); !strings.Contains(reason, "a dotenv file") {
				t.Errorf("the reason does not name the class: %q", reason)
			}
		})
	}
}

// And what the careful form keeps, which the environment case has nothing to
// keep. `env | cut` leaves the values unexamined because there was never a
// buffer; a filtered read of a file still opens it and still matches every
// rule against it, so the filtered form trades away the shape deny and nothing
// else. verdict.go's reason recommends it on the strength of this.
func TestAFilteredReadIsStillScanned(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"),
		[]byte("AWS_ACCESS_KEY_ID="+secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := drive(t, bashCall(t, "cat .env | cut -d= -f1", dir))
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if reason := reasonOf(t, stdout); !strings.Contains(reason, "aws-access-key-id") {
		t.Errorf("the filtered form was not scanned: %q", reason)
	}
}

// The reason has to say how far this reaches, because a reader who takes it
// for path protection will trust it further than it goes: internal/readers
// keys on the command, so an interpreter opening the same path is not refused
// and never will be.
func TestTheReasonStatesWhatItDoesNotReach(t *testing.T) {
	dir, name := dotenv(t)
	_, stdout, _ := drive(t, bashCall(t, "cat "+name, dir))
	reason := reasonOf(t, stdout)
	for _, want := range []string{"interpreter", "net for the accident"} {
		if !strings.Contains(reason, want) {
			t.Errorf("the reason does not say it stops at the readers it "+
				"knows (missing %q): %q", want, reason)
		}
	}
}

// An interpreter reading the same path, which is the cap stated above driven
// rather than asserted. It is a stated limitation and not a hole to widen
// into: Q87 drove the reader class and no new member landed.
func TestAnInterpreterReadingAGuardedPathIsNotReached(t *testing.T) {
	dir, name := dotenv(t)
	code, stdout, stderr := drive(t,
		bashCall(t, `python3 -c "print(open('`+name+`').read())"`, dir))
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if stdout != "" {
		t.Errorf("an interpreter read was refused, so the cap the reason "+
			"states is no longer true: %q", stdout)
	}
}

// The class refuses reads and says nothing about writes. A write to one of
// these changes what some other tool does, which is not a spill and is not
// this tool's goal -- and picking up the write control on the way past is how
// a scanner turns into a permissions system nobody asked it to be.
func TestAWriteToAGuardedPathIsNotRefused(t *testing.T) {
	dir, name := dotenv(t)
	code, stdout, stderr := drive(t, bashCall(t, "echo PORT=3001 > "+name, dir))
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if stdout != "" {
		t.Errorf("a write to a guarded path was refused: %q", stdout)
	}
}

// The hatch reaches it like every other block, which is what keeps a refusal
// with no way past it out of the tree. It downgrades to a confirmation rather
// than to an allow, so somebody is still told before the file leaves.
func TestAnOverrideDowngradesAGuardedPathRefusal(t *testing.T) {
	dir, name := dotenv(t)
	code, stdout, stderr := drive(t,
		bashCall(t, "SPILL_GUARD_OVERRIDE='reviewed, holds no credential' cat "+name, dir))
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	got := decision(t, stdout)
	out, ok := got["hookSpecificOutput"].(map[string]any)
	if !ok {
		t.Fatalf("stdout carries no PreToolUse verdict: %q", stdout)
	}
	if out["permissionDecision"] != "ask" {
		t.Errorf("permissionDecision = %v, want ask", out["permissionDecision"])
	}
}

// The redirect spelling walked past this refusal exactly as it walked past
// content matching -- driven 2026-09-04, `cat < .env` exit 0 silent where
// `cat .env` was refused. It is the same operand list now, so it is refused on
// the same test, and the filtered form keeps the same standing.
func TestAnInputRedirectOfAGuardedPathIsRefused(t *testing.T) {
	dir, name := dotenv(t)
	for _, command := range []string{"cat < " + name, "cat <" + name, "sort < " + name} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if reason := reasonOf(t, stdout); !strings.Contains(reason, "a dotenv file") {
				t.Errorf("the reason does not name the class: %q", reason)
			}
		})
	}
	t.Run("the filtered form is not refused", func(t *testing.T) {
		code, stdout, stderr := drive(t, bashCall(t, "cat < "+name+" | cut -d= -f1", dir))
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
		}
		if stdout != "" {
			t.Errorf("the filtered form was not allowed: %q", stdout)
		}
	})
}

// A reader that prints none of the file is not refused on its path, since
// nothing of the file crosses (Q298). The file is still opened and scanned.
func TestAReadThatPrintsNoneOfAGuardedPathIsNotRefused(t *testing.T) {
	dir, name := dotenv(t)
	for command, wantRefused := range map[string]bool{
		"grep -c PORT " + name:                                 false,
		"grep -q PORT " + name:                                 false,
		"grep -l PORT " + name:                                 false,
		"grep -L PORT " + name:                                 false,
		"grep --count PORT " + name:                            false,
		"wc -l " + name:                                        false,
		"wc -l < " + name:                                      false,
		"n=$(wc -l < " + name + ")":                            false,
		"diff -q " + name + " /dev/null":                       false,
		"cat " + name + " | cut -d= -f1; grep -c PORT " + name: false,

		"grep PORT " + name:                      true,
		"grep -o PORT " + name:                   true,
		"grep -c -o PORT " + name + " " + name:   false,
		"grep -n PORT " + name:                   true,
		"grep --colour PORT " + name:             true,
		"diff " + name + " /dev/null":            true,
		"grep -c PORT " + name + "; cat " + name: true,
		// GNU wc quotes each name in a list it cannot open, and cmp's
		// content-printing options are read as getopt_long reads them.
		"wc --files0-from=" + name:             true,
		"wc --files0=" + name:                  true,
		"wc --fi=" + name:                      true,
		"wc --files0-from=- < " + name:         true,
		"cmp --verb " + name + " /dev/null":    true,
		"cmp --print-b " + name + " /dev/null": true,
		"cmp " + name + " /dev/null":           false,
		"diff --bri " + name + " /dev/null":    false,
	} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if refused := strings.Contains(stdout, "a dotenv file"); refused != wantRefused {
				t.Errorf("refused = %v, want %v (stdout: %q)", refused, wantRefused, stdout)
			}
			if !wantRefused && stdout != "" {
				t.Errorf("stdout = %q, want nothing", stdout)
			}
		})
	}
}

// A guarded path reached through a variable the same string assigned. Before
// the resolver the operand was a coverage record and the file crossed; now the
// path resolves and meets the refusal like a literal one -- the direction the
// port's gain matters most in.
func TestAGuardedPathReachedThroughAVariableIsRefused(t *testing.T) {
	dir, name := dotenv(t)
	code, stdout, stderr := drive(t, bashCall(t, "SP="+filepath.ToSlash(dir)+"; cat $SP/"+name, t.TempDir()))
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if reason := reasonOf(t, stdout); !strings.Contains(reason, "a dotenv file") {
		t.Errorf("the reason does not name the class: %q", reason)
	}
}

// plant is writeFile for a name with directories in it.
func plant(t *testing.T, dir, rel, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, rel)), 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, dir, rel, content)
}

// promptAt drives a prompt from dir, and returns the block reason or "" when
// the prompt was allowed.
func promptAt(t *testing.T, dir, prompt string) string {
	t.Helper()
	code, stdout, stderr := drive(t, `{"hook_event_name":"UserPromptSubmit","cwd":`+
		quote(t, dir)+`,"prompt":`+quote(t, prompt)+`}`)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if stdout == "" {
		return ""
	}
	if got := decision(t, stdout); got["decision"] != "block" {
		t.Fatalf("decision = %v, want block: %q", got["decision"], stdout)
	}
	return reasonOf(t, stdout)
}

// An `@` token splices the file it names, so it is a read of that file and the
// class is refused on it. The fixtures match no rule, so a block is the path.
// Before this, `see @.env` exited 0 with empty stdout and stderr.
func TestAnAtTokenNamingAGuardedPathIsRefused(t *testing.T) {
	dir := t.TempDir()
	for _, rel := range []string{".env", ".env.local", ".aws/credentials",
		".netrc", ".git-credentials", ".docker/config.json", ".kube/config",
		"staging.kubeconfig", ".env.example", "deploy.env", ".aws/config"} {
		plant(t, dir, rel, "PORT=3000\n")
	}
	for _, rel := range []string{".env", ".env.local", ".aws/credentials",
		".netrc", ".git-credentials", ".docker/config.json", ".kube/config",
		"staging.kubeconfig"} {
		t.Run(rel, func(t *testing.T) {
			reason := promptAt(t, dir, "see @"+rel)
			class := guardedClass(filepath.Join(dir, rel))
			if !strings.Contains(reason, class) || !strings.Contains(reason, "splice it into the prompt") {
				t.Errorf("the reason does not refuse the splice on its class %q: %q", class, reason)
			}
		})
	}
	for _, rel := range []string{".env.example", "deploy.env", ".aws/config"} {
		t.Run(rel, func(t *testing.T) {
			if reason := promptAt(t, dir, "see @"+rel); reason != "" {
				t.Errorf("a token outside the class was refused: %q", reason)
			}
		})
	}
}

// A guarded name in another case, on each surface that opens a file. Each
// fixture is planted under the spelling the call uses, so the file exists on a
// case-sensitive volume too, and holds nothing a rule matches. Before the fold
// every one of these exited 0 in silence.
func TestAGuardedNameInAnotherCaseIsRefused(t *testing.T) {
	dir := t.TempDir()
	variants := map[string]string{
		".ENV":                "a dotenv file",
		".AWS/credentials":    "an AWS credentials file",
		".NETRC":              "a netrc file",
		".Git-Credentials":    "a git credential store",
		".Docker/config.json": "a Docker registry auth file",
		".kube/Config":        "a kubeconfig",
		"staging.KUBECONFIG":  "a kubeconfig",
		".kube/conﬁg":         "a kubeconfig",
	}
	for rel := range variants {
		plant(t, dir, rel, "PORT=3000\n")
	}
	plant(t, dir, ".env.EXAMPLE", "PORT=3000\n")
	for rel, class := range variants {
		t.Run("cat "+rel, func(t *testing.T) {
			_, stdout, _ := drive(t, bashCall(t, "cat "+rel, dir))
			if reason := reasonOf(t, stdout); !strings.Contains(reason, class) {
				t.Errorf("the reason does not name the class %q: %q", class, reason)
			}
		})
		t.Run("Read "+rel, func(t *testing.T) {
			_, stdout, _ := drive(t,
				`{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{"file_path":`+
					quote(t, filepath.Join(dir, rel))+`}}`)
			if reason := reasonOf(t, stdout); !strings.Contains(reason, class) {
				t.Errorf("the reason does not name the class %q: %q", class, reason)
			}
		})
		t.Run("@"+rel, func(t *testing.T) {
			if reason := promptAt(t, dir, "see @"+rel); !strings.Contains(reason, class) {
				t.Errorf("the reason does not name the class %q: %q", class, reason)
			}
		})
	}
	t.Run("the template stays out", func(t *testing.T) {
		if reason := promptAt(t, dir, "see @.env.EXAMPLE"); reason != "" {
			t.Errorf("a template in another case was refused: %q", reason)
		}
		_, stdout, _ := drive(t, bashCall(t, "cat .env.EXAMPLE", dir))
		if stdout != "" {
			t.Errorf("a template in another case was refused: %q", stdout)
		}
	})
}

// The README's live check: an empty `.env` holds nothing to match, so only the
// path can block it.
func TestAnAtTokenNamingAnEmptyDotenvIsRefused(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, ".env", "")
	if reason := promptAt(t, dir, "see @.env"); !strings.Contains(reason, "a dotenv file") {
		t.Errorf("an empty .env was not refused: %q", reason)
	}
}

// A token that will not resolve defers on its own, and beside a refused one it
// must not turn the block into no verdict, in either order.
func TestARefusedAtTokenBesideAGapStillBlocks(t *testing.T) {
	if runtime.GOOS == "windows" {
		// Opening a path under a regular file is ENOENT there, where POSIX
		// says ENOTDIR, so the token below is absent rather than a gap.
		t.Skip("@notes.txt/x defers only where opening a path under a file is ENOTDIR")
	}
	dir := t.TempDir()
	writeFile(t, dir, ".env", "PORT=3000\n")
	writeFile(t, dir, "notes.txt", "hello\n")
	code, stdout, stderr := drive(t, `{"hook_event_name":"UserPromptSubmit","cwd":`+
		quote(t, dir)+`,"prompt":"see @notes.txt/x"}`)
	deferred(t, code, stdout, stderr)
	for _, prompt := range []string{"see @notes.txt/x @.env", "see @.env @notes.txt/x"} {
		if reason := promptAt(t, dir, prompt); !strings.Contains(reason, "a dotenv file") {
			t.Errorf("%q: the refusal did not survive the gap: %q", prompt, reason)
		}
	}
}

// The reason names the path through named(), so a directory called after a
// key is withheld rather than sent.
func TestAnAtTokenRefusalDoesNotCarryAKeyShapedPath(t *testing.T) {
	dir := t.TempDir()
	plant(t, dir, secret+"/.env", "PORT=3000\n")
	code, stdout, stderr := drive(t, `{"hook_event_name":"UserPromptSubmit","cwd":`+
		quote(t, dir)+`,"prompt":"see @`+secret+`/.env"}`)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if strings.Contains(stdout+stderr, secret) {
		t.Errorf("the key-shaped path reached the output: %q %q", stdout, stderr)
	}
}

// A symlink into the class, on every surface that opens a file. Before this
// each call below exited 0 in silence -- driven 2026-11-28 on a binary built
// from 41e299f -- because membership was read off the name the call spelled
// and every one of these spells an ordinary name. The links cover both levels,
// the file and its parent, relative and absolute, and a template's name over a
// real dotenv, which the spelled check alone lets out.
func TestAGuardedPathReachedThroughASymlinkIsRefused(t *testing.T) {
	dir := t.TempDir()
	plant(t, dir, ".env", "PORT=3000\n")
	plant(t, dir, ".aws/credentials", "PORT=3000\n")
	plant(t, dir, "plain.txt", "PORT=3000\n")
	links := map[string]string{
		"app.cfg":      ".env",
		".env.example": ".env",
		"notes.txt":    ".aws/credentials",
		"awsdir":       ".aws",
		"mnt":          filepath.Join(dir, ".aws"),
		// EvalSymlinks hands back this spelling rather than the one on
		// disk, so only the fold gets it into the class.
		"upper.txt": ".AWS/Credentials",
		"link.txt":  "plain.txt",
	}
	for name, target := range links {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Skipf("no symlink here: %v", err)
		}
	}
	refused := map[string]string{
		"app.cfg":            "a dotenv file",
		".env.example":       "a dotenv file",
		"notes.txt":          "an AWS credentials file",
		"awsdir/credentials": "an AWS credentials file",
		"mnt/credentials":    "an AWS credentials file",
		"upper.txt":          "an AWS credentials file",
	}
	refusedAs := func(t *testing.T, reason, class string) {
		t.Helper()
		if !strings.Contains(reason, class+" reached through a symlink") {
			t.Errorf("the reason does not refuse it as %q through a symlink: %q", class, reason)
		}
	}
	for rel, class := range refused {
		if _, err := os.Stat(filepath.Join(dir, rel)); err != nil {
			// upper.txt dangles on a case-sensitive volume, and a dangling
			// link opens nothing.
			continue
		}
		t.Run("cat "+rel, func(t *testing.T) {
			_, stdout, _ := drive(t, bashCall(t, "cat "+rel, dir))
			refusedAs(t, reasonOf(t, stdout), class)
		})
		t.Run("Read "+rel, func(t *testing.T) {
			_, stdout, _ := drive(t,
				`{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{"file_path":`+
					quote(t, filepath.Join(dir, rel))+`}}`)
			refusedAs(t, reasonOf(t, stdout), class)
		})
		t.Run("@"+rel, func(t *testing.T) {
			refusedAs(t, promptAt(t, dir, "see @"+rel), class)
		})
		t.Run("Grep "+rel, func(t *testing.T) {
			_, stdout, _ := drive(t, grepToolCall(t, dir,
				map[string]string{"pattern": "PORT", "path": rel, "output_mode": "content"}))
			refusedAs(t, reasonOf(t, stdout), class)
		})
	}
	// The control: a link to an ordinary file is read like the file.
	t.Run("a link outside the class", func(t *testing.T) {
		if _, stdout, _ := drive(t, bashCall(t, "cat link.txt", dir)); stdout != "" {
			t.Errorf("cat of a link to an ordinary file was refused: %q", stdout)
		}
		if reason := promptAt(t, dir, "see @link.txt"); reason != "" {
			t.Errorf("@ of a link to an ordinary file was refused: %q", reason)
		}
	})
}
