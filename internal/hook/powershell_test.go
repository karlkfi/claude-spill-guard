package hook

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func powershellCall(t *testing.T, command, cwd string) string {
	t.Helper()
	return `{"hook_event_name":"PreToolUse","tool_name":"PowerShell","cwd":` +
		quote(t, cwd) + `,"tool_input":{"command":` + quote(t, command) + `}}`
}

// The command string is what this surface reads, so a key in it blocks.
func TestAKeyInAPowerShellCommandBlocks(t *testing.T) {
	code, stdout, stderr := drive(t, powershellCall(t, "Write-Output "+secret, t.TempDir()))
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	if !strings.Contains(reasonOf(t, stdout), "aws-access-key-id") {
		t.Errorf("reason does not name the rule: %q", stdout)
	}
}

// The arm check-hook-harness.py drives on windows-latest, and the spellings
// beside it. Before this every one of them deferred with the key unread.
// longPath is dir without 8.3 short names, whose `~` is outside the alphabet a
// PowerShell command is read in. Windows' temporary directory carries one.
func longPath(t *testing.T, dir string) string {
	t.Helper()
	long, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	return long
}

func TestAPowerShellReaderOverAPlantedFileBlocks(t *testing.T) {
	dir, name := planted(t)
	writeFile(t, dir, "16", "AWS_ACCESS_KEY_ID="+secret+"\n")
	writeFile(t, dir, "2024-notes.txt", "AWS_ACCESS_KEY_ID="+secret+"\n")
	for _, command := range []string{
		"Get-Content " + name,
		"GET-CONTENT " + name,
		"gc " + name,
		"cat " + name,
		"type " + name,
		"Get-Content -Path " + name,
		"Get-Content -Path:" + name,
		"Get-Content -LiteralPath " + name + " -TotalCount 5",
		"Get-Content -Raw " + name,
		"Select-String AKIA " + name,
		"sls -Pattern AKIA -Path " + name,
		"Get-Content " + name + " | Select-Object -First 5",
		"Get-Content " + filepath.Join(longPath(t, dir), name),
		"Write-Output hi; Get-Content " + name,
		"Write-Output hi\nGet-Content " + name,
		// A number-shaped word names the file it spells.
		"Get-Content 16",
		"Get-Content 2024-notes.txt",
		// A gap elsewhere in the call does not hide the finding beside it.
		"Get-Content " + name + "; git status",
	} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, powershellCall(t, command, dir))
			if code != 0 {
				t.Fatalf("exit %d, stderr %q", code, stderr)
			}
			if got := verdictOf(t, stdout); got != "deny" {
				t.Fatalf("permissionDecision = %q, want deny", got)
			}
			if !strings.Contains(reasonOf(t, stdout), "aws-access-key-id") {
				t.Errorf("reason does not name the rule: %q", stdout)
			}
		})
	}
}

// What every PowerShell call cost before: a record, on a call this can now read
// whole. A word that names no file -- a pattern, a count -- opens nothing.
func TestAPowerShellCallThisReadsWholeIsAllowedWithNoRecord(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "notes.txt", "nothing here\n")
	for _, command := range []string{
		"Get-Content notes.txt",
		"Select-String TODO notes.txt",
		"Get-Content notes.txt -Tail 5 | Sort-Object | Measure-Object",
		"Get-ChildItem",
		"dir -Recurse",
		"Get-ChildItem env: | Select-Object Name",
		"Write-Output hello",
	} {
		t.Run(command, func(t *testing.T) {
			allowed(t, powershellCall(t, command, dir))
			if got := readCoverage(t); len(got) != 0 {
				t.Errorf("coverage records = %+v, want none", got)
			}
		})
	}
}

// Everything this does not read defers with a record and opens nothing,
// including a key in the file it names: the alphabet and the tables are the
// whole of what this claims to read.
func TestAPowerShellCallThisCannotReadDefersAndIsRecorded(t *testing.T) {
	dir, name := planted(t)
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, dir, "notes.txt", "nothing here\n")
	for _, command := range []string{
		`Get-Content "` + name + `"`,
		"Get-Content '" + name + "'",
		"Get-Content $f",
		"Get-Content deploy.*",
		"& gc " + name,
		"Get-Content " + name + " 2>&1",
		"Get-Content `" + name,
		"Get-Content –Path " + name,
		"Get-Content --% " + name,
		// These two read notes.txt and record the word they cannot place.
		"Get-Content -- notes.txt",
		"Get-Content notes.txt || Write-Output x",
		"Get-Content " + name + " # comment",
		"git status",
		// A command this has no table for may change directory.
		"Set-Location sub; Get-Content " + name,
		"Get-ChildItem | Select-String AKIA",
		"Get-Content env:AWS_SECRET_ACCESS_KEY",
		"Get-Content C:" + name,
		"Get-Content sub",
		"Get-Content",
		"Get-ChildItem variable:",
		// An alternate data stream, not the file: the key in the file is not
		// what this sends, so it is not read either.
		"Get-Content " + name + " -Stream x",
		"Get-Content notes.txt -St x",
		"gc notes.txt -STREAM:x",
	} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, powershellCall(t, command, dir))
			deferred(t, code, stdout, stderr)
			got := readCoverage(t)
			if len(got) != 1 || got[0].Tool != ToolPowerShell {
				t.Fatalf("coverage records = %+v, want one for %s", got, ToolPowerShell)
			}
		})
	}
}

// A relative word needs a directory to resolve against, and a payload with
// none is a gap rather than this process's own directory.
func TestAPowerShellReaderWithNoWorkingDirectoryDefers(t *testing.T) {
	code, stdout, stderr := drive(t,
		`{"hook_event_name":"PreToolUse","tool_name":"PowerShell","tool_input":{"command":"Get-Content notes.txt"}}`)
	deferred(t, code, stdout, stderr)
}

// A payload with no command is one nobody can act on. Falling through as an
// empty string would read as a clean scan of nothing.
func TestAPowerShellCallWithNoCommandDoesNotPassAsClean(t *testing.T) {
	code, stdout, stderr := drive(t, `{"hook_event_name":"PreToolUse","tool_name":"PowerShell","tool_input":{}}`)
	deferred(t, code, stdout, stderr)
	if !strings.Contains(stderr, "names no command") {
		t.Errorf("stderr = %q", stderr)
	}
}

// guarded.go's refusal, with a remedy a session that has no Git Bash can run.
func TestAPowerShellReadOfAGuardedPathIsRefused(t *testing.T) {
	dir, name := dotenv(t)
	for _, command := range []string{"Get-Content " + name, "type " + name, "Write-Output x | gc " + name} {
		t.Run(command, func(t *testing.T) {
			_, stdout, _ := drive(t, powershellCall(t, command, dir))
			if got := verdictOf(t, stdout); got != "deny" {
				t.Fatalf("permissionDecision = %q, want deny", got)
			}
			reason := reasonOf(t, stdout)
			if !strings.Contains(reason, "a dotenv file") || !strings.Contains(reason, "ForEach-Object") {
				t.Errorf("the reason does not name the class and the PowerShell remedy: %q", reason)
			}
			if strings.Contains(reason, "cut -d=") {
				t.Errorf("the reason names a Bash remedy to a PowerShell session: %q", reason)
			}
		})
	}
}

// A stage after the read is the careful form, and is not refused: the file is
// still opened and scanned, so a key in it still blocks.
func TestAFilteredPowerShellReadOfAGuardedPathIsScannedNotRefused(t *testing.T) {
	dir, _ := dotenv(t)
	allowed(t, powershellCall(t, "Get-Content .env | Select-Object -First 1", dir))

	keyed := t.TempDir()
	writeFile(t, keyed, ".env", "AWS_ACCESS_KEY_ID="+secret+"\n")
	_, stdout, _ := drive(t, powershellCall(t, "Get-Content .env | Select-Object -First 1", keyed))
	if !strings.Contains(reasonOf(t, stdout), "aws-access-key-id") {
		t.Errorf("a key in the filtered read was not found: %q", stdout)
	}
}

// shape.go's refusal, and its bar: the form with a stage after it passes.
func TestAPowerShellEnvironmentDumpIsRefusedOnItsShape(t *testing.T) {
	for _, command := range []string{"Get-ChildItem env:", "gci Env:\\", "dir env:/", "ls -Path env:", "Get-ChildItem -Path:env:"} {
		t.Run(command, func(t *testing.T) {
			_, stdout, _ := drive(t, powershellCall(t, command, t.TempDir()))
			if got := verdictOf(t, stdout); got != "deny" {
				t.Fatalf("permissionDecision = %q, want deny", got)
			}
			reason := reasonOf(t, stdout)
			if !strings.Contains(reason, "Get-ChildItem env: | Select-Object Name") {
				t.Errorf("the reason does not name the PowerShell filtered form: %q", reason)
			}
			if strings.Contains(reason, "printenv") {
				t.Errorf("the reason names a Bash remedy to a PowerShell session: %q", reason)
			}
		})
	}
}

// The PowerShell hatch is a leading assignment statement, and the files the
// command after it names are still read.
func TestThePowerShellOverrideDowngradesABlockToAConfirmation(t *testing.T) {
	dir, name := planted(t)
	_, stdout, _ := drive(t, powershellCall(t, "Get-Content "+name, dir))
	if got := verdictOf(t, stdout); got != "deny" {
		t.Fatalf("without it: permissionDecision = %q, want deny", got)
	}
	code, stdout, stderr := drive(t,
		powershellCall(t, "$env:SPILL_GUARD_OVERRIDE='the key names are what I need'; Get-Content "+name, dir))
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if got := verdictOf(t, stdout); got != "ask" {
		t.Errorf("with it: permissionDecision = %q, want ask", got)
	}
	reason := reasonOf(t, stdout)
	if !strings.Contains(reason, "aws-access-key-id") || !strings.Contains(reason, name) {
		t.Errorf("the confirmation does not name the rule and the file: %q", reason)
	}
}

// Only the exact shape arms. A key in the command text is what tells an armed
// hatch from one that is not, since every spelling here falls outside the
// alphabet and leaves no file read.
func TestOnlyTheExactPowerShellSpellingArmsTheOverride(t *testing.T) {
	cmd := "Write-Output " + secret
	for _, tc := range []struct{ name, command, want string }{
		{"exact", "$env:SPILL_GUARD_OVERRIDE='why'; " + cmd, "ask"},
		{"spaced", "  $env:SPILL_GUARD_OVERRIDE = 'why' ;" + cmd, "ask"},
		{"double quotes", `$env:SPILL_GUARD_OVERRIDE="why"; ` + cmd, "deny"},
		{"doubled quote", "$env:SPILL_GUARD_OVERRIDE='it''s fine'; " + cmd, "deny"},
		{"newline", "$env:SPILL_GUARD_OVERRIDE='why'\n" + cmd, "deny"},
		{"other case", "$ENV:spill_guard_override='why'; " + cmd, "deny"},
		{"after the command", cmd + "; $env:SPILL_GUARD_OVERRIDE='why'; Write-Output done", "deny"},
		{"second statement", "$x=1; $env:SPILL_GUARD_OVERRIDE='why'; " + cmd, "deny"},
		{"bash spelling", "SPILL_GUARD_OVERRIDE=why " + cmd, "deny"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, stdout, _ := drive(t, powershellCall(t, tc.command, t.TempDir()))
			if got := verdictOf(t, stdout); got != tc.want {
				t.Errorf("permissionDecision = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAPowerShellOverrideWithNoReasonIsNotAnOverride(t *testing.T) {
	dir, name := planted(t)
	_, stdout, _ := drive(t, powershellCall(t, "$env:SPILL_GUARD_OVERRIDE=''; Get-Content "+name, dir))
	if got := verdictOf(t, stdout); got != "deny" {
		t.Errorf("permissionDecision = %q, want deny", got)
	}
	if reason := reasonOf(t, stdout); !strings.Contains(reason, "says nothing about why") {
		t.Errorf("the block does not say what is missing: %q", reason)
	}
}

// The prefix is stripped before the alphabet check, so what follows it is read
// as it would be alone: plain words get a verdict, anything else defers.
func TestThePowerShellOverrideIsInertOnACallThatDefers(t *testing.T) {
	dir := t.TempDir()
	for _, command := range []string{
		"Get-Content $f",
		"$env:SPILL_GUARD_OVERRIDE='why'; Get-Content $f",
	} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, powershellCall(t, command, dir))
			deferred(t, code, stdout, stderr)
		})
	}
	writeFile(t, dir, "notes.txt", "nothing here but prose\n")
	allowed(t, powershellCall(t, "$env:SPILL_GUARD_OVERRIDE='checked by hand'; Get-Content notes.txt", dir))
}

// The assignment may outlive the call in the tool's shell. That is harmless
// only because the hook never reads the environment, which this pins.
func TestThePowerShellOverrideIsNotReadFromTheEnvironment(t *testing.T) {
	dir, name := planted(t)
	t.Setenv(overrideVar, "set by an earlier call")
	_, stdout, _ := drive(t, powershellCall(t, "Get-Content "+name, dir))
	if got := verdictOf(t, stdout); got != "deny" {
		t.Errorf("permissionDecision = %q, want deny", got)
	}
}

// PowerShell ends a single-quoted string on U+2018 to U+201B as well as `'`,
// so a reason holding one would carry the statements after it out of reach
// of the strip. Each of these defers unread, as it does with no hatch at all.
func TestACurlyQuoteInTheReasonDoesNotHideARead(t *testing.T) {
	dir, name := planted(t)
	for _, tc := range []struct{ name, command string }{
		{"U+2019 twice", "$env:SPILL_GUARD_OVERRIDE='a\u2019; Get-Content " + name + "; \u2019b';"},
		{"U+2019 then a later statement", "$env:SPILL_GUARD_OVERRIDE='a\u2019; Get-Content " + name + "'; Write-Output ok"},
		{"U+2018", "$env:SPILL_GUARD_OVERRIDE='a\u2018; Get-Content " + name + "; Write-Output \u2018b';"},
		{"U+201A and U+201B", "$env:SPILL_GUARD_OVERRIDE='a\u201a; Get-Content " + name + "; \u201bb';"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := drive(t, powershellCall(t, tc.command, dir))
			deferred(t, code, stdout, stderr)
		})
	}
}
