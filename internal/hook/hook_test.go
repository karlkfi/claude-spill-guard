package hook

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/karlkfi/claude-spill-guard/internal/scan"
	"github.com/karlkfi/claude-spill-guard/internal/testvec"
)

// The credential every block assertion in this package is written against,
// loaded once in TestMain from the vectors file. A package-level var rather
// than a value each test loads: dozens of assertions read it, and threading a
// *testing.T through the name would rewrite all of them to say nothing new.
var secret string

// fatal adapts testvec's TB to TestMain, which has no *testing.T to fail. A
// vectors file this package cannot read takes the binary down where the problem
// is, since every assertion below would otherwise run against an empty string.
type fatal struct{}

func (fatal) Helper() {}

func (fatal) Fatalf(format string, args ...any) { panic(fmt.Sprintf(format, args...)) }

// drive runs the hook over one payload and hands back everything a caller of
// the process would see.
func drive(t *testing.T, payload string) (code int, stdout, stderr string) {
	t.Helper()
	isolateState(t)
	return driveRaw(payload)
}

// isolateState points the coverage log at a temp dir for the rest of the test.
//
// Without it the suite appends fixture reasons to whatever home the test
// runner has, which corrupts the developer's own log for the one thing it
// exists to answer. It is separate from driveRaw because t.Setenv must not be
// called from a goroutine, and withinDeadline runs the hook in one.
func isolateState(t *testing.T) {
	t.Helper()
	t.Setenv("XDG_STATE_HOME", t.TempDir())
}

// driveRaw is drive without the environment work, for the one caller that has
// already done it and cannot do it again from where it runs.
func driveRaw(payload string) (code int, stdout, stderr string) {
	var out, errs bytes.Buffer
	code = Run(strings.NewReader(payload), &out, &errs)
	return code, out.String(), errs.String()
}

// deferred asserts the call was deferred rather than decided -- exit 0 and no
// verdict on stdout, so the permission flow runs as if this hook were not
// installed -- and hands back the coverage reason recorded on stderr.
//
// The two halves both matter. An empty stdout alone is also what a clean scan
// produces, so a test that checked only that would pass if the coverage path
// stopped recording anything at all; the stderr line is what separates "read
// it, found nothing" from "could not read it".
func deferred(t *testing.T, code int, stdout, stderr string) string {
	t.Helper()
	if code != 0 {
		t.Fatalf("exit code = %d, want 0: a coverage failure defers (stderr: %q)", code, stderr)
	}
	// No decision, rather than no output. A notice may ride along -- an
	// allowed skip on the same call keeps the one it would have had -- and
	// that is not a verdict. What must be absent is anything that decides.
	if stdout != "" {
		got := decision(t, stdout)
		if _, ok := got["hookSpecificOutput"]; ok {
			t.Fatalf("stdout carries a PreToolUse verdict, want none: %q", stdout)
		}
		if _, ok := got["decision"]; ok {
			t.Fatalf("stdout carries a prompt block, want none: %q", stdout)
		}
	}
	line := strings.TrimSpace(stderr)
	if line == "" {
		t.Fatalf("stderr is empty, want the coverage record")
	}
	if !strings.HasPrefix(line, "spill-guard: ") {
		t.Fatalf("coverage line = %q, want it to open with the plugin name", line)
	}
	return line
}

// decision is the verdict on stdout, or a failure naming what was there.
func decision(t *testing.T, stdout string) map[string]any {
	t.Helper()
	var got map[string]any
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("stdout is not one JSON object: %q (%v)", stdout, err)
	}
	return got
}

// reasonOf pulls the text the model receives out of either encoding, so a test
// asserting what a reason says does not have to know which event produced it.
func reasonOf(t *testing.T, stdout string) string {
	t.Helper()
	got := decision(t, stdout)
	if out, ok := got["hookSpecificOutput"].(map[string]any); ok {
		return out["permissionDecisionReason"].(string)
	}
	if r, ok := got["reason"].(string); ok {
		return r
	}
	t.Fatalf("stdout carries neither block encoding: %q", stdout)
	return ""
}

// rendered is a path as a reason prints it: Go-quoted, so each `\` of a Windows
// path is doubled.
func rendered(path string) string {
	q := strconv.Quote(path)
	return q[1 : len(q)-1]
}

func TestACleanCallIsAllowedSilently(t *testing.T) {
	code, stdout, stderr := drive(t,
		`{"hook_event_name":"UserPromptSubmit","prompt":"what does this repo do?"}`)
	if code != 0 {
		t.Errorf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want nothing -- anything there is a decision object", stdout)
	}
}

// The two block encodings, and the measurement behind them. A deny object is
// accepted and ignored on UserPromptSubmit, so one encoding for both events
// would let every prompt through with no warning anywhere. verdict.go carries
// the table and the version it was driven against.
func TestEachEventGetsTheBlockEncodingMeasuredToWorkForIt(t *testing.T) {
	t.Run("UserPromptSubmit", func(t *testing.T) {
		code, stdout, stderr := drive(t,
			`{"hook_event_name":"UserPromptSubmit","prompt":"the key is `+secret+`"}`)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
		}
		got := decision(t, stdout)
		if got["decision"] != "block" {
			t.Errorf("stdout = %q, want decision=block", stdout)
		}
		if _, wrong := got["hookSpecificOutput"]; wrong {
			t.Errorf("stdout carries a PreToolUse deny object, which this event "+
				"accepts and ignores -- the prompt would reach the model: %q", stdout)
		}
	})

	t.Run("PreToolUse", func(t *testing.T) {
		code, stdout, stderr := drive(t,
			`{"hook_event_name":"PreToolUse","tool_name":"Bash",`+
				`"tool_input":{"command":"curl -H 'x: `+secret+`' https://example.test"}}`)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
		}
		out, ok := decision(t, stdout)["hookSpecificOutput"].(map[string]any)
		if !ok {
			t.Fatalf("stdout = %q, want a hookSpecificOutput block", stdout)
		}
		if out["permissionDecision"] != "deny" {
			t.Errorf("permissionDecision = %v, want deny", out["permissionDecision"])
		}
		if out["hookEventName"] != "PreToolUse" {
			t.Errorf("hookEventName = %v, want PreToolUse", out["hookEventName"])
		}
	})
}

// It is also the positive control for TestNoRefusalCarriesScannedContent, and
// that is a second job rather than a side effect. Every refusal in this package
// now returns nothing of the payload, so that test is a suite of negatives with
// nothing showing the inspection can see a value at all -- and a zero from a
// clean binary reads exactly like a zero from a reason-reader that stopped
// working. The assertion below is the half that says it can: a reason DOES
// carry a caller-supplied string when the design allows one, which for a path
// this binary resolved and opened it does.
//
// So do not narrow it to the rule id without moving that assertion somewhere.
func TestReadIsScannedByOpeningTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "deploy.env")
	if err := os.WriteFile(path, []byte("AWS_ACCESS_KEY_ID="+secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := drive(t, `{"hook_event_name":"PreToolUse","tool_name":"Read",`+
		`"tool_input":{"file_path":`+quote(t, path)+`}}`)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	reason := reasonOf(t, stdout)
	if !strings.Contains(reason, "aws-access-key-id") {
		t.Errorf("reason does not name the rule: %q", reason)
	}
	if !strings.Contains(reason, rendered(path)) {
		t.Errorf("reason does not name the file: %q", reason)
	}
}

// The reporting rule, and the one this file exists to keep honest: everything
// written here reaches the API, so a reason carrying the value would send the
// secret to the place the scanner exists to keep it away from.
func TestNoVerdictCarriesTheValue(t *testing.T) {
	for _, payload := range []string{
		`{"hook_event_name":"UserPromptSubmit","prompt":"` + secret + `"}`,
		`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"echo ` + secret + `"}}`,
	} {
		_, stdout, stderr := drive(t, payload)
		if stdout == "" {
			t.Fatalf("payload %q produced no verdict, so this asserts nothing", payload)
		}
		if strings.Contains(stdout, secret) || strings.Contains(stderr, secret) {
			t.Errorf("the verdict carries the value:\nstdout %q\nstderr %q", stdout, stderr)
		}
	}
}

// TestNoVerdictCarriesTheValue drives the paths that FOUND something. This is
// the other half: a call that lands on a refusal, with the secret somewhere in
// the payload. Those paths are the ones where nothing was examined, so a
// refusal that echoed the payload back would send the very thing it declined
// to scan -- and no test went near them until #43's reviewer said so.
//
// What a refusal may name is a path and an operand, both of which the design
// allows and both of which are decisions rather than accidents. What it must
// not carry is scanned content: a prompt body, a command string, or a file's
// contents.
// Its positive control is TestReadIsScannedByOpeningTheFile, which asserts a
// reason carries the path it names. Without that pairing every case here could
// pass against a reason-reader that had stopped seeing values, which is the
// shape this file spent a day finding in other people's tests and then in its
// own.
func TestNoRefusalCarriesScannedContent(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name    string
		payload string
	}{
		// The secret goes INSIDE the operand the refusal is about. The first
		// version of this case put it in a neighbouring segment -- `echo
		// <secret> && cat $UNSET` -- which passes whatever the refusal quotes,
		// so it could not fail for the shape that matters. Four resolve paths
		// were echoing the operand verbatim and this test said they were not.
		{"a variable in the operand",
			`{"hook_event_name":"PreToolUse","tool_name":"Bash","cwd":` + quote(t, dir) +
				`,"tool_input":{"command":"cat $HOME/` + secret + `"}}`},
		{"a glob in the operand",
			`{"hook_event_name":"PreToolUse","tool_name":"Bash","cwd":` + quote(t, dir) +
				`,"tool_input":{"command":"cat /secrets/` + secret + `*"}}`},
		{"another user's home in the operand",
			`{"hook_event_name":"PreToolUse","tool_name":"Bash","cwd":` + quote(t, dir) +
				`,"tool_input":{"command":"cat ~alice/` + secret + `"}}`},
		{"a relative operand after a directory change",
			`{"hook_event_name":"PreToolUse","tool_name":"Bash","cwd":` + quote(t, dir) +
				`,"tool_input":{"command":"cd /tmp && cat rel/` + secret + `"}}`},
		{"a relative operand with no cwd to resolve against",
			`{"hook_event_name":"PreToolUse","tool_name":"Bash",` +
				`"tool_input":{"command":"cat rel/` + secret + `"}}`},
		{"an indirectly named list",
			`{"hook_event_name":"PreToolUse","tool_name":"Bash","cwd":` + quote(t, dir) +
				`,"tool_input":{"command":"sort --files0-from=` + secret + `"}}`},
		// argv[0] is the way the leak survives naming the command: the reader
		// is found by basename, so the directories above it are free text.
		{"a secret in the reader's own argv[0]",
			`{"hook_event_name":"PreToolUse","tool_name":"Bash","cwd":` + quote(t, dir) +
				`,"tool_input":{"command":"/tmp/` + secret + `/cat $UNSET"}}`},
		{"a command string beside an unresolvable operand",
			`{"hook_event_name":"PreToolUse","tool_name":"Bash","cwd":` + quote(t, dir) +
				`,"tool_input":{"command":"echo ` + secret + ` && cat $UNSET"}}`},
		// The Read arm quoted its file_path where the Bash arm had stopped
		// quoting its operand -- same binary, same unresolved token, opposite
		// answers. `file_path` being a path by contract does not change what
		// happened to this one, which is nothing.
		{"a relative file_path on a Read",
			`{"hook_event_name":"PreToolUse","tool_name":"Read",` +
				`"tool_input":{"file_path":"rel/` + secret + `"}}`},
		{"a prompt on an event that cannot withhold",
			`{"hook_event_name":"PostToolUse","prompt":"` + secret + `"}`},
		{"a tool_input that does not decode",
			`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":"` + secret + `"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := drive(t, tc.payload)
			// The arm has to have produced something, or it asserts nothing.
			// Since 2026-09-05 most of these defer rather than block, so the
			// output that must be checked is the coverage record on stderr as
			// well as any verdict on stdout -- and a silent allow is still a
			// dead arm.
			if code == 0 && stdout == "" && strings.TrimSpace(stderr) == "" {
				t.Fatalf("the call was allowed silently, so this asserts nothing")
			}
			if strings.Contains(stdout, secret) || strings.Contains(stderr, secret) {
				t.Errorf("a refusal or coverage record carries the value:\nstdout %q\nstderr %q", stdout, stderr)
			}
		})
	}
}

// The one payload field a refusal echoes that is neither a path nor a rule id.
// Its length is not this binary's to assume, and the reason reaches the API.
func TestARefusalBoundsTheEventNameItEchoes(t *testing.T) {
	long := strings.Repeat("A", maxEventName*3)
	_, _, stderr := drive(t, `{"hook_event_name":"`+long+`"}`)
	if strings.Contains(stderr, long) {
		t.Errorf("the refusal echoed the whole event name: %q", stderr)
	}
	if !strings.Contains(stderr, long[:maxEventName]) {
		t.Errorf("stderr = %q, want it to name what arrived, clipped", stderr)
	}
}

// A file that is not there sends nothing, so recording it would claim a gap
// nobody has and hide the tool's own error. Every other read failure is a file
// that exists and went unchecked, which defers with a coverage record.
func TestAReadThatCannotBeCheckedDefersAndAMissingFileDoesNot(t *testing.T) {
	dir := t.TempDir()

	t.Run("absent", func(t *testing.T) {
		code, stdout, stderr := drive(t, `{"hook_event_name":"PreToolUse","tool_name":"Read",`+
			`"tool_input":{"file_path":`+quote(t, filepath.Join(dir, "gone.env"))+`}}`)
		if code != 0 || stdout != "" {
			t.Errorf("exit %d, stdout %q, want a silent 0 (stderr: %q)", code, stdout, stderr)
		}
	})

	// A directory rather than a mode-000 file: the read fails for every uid,
	// including the one CI runs as, so the control cannot pass by accident.
	t.Run("unreadable", func(t *testing.T) {
		code, stdout, stderr := drive(t, `{"hook_event_name":"PreToolUse","tool_name":"Read",`+
			`"tool_input":{"file_path":`+quote(t, dir)+`}}`)
		if reason := deferred(t, code, stdout, stderr); !strings.Contains(reason, "scan could not be completed") {
			t.Errorf("coverage reason = %q, want it to say the scan did not finish", reason)
		}
	})
}

// A payload shape the decoder cannot act on.
//
// The two halves part company here. A payload that does not decode at all --
// not JSON, no event, an event this binary cannot withhold at -- still blocks
// on exit 2: that is not a scanner failing to resolve an operand, it is the
// hook being invoked wrongly, and it is the signal that says a broken install
// is broken. It also carries no measured traffic; 0 of the 540 verdicts in the
// week to 2026-09-05 were this.
//
// A payload that decodes but names nothing scannable is an ordinary coverage
// failure and defers with a record.
func TestAPayloadThatCannotBeActedOnBlocksOrDefers(t *testing.T) {
	for _, tc := range []struct {
		name    string
		payload string
		// exit2 is true where there is no event to encode a decision object
		// in, which is the only thing left that blocks without one.
		exit2 bool
	}{
		{"not JSON", `{"hook_event_name":`, true},
		{"no event", `{"prompt":"hello"}`, true},
		{"an event that cannot withhold", `{"hook_event_name":"PostToolUse"}`, true},
		{"no prompt", `{"hook_event_name":"UserPromptSubmit"}`, false},
		{"no tool_name at all",
			`{"hook_event_name":"PreToolUse","tool_input":{"command":"echo hi"}}`, false},
		{"an empty tool_name",
			`{"hook_event_name":"PreToolUse","tool_name":"","tool_input":{}}`, false},
		{"no tool_input", `{"hook_event_name":"PreToolUse","tool_name":"Read"}`, false},
		{"tool_input is not an object",
			`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":"echo hi"}`, false},
		{"no file_path",
			`{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{}}`, false},
		{"no command",
			`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{}}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := drive(t, tc.payload)
			if tc.exit2 {
				if code != 2 {
					t.Errorf("exit code = %d, want 2 (stdout %q)", code, stdout)
				}
				if !strings.Contains(stderr, "spill-guard: blocked") {
					t.Errorf("stderr = %q, want a reason -- exit 2 sends it there", stderr)
				}
				return
			}
			if reason := deferred(t, code, stdout, stderr); !strings.Contains(reason, "scan could not be completed") {
				t.Errorf("coverage reason = %q, want it to say the scan did not finish", reason)
			}
		})
	}
}

// A newer Claude Code adding a field must not block every call in every
// session until this binary is upgraded, which is the opposite of what the
// ruleset loader does with an unknown field and the same argument reversed.
func TestAFieldThisBinaryDoesNotKnowIsTolerated(t *testing.T) {
	code, stdout, stderr := drive(t, `{"hook_event_name":"UserPromptSubmit",`+
		`"prompt":"hello","some_field_from_a_later_release":{"a":1}}`)
	if code != 0 || stdout != "" {
		t.Errorf("exit %d, stdout %q, want a silent 0 (stderr: %q)", code, stdout, stderr)
	}
}

// The scanned set is closed and named. A tool outside it is a hooks.json
// matcher wider than the scanner rather than a call to judge -- and this is
// the test that goes red when the two stop agreeing.
func TestAToolThisPackageDoesNotScanIsNotJudged(t *testing.T) {
	code, stdout, stderr := drive(t, `{"hook_event_name":"PreToolUse","tool_name":"Glob",`+
		`"tool_input":{"pattern":"**/*.env"}}`)
	if code != 0 || stdout != "" {
		t.Errorf("exit %d, stdout %q, want a silent 0 (stderr: %q)", code, stdout, stderr)
	}
}

// quote renders s as a JSON string, so a temp path with a backslash or a quote
// in it builds a payload rather than breaking one.
func quote(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// A relative path resolves against this process's directory and not the
// tool's, so an os.ReadFile miss here would be a hit there. Refusing costs
// nothing: driven against a live Claude Code on 2026-08-27, file_path arrived
// absolute even where the model had only named the file.
func TestAReadWithARelativePathDefers(t *testing.T) {
	code, stdout, stderr := drive(t, `{"hook_event_name":"PreToolUse","tool_name":"Read",`+
		`"tool_input":{"file_path":"secrets.env"}}`)
	if reason := deferred(t, code, stdout, stderr); !strings.Contains(reason, "relative file_path") {
		t.Errorf("coverage reason = %q, want it to name the relative path", reason)
	}
}

// The per-reason verdict Q74 decided. blocks() carries the argument for it; this
// pins both arms end to end, through the process a caller actually runs.
func TestAnUnreadBufferIsRecordedByTheReasonItWentUnread(t *testing.T) {
	read := func(t *testing.T, path string) (int, string, string) {
		t.Helper()
		return drive(t, `{"hook_event_name":"PreToolUse","tool_name":"Read",`+
			`"tool_input":{"file_path":`+quote(t, path)+`}}`)
	}

	t.Run("UTF-32 defers with a record", func(t *testing.T) {
		// A byte-order mark is a declaration the file makes about itself, so
		// this is text this build cannot read rather than a buffer something
		// inferred was not text. The content is innocuous on purpose: the block
		// has to come from the skip, and a secret in here would leave a reader
		// unable to say which of the two produced it.
		body := []byte{0xFF, 0xFE, 0x00, 0x00}
		for _, r := range "the quick brown fox" {
			body = append(body, byte(r), byte(r>>8), byte(r>>16), byte(r>>24))
		}
		path := filepath.Join(t.TempDir(), "notes.txt")
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr := read(t, path)
		reason := deferred(t, code, stdout, stderr)
		if !strings.Contains(reason, string(scan.SkippedUTF32)) {
			t.Errorf("the record does not say why the buffer went unread: %q", reason)
		}
		if !strings.Contains(reason, rendered(path)) {
			t.Errorf("the record does not name the file that went unread: %q", reason)
		}
		if strings.Contains(reason, "rule match") {
			t.Errorf("this is found()'s body, whose sentence claims a coverage "+
				"this call did not have: %q", reason)
		}
	})

	// The allowed arm, and the control beside it is what makes it a measurement.
	// Identical bytes without the leading NUL are scanned and blocked, so the
	// allow above is the skip rather than there being nothing in the file to
	// find -- which is the one other thing that would produce it.
	t.Run("a binary is allowed, and the same bytes without the NUL are not", func(t *testing.T) {
		body := "AWS_ACCESS_KEY_ID=" + secret + "\n"
		dir := t.TempDir()

		skipped := filepath.Join(dir, "core.dump")
		if err := os.WriteFile(skipped, append([]byte{0x00}, body...), 0o600); err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr := read(t, skipped)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
		}
		// Allowed, and no longer in silence. Both halves are asserted here
		// because either one alone passes for the wrong reason: a notice with
		// a decision object beside it is a block wearing a notice's text, and
		// an allow with nothing on stdout is the state this row was filed
		// about.
		got := decision(t, stdout)
		if _, ok := got["hookSpecificOutput"]; ok {
			t.Errorf("the binary skip carries a decision object, so it is not "+
				"allowed: %q", stdout)
		}
		message, ok := got["systemMessage"].(string)
		if !ok {
			t.Fatalf("stdout carries no systemMessage, so the allowed skip told "+
				"nobody: %q", stdout)
		}
		if !strings.Contains(message, string(scan.SkippedBinary)) {
			t.Errorf("the notice does not say why the buffer went unread: %q", message)
		}
		if !strings.Contains(message, rendered(skipped)) {
			t.Errorf("the notice does not name the file that went unread: %q", message)
		}
		if !strings.HasPrefix(message, "spill-guard: ") {
			t.Errorf("the notice does not open with the name of the hook that "+
				"emitted it, which is the only record a session keeps: %q", message)
		}

		control := filepath.Join(dir, "deploy.env")
		if err := os.WriteFile(control, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr = read(t, control)
		if code != 0 {
			t.Fatalf("control: exit code = %d, want 0 (stderr: %q)", code, stderr)
		}
		if stdout == "" {
			t.Fatal("the control was allowed too, so these bytes carry nothing " +
				"this ruleset matches and the arm above asserted nothing")
		}
		if reason := reasonOf(t, stdout); !strings.Contains(reason, "aws-access-key-id") {
			t.Errorf("the control blocks for some other reason than the key in it: %q", reason)
		}
	})
}

// The default arm, which is the half no fixture reaches: internal/scan can grow
// a skip reason without internal/hook being taught it, and a switch that let an
// unknown one through would allow a buffer nothing opened.
func TestASkipReasonThisPackageWasNotTaughtBlocks(t *testing.T) {
	if !blocks(scan.Skip("a reason internal/scan grew after this switch was written")) {
		t.Error("an unrecognised skip reason is allowed rather than recorded, which is the fail-open direction")
	}
	// The three it was taught, so a default arm wide enough to swallow them all
	// fails here rather than passing as a stricter policy.
	if blocks(scan.Scanned) {
		t.Error("a buffer the pipeline read is recorded as unread")
	}
	if blocks(scan.SkippedBinary) {
		t.Error("SkippedBinary is recorded; blocks() is where the argument against that lives")
	}
	if !blocks(scan.SkippedUTF32) {
		t.Error("SkippedUTF32 is not recorded")
	}
	// Q91's constant reaches the default arm on purpose rather than by
	// omission: it is a declared encoding, so it is recorded for the reason
	// SkippedUTF32 is, and there is no case for it because the default
	// already gives that answer. Asserted here so the reasoning is exercised
	// and not merely written down -- adding a case returning false would leave
	// every other assertion in this test green.
	if !blocks(scan.SkippedUTF16Binary) {
		t.Error("SkippedUTF16Binary is not recorded; a declared encoding whose " +
			"decoded text is binary is still a buffer that declared itself text")
	}
}

// utf16bom is a UTF-16 buffer with its mark, for the pin below. The first
// character is deliberately not U+0000: FF FE 00 00 is the UTF-32LE mark and
// takes a different branch, which is a different assertion.
func utf16bom(t *testing.T, s string, bigEndian bool) []byte {
	t.Helper()
	out := []byte{0xFF, 0xFE}
	if bigEndian {
		out = []byte{0xFE, 0xFF}
	}
	for _, u := range utf16.Encode([]rune(s)) {
		if bigEndian {
			out = append(out, byte(u>>8), byte(u))
		} else {
			out = append(out, byte(u), byte(u>>8))
		}
	}
	return out
}

// The population that used to satisfy blocks()' description of what blocks and
// be allowed anyway. A UTF-16 mark declares the buffer text; internal/scan
// decodes it and finds a U+0000 in the sniff window. That returned
// SkippedBinary, which this package allows, so declaration and decoded content
// disagreed and the decoded side won.
//
// The predecessor of this test pinned that, said it pinned what the tree did
// rather than what it should do, and named the row that would rewrite it. This
// is the rewrite: internal/scan returns SkippedUTF16Binary now, which reaches
// blocks() as a reason it was never taught and blocks on the default arm.
//
// Nothing about the decode changed. The buffer is still classified binary and
// still classified so on its decoded content -- what it also carries now is
// that an encoding was declared before that check ran, which is the fact this
// package's verdict was always keyed on and the one the old constant dropped.
func TestADeclaredUTF16BufferWithANULIsRecorded(t *testing.T) {
	read := func(t *testing.T, path string) (int, string, string) {
		t.Helper()
		return drive(t, `{"hook_event_name":"PreToolUse","tool_name":"Read",`+
			`"tool_input":{"file_path":`+quote(t, path)+`}}`)
	}
	// Both marks, because the decode stage has an arm for each and they are only
	// the same constant today. A split that fixed one and missed the other would
	// leave a little-endian-only pin green with half the class still crossing.
	for _, mark := range []struct {
		name      string
		bigEndian bool
	}{{"UTF-16LE", false}, {"UTF-16BE", true}} {
		t.Run(mark.name, func(t *testing.T) {
			dir := t.TempDir()
			body := "# notes\nAWS_ACCESS_KEY_ID=" + secret + "\n"

			nulled := filepath.Join(dir, "declared.env")
			withNUL := utf16bom(t, "# notes\n\x00AWS_ACCESS_KEY_ID="+secret+"\n", mark.bigEndian)
			if err := os.WriteFile(nulled, withNUL, 0o600); err != nil {
				t.Fatal(err)
			}
			code, stdout, stderr := read(t, nulled)
			// The record, not just the fact of one. What this buffer's user
			// can act on is being told the encoding and that the decoded text
			// is what held the NUL; the undeclared class's phrase would tell
			// them their file is binary, which for a PowerShell-written .env
			// it is not.
			record := deferred(t, code, stdout, stderr)
			if !strings.Contains(record, string(scan.SkippedUTF16Binary)) {
				t.Errorf("the record is %q, and it does not name the declared "+
					"UTF-16 skip", record)
			}

			// The control, and it is what stops the assertion above being
			// satisfied by a buffer with nothing in it to find: the same text
			// without the U+0000 is decoded, scanned, and blocked on the key.
			control := filepath.Join(dir, "control.env")
			if err := os.WriteFile(control, utf16bom(t, body, mark.bigEndian), 0o600); err != nil {
				t.Fatal(err)
			}
			code, stdout, stderr = read(t, control)
			if code != 0 {
				t.Fatalf("control: exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if stdout == "" {
				t.Fatal("the control was allowed too, so this UTF-16 text carries " +
					"nothing the ruleset matches and the assertion above asserted nothing")
			}
			if reason := reasonOf(t, stdout); !strings.Contains(reason, "aws-access-key-id") {
				t.Errorf("the control blocks for some other reason than the key in it: %q", reason)
			}
		})
	}
}

// The Read arm's directory case, told apart from a fifo for bash.go's reason.
// Before the guard the OS error said `is a directory`; the refusal replaced it
// and has to say at least as much.
func TestAReadCallNamingADirectorySaysSo(t *testing.T) {
	dir := t.TempDir()
	code, stdout, stderr := drive(t, `{"hook_event_name":"PreToolUse",`+
		`"tool_name":"Read","tool_input":{"file_path":`+quote(t, dir)+`}}`)
	if reason := deferred(t, code, stdout, stderr); !strings.Contains(reason, "names a directory") {
		t.Errorf("coverage reason = %q, want it to name the directory case", reason)
	}
}

// A call carrying both kinds of skip: the recorded one is recorded, and the
// allowed one keeps the notice it would have had on its own.
//
// partition() is still the branch under test, and since 2026-09-05 the two
// halves go to different places -- the blocking skip to the coverage record on
// stderr, the allowed one to the person via systemMessage. That split is the
// thing that can regress quietly: a recorded buffer sorted into the allowed
// pile would appear in the notice and nowhere else, which reads as the hook
// having looked. So this drives a Bash command naming two files at once -- one
// UTF-32, which is a coverage failure, and one binary, which alone is only
// noticed.
func TestARecordedSkipAndAnAllowedOneGoToDifferentChannels(t *testing.T) {
	dir := t.TempDir()

	declared := filepath.Join(dir, "notes.txt")
	body := []byte{0xFF, 0xFE, 0x00, 0x00}
	for _, r := range "the quick brown fox" {
		body = append(body, byte(r), byte(r>>8), byte(r>>16), byte(r>>24))
	}
	if err := os.WriteFile(declared, body, 0o600); err != nil {
		t.Fatal(err)
	}
	image := filepath.Join(dir, "logo.png")
	if err := os.WriteFile(image, append([]byte{0x00}, "not a real png"...), 0o600); err != nil {
		t.Fatal(err)
	}

	payload := `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":` +
		strconv.Quote("cat "+filepath.ToSlash(declared)+" "+filepath.ToSlash(image)) + `}}`
	code, stdout, stderr := drive(t, payload)
	record := deferred(t, code, stdout, stderr)
	if !strings.Contains(record, string(scan.SkippedUTF32)) {
		t.Errorf("the coverage record does not name the reason that produced it: %q", record)
	}
	if !strings.Contains(record, rendered(declared)) {
		t.Errorf("the coverage record does not name the buffer it is for: %q", record)
	}
	// The allowed buffer is not in the coverage record, which is unread()'s
	// list. Naming a skip that is not a coverage gap there would make the
	// record useless for the thing it is swept for.
	if strings.Contains(record, rendered(image)) {
		t.Errorf("the coverage record names a buffer that is not a gap: %q", record)
	}
	// And the allowed one still reaches the person, on the channel it always
	// used. Losing this is the quiet direction: the call proceeds either way.
	if stdout == "" {
		t.Fatalf("no notice at all, so the allowed skip went unreported")
	}
	got := decision(t, stdout)
	msg, ok := got["systemMessage"].(string)
	if !ok {
		t.Fatalf("stdout carries no systemMessage: %q", stdout)
	}
	if !strings.Contains(msg, rendered(image)) {
		t.Errorf("the notice does not name the buffer nothing read: %q", msg)
	}
}

// The binary skip is a cost trade, and on a prompt there is nothing left to
// trade: the harness splices an `@` target into the model's context carrying
// the whole file, NUL and all, so declining to match it buys a faster verdict
// on a call that is letting the credential past.
//
// The three arms are one measurement. The prompt blocks; a Read of the same
// bytes is still allowed, which is what says the change is coverage on one
// surface rather than the binary verdict moving; and a binary target with
// nothing in it is still allowed, which is what would catch the raw pass
// blocking on ordinary content.
func TestABinaryPromptTargetIsMatchedWhereAReadOfItIsNot(t *testing.T) {
	dir := t.TempDir()
	planted := filepath.Join(dir, "heap.dump")
	body := "AWS_ACCESS_KEY_ID=" + secret + "\n"
	if err := os.WriteFile(planted, append([]byte{0x00}, body...), 0o600); err != nil {
		t.Fatal(err)
	}
	quiet := filepath.Join(dir, "quiet.dump")
	if err := os.WriteFile(quiet, append([]byte{0x00}, "no credentials here\n"...), 0o600); err != nil {
		t.Fatal(err)
	}
	prompt := func(t *testing.T, path string) (int, string, string) {
		t.Helper()
		return drive(t, `{"hook_event_name":"UserPromptSubmit","prompt":`+
			quote(t, "look at @"+path)+`}`)
	}

	t.Run("the prompt blocks and names the rule", func(t *testing.T) {
		code, stdout, stderr := prompt(t, planted)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
		}
		if stdout == "" {
			t.Fatal("the prompt was allowed in silence, so a file whose bytes " +
				"cross whole went unmatched")
		}
		reason := reasonOf(t, stdout)
		if !strings.Contains(reason, "aws-access-key-id") {
			t.Errorf("the block does not name the rule that fired: %q", reason)
		}
		if !strings.Contains(reason, rendered(planted)) {
			t.Errorf("the block does not name the file it read: %q", reason)
		}
	})

	t.Run("a Read of the same file is still allowed", func(t *testing.T) {
		code, stdout, stderr := drive(t, `{"hook_event_name":"PreToolUse",`+
			`"tool_name":"Read","tool_input":{"file_path":`+quote(t, planted)+`}}`)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
		}
		got := decision(t, stdout)
		if _, ok := got["hookSpecificOutput"]; ok {
			t.Fatalf("the Read surface now blocks a binary file, which is the "+
				"verdict moving rather than the coverage: %q", stdout)
		}
		message, ok := got["systemMessage"].(string)
		if !ok {
			t.Fatalf("stdout carries no systemMessage: %q", stdout)
		}
		if !strings.Contains(message, string(scan.SkippedBinary)) {
			t.Errorf("the notice does not carry the reason the Read surface "+
				"still declines: %q", message)
		}
	})

	t.Run("a binary target with nothing in it is still allowed", func(t *testing.T) {
		code, stdout, stderr := prompt(t, quiet)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
		}
		got := decision(t, stdout)
		if _, ok := got["decision"]; ok {
			t.Fatalf("the raw pass blocked a buffer holding nothing this "+
				"ruleset names: %q", stdout)
		}
		message, ok := got["systemMessage"].(string)
		if !ok {
			t.Fatalf("stdout carries no systemMessage, so a buffer nothing "+
				"decoded was reported as read: %q", stdout)
		}
		// The reason has to be the one that says a raw pass happened. Reading
		// SkippedBinary here would mean the prompt took the Read surface's
		// entry point and the arm above passed for some other reason.
		if !strings.Contains(message, string(scan.ScannedRaw)) {
			t.Errorf("the notice does not say the buffer was matched raw: %q", message)
		}
	})
}

// TestMain points the coverage log at a temp directory for every test in this
// package.
//
// A coverage failure appends to $XDG_STATE_HOME, so without this the suite
// writes fixture reasons into the developer's own log. That is not a tidiness
// point: the log exists to answer "which resolver limitation costs the most",
// and 126 of the first 180 records on this machine were temp-dir paths from
// test runs, which is an answer to nothing.
//
// TestMain rather than a per-test helper because the helper is the thing that
// gets forgotten. This package reaches hook.Run through drive and driveRaw, and a future test
// that calls it another way is covered here and would not be there.
func TestMain(m *testing.M) {
	secret = testvec.Load(fatal{}).Get(fatal{}, "aws-access-key-id")
	dir, err := os.MkdirTemp("", "spill-guard-teststate")
	if err != nil {
		panic(err)
	}
	if err := os.Setenv("XDG_STATE_HOME", dir); err != nil {
		panic(err)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}
