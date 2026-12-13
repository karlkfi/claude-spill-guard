package hook

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/karlkfi/claude-spill-guard/internal/scan"
	"github.com/karlkfi/claude-spill-guard/internal/version"
)

// readCoverage returns the records written under the isolated state dir.
func readCoverage(t *testing.T) []coverage {
	t.Helper()
	dir := os.Getenv("XDG_STATE_HOME")
	if dir == "" {
		t.Fatal("the state dir is not isolated, so this would read the real log")
	}
	raw, err := os.ReadFile(filepath.Join(dir, "spill-guard", "coverage.jsonl"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatal(err)
	}
	var out []coverage
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if line == "" {
			continue
		}
		var c coverage
		if err := json.Unmarshal([]byte(line), &c); err != nil {
			t.Fatalf("coverage line is not JSON: %q (%v)", line, err)
		}
		out = append(out, c)
	}
	return out
}

// The record is the whole point of deferring rather than allowing. A gap
// nobody can see is a gap nobody fixes, so this pins that the file sink
// receives what the stderr line says -- the two are written together and only
// one of them survives the session.
func TestACoverageFailureIsWrittenToTheLog(t *testing.T) {
	was := version.Version
	version.Version = "9.8.7"
	t.Cleanup(func() { version.Version = was })
	dir := t.TempDir()
	code, stdout, stderr := drive(t, bashCall(t, "wc -l $SOME_VAR", dir))
	deferred(t, code, stdout, stderr)

	got := readCoverage(t)
	if len(got) != 1 {
		t.Fatalf("wrote %d records, want 1", len(got))
	}
	if got[0].Event != string(PreToolUse) {
		t.Errorf("event = %q, want %q", got[0].Event, PreToolUse)
	}
	if got[0].Tool != "Bash" {
		t.Errorf("tool = %q, want Bash", got[0].Tool)
	}
	if !strings.Contains(got[0].Reason, "expands at run time") {
		t.Errorf("reason = %q, want the unresolvable operand", got[0].Reason)
	}
	if got[0].Time.IsZero() {
		t.Error("the record carries no timestamp, so a trend cannot be read from it")
	}
	// Set rather than read back, so a record that ignored the build's version
	// and wrote a constant cannot pass.
	if got[0].Version != version.Version {
		t.Errorf("version = %q, want the build's %q", got[0].Version, version.Version)
	}
}

// The control for the test above: a call the scanner could read writes nothing.
//
// Without this, a sink that logged every call would pass -- and a log that
// records everything answers nothing, which is the failure mode a coverage
// log has rather than the one a scanner has.
func TestACleanCallWritesNoCoverageRecord(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(path, []byte("nothing interesting here\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := drive(t, bashCall(t, "cat notes.txt", dir))
	if code != 0 || stdout != "" || strings.TrimSpace(stderr) != "" {
		t.Fatalf("exit %d, stdout %q, stderr %q, want a silent allow", code, stdout, stderr)
	}
	if got := readCoverage(t); len(got) != 0 {
		t.Errorf("a clean call wrote %d coverage record(s): %+v", len(got), got)
	}
}

// A finding is not a coverage failure, and must not be logged as one.
//
// The log is swept to decide what the resolver should learn to read. A rule
// match is the scanner working, so a record for it would inflate the very
// number the log exists to drive down -- and it would put a matched file's
// path in a file the finding path deliberately keeps values out of.
func TestAFindingIsNotLoggedAsACoverageFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "deploy.env")
	if err := os.WriteFile(path, []byte("AWS_ACCESS_KEY_ID="+secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, _ := drive(t, bashCall(t, "cat deploy.env", dir))
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 with a deny object", code)
	}
	if reason := reasonOf(t, stdout); !strings.Contains(reason, "aws-access-key-id") {
		t.Fatalf("reason = %q, want the finding -- otherwise this asserts nothing", reason)
	}
	if got := readCoverage(t); len(got) != 0 {
		t.Errorf("a finding wrote %d coverage record(s): %+v", len(got), got)
	}
}

// The record must not carry the value, for the reason no verdict may: this
// file is on disk and a path is not a secret, but the reasons are composed
// from the same strings the API sees. The operand is the one field that
// could carry it, so an operand the ruleset matches is withheld.
//
// The key is split across two assignments, because the command string is
// scanned now and `cat $HOME/<key>` blocks on it before any record is written
// (TestAFindingBlocksWhereAnOperandCouldNotBeResolved). Assembled by
// substitution, the key is in the operand and in no buffer the scan reads,
// which is the case withheld is for.
func TestACoverageRecordCarriesNoScannedValue(t *testing.T) {
	dir := t.TempDir()
	command := "A=" + secret[:10] + "; B=" + secret[10:] + "; wc -l $HOME/$A$B"
	code, stdout, stderr := drive(t, bashCall(t, command, dir))
	deferred(t, code, stdout, stderr)
	got := readCoverage(t)
	if len(got) != 1 {
		t.Fatalf("wrote %d records, want 1", len(got))
	}
	if strings.Contains(got[0].Reason, secret) {
		t.Errorf("the coverage record carries the value: %q", got[0].Reason)
	}
	if len(got[0].Operands) != 0 {
		t.Errorf("the coverage record carries the operand holding the value: %q",
			got[0].Operands)
	}
}

// An os error's text holds the path it was given, so a reason wrapping one
// repeated a key the path carried: on stderr, which rides into the transcript,
// and in the log. Before Q248 every arm here put the key on both. No arm can
// write the key whole where a call's own text is scanned: that blocks before
// anything is opened (TestAKeyInACallsOwnStringsBlocks). So Bash assembles or
// globs it, a NUL takes the binary skip, and the clean names below pin the rest.
func TestACoverageRecordCarriesNoPathItCouldNotOpen(t *testing.T) {
	bashShell(t)
	dir := t.TempDir()
	shut := filepath.Join(dir, "shut")
	if err := os.Mkdir(shut, 0o000); err != nil {
		t.Fatal(err)
	}
	leaf := filepath.Join(dir, "leaf")
	if err := os.Mkdir(leaf, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(leaf, secret), []byte("x\n"), 0o000); err != nil {
		t.Fatal(err)
	}
	// Root opens both and Windows ignores the modes, so those arms read a file
	// and record nothing, which is not this case failing but it never running.
	opens := runtime.GOOS == "windows" || os.Geteuid() == 0
	read := func(path string) string {
		return `{"hook_event_name":"PreToolUse","tool_name":"Read","cwd":` + quote(t, dir) +
			`,"tool_input":{"file_path":` + quote(t, path) + `}}`
	}
	grep := func(path string) string {
		return grepToolCall(t, dir, map[string]string{
			"pattern": "foo", "path": path, "output_mode": "content"})
	}
	nul := filepath.Join(dir, secret+"\x00x")
	for _, tc := range []struct {
		name, payload string
		needsMode     bool
	}{
		{"Read, a NUL in the path", read(nul), false},
		{"Grep, a NUL in the path", grep(nul), false},
		{"Bash, an assembled path that will not stat", bashCall(t,
			"A="+secret[:10]+"; B="+secret[10:]+"; cat shut/$A$B", dir), true},
		{"Bash, a globbed file that will not open", bashCall(t, "cat leaf/*", dir), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.needsMode && opens {
				t.Skip("nothing stops this path being opened here")
			}
			before := len(readCoverage(t))
			code, stdout, stderr := drive(t, tc.payload)
			deferred(t, code, stdout, stderr)
			got := readCoverage(t)
			if len(got) != before+1 {
				t.Fatalf("wrote %d records, want 1", len(got)-before)
			}
			if strings.Contains(stdout, secret) || strings.Contains(stderr, secret) {
				t.Errorf("a stream carries the key:\nstdout %q\nstderr %q", stdout, stderr)
			}
			if s := fmt.Sprintf("%+v", got[before]); strings.Contains(s, secret) {
				t.Errorf("the record carries the key: %s", s)
			}
		})
	}
	// The other half: the reason names the failure and the operand keeps the
	// path, which is where a person finds it.
	sealed := filepath.Join(dir, "sealed.txt")
	if err := os.WriteFile(sealed, []byte("x\n"), 0o000); err != nil {
		t.Fatal(err)
	}
	unstat := filepath.Join(shut, "plain")
	for _, tc := range []struct{ name, payload, want string }{
		{"Read, will not stat", read(unstat), unstat},
		{"Read, will not open", read(sealed), sealed},
		{"Grep, will not stat", grep(unstat), unstat},
		{"Grep, will not open", grep(sealed), sealed},
		{"Bash, will not stat", bashCall(t, "cat shut/plain", dir), unstat},
		{"Bash, will not open", bashCall(t, "cat sealed.txt", dir), sealed},
	} {
		t.Run(tc.name+", the operand keeps a path no rule matches", func(t *testing.T) {
			if opens {
				t.Skip("nothing stops this path being opened here")
			}
			before := len(readCoverage(t))
			code, stdout, stderr := drive(t, tc.payload)
			reason := deferred(t, code, stdout, stderr)
			if strings.Contains(stderr, dir) {
				t.Errorf("stderr names the path: %q", stderr)
			}
			if !strings.Contains(reason, fs.ErrPermission.Error()) {
				t.Errorf("reason = %q, want the failure", reason)
			}
			got := readCoverage(t)
			if len(got) != before+1 {
				t.Fatalf("wrote %d records, want 1", len(got)-before)
			}
			if ops := got[before].Operands; len(ops) != 1 || ops[0] != tc.want {
				t.Errorf("operands = %q, want the path", ops)
			}
		})
	}
}

// A call's own strings are text it carries, so a key in one blocks whatever the
// path turns out to be. Before Q247 every keyed arm exited 0: no verdict on the
// ones that opened or were absent, a record on the ones that would not open.
func TestAKeyInACallsOwnStringsBlocks(t *testing.T) {
	dir := t.TempDir()
	notes := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(notes, []byte("nothing here\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	read := func(value string) string {
		return `{"hook_event_name":"PreToolUse","tool_name":"Read","cwd":` + quote(t, dir) +
			`,"tool_input":{"file_path":` + quote(t, value) + `}}`
	}
	grep := func(field, mode, path string) func(string) string {
		return func(value string) string {
			fields := map[string]string{"pattern": "foo", "output_mode": mode, field: value}
			if path != "" {
				fields["path"] = path
			}
			return grepToolCall(t, dir, fields)
		}
	}
	absent := filepath.Join(dir, "absent")
	// Each holds the key as a name, so the path is the only place it is written.
	opens := filepath.Join(dir, "opens")
	for _, sub := range []string{opens, filepath.Join(dir, "isdir", secret)} {
		if err := os.MkdirAll(sub, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(opens, secret), []byte("nothing here\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sealed := filepath.Join(dir, "sealed")
	if err := os.Mkdir(sealed, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sealed, secret), []byte("x\n"), 0o000); err != nil {
		t.Fatal(err)
	}
	shut := filepath.Join(dir, "shut")
	if err := os.Mkdir(shut, 0o000); err != nil {
		t.Fatal(err)
	}
	device := filepath.Join(dir, "device")
	if err := os.Mkdir(device, 0o700); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink(os.DevNull, filepath.Join(device, secret)); err != nil {
			t.Fatal(err)
		}
	}
	under := func(parent string) func(string) string {
		return func(v string) string { return read(filepath.Join(parent, v)) }
	}
	// Windows ignores the modes and has no /dev/null to link, and root opens
	// anything, so those arms would read a file rather than the case they name.
	unshut := runtime.GOOS == "windows" || os.Geteuid() == 0
	for _, tc := range []struct {
		name, label string
		call        func(string) string
		skip        bool
	}{
		{name: "Read, a file that opens", label: filePathLabel, call: under(opens)},
		{name: "Read, a directory", label: filePathLabel, call: under(filepath.Join(dir, "isdir"))},
		{name: "Read, not a regular file", label: filePathLabel, call: under(device), skip: runtime.GOOS == "windows"},
		{name: "Read, will not stat", label: filePathLabel, call: under(shut), skip: unshut},
		{name: "Read, will not open", label: filePathLabel, call: under(sealed), skip: unshut},
		{name: "Grep glob, count over a directory", label: "<glob>", call: grep("glob", "count", dir)},
		{name: "Grep glob, content over a file", label: "<glob>", call: grep("glob", "content", notes)},
		{name: "Grep type, count over a directory", label: "<type>", call: grep("type", "count", dir)},
		{name: "Grep path, absent, count", label: "<path>", call: func(v string) string {
			return grep("path", "count", "")(filepath.Join(absent, v))
		}},
		{name: "Grep path, absent, content", label: "<path>", call: func(v string) string {
			return grep("path", "content", "")(filepath.Join(absent, v))
		}},
		{name: "Read, absent", label: filePathLabel, call: under(absent)},
		{name: "Read, relative", label: filePathLabel, call: read},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.skip {
				t.Skip("nothing stops this path being opened here")
			}
			code, stdout, stderr := drive(t, tc.call(secret))
			if code != 0 || stdout == "" {
				t.Fatalf("exit %d, stdout %q, stderr %q, want a deny", code, stdout, stderr)
			}
			if got := verdictOf(t, stdout); got != "deny" {
				t.Fatalf("permissionDecision = %q, want deny", got)
			}
			reason := reasonOf(t, stdout)
			if !strings.Contains(reason, `"aws-access-key-id"`) || !strings.Contains(reason, tc.label) {
				t.Errorf("reason = %q, want the rule in %s", reason, tc.label)
			}
			if strings.Contains(stdout, secret) || strings.Contains(stderr, secret) {
				t.Error("the verdict carries the value")
			}
			if got := readCoverage(t); len(got) != 0 {
				t.Errorf("a block wrote %d coverage record(s): %+v", len(got), got)
			}
		})
		t.Run(tc.name+", nothing in it", func(t *testing.T) {
			_, stdout, _ := drive(t, tc.call("docs"))
			if stdout != "" && verdictOf(t, stdout) == "deny" {
				t.Errorf("a clean value was refused: %q", stdout)
			}
		})
	}
}

// A glob opens a file whose name the model has never seen, so a verdict naming
// that file is where the key in the name would first reach the API. Before Q248
// every arm here printed it. The rule or the skip reason still has to be there,
// or the arm reached nothing.
func TestAVerdictWithholdsAFileNameARuleMatches(t *testing.T) {
	bashShell(t)
	dir := t.TempDir()
	put := func(sub string, content []byte) string {
		t.Helper()
		if err := os.Mkdir(filepath.Join(dir, sub), 0o700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, sub, secret)
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	hot := put("hot", []byte("AWS_ACCESS_KEY_ID="+secret+"\n"))
	put("bin", []byte("\x00binary\n"))
	put("u32", append([]byte{0xFF, 0xFE, 0, 0}, 't', 0, 0, 0))
	glued := func(sub, name string) {
		t.Helper()
		if err := os.Mkdir(filepath.Join(dir, sub), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, sub, name),
			[]byte("AWS_ACCESS_KEY_ID="+secret+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	glued("after", secret+"_accessKeys.csv")
	glued("before", "creds_"+secret+".csv")
	if err := os.MkdirAll(filepath.Join(dir, "env", secret), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "env", secret, ".env"), []byte("A=b\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, payload, want string }{
		{"Bash, a finding", bashCall(t, "cat hot/*", dir), "aws-access-key-id"},
		{"Bash, a key before a `_`", bashCall(t, "cat after/*", dir), "aws-access-key-id"},
		{"Bash, a key after a `_`", bashCall(t, "cat before/*", dir), "aws-access-key-id"},
		{"Bash, a binary", bashCall(t, "cat bin/*", dir), string(scan.SkippedBinary)},
		{"Bash, a guarded path", bashCall(t, "cat env/*/.env", dir), "a dotenv file"},
		{"Read, a finding", `{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{"file_path":` +
			quote(t, hot) + `}}`, "aws-access-key-id"},
		{"Grep, a finding", grepToolCall(t, dir, map[string]string{
			"pattern": "x", "path": hot, "output_mode": "content"}), "aws-access-key-id"},
		{"Bash, UTF-32, on the record", bashCall(t, "cat u32/*", dir), string(scan.SkippedUTF32)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := len(readCoverage(t))
			_, stdout, stderr := drive(t, tc.payload)
			if !strings.Contains(stdout+stderr, tc.want) {
				t.Fatalf("want %q, so this reached nothing:\nstdout %q\nstderr %q", tc.want, stdout, stderr)
			}
			if !strings.Contains(stdout+stderr, withheldLabel) {
				t.Errorf("no stand-in for the name:\nstdout %q\nstderr %q", stdout, stderr)
			}
			if strings.Contains(stdout, secret) || strings.Contains(stderr, secret) {
				t.Errorf("a stream carries the key:\nstdout %q\nstderr %q", stdout, stderr)
			}
			if s := fmt.Sprintf("%+v", readCoverage(t)[before:]); strings.Contains(s, secret) {
				t.Errorf("the log carries the key: %s", s)
			}
		})
	}
}

// The working directory is a path the record carries too.
func TestACoverageRecordWithholdsACWDARuleMatches(t *testing.T) {
	dir := filepath.Join(t.TempDir(), secret)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := drive(t, bashCall(t, "wc -l $SOME_VAR", dir))
	deferred(t, code, stdout, stderr)
	got := readCoverage(t)
	if len(got) != 1 {
		t.Fatalf("wrote %d records, want 1", len(got))
	}
	if got[0].CWD != "" {
		t.Errorf("the record keeps the cwd: %q", got[0].CWD)
	}
	if s := fmt.Sprintf("%+v", got[0]); strings.Contains(s, secret) {
		t.Errorf("the record carries the key: %s", s)
	}
}

// A walk that fails on an operand still scans what it collected first, and a
// finding there blocks. Before Q204 every arm here exited 0 with no verdict:
// the failure returned no buffers, so a key beside an unresolvable operand
// crossed unread. The operand itself still goes unread, so the verdict says
// it stops short, and no coverage record is written beside a block.
func TestAFindingBlocksWhereAnOperandCouldNotBeResolved(t *testing.T) {
	dir := t.TempDir()
	keyfile := filepath.Join(dir, "notes.cfg")
	if err := os.WriteFile(keyfile, []byte("id="+secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// No cwd on the prompts, so a relative `@` token cannot be resolved --
	// real payloads carry one, which is why the row calls this synthetic.
	prompt := func(text string) string {
		return `{"hook_event_name":"UserPromptSubmit","prompt":` + quote(t, text) + `}`
	}
	for _, tc := range []struct {
		name, payload, label string
	}{
		{"prompt text beside an unresolved token",
			prompt("here " + secret + " and @notes.txt"), promptLabel},
		{"prompt file resolved ahead of an unresolved token",
			prompt("see @" + keyfile + " and @other.txt"), keyfile},
		{"command string beside an unresolved operand",
			bashCall(t, "echo "+secret+"; cat $X", dir), commandLabel},
		{"file operand resolved ahead of an unresolved one",
			bashCall(t, "cat notes.cfg $X", dir), keyfile},
		// The walk goes on past the failure, so what comes after it is read
		// too, and not only what came first.
		{"prompt file after an unresolved token",
			prompt("see @other.txt and @" + keyfile), keyfile},
		{"file operand after an unresolved one",
			bashCall(t, "cat $X; cat notes.cfg", dir), keyfile},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := drive(t, tc.payload)
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 with a block (stderr: %q)", code, stderr)
			}
			if stdout == "" {
				t.Fatal("no verdict: the text beside the failed operand was not scanned")
			}
			reason := reasonOf(t, stdout)
			if want := `"aws-access-key-id" at byte`; !strings.Contains(reason, want) ||
				!strings.Contains(reason, fmt.Sprintf("%q", tc.label)) {
				t.Errorf("reason = %q, want %s in %q", reason, want, tc.label)
			}
			// The notice rides the reason on a prompt and its own field on a
			// tool call; carry decides, and either way the person sees it.
			notice := reason
			if m, ok := decision(t, stdout)["systemMessage"].(string); ok {
				notice = m
			}
			if !strings.Contains(notice, partlyRead) {
				t.Errorf("the verdict does not say part of the call went unread: %q", stdout)
			}
			if strings.Contains(stdout, secret) || strings.Contains(stderr, secret) {
				t.Error("the verdict carries the value")
			}
			if got := readCoverage(t); len(got) != 0 {
				t.Errorf("a block wrote %d coverage record(s): %+v", len(got), got)
			}
		})
	}
}

// A buffer nothing decoded does not hide a finding beside it either. Before Q244
// every arm here exited 0 with a record about the other buffer and no verdict,
// and a block over the same key with no such buffer beside it was the control.
func TestAFindingBlocksBesideABufferNothingDecoded(t *testing.T) {
	dir := t.TempDir()
	files := map[string][]byte{
		"key.txt":     []byte("id=" + secret + "\n"),
		"notes.utf32": {0xFF, 0xFE, 0x00, 0x00, 'h', 0, 0, 0},
		"notes.utf16": {0xFF, 0xFE, 'h', 0, 0, 0, 'i', 0},
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	prompt := func(text string) string {
		return `{"hook_event_name":"UserPromptSubmit","cwd":` + quote(t, dir) +
			`,"prompt":` + quote(t, text) + `}`
	}
	keyfile := filepath.Join(dir, "key.txt")
	for _, tc := range []struct {
		name, payload, label, unread string
	}{
		{"a file ahead of it", bashCall(t, "cat key.txt notes.utf32", dir), keyfile, "notes.utf32"},
		{"a file behind it", bashCall(t, "cat notes.utf32 key.txt", dir), keyfile, "notes.utf32"},
		{"a file ahead of a UTF-16 mark that decodes to binary",
			bashCall(t, "cat key.txt notes.utf16", dir), keyfile, "notes.utf16"},
		{"the command string", bashCall(t, "echo "+secret+"; cat notes.utf32", dir), commandLabel, "notes.utf32"},
		{"an @ file ahead of it", prompt("see @key.txt and @notes.utf32"), keyfile, "notes.utf32"},
		{"an @ file behind it", prompt("see @notes.utf32 and @key.txt"), keyfile, "notes.utf32"},
		{"the prompt text", prompt("here " + secret + " and @notes.utf32"), promptLabel, "notes.utf32"},
		{"a Grep pattern", `{"hook_event_name":"PreToolUse","tool_name":"Grep","cwd":` + quote(t, dir) +
			`,"tool_input":{"pattern":` + quote(t, secret) + `,"path":"notes.utf32","output_mode":"content"}}`,
			patternLabel, "notes.utf32"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := drive(t, tc.payload)
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 with a block (stderr: %q)", code, stderr)
			}
			if stdout == "" {
				t.Fatal("no verdict: the buffer nothing decoded hid the finding")
			}
			reason := reasonOf(t, stdout)
			if want := `"aws-access-key-id" at byte`; !strings.Contains(reason, want) ||
				!strings.Contains(reason, fmt.Sprintf("%q", tc.label)) {
				t.Errorf("reason = %q, want %s in %q", reason, want, tc.label)
			}
			notice := reason
			if m, ok := decision(t, stdout)["systemMessage"].(string); ok {
				notice = m
			}
			if !strings.Contains(notice, tc.unread) || !strings.Contains(notice, "nothing here decoded") {
				t.Errorf("the verdict does not name the unread buffer %s: %q", tc.unread, stdout)
			}
			if strings.Contains(stdout, secret) || strings.Contains(stderr, secret) {
				t.Error("the verdict carries the value")
			}
			if got := readCoverage(t); len(got) != 0 {
				t.Errorf("a block wrote %d coverage record(s): %+v", len(got), got)
			}
		})
	}

	// The hatch reaches this like any other block, and still names the buffer.
	t.Run("the override asks", func(t *testing.T) {
		_, stdout, _ := drive(t, bashCall(t, `SPILL_GUARD_OVERRIDE="a fixture" cat key.txt notes.utf32`, dir))
		if got := verdictOf(t, stdout); got != "ask" {
			t.Errorf("permissionDecision = %q, want ask", got)
		}
		if m, _ := decision(t, stdout)["systemMessage"].(string); !strings.Contains(m, "notes.utf32") {
			t.Errorf("the confirmation does not name the unread buffer: %q", stdout)
		}
	})
}

// An operand the scanner skips is withheld as well. A NUL or a byte-order mark
// sends the buffer down the binary skip, where it yields no findings, so
// checking findings alone kept the key. argv cannot carry a NUL, so this is
// unlikely to happen for real, but the withholding is fail-closed by claim.
func TestASkippedOperandIsWithheld(t *testing.T) {
	for name, operand := range map[string]string{
		"nul":   "/home/x/\x00" + secret,
		"utf16": "\xff\xfe/home/x/" + secret,
		"utf32": "\xff\xfe\x00\x00/home/x/" + secret,
	} {
		if got := withheld([]string{operand}); len(got) != 0 {
			t.Errorf("%s: an operand the scanner skipped was kept", name)
		}
	}
}

// The control for the test above, and the row the fields exist for: a record
// has to name the call well enough to find it, and the operand that failed is
// what a reason deliberately does not say. Without these a record was
// attributable only by a timestamp join against every transcript on the
// machine.
func TestACoverageRecordNamesTheCall(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "docs"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		command string
		want    string
	}{
		{"wc -l $SOME_VAR/notes.txt", "$SOME_VAR/notes.txt"},
		// rg rather than grep: a recursive grep over a directory is refused
		// toward the output filter (grep.go), so it writes no record.
		{"rg -n pat docs", filepath.Join(dir, "docs")},
	} {
		t.Run(tc.command, func(t *testing.T) {
			t.Setenv("XDG_STATE_HOME", t.TempDir())
			payload := `{"hook_event_name":"PreToolUse","tool_name":"Bash",` +
				`"session_id":"s-1234","cwd":` + quote(t, dir) +
				`,"tool_input":{"command":` + quote(t, tc.command) + `}}`
			code, stdout, stderr := drive(t, payload)
			deferred(t, code, stdout, stderr)
			got := readCoverage(t)
			if len(got) != 1 {
				t.Fatalf("wrote %d records, want 1", len(got))
			}
			c := got[0]
			if c.SessionID != "s-1234" {
				t.Errorf("session_id = %q, want the payload's", c.SessionID)
			}
			if c.CWD != dir {
				t.Errorf("cwd = %q, want %q", c.CWD, dir)
			}
			if len(c.Operands) != 1 || c.Operands[0] != tc.want {
				t.Errorf("operands = %q, want [%q]", c.Operands, tc.want)
			}
			// The log only. stderr is kept in the transcript beside the call.
			if strings.Contains(stderr, tc.want) {
				t.Errorf("stderr names the operand: %q", stderr)
			}
		})
	}
}

// A Read call's file_path is the operand on that surface.
func TestACoverageRecordNamesAReadOperand(t *testing.T) {
	dir := t.TempDir()
	payload := `{"hook_event_name":"PreToolUse","tool_name":"Read","cwd":` +
		quote(t, dir) + `,"tool_input":{"file_path":` + quote(t, dir) + `}}`
	code, stdout, stderr := drive(t, payload)
	deferred(t, code, stdout, stderr)
	got := readCoverage(t)
	if len(got) != 1 {
		t.Fatalf("wrote %d records, want 1", len(got))
	}
	if len(got[0].Operands) != 1 || got[0].Operands[0] != dir {
		t.Errorf("operands = %q, want the directory", got[0].Operands)
	}
}

// A prompt's `@` token is the operand on that surface.
func TestACoverageRecordNamesAPromptOperand(t *testing.T) {
	payload := `{"hook_event_name":"UserPromptSubmit","session_id":"s-5678",` +
		`"prompt":"look at @notes.txt"}`
	code, stdout, stderr := drive(t, payload)
	deferred(t, code, stdout, stderr)
	got := readCoverage(t)
	if len(got) != 1 {
		t.Fatalf("wrote %d records, want 1", len(got))
	}
	if got[0].SessionID != "s-5678" {
		t.Errorf("session_id = %q, want the payload's", got[0].SessionID)
	}
	if len(got[0].Operands) != 1 || got[0].Operands[0] != "notes.txt" {
		t.Errorf("operands = %q, want the token", got[0].Operands)
	}
}

// The log is bounded, so a busy machine cannot fill a disk with it. The cap is
// enforced by rotation rather than truncation, because the oldest records are
// the ones a trend is read from.
func TestTheCoverageLogRotatesAtTheCap(t *testing.T) {
	state := t.TempDir()
	t.Setenv("XDG_STATE_HOME", state)
	dir := filepath.Join(state, "spill-guard")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "coverage.jsonl")
	if err := os.WriteFile(path, make([]byte, coverageCap), 0o600); err != nil {
		t.Fatal(err)
	}

	appendCoverage(coverage{Reason: "the newest record"})

	rotated, err := os.Stat(path + ".1")
	if err != nil {
		t.Fatalf("nothing was rotated aside: %v", err)
	}
	if rotated.Size() != int64(coverageCap) {
		t.Errorf("the rotated file is %d bytes, want the %d that were there",
			rotated.Size(), coverageCap)
	}
	fresh, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(fresh), "the newest record") {
		t.Errorf("the new log does not carry the record that triggered the rotation: %q", fresh)
	}
	if len(fresh) >= coverageCap {
		t.Errorf("the new log is %d bytes, so it was appended to rather than started", len(fresh))
	}
}

// The log is 0600. The operands name paths on this machine, which is somebody's
// directory layout even though no value is in there.
func TestTheCoverageLogIsNotWorldReadable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no mode bits: Go reports 0666 for any writable file, and access is the ACL's")
	}
	dir := t.TempDir()
	code, stdout, stderr := drive(t, bashCall(t, "wc -l $SOME_VAR", dir))
	deferred(t, code, stdout, stderr)

	fi, err := os.Stat(filepath.Join(os.Getenv("XDG_STATE_HOME"), "spill-guard", "coverage.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		t.Errorf("mode = %04o, want nothing for group or other", perm)
	}
}

// A sink that cannot be written must not change the verdict.
//
// This is the property that keeps the change safe: the whole point is that a
// call proceeds, so a full disk or a read-only home turning that back into a
// stopped call would rebuild the friction on exactly the machines least able
// to diagnose it. Driven by making the state directory a file, so MkdirAll
// fails for a reason no permission bit can undo.
func TestAnUnwritableLogDoesNotChangeTheVerdict(t *testing.T) {
	state := t.TempDir()
	t.Setenv("XDG_STATE_HOME", state)
	if err := os.WriteFile(filepath.Join(state, "spill-guard"), []byte("not a dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	code, stdout, stderr := driveRaw(bashCall(t, "wc -l $SOME_VAR", dir))
	if code != 0 {
		t.Fatalf("exit code = %d, want 0: a logging failure must not block", code)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want no verdict", stdout)
	}
	// The stderr half still works, because it does not touch the filesystem.
	if !strings.Contains(stderr, "expands at run time") {
		t.Errorf("stderr = %q, want the record on the sink that still works", stderr)
	}
}

// A refusal further on in a walk that has already failed on an operand still
// refuses. The walk used to stop at the first failure, so `cat $X; cat .env`
// deferred on the operand and never reached the guarded path. `env` would not
// show it: envDumped reads every segment before any operand is resolved.
func TestARefusalPastAnUnresolvedOperandStillRefuses(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("NAME=value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := drive(t, bashCall(t, "cat $X; cat .env", dir))
	if code != 0 || stdout == "" {
		t.Fatalf("exit %d, stdout %q, stderr %q, want the path refused", code, stdout, stderr)
	}
	if reason := reasonOf(t, stdout); !strings.Contains(reason, "refused to read it") {
		t.Errorf("reason = %q, want the guarded-path refusal", reason)
	}
}

// A record says what was read, because the same gap leaves different things
// behind it. The opening is decided per call, so each arm is driven rather than
// the sentence being read: a command string holding a NUL is the case where
// "the command string was read" would be false of a record that looks like the
// one beside it.
func TestACoverageRecordSaysWhatWasRead(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("nothing here\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const (
		command = "The command string was read and matched no rule"
		prompt  = "The prompt text was read and matched no rule"
		part    = "Part of this call was read and matched no rule"
		nothing = "Nothing in this call was decoded"
		path    = "The file_path was read as text and matched no rule"
	)
	for _, tc := range []struct {
		name, payload, want string
	}{
		{"a Bash operand", bashCall(t, `wc -l "$X"`, dir), command},
		{"a Bash operand beside a file", bashCall(t, `wc -l notes.txt "$X"`, dir), command},
		{"a command that will not parse", bashCall(t, `cat "unbalanced`, dir), command},
		{"PowerShell", powershellCall(t, `Get-Content "notes.txt"`, dir), command},
		{"a prompt", `{"hook_event_name":"UserPromptSubmit","prompt":"look at @deploy.env"}`, prompt},
		{"a command holding a NUL, beside a file", bashCall(t, `wc -l notes.txt "$X" `+"\x00", dir), part},
		{"a command holding a NUL", bashCall(t, `wc -l "$X" `+"\x00", dir), nothing},
		{"PowerShell holding a NUL", powershellCall(t, "Get-Date \x00", dir), nothing},
		{"a prompt holding a NUL", `{"hook_event_name":"UserPromptSubmit","prompt":"\u0000 look at @deploy.env"}`, nothing},
		{"a Read of a directory", `{"hook_event_name":"PreToolUse","tool_name":"Read",` +
			`"tool_input":{"file_path":` + quote(t, dir) + `}}`, path},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := drive(t, tc.payload)
			reason := deferred(t, code, stdout, stderr)
			if !strings.Contains(reason, tc.want) {
				t.Errorf("record = %q, want it to open %q", reason, tc.want)
			}
		})
	}
}
