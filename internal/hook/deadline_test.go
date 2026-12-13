package hook

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/karlkfi/claude-spill-guard/internal/rules"
	embedded "github.com/karlkfi/claude-spill-guard/rules"
)

// unhurried is the budget for an arm that is not about the deadline. It has to
// be long enough that a loaded runner cannot reach it by being slow, because an
// arm that times out where it meant to scan reports the wrong verdict for the
// right reason and reads exactly like the arm above it.
const unhurried = time.Hour

// driveWithin is drive with the budget handed in, which is the whole reason run
// takes one: the shipped budget is forty-five seconds and no test can wait for
// it.
func driveWithin(t *testing.T, budget time.Duration, payload string) (code int, stdout, stderr string) {
	t.Helper()
	// See drive: a coverage failure appends to the state directory, and the
	// suite must not write into the developer's own log.
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	var out, errs bytes.Buffer
	code = run(time.Now(), budget, strings.NewReader(payload), &out, &errs)
	return code, out.String(), errs.String()
}

// slowToScan writes a file the match loop cannot get through quickly, and
// returns its path.
//
// Size alone does not do it. A buffer no rule's prefilter clears runs at about
// 1 GiB/s, so a file big enough to outlast a deadline that way is too big for a
// test to write. What is slow is ordinary text carrying the literals the rules
// gate on -- one occurrence each is enough, and then every rule pays a full
// pass. docs/design/README.md, "The scanner's own budget", has the rates.
//
// The keywords come out of the shipped ruleset rather than a list here, so a
// rule added later is covered without anyone remembering to add it. Separated
// by spaces because a keyword is a prefix and not a match: `AKIA` needs sixteen
// more characters of its own alphabet, and the filler is lowercase and spaces.
func slowToScan(t *testing.T, size int, planted string) string {
	t.Helper()
	set, err := rules.Load(embedded.Shipped)
	if err != nil {
		t.Fatalf("loading the compiled-in ruleset: %v", err)
	}
	var head strings.Builder
	gated := 0
	for _, rule := range set {
		if !rule.Enabled || len(rule.Keywords) == 0 {
			continue
		}
		head.WriteString(rule.Keywords[0])
		head.WriteByte(' ')
		gated++
	}
	if gated == 0 {
		t.Fatal("no enabled rule names a keyword, so nothing here is slow to scan")
	}

	var buf bytes.Buffer
	buf.Grow(size)
	buf.WriteString(head.String())
	for buf.Len() < size {
		buf.WriteString("the quick brown fox jumps over the lazy dog ")
	}
	if planted != "" {
		buf.WriteString("AWS_ACCESS_KEY_ID=" + planted + "\n")
	}

	path := filepath.Join(t.TempDir(), "big.log")
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// The row's case, and the only verdict that keeps this tool's promise.
//
// A scan that runs past the hook's own timeout is not a slow scan. The process
// is killed, whatever it was going to say is discarded, and the call proceeds
// -- so the choice at the deadline is between blocking and allowing silently,
// and there is no third answer to weigh. Both events, because the block
// encodings are not interchangeable and a wrong one on UserPromptSubmit is
// accepted and ignored.
func TestAScanThatOverrunsItsBudgetDefers(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "clean.txt")
	if err := os.WriteFile(path, []byte("nothing to see\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name    string
		payload string
	}{
		{"Read", `{"hook_event_name":"PreToolUse","tool_name":"Read",` +
			`"tool_input":{"file_path":` + quote(t, path) + `}}`},
		{"Bash", `{"hook_event_name":"PreToolUse","tool_name":"Bash",` +
			`"cwd":` + quote(t, dir) + `,"tool_input":{"command":"cat clean.txt"}}`},
		{"prompt", `{"hook_event_name":"UserPromptSubmit","cwd":` + quote(t, dir) +
			`,"prompt":"look at @clean.txt"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A budget already spent when run is entered, which within
			// answers without offering the scan a case to win. What it
			// cannot show is that the deadline fires once the match loop
			// has started, which is the arm below.
			code, stdout, stderr := driveWithin(t, 0, tc.payload)
			reason := deferred(t, code, stdout, stderr)
			if !strings.Contains(reason, "did not finish inside its") {
				t.Errorf("coverage reason = %q, want it to say the scan ran out of budget", reason)
			}
			if !strings.Contains(reason, "reached no verdict") {
				t.Errorf("coverage reason = %q, want it to say what the call would have sent reached no verdict", reason)
			}

			// The control for the three above, and without it a hook that
			// blocked every call would pass all of them.
			code, stdout, stderr = driveWithin(t, unhurried, tc.payload)
			if code != 0 {
				t.Fatalf("the control exited %d (stderr %q)", code, stderr)
			}
			if stdout != "" {
				t.Errorf("the control wrote %q, want a clean call allowed silently", stdout)
			}
		})
	}
}

// The mechanism, which the arm above cannot reach: a deadline is worth nothing
// unless it fires while the work is running.
//
// Nothing here interrupts the scan -- os.ReadFile takes no context and neither
// does the match loop -- so the timer has to be scheduled against a goroutine
// that is not yielding. Go preempts one asynchronously and this is what says so
// on the code that ships, rather than on a claim about the runtime.
//
// The pair is the whole test. Over one file, an unhurried budget blocks on the
// key planted at its end and a short one stops on the clock, so the buffer is
// demonstrably scannable and demonstrably not scanned in time. Stopping on the
// clock has two answers since a finding is kept as soon as its rule is through
// (Q249): a defer when the deadline beat the key's rule, and a block that says
// it stops short when it did not. A scan that finished gives neither.
//
// What makes the second arm mean anything is the distance between the scan and
// the budget, and that distance is a rate this repo keeps improving: the 30x
// the fixture once had shrank to about 2x and the arm flaked (Q232). So the
// control is timed and the ratio asserted, and a faster match loop fails here by
// name instead of turning the short arm into a coin.
func TestTheDeadlineFiresWhileTheMatchLoopIsRunning(t *testing.T) {
	const budget = 10 * time.Millisecond
	const ratio = 30
	path := slowToScan(t, 32<<20, secret)
	payload := `{"hook_event_name":"PreToolUse","tool_name":"Read",` +
		`"tool_input":{"file_path":` + quote(t, path) + `}}`

	// The positive control. The same file scans to a real finding, so a stop
	// below is the clock and not the buffer.
	began := time.Now()
	code, stdout, stderr := driveWithin(t, unhurried, payload)
	took := time.Since(began)
	if code != 0 {
		t.Fatalf("the control exited %d (stderr %q)", code, stderr)
	}
	if reason := reasonOf(t, stdout); !strings.Contains(reason, "aws-access-key-id") {
		t.Fatalf("the control reason = %q, want the planted key found", reason)
	}
	if strings.Contains(stdout, partlyRead) {
		t.Fatalf("the control stdout = %q, want a scan that finished", stdout)
	}
	if took < ratio*budget {
		t.Fatalf("the control scanned in %v, under %d times the %v budget, so the arm "+
			"below would race the scan: grow the fixture or shrink the budget", took, ratio, budget)
	}

	code, stdout, stderr = driveWithin(t, budget, payload)
	if stdout == "" {
		if reason := deferred(t, code, stdout, stderr); !strings.Contains(reason, "did not finish inside its") {
			t.Fatalf("coverage reason = %q, want the deadline to have fired mid-scan", reason)
		}
	} else if !strings.Contains(stdout, partlyRead) {
		t.Fatalf("stdout = %q, want the deadline to have fired mid-scan", stdout)
	}
}

// overrunAt drives a call whose budget runs out at the moment the scan reaches
// the named buffer, and which never gets through that buffer.
//
// No fixture and no timer, which is what makes this a statement about the code
// rather than about a rate: no file here reaches the shipped budget (Q132), and
// a short budget over a real scan is a race the match loop keeps winning as it
// gets faster (Q232). The deadline arrives from inside the scan, so whatever was
// settled ahead of that buffer is settled and nothing behind it can be.
//
// The scan's goroutine stays stalled until the test binary exits. Letting it go
// would have it open a file while the test's temporary directory is removed,
// which Windows refuses.
func overrunAt(t *testing.T, label, payload string) (code int, stdout, stderr string) {
	t.Helper()
	return overrunOn(t, label, 1, payload)
}

// overrunOn is overrunAt with the deadline arriving on the nth time the scan
// reports progress on the named buffer rather than the first. The first is
// before the buffer is read; each after it is a rule settling a finding in it.
func overrunOn(t *testing.T, label string, nth int, payload string) (code int, stdout, stderr string) {
	t.Helper()
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	ctx, expire := context.WithCancel(context.Background())
	defer expire()
	seen := 0
	pace := func(at string) {
		if filepath.Base(at) != label {
			return
		}
		if seen++; seen == nth {
			expire()
			select {}
		}
	}
	var out, errs bytes.Buffer
	code = runPaced(ctx, pace, time.Now(), unhurried, strings.NewReader(payload), &out, &errs)
	return code, out.String(), errs.String()
}

// The two ways an overrun let a key through, on every surface that carries more
// than one buffer. Each case pairs a small buffer holding a key with a big one
// the budget runs out on, and each has to block naming the rule.
//
// The arms differ in the order the call names them. With the key first, a scan
// in call order finds it and an overrun threw the finding away. With the key
// last, a scan in call order never reached it. So dropping the gather reddens
// both and dropping the sort reddens only the second, which is why a test with
// the key first would not have been enough.
func TestAnOverrunStillBlocksOnTheBuffersItGotThrough(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("notes.txt", "AWS_ACCESS_KEY_ID="+secret+"\n")
	write("big.log", strings.Repeat("the quick brown fox jumps over the lazy dog\n", 1024))
	if err := os.Mkdir(filepath.Join(dir, secret), 0o700); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(secret, "big.log"), strings.Repeat("hello\n", 1024))

	prompt := func(text string) string {
		return `{"hook_event_name":"UserPromptSubmit","cwd":` + quote(t, dir) +
			`,"prompt":` + quote(t, text) + `}`
	}
	bash := func(command string) string {
		return `{"hook_event_name":"PreToolUse","tool_name":"Bash","cwd":` + quote(t, dir) +
			`,"tool_input":{"command":` + quote(t, command) + `}}`
	}
	for _, tc := range []struct {
		name    string
		payload string
	}{
		{"prompt, key first", prompt("@notes.txt and @big.log")},
		{"prompt, key last", prompt("@big.log and @notes.txt")},
		{"Bash, key first", bash("cat notes.txt big.log")},
		{"Bash, key last", bash("cat big.log notes.txt")},
		{"Grep, key in the pattern", `{"hook_event_name":"PreToolUse","tool_name":"Grep","tool_input":{` +
			`"pattern":` + quote(t, secret) + `,"output_mode":"content",` +
			`"path":` + quote(t, filepath.Join(dir, "big.log")) + `}}`},
		{"Read, key in the file_path", `{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{` +
			`"file_path":` + quote(t, filepath.Join(dir, secret, "big.log")) + `}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := overrunAt(t, "big.log", tc.payload)
			if code != 0 {
				t.Fatalf("exited %d (stderr %q)", code, stderr)
			}
			reason := reasonOf(t, stdout)
			if !strings.Contains(reason, "aws-access-key-id") {
				t.Errorf("reason = %q, want the planted key named", reason)
			}
			if stderr != "" {
				t.Errorf("stderr = %q, want no coverage record beside a block", stderr)
			}
			if !strings.Contains(stdout, "no verdict on this call is a report on the rest") {
				t.Errorf("stdout = %q, want it to say the verdict stops short", stdout)
			}
		})
	}
}

// The buffer the deadline stops on, rather than one before it (Q249). The key
// opens big.log and the deadline arrives once its rule is through the buffer,
// with every later rule still to run, so the scan never finishes big.log and
// only a finding stored partway can block. `head -5` is the row's case: it
// prints the key and nothing bounds how big the file behind it can be.
func TestAnOverrunStillBlocksOnTheBufferItStoppedIn(t *testing.T) {
	dir := t.TempDir()
	body := "AWS_ACCESS_KEY_ID=" + secret + "\n" +
		strings.Repeat("the quick brown fox jumps over the lazy dog\n", 1024)
	if err := os.WriteFile(filepath.Join(dir, "big.log"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		payload string
	}{
		{"Bash", `{"hook_event_name":"PreToolUse","tool_name":"Bash","cwd":` + quote(t, dir) +
			`,"tool_input":{"command":"head -5 big.log"}}`},
		{"Read", `{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{` +
			`"file_path":` + quote(t, filepath.Join(dir, "big.log")) + `}}`},
		{"prompt", `{"hook_event_name":"UserPromptSubmit","cwd":` + quote(t, dir) +
			`,"prompt":"look at @big.log"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := overrunOn(t, "big.log", 2, tc.payload)
			if code != 0 {
				t.Fatalf("exited %d (stderr %q)", code, stderr)
			}
			if reason := reasonOf(t, stdout); !strings.Contains(reason, "aws-access-key-id") {
				t.Errorf("reason = %q, want the planted key named", reason)
			}
			if !strings.Contains(stdout, "no verdict on this call is a report on the rest") {
				t.Errorf("stdout = %q, want it to say the verdict stops short", stdout)
			}
		})
	}
}

// Nothing matched in what the scan reached, so there is nothing to block on and
// the overrun defers as it always did. The control for the test above: without
// it, a hook that blocked on every overrun would pass.
func TestAnOverrunWithNothingFoundStillDefers(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{"notes.txt": "nothing here\n", "big.log": strings.Repeat("hello\n", 1024)} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	payload := `{"hook_event_name":"UserPromptSubmit","cwd":` + quote(t, dir) +
		`,"prompt":"@big.log and @notes.txt"}`
	code, stdout, stderr := overrunAt(t, "big.log", payload)
	if reason := deferred(t, code, stdout, stderr); !strings.Contains(reason, "did not finish inside its") {
		t.Errorf("coverage reason = %q, want the overrun recorded", reason)
	}
}

// The verdict gathers what the scan stored while the scan goes on storing.
// overrunAt cannot show that, because its scan stops at the deadline. This one
// runs a real clock over enough buffers that the deadline lands among them, and
// what it asserts is nothing the verdict says: it is here for -race, and swapping
// an atomic slot for a plain pointer turns it red there.
//
// Cleaned up by hand because the scan can still have the last file open when the
// test ends, which Windows refuses to delete under t.TempDir.
func TestGatheringIsSafeWhileTheScanRuns(t *testing.T) {
	dir, err := os.MkdirTemp("", "spill-guard-gather")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	var names []string
	for i := range 200 {
		name := fmt.Sprintf("f%d.txt", i)
		names = append(names, name)
		body := []byte("AWS_ACCESS_KEY_ID=" + secret + "\n")
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	payload := `{"hook_event_name":"PreToolUse","tool_name":"Bash","cwd":` + quote(t, dir) +
		`,"tool_input":{"command":` + quote(t, "cat "+strings.Join(names, " ")) + `}}`
	for budget := time.Millisecond; budget < 64*time.Millisecond; budget *= 2 {
		if code, _, stderr := driveWithin(t, budget, payload); code != 0 {
			t.Errorf("at %s exited %d (stderr %q)", budget, code, stderr)
		}
	}
}

// A string the call carries goes ahead of every file, however short the file, so
// a read that never comes back cannot keep a key in the string from a verdict. A
// path can be longer than the file it names, and that is the arm size order loses.
func TestAStringTheCallCarriesIsMatchedAheadOfEveryFile(t *testing.T) {
	dir := t.TempDir()
	for _, sub := range []string{dir, filepath.Join(dir, secret)} {
		if err := os.MkdirAll(sub, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sub, "tiny"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	bash := `{"hook_event_name":"PreToolUse","tool_name":"Bash","cwd":` + quote(t, dir) +
		`,"tool_input":{"command":` + quote(t, "echo "+secret+"; cat tiny") + `}}`
	for _, tc := range []struct {
		name    string
		payload string
	}{
		{"prompt", `{"hook_event_name":"UserPromptSubmit","cwd":` + quote(t, dir) +
			`,"prompt":` + quote(t, secret+" and @tiny") + `}`},
		{"Bash", bash},
		{"Read", `{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{` +
			`"file_path":` + quote(t, filepath.Join(dir, secret, "tiny")) + `}}`},
		{"Grep", `{"hook_event_name":"PreToolUse","tool_name":"Grep","tool_input":{` +
			`"pattern":` + quote(t, secret) + `,"output_mode":"content",` +
			`"path":` + quote(t, filepath.Join(dir, "tiny")) + `}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := overrunAt(t, "tiny", tc.payload)
			if code != 0 {
				t.Fatalf("exited %d (stderr %q)", code, stderr)
			}
			if reason := reasonOf(t, stdout); !strings.Contains(reason, "aws-access-key-id") {
				t.Errorf("reason = %q, want the key in the string named", reason)
			}
		})
	}
}

// Gathering the results walks all of them, so it happens once rather than per
// buffer. A call can name 150,000 files, and per buffer that spent the whole
// budget where base reached a verdict in seconds. Bytes allocated rather than time,
// because a clock is what Q232 says not to race: every file holds a finding, so a
// per-buffer gather copies a growing list and the total goes with the square.
func TestGatheringStaysLinearInTheBuffers(t *testing.T) {
	allocated := func(files int) uint64 {
		dir := t.TempDir()
		names := make([]string, files)
		for i := range names {
			names[i] = fmt.Sprintf("f%d", i)
			if err := os.WriteFile(filepath.Join(dir, names[i]), []byte("AWS_ACCESS_KEY_ID="+secret+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		payload := `{"hook_event_name":"PreToolUse","tool_name":"Bash","cwd":` + quote(t, dir) +
			`,"tool_input":{"command":` + quote(t, "cat "+strings.Join(names, " ")) + `}}`
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		code, stdout, stderr := driveWithin(t, unhurried, payload)
		runtime.ReadMemStats(&after)
		if code != 0 || !strings.Contains(stdout, "aws-access-key-id") {
			t.Fatalf("exited %d, stdout %q (stderr %q), want a block", code, stdout, stderr)
		}
		return after.TotalAlloc - before.TotalAlloc
	}
	small, large := allocated(500), allocated(4000)
	if ratio := float64(large) / float64(small); ratio > 16 {
		t.Errorf("8x the files allocated %.1fx the bytes (%d to %d), want about 8x", ratio, small, large)
	}
}

// An override still downgrades the block an overrun now reaches. Every other
// block here can be turned into a confirmation, and one that cannot is a class
// of refusal with no way past it.
func TestAnOverrideDowngradesABlockFromAnOverrun(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{"notes.txt": "AWS_ACCESS_KEY_ID=" + secret + "\n", "big.log": strings.Repeat("hello\n", 1024)} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	payload := `{"hook_event_name":"PreToolUse","tool_name":"Bash","cwd":` + quote(t, dir) +
		`,"tool_input":{"command":"SPILL_GUARD_OVERRIDE='a fixture' cat big.log notes.txt"}}`
	code, stdout, stderr := overrunAt(t, "big.log", payload)
	if code != 0 {
		t.Fatalf("exited %d (stderr %q)", code, stderr)
	}
	if !strings.Contains(stdout, `"permissionDecision":"ask"`) {
		t.Errorf("stdout = %q, want a confirmation", stdout)
	}
}

// Smallest first holds for what reaches the disk as well as what reaches the
// match loop. A read has no deadline, so a big file opened ahead of the scan
// spends the budget before any buffer has been looked at.
//
// The file is rewritten as the scan passes the smaller buffer: read when its
// turn comes, the key is there to find, and read during the walk, it is not.
func TestABufferIsReadWhenItsTurnComes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "big.log")
	key := "AWS_ACCESS_KEY_ID=" + secret + "\n"
	if err := os.WriteFile(path, []byte(strings.Repeat(" ", 4096)), 0o600); err != nil {
		t.Fatal(err)
	}
	payload := `{"hook_event_name":"UserPromptSubmit","cwd":` + quote(t, dir) +
		`,"prompt":"look at @big.log"}`
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	pace := func(label string) {
		if label == promptLabel {
			if err := os.WriteFile(path, []byte(key), 0o600); err != nil {
				t.Error(err)
			}
		}
	}
	var out, errs bytes.Buffer
	code := runPaced(context.Background(), pace, time.Now(), unhurried, strings.NewReader(payload), &out, &errs)
	if code != 0 {
		t.Fatalf("exited %d (stderr %q)", code, errs.String())
	}
	if reason := reasonOf(t, out.String()); !strings.Contains(reason, "aws-access-key-id") {
		t.Errorf("reason = %q, want the key written after the walk found", reason)
	}
}

// A verdict names what it found in the order the call named it, however the
// sizes fall, so the sort stays out of the text.
func TestFindingsAreReportedInTheCallsOrder(t *testing.T) {
	dir := t.TempDir()
	key := "AWS_ACCESS_KEY_ID=" + secret + "\n"
	for name, body := range map[string]string{"a.txt": key + strings.Repeat("x ", 512), "b.txt": key} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	payload := `{"hook_event_name":"UserPromptSubmit","cwd":` + quote(t, dir) +
		`,"prompt":"@a.txt and @b.txt"}`
	code, stdout, stderr := driveWithin(t, unhurried, payload)
	if code != 0 {
		t.Fatalf("exited %d (stderr %q)", code, stderr)
	}
	reason := reasonOf(t, stdout)
	a, b := strings.Index(reason, "a.txt"), strings.Index(reason, "b.txt")
	if a < 0 || b < 0 || a > b {
		t.Errorf("reason = %q, want a.txt named ahead of b.txt", reason)
	}
}

// An override on a coverage failure changes nothing, and both modes agree.
//
// This is the half of the override contract that inverted on 2026-09-05. An
// overrun used to block, so the hatch downgraded it to a confirmation; now it
// defers, and there is no block left to downgrade. The hatch is not consulted
// at all -- abstain never reads it -- because a confirmation saying "approving
// sends what is named below" would be describing a call that was already
// proceeding, which is the most misleading string this package could print.
//
// Driven on both permission modes because the old behaviour differed between
// them: default got an ask, bypassPermissions got a deny. Neither happens now,
// and a regression restoring either would show up as a verdict on stdout.
func TestAnOverrideOnACoverageFailureIsInert(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "clean.txt"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"", "bypassPermissions"} {
		name := mode
		if name == "" {
			name = "default"
		}
		t.Run(name, func(t *testing.T) {
			payload := `{"hook_event_name":"PreToolUse","tool_name":"Bash","cwd":` +
				quote(t, dir) + `,"permission_mode":` + quote(t, mode) +
				`,"tool_input":{"command":` +
				`"SPILL_GUARD_OVERRIDE='it is a build log' cat clean.txt"}}`
			code, stdout, stderr := driveWithin(t, 0, payload)
			if reason := deferred(t, code, stdout, stderr); !strings.Contains(reason, "did not finish inside its") {
				t.Errorf("coverage reason = %q, want the overrun recorded", reason)
			}
		})
	}
}

// The budget is spent before the scan starts, not after.
//
// Everything ahead of the scan is fast in the ordinary case, so charging it
// costs nothing there. It is the case where it is not that this is for: a
// budget started at the
// scan would give the whole timeout away to a prelude that hung, and the harness
// would kill the process rather than this blocking.
func TestThePreludeIsChargedAgainstTheBudget(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "clean.txt")
	if err := os.WriteFile(path, []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	payload := `{"hook_event_name":"PreToolUse","tool_name":"Read",` +
		`"tool_input":{"file_path":` + quote(t, path) + `}}`

	var out, errs bytes.Buffer
	// A start an hour ago against a budget of an hour: nothing is left, and
	// the scan is never given a chance to be quick.
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	code := run(time.Now().Add(-unhurried), unhurried, strings.NewReader(payload), &out, &errs)
	reason := deferred(t, code, out.String(), errs.String())
	if !strings.Contains(reason, "did not finish inside its") {
		t.Errorf("coverage reason = %q, want the budget already spent when the scan was reached", reason)
	}
}

// A spent budget is a verdict and not a coin flip.
//
// Every arm above that wants a coverage failure manufactures one by handing
// run a budget of zero, and until within answered that case up front it was a
// race: the timer is ready from the first instant, the scan is ready as soon
// as a few bytes are through the match loop, and a select among ready cases
// picks uniformly at random. It failed in CI once, on the fastest scan in the
// suite, and 800 repeats on an idle machine never reproduced it -- so a repeat
// count is not what closes this, and neither is a budget the scan merely
// usually loses.
//
// The file here is one a scan would decide on rather than a clean one, which
// is what makes the assertion about the race and not about the plumbing: if
// the scan is ever allowed to win this, the verdict is a deny naming a rule,
// which deferred() reports rather than absorbs. The control underneath proves
// that is the verdict on the table.
func TestASpentBudgetIsNotRacedByTheScan(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "planted.log")
	if err := os.WriteFile(path, []byte("AWS_ACCESS_KEY_ID="+secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	payload := `{"hook_event_name":"PreToolUse","tool_name":"Read",` +
		`"tool_input":{"file_path":` + quote(t, path) + `}}`

	code, stdout, stderr := driveWithin(t, 0, payload)
	if reason := deferred(t, code, stdout, stderr); !strings.Contains(reason, "did not finish inside its") {
		t.Errorf("coverage reason = %q, want the spent budget recorded", reason)
	}

	// The positive control, and the reason the arm above is worth running: the
	// same file through an unhurried budget is a finding, so a defer over it is
	// the clock refusing to look and not a buffer with nothing in it.
	code, stdout, stderr = driveWithin(t, unhurried, payload)
	if code != 0 {
		t.Fatalf("the control exited %d (stderr %q)", code, stderr)
	}
	if reason := reasonOf(t, stdout); !strings.Contains(reason, "aws-access-key-id") {
		t.Fatalf("the control reason = %q, want the planted key found", reason)
	}
}

// A call refused on its shape is refused however the budget stands, because no
// buffer has to be read to decide it (Q270). Before this, both ways the budget
// could run out ahead of the refusal deferred the call with no verdict.
//
// Four arms, because a fix for one leaves the others open. A start an hour ago
// spends the budget before the walk begins. A context ended before the walk
// can return is the deadline arriving while targets() still runs, where within
// answered with whatever the scan had published, and the scan published nothing
// until the walk was through. Both are answered by the walk's floor. The third
// stalls the walk at the refusal it reached and ends the context there, which
// is a glob that outlasts the budget beside an `env`: an unbounded walk waits
// on it, and a refusal published only once the walk returns is never seen. The
// fourth stalls it there with the deadline an hour off, and a refusal that
// waits for the deadline or the walk is never decided. The last two run where
// the walk goes on past a refusal, which a Read or a Grep tool call does not.
//
// Each arm's verdict is held to the unhurried one byte for byte, so the
// assertion is that the budget changed nothing rather than that something
// blocked.
func TestARefusalOnItsShapeDoesNotWaitOnTheBudget(t *testing.T) {
	bashShell(t)
	dir, name := dotenv(t)
	plant(t, dir, "sub/a.go", "package a\n")
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		name    string
		payload string
		walks   bool
		stall   string
	}{
		{"an env dump", bashCall(t, "env", dir), true, refusedLabel},
		{"a guarded Bash operand", bashCall(t, "cat "+name, dir), true, refusedLabel},
		{"a guarded Read", `{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{"file_path":` +
			quote(t, filepath.Join(dir, name)) + `}}`, false, ""},
		{"a guarded @ token", `{"hook_event_name":"UserPromptSubmit","cwd":` + quote(t, dir) +
			`,"prompt":` + quote(t, "see @"+name) + `}`, true, refusedLabel},
		{"an unfiltered recursive grep", bashCall(t, "grep -rn foo sub", dir), true, refusedLabel},
		{"the Grep tool over a directory", grepToolCall(t, dir,
			map[string]string{"pattern": "foo", "path": "sub", "output_mode": "content"}), false, ""},
		{"a guarded Bash operand past a slow glob", bashCall(t, "cat sub/*.go; cat "+name, dir), true, globLabel},
		{"a guarded Bash operand beside a slow glob", bashCall(t, "cat sub/*.go "+name, dir), true, globLabel},
		{"an unfiltered recursive grep past a slow glob", bashCall(t, "cat sub/*.go; grep -rn foo sub", dir), true, globLabel},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("XDG_STATE_HOME", t.TempDir())
			var out, errs bytes.Buffer
			if code := run(time.Now(), unhurried, strings.NewReader(tc.payload), &out, &errs); code != 0 || out.Len() == 0 {
				t.Fatalf("the control exited %d with stdout %q (stderr %q), want a refusal", code, out.String(), errs.String())
			}
			want := out.String()
			reasonOf(t, want)
			arms := map[string]func(stdout, stderr *bytes.Buffer) int{
				"a spent budget": func(stdout, stderr *bytes.Buffer) int {
					return run(time.Now().Add(-unhurried), unhurried, strings.NewReader(tc.payload), stdout, stderr)
				},
				"a deadline ahead of the walk": func(stdout, stderr *bytes.Buffer) int {
					return runPaced(ended, func(string) {}, time.Now(), unhurried, strings.NewReader(tc.payload), stdout, stderr)
				},
			}
			if tc.walks {
				arms["a walk that outlasts the deadline"] = func(stdout, stderr *bytes.Buffer) int {
					ctx, pace, stalled := stallOn(tc.stall, true)
					code := runPaced(ctx, pace, time.Now(), unhurried, strings.NewReader(tc.payload), stdout, stderr)
					if !reached(stalled) {
						t.Errorf("the walk never reached %s, so this arm stalled nothing", tc.stall)
					}
					return code
				}
				arms["a walk still running with the deadline an hour off"] = func(stdout, stderr *bytes.Buffer) int {
					ctx, pace, stalled := stallOn(tc.stall, false)
					var out, errs bytes.Buffer
					done := make(chan int, 1)
					go func() {
						done <- runPaced(ctx, pace, time.Now(), unhurried, strings.NewReader(tc.payload), &out, &errs)
					}()
					select {
					case code := <-done:
						if !reached(stalled) {
							t.Errorf("the walk never reached %s, so this arm stalled nothing", tc.stall)
						}
						stdout.Write(out.Bytes())
						stderr.Write(errs.Bytes())
						return code
					case <-time.After(10 * time.Second):
						t.Error("the refusal waited on the rest of the walk")
						return -1
					}
				}
			}
			for arm, drive := range arms {
				var out, errs bytes.Buffer
				if code := drive(&out, &errs); code != 0 || out.String() != want {
					t.Errorf("%s: exited %d with stdout %q (stderr %q), want the control's %q",
						arm, code, out.String(), errs.String(), want)
				}
			}
		})
	}
}

// stallOn holds the goroutine that calls pace with label until the test binary
// exits, so whatever was walking or scanning there never finishes, and ends
// the deadline there first unless told to leave it an hour off. stalled is
// closed when it fires.
func stallOn(label string, expire bool) (context.Context, func(string), <-chan struct{}) {
	ctx, end := context.WithCancel(context.Background())
	stalled := make(chan struct{})
	var fired atomic.Bool
	return ctx, func(at string) {
		if at == label && fired.CompareAndSwap(false, true) {
			close(stalled)
			if expire {
				end()
			}
			select {}
		}
	}, stalled
}

// reached reports whether stalled closes within ten seconds. A refusal is
// returned the moment it is reached, before the walk goes on to pace its
// label, so the hook can return ahead of the stall it is held at.
func reached(stalled <-chan struct{}) bool {
	select {
	case <-stalled:
		return true
	case <-time.After(10 * time.Second):
		return false
	}
}

// A walk the deadline outlasts without reaching a refusal defers with a record,
// as a scan the deadline ran out on does. Unbounded, it ran until the hook's
// timeout killed it, and a killed process writes no record at all: a glob over
// a home directory was driven at 206s.
func TestAWalkTheDeadlineOutlastsDefersWithARecord(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "planted.log", "AWS_ACCESS_KEY_ID="+secret+"\n")
	payload := bashCall(t, "cat planted.log", dir)
	t.Setenv("XDG_STATE_HOME", t.TempDir())

	ctx, pace, stalled := stallOn(walkLabel, true)
	var out, errs bytes.Buffer
	code := runPaced(ctx, pace, time.Now(), unhurried, strings.NewReader(payload), &out, &errs)
	if !reached(stalled) {
		t.Fatal("the walk was never stalled, so the deferral below is not about it")
	}
	if reason := deferred(t, code, out.String(), errs.String()); !strings.Contains(reason, "did not finish inside its") {
		t.Errorf("coverage reason = %q, want the deadline recorded", reason)
	}

	// The control: unstalled, the same call is a finding, so the deferral is
	// the walk going unfinished and not a file with nothing in it.
	out.Reset()
	errs.Reset()
	if code := run(time.Now(), unhurried, strings.NewReader(payload), &out, &errs); code != 0 {
		t.Fatalf("the control exited %d (stderr %q)", code, errs.String())
	}
	if reason := reasonOf(t, out.String()); !strings.Contains(reason, "aws-access-key-id") {
		t.Fatalf("the control reason = %q, want the planted key found", reason)
	}
}

// An override still downgrades a refusal the budget ran out on, and the
// confirmation says the files beside it went unread: approving it sends them
// without anything having looked.
func TestAnOverrideDowngradesARefusalTheBudgetRanOutOn(t *testing.T) {
	dir, name := dotenv(t)
	writeFile(t, dir, "notes.txt", "AWS_ACCESS_KEY_ID="+secret+"\n")
	payload := bashCall(t, "SPILL_GUARD_OVERRIDE='a fixture' cat notes.txt "+name, dir)
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	for arm, drive := range map[string]func(stdout, stderr *bytes.Buffer) int{
		"a spent budget": func(stdout, stderr *bytes.Buffer) int {
			return run(time.Now().Add(-unhurried), unhurried, strings.NewReader(payload), stdout, stderr)
		},
		"a walk that outlasts the deadline": func(stdout, stderr *bytes.Buffer) int {
			ctx, pace, stalled := stallOn(refusedLabel, true)
			code := runPaced(ctx, pace, time.Now(), unhurried, strings.NewReader(payload), stdout, stderr)
			if !reached(stalled) {
				t.Error("the walk never reached the refusal, so this arm stalled nothing")
			}
			return code
		},
	} {
		var out, errs bytes.Buffer
		if code := drive(&out, &errs); code != 0 {
			t.Fatalf("%s: exited %d (stderr %q)", arm, code, errs.String())
		}
		if !strings.Contains(out.String(), `"permissionDecision":"ask"`) {
			t.Fatalf("%s: stdout = %q, want a confirmation", arm, out.String())
		}
		reason := reasonOf(t, out.String())
		if !strings.Contains(reason, "a dotenv file") {
			t.Errorf("%s: reason = %q, want the refusal's class named", arm, reason)
		}
		if strings.Contains(reason, "aws-access-key-id") {
			t.Errorf("%s: reason = %q, want no finding from a scan that never ran", arm, reason)
		}
		if !strings.Contains(out.String(), "could not be") {
			t.Errorf("%s: stdout = %q, want the rest named as unread", arm, out.String())
		}
	}
}

// cutAt runs the hook with the walk stalled the nth time pace hears label,
// under a budget that leaves the walk one second and the scan of what
// it had collected another, so the walk is cut by the clock rather than by the
// test. stalled reports whether the walk got that far.
func cutAt(t *testing.T, label string, nth int, payload string) (code int, stdout, stderr string, stalled bool) {
	t.Helper()
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	var seen atomic.Int32
	pace := func(at string) {
		if at == label && seen.Add(1) == int32(nth) {
			select {}
		}
	}
	var out, errs bytes.Buffer
	code = runPaced(context.Background(), pace, time.Now(), 2*scanReserve, strings.NewReader(payload), &out, &errs)
	return code, out.String(), errs.String(), seen.Load() >= int32(nth)
}

// A walk the deadline cuts has what it collected scanned, and a key in it
// blocks (Q278). Each arm names the key ahead of a file the walk stalls on, as
// `cat <key>; <home glob>` has the key in hand long before the glob is through:
// the command string or prompt is the first buffer, the key the second, and the
// stall is on the third. Before, the walk's buffers were dropped with it and
// the call deferred.
//
// The overridden arm walks past its refusal, so the confirmation has to name
// the key too. The last arm names the key after a glob and stalls the glob
// instead, because a glob is walked once every literal is settled (Q277). The
// clean arm is the control: the same cut over nothing a rule matches still
// defers with the record it always wrote.
func TestAWalkTheDeadlineCutsHasWhatItCollectedScanned(t *testing.T) {
	bashShell(t)
	dir, name := dotenv(t)
	writeFile(t, dir, "key.log", "AWS_ACCESS_KEY_ID="+secret+"\n")
	writeFile(t, dir, "clean.log", "nothing to find\n")
	writeFile(t, dir, "slow.log", "nothing to find\n")
	prompt := func(text string) string {
		return `{"hook_event_name":"UserPromptSubmit","cwd":` + quote(t, dir) + `,"prompt":` + quote(t, text) + `}`
	}
	for _, tc := range []struct {
		name, payload, want string
		glob                bool
	}{
		{"a Bash command", bashCall(t, "cat key.log slow.log", dir), "aws-access-key-id", false},
		{"a prompt", prompt("see @key.log @slow.log"), "aws-access-key-id", false},
		{"an overridden refusal", bashCall(t, "SPILL_GUARD_OVERRIDE='a fixture' cat key.log "+name+" slow.log", dir),
			`"permissionDecision":"ask"`, false},
		{"a key named after a glob", bashCall(t, "cat s*.log; cat key.log", dir), "aws-access-key-id", true},
		{"nothing a rule matches", bashCall(t, "cat clean.log slow.log", dir), "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			label, nth := collectedLabel, 3
			if tc.glob {
				label, nth = globLabel, 1
			}
			code, stdout, stderr, stalled := cutAt(t, label, nth, tc.payload)
			if !stalled {
				t.Fatalf("the walk never reached %s %d times, so nothing here was cut", label, nth)
			}
			if tc.want == "" {
				if reason := deferred(t, code, stdout, stderr); !strings.Contains(reason, "did not finish inside its") {
					t.Errorf("coverage reason = %q, want the deadline recorded", reason)
				}
				return
			}
			if code != 0 || !strings.Contains(stdout, tc.want) {
				t.Fatalf("exited %d with stdout %q (stderr %q), want %s", code, stdout, stderr, tc.want)
			}
			if reason := reasonOf(t, stdout); !strings.Contains(reason, "aws-access-key-id") {
				t.Errorf("reason = %q, want the key the walk had collected", reason)
			}
			if !strings.Contains(stdout, "could not be") {
				t.Errorf("stdout = %q, want what the walk never reached named as unread", stdout)
			}
		})
	}
}

// A deadline that has already arrived starts no scan, as a spent budget does
// not. A walk cut by its context hands that context on, and with both of the
// select's cases ready a scan that got going would be decided by which Go
// picked. Asserted on whether the scan began at all, which is what the guard
// decides, rather than on a verdict the race usually gets right anyway.
func TestADeadlineAlreadyArrivedStartsNoScan(t *testing.T) {
	set, err := rules.Load(embedded.Shipped)
	if err != nil {
		t.Fatal(err)
	}
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	began := make(chan struct{}, 1)
	pace := func(string) {
		select {
		case began <- struct{}{}:
		default:
		}
	}
	buffers := []target{text(commandLabel, []byte("AWS_ACCESS_KEY_ID="+secret))}
	if got, finished := within(ended, pace, set, buffers, nil, PreToolUse, unhurried); finished || len(got.findings) > 0 {
		t.Fatalf("within finished=%v with %d finding(s), want nothing from a deadline already past", finished, len(got.findings))
	}
	select {
	case <-began:
		t.Fatal("the scan began after the deadline had arrived")
	case <-time.After(time.Second):
	}

	// The control: the same call with the deadline ahead does begin, so the
	// silence above is the guard and not a pace nothing calls.
	if _, finished := within(context.Background(), pace, set, buffers, nil, PreToolUse, unhurried); !finished {
		t.Fatal("the control did not finish")
	}
	select {
	case <-began:
	default:
		t.Fatal("the control never called pace, so the first arm could not have seen a scan begin")
	}
}
