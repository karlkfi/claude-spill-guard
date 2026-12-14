package hook

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/karlkfi/claude-spill-guard/internal/rules"
	embedded "github.com/karlkfi/claude-spill-guard/rules"
)

// unloadable is the shipped ruleset with a lookahead in its first pattern,
// which RE2 refuses: the failure the inherited rules had to be rewritten for.
func unloadable(t *testing.T) []byte {
	t.Helper()
	broken := bytes.Replace(embedded.Shipped, []byte(`"regex": "`), []byte(`"regex": "(?=x)`), 1)
	if _, err := rules.Load(broken); err == nil {
		t.Fatal("the mutated ruleset loads, so nothing below is about a ruleset that will not")
	}
	return broken
}

// A ruleset that will not load blocks every call on exit 2, as a payload that
// does not decode does: no call this binary sees can be scanned, so it is a
// broken install rather than a gap in one call.
//
// Every arm runs twice. Against the shipped set it has to give anything but
// exit 2 -- a block, a deferral, or the confirmation an override asks for --
// so that the arm can fail. Against the broken set it has to refuse before the
// walk starts, so no stall is reached.
func TestARulesetThatWillNotLoadBlocksEveryCall(t *testing.T) {
	dir, name := dotenv(t)
	writeFile(t, dir, "planted.log", "AWS_ACCESS_KEY_ID="+secret+"\n")
	cat := bashCall(t, "cat planted.log", dir)
	overridden := bashCall(t, "SPILL_GUARD_OVERRIDE='a fixture' cat planted.log "+name, dir)
	broken := unloadable(t)

	type arm struct {
		name    string
		control string // what the shipped set gives, read off stdout
		stalls  bool
		drive   func(stdout, stderr *bytes.Buffer) (code int, stalled bool)
	}
	plain := func(start time.Time, payload string) func(stdout, stderr *bytes.Buffer) (int, bool) {
		return func(stdout, stderr *bytes.Buffer) (int, bool) {
			return run(start, unhurried, strings.NewReader(payload), stdout, stderr), false
		}
	}
	stalled := func(label, payload string) func(stdout, stderr *bytes.Buffer) (int, bool) {
		return func(stdout, stderr *bytes.Buffer) (int, bool) {
			ctx, pace, stalled := stallOn(label, true)
			code := runPaced(ctx, pace, time.Now(), unhurried, strings.NewReader(payload), stdout, stderr)
			select {
			case <-stalled:
				return code, true
			default:
				return code, false
			}
		}
	}
	for _, tc := range []arm{
		{"a call that scans", "aws-access-key-id", false, plain(time.Now(), cat)},
		{"a call with nothing to scan", "", false, plain(time.Now(),
			`{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{}}`)},
		{"a walk the budget cut", "", true, stalled(walkLabel, cat)},
		{"a budget already spent", "", false, plain(time.Now().Add(-unhurried), cat)},
		{"an overridden refusal whose walk was cut", `"permissionDecision":"ask"`, true,
			stalled(refusedLabel, overridden)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("XDG_STATE_HOME", t.TempDir())
			var out, errs bytes.Buffer
			code, reached := tc.drive(&out, &errs)
			if code == 2 {
				t.Fatalf("the control exited 2 (stderr %q), so this arm cannot tell the fix from the bug", errs.String())
			}
			if tc.control == "" {
				deferred(t, code, out.String(), errs.String())
			} else if !strings.Contains(out.String(), tc.control) {
				t.Fatalf("the control's stdout = %q, want %s", out.String(), tc.control)
			}
			if tc.stalls && !reached {
				t.Fatal("the control never reached the stall, so this arm stalled nothing")
			}

			prev := shipped
			shipped = broken
			t.Cleanup(func() { shipped = prev })
			out.Reset()
			errs.Reset()
			code, reached = tc.drive(&out, &errs)
			if code != 2 || out.Len() != 0 {
				t.Errorf("exited %d with stdout %q, want exit 2 and nothing on stdout", code, out.String())
			}
			if !strings.Contains(errs.String(), "loading the compiled-in ruleset") {
				t.Errorf("stderr = %q, want the load failure named", errs.String())
			}
			if reached {
				t.Error("the walk started, so the ruleset was settled after it")
			}
		})
	}
}
