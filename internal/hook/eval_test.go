package hook

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A literal `eval` runs its words as a command string, so the readers in them
// get their verdict (Q262). Each of these printed the key on bash 5.3.15 and
// exited 0 here with no verdict and no record.
func TestALiteralEvalIsReadAsTheCommandItRuns(t *testing.T) {
	dir, name := planted(t)
	for _, command := range []string{
		"eval cat " + name,
		"eval 'cat " + name + "'",
		`eval "head -1 ` + name + `"`,
		"eval -- cat " + name,
		"command eval cat " + name,
		"eval 'cat " + name + " | head -1'",
		"eval \"echo \\$(cat " + name + ")\"",
		"F=" + name + "; eval cat $F",
		"true && eval cat " + name,
		"echo x; eval 'for f in " + name + "; do cat $f; done'",
	} {
		t.Run(command, func(t *testing.T) {
			reason := denyReason(t, bashCall(t, command, dir))
			if !strings.Contains(reason, `"aws-access-key-id"`) {
				t.Errorf("reason = %q, want the key's rule", reason)
			}
		})
	}
}

// The body starts from the state in force where the eval ran: the variables
// assigned before it, which `eval` itself stops the map for afterwards, and
// the directory, which a `cd` among its words moves only for the rest of them.
func TestALiteralEvalRunsInTheStateItWasWrittenIn(t *testing.T) {
	dir, name := planted(t)
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub", name), []byte("clean\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub", "k"), []byte("AWS_ACCESS_KEY_ID="+secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{
		"F=" + name + "; eval 'cat $F'",
		"eval 'F=" + name + "; cat $F'",
		"eval 'cd sub && cat k'",
	} {
		t.Run(command+" blocks", func(t *testing.T) {
			if reason := denyReason(t, bashCall(t, command, dir)); !strings.Contains(reason, `"aws-access-key-id"`) {
				t.Errorf("reason = %q, want the key's rule", reason)
			}
		})
	}
	// bash reads sub/<name> here, which is clean, so a body resolved at the
	// top of the tree would block on the key beside it.
	for _, command := range []string{
		"eval 'cd sub && cat " + name + "'",
		"eval true",
		"eval cat sub/" + name,
	} {
		t.Run(command+" is clean", func(t *testing.T) {
			if code, stdout, stderr := drive(t, bashCall(t, command, dir)); code != 0 || stdout != "" || stderr != "" {
				t.Errorf("got (%d, %q, %q), want no verdict and no record", code, stdout, stderr)
			}
		})
	}
	// An operand the body cannot settle is a gap in it like any other, where
	// before the call crossed with nothing recorded.
	t.Run("eval wc -l $F defers", func(t *testing.T) {
		code, stdout, stderr := drive(t, bashCall(t, "eval wc -l '$F'", dir))
		if record := deferred(t, code, stdout, stderr); !strings.Contains(record, "expands at run time") {
			t.Errorf("coverage record = %q, want the operand unsettled", record)
		}
	})
}
