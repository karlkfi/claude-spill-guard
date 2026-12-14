package hook

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// unsettledMark is the sentence only a reader refused toward the filter says.
const unsettledMark = "What it prints is still a buffer the filter can read"

// refusedUnsettled asserts a reader refused toward the filter for an operand it
// could not settle, and returns the reason, which carries the resolver's own
// sentence as a coverage record does (Q205).
func refusedUnsettled(t *testing.T, code int, stdout, stderr string) string {
	t.Helper()
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if got := verdictOf(t, stdout); got != "deny" {
		t.Fatalf("permissionDecision = %q, want deny: %q", got, stdout)
	}
	reason := reasonOf(t, stdout)
	if !strings.Contains(reason, unsettledMark) {
		t.Fatalf("reason = %q, want the reader refused toward the filter", reason)
	}
	return reason
}

// gapReason is the reason a call reports for what it could not read, whichever
// way it went: a coverage record where the call defers, or the refusal's reason
// where a reader was refused toward the filter. It is for tables that mix the
// two, where what a row asserts is the gap and not the verdict; which classes
// refuse is pinned by the tests in this file.
func gapReason(t *testing.T, code int, stdout, stderr string) string {
	t.Helper()
	if strings.Contains(stdout, unsettledMark) {
		return refusedUnsettled(t, code, stdout, stderr)
	}
	return deferred(t, code, stdout, stderr)
}

// unsettledTree is a directory holding a clean file and a subdirectory, so a
// rewrite the hook hands back can be judged against it.
func unsettledTree(t *testing.T) string {
	t.Helper()
	dir := grepTree(t)
	if err := os.WriteFile(filepath.Join(dir, "sub", "x"), []byte("clean\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// One case per class of operand the resolver cannot settle, each a reader whose
// output reaches the model: each is refused, names the rewrite, and the rewrite
// is let through with no verdict and no record, because the filter reads what
// it prints. A rewrite this hook refused in turn would hand the model a fix
// that loops.
func TestAnUnsettledReaderIsRefusedTowardTheFilter(t *testing.T) {
	bashShell(t)
	dir := unsettledTree(t)
	for _, tc := range []struct{ command, says string }{
		{`cat "$F"`, "expands at run time"},
		{`F=$(ls); head -n 3 $F`, "expands at run time"},
		{`sed -n 1p "$HOME/$F"`, "expands at run time"},
		{`cd "$D" && cat x`, "cannot follow"},
		{`cd $(mktemp -d) && tail -n 5 x`, "cannot follow"},
		{`cat sub/{x,y}`, "brace expansion"},
		{`awk 1 *.[go`, "cannot expand"},
		{`grep foo "$F"`, "expands at run time"},
		{`diff "$F" a.go`, "expands at run time"},
		{`cmp -l "$F" a.go`, "expands at run time"},
		{`cat "$F" | head -5`, "expands at run time"},
		{`cat "$F" > /dev/stdout`, "expands at run time"},
	} {
		t.Run(tc.command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, tc.command, dir))
			reason := refusedUnsettled(t, code, stdout, stderr)
			if !strings.Contains(reason, tc.says) {
				t.Errorf("reason = %q, want it to say %q", reason, tc.says)
			}
			rewrite := rewriteIn(reason)
			if rewrite != "set -o pipefail; "+tc.command+" | "+filterCommand() {
				t.Fatalf("rewrite = %q, want the command with pipefail ahead and the filter last", rewrite)
			}
			code, stdout, stderr = drive(t, bashCall(t, rewrite, dir))
			if code != 0 || stdout != "" || stderr != "" {
				t.Errorf("the rewrite got (%d, %q, %q), want no verdict and no record", code, stdout, stderr)
			}
		})
	}
}

// A reader whose stdout does not reach the filter it is piped to is not
// filtered (Q208's field, asked of every reader): `cat "$F" >&2` gains a filter
// stage and still sends the file to stderr, so it is refused with no rewrite,
// and so is the same command already carrying the filter.
func TestAReaderWhoseStdoutMissesTheFilterIsNotFiltered(t *testing.T) {
	dir := unsettledTree(t)
	for _, tc := range []struct {
		command string
		away    bool
	}{
		{`cat "$F" >&2`, true},
		{`cat "$F" >&2 | spill-guard filter`, true},
		{`cat "$F" | tee /dev/stderr | spill-guard filter`, false},
		{`echo $(cat "$F")`, false},
	} {
		t.Run(tc.command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, tc.command, dir))
			reason := refusedUnsettled(t, code, stdout, stderr)
			if rewrite := rewriteIn(reason); rewrite != "" {
				t.Errorf("rewrite = %q, want none", rewrite)
			}
			if !strings.Contains(reason, "set -o pipefail;") || !strings.Contains(reason, " filter`") {
				t.Errorf("the reason does not say what to append: %q", reason)
			}
			// Piping a reader whose stdout is redirected away is refused again,
			// so the reason has to say to drop the redirect first.
			if got := strings.Contains(reason, "drop the redirect"); got != tc.away {
				t.Errorf("reason says to drop the redirect = %v, want %v: %q", got, tc.away, reason)
			}
		})
	}
}

// A reader that prints no file content, one in follow mode, and one whose
// stdout lands in a file keep deferring: a refusal would cost a turn and scan
// nothing, and a filtered `tail -f` never prints, because the filter holds the
// output until its input closes. Each sits beside the same reader in a form
// that is refused, so a reading that exempted the reader whole fails here.
func TestTheExemptReadersKeepDeferring(t *testing.T) {
	dir := unsettledTree(t)
	for _, tc := range []struct{ exempt, refused string }{
		{`wc -l "$F"`, `cat "$F"`},
		{`gwc "$F"`, `gcat "$F"`},
		{`cmp "$F" a.go`, `cmp -l "$F" a.go`},
		{`cmp -s "$F" a.go`, `cmp -b "$F" a.go`},
		{`cmp -n 4 "$F" a.go`, `cmp --verbose "$F" a.go`},
		{`diff -q "$F" a.go`, `diff "$F" a.go`},
		{`diff -rq "$F" a.go`, `diff -r "$F" a.go`},
		{`diff --brief "$F" a.go`, `diff -x q "$F" a.go`},
		{`diff --bri "$F" a.go`, `cmp --verb "$F" a.go`},
		{`tail --fol=name "$F"`, `cmp --print-b "$F" a.go`},
		{`grep -l foo "$F"`, `grep foo "$F"`},
		{`grep -c foo "$F"`, `grep -n foo "$F"`},
		{`tail -f "$F"`, `tail "$F"`},
		{`tail -n 5 -F "$F"`, `tail -n 5 "$F"`},
		{`tail --follow=name "$F"`, `tail -n f "$F"`},
		{`cat "$F" > out.txt`, `cat "$F" > /dev/tty`},
		{`cat "$F" > /dev/null`, `cat "$F" 2> /dev/null`},
		{`cat "$F" | sort > out.txt`, `cat "$F" | sort`},
		{`cat "$F" | sort | uniq > /dev/null`, `cat "$F" | sort | uniq >&2`},
		{`cat "$F" | sort > /dev/null; echo ok`, `cat "$F" | tee /dev/stderr | sort > out.txt`},
		{`cat "$F" | sort > out.txt`, `cat "$F" | sort > out.txt; cat out.txt`},
		{`cat "$F" | sort > out.txt`, `cat "$F" | sort > out.txt && cat out.txt`},
		{`cat "$F" | sort > out.txt`, `cat "$F" | sort > out.txt; echo ok`},
		{`cat "$F" > out.txt`, `cat "$F" > out.txt; cat out.txt`},
		{`cat "$F" > /dev/null; echo ok`, `echo $(cat "$F" > out.txt); cat out.txt`},
		{`cat "$F" > /dev/null`, "cat <<EOF\n$(cat \"$F\" > out.txt)\nEOF\ncat out.txt"},
		{`cat "$F" > out.txt`, `(sleep 1; cat out.txt) & cat "$F" > out.txt`},
		{`cat "$F" > out.txt`, `cat out.txt & cat "$F" > out.txt`},
		{`grep x "$F" | sort > out.txt`, `{ grep x "$F"; } | sort > out.txt`},
	} {
		t.Run(tc.exempt, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, tc.exempt, dir))
			if record := deferred(t, code, stdout, stderr); !strings.Contains(record, "expands at run time") {
				t.Errorf("coverage record = %q, want the operand unsettled", record)
			}
			code, stdout, stderr = drive(t, bashCall(t, tc.refused, dir))
			refusedUnsettled(t, code, stdout, stderr)
		})
	}
}

// A call that already pipes the reader into the filter writes no coverage
// record, because the filter read what the reader printed and a record saying
// the call went unscanned would be false. The control beside each is the same
// call without the filter, which is refused.
func TestAFilteredReaderWritesNoRecord(t *testing.T) {
	dir := unsettledTree(t)
	for _, command := range []string{
		`cat "$F"`,
		`cd "$D" && cat x`,
		`cat sub/{x,y}`,
		`echo a | xargs cat`,
		`cat "$F" | head -3`,
	} {
		t.Run(command, func(t *testing.T) {
			// The control: unfiltered, the same call is refused or recorded.
			if _, stdout, stderr := drive(t, bashCall(t, command, dir)); stdout == "" && stderr == "" {
				t.Fatalf("%q was let through silently, so the arm below tests nothing", command)
			}
			filtered := command + " | spill-guard filter"
			code, stdout, stderr := drive(t, bashCall(t, filtered, dir))
			if code != 0 || stdout != "" || stderr != "" {
				t.Errorf("%q got (%d, %q, %q), want no verdict and no record", filtered, code, stdout, stderr)
			}
			if got := readCoverage(t); len(got) != 0 {
				t.Errorf("%q wrote %d coverage records, want none", filtered, len(got))
			}
		})
	}
}

// A gap never hides a finding (Q204): a key in a file the walk did read blocks
// on the key, ahead of any refusal toward the filter, whose rewrite would only
// be refused again on it.
func TestAFindingBesideAnUnsettledReaderBlocksOnTheFinding(t *testing.T) {
	dir, name := planted(t)
	for _, command := range []string{
		"cat " + name + `; cat "$F"`,
		`cat "$F"; cat ` + name,
		`cat "$F" ` + name,
	} {
		t.Run(command, func(t *testing.T) {
			reason := denyReason(t, bashCall(t, command, dir))
			if !strings.Contains(reason, `"aws-access-key-id"`) || strings.Contains(reason, unsettledMark) {
				t.Errorf("reason = %q, want the finding and not the refusal", reason)
			}
		})
	}
}

// The override downgrades the refusal to a confirmation, as it does every
// refusal, and names the operand that went unread.
func TestTheOverrideDowngradesAnUnsettledReaderRefusal(t *testing.T) {
	code, stdout, stderr := drive(t, bashCall(t, `SPILL_GUARD_OVERRIDE="a fixture" cat "$F"`, unsettledTree(t)))
	if code != 0 {
		t.Fatalf("exit code = %d (stderr %q)", code, stderr)
	}
	if got := verdictOf(t, stdout); got != "ask" {
		t.Fatalf("permissionDecision = %q, want ask: %q", got, stdout)
	}
	if reason := reasonOf(t, stdout); !strings.Contains(reason, unsettledMark) {
		t.Errorf("reason = %q, want the refusal it downgraded", reason)
	}
}
