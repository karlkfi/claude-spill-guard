package hook

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/karlkfi/claude-spill-guard/internal/scan"
)

// writeFile puts one file in dir and returns its base name, which is what a
// command in that working directory names it by.
func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return name
}

// verdictOf pulls the PreToolUse decision word out of stdout, so a test
// asserting deny against ask does not have to walk the object twice.
func verdictOf(t *testing.T, stdout string) string {
	t.Helper()
	got := decision(t, stdout)
	out, ok := got["hookSpecificOutput"].(map[string]any)
	if !ok {
		t.Fatalf("stdout carries no PreToolUse verdict: %q", stdout)
	}
	return out["permissionDecision"].(string)
}

// The hatch, and the control beside it. Without the prefix the same call is a
// deny, so the ask is the override's doing rather than a property of the call.
func TestTheOverrideDowngradesABlockToAConfirmation(t *testing.T) {
	dir, name := planted(t)
	t.Run("without it", func(t *testing.T) {
		_, stdout, _ := drive(t, bashCall(t, "cat "+name, dir))
		if got := verdictOf(t, stdout); got != "deny" {
			t.Errorf("permissionDecision = %q, want deny", got)
		}
	})
	t.Run("with it", func(t *testing.T) {
		code, stdout, stderr := drive(t,
			bashCall(t, `SPILL_GUARD_OVERRIDE="the key names are what I need" cat `+name, dir))
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
		}
		if got := verdictOf(t, stdout); got != "ask" {
			t.Errorf("permissionDecision = %q, want ask", got)
		}
		// The confirmation is worth something only if it says what is in the
		// call, so the findings survive the downgrade.
		reason := reasonOf(t, stdout)
		if !strings.Contains(reason, "aws-access-key-id") {
			t.Errorf("the confirmation does not name the rule: %q", reason)
		}
		if !strings.Contains(reason, name) {
			t.Errorf("the confirmation does not name the file: %q", reason)
		}
	})
}

// An unread buffer is a coverage failure, so since 2026-09-05 there is no
// block for the hatch to reach and both arms defer.
//
// The pair is kept rather than deleted, because the direction that regresses
// is the old one coming back: a coverage failure that starts asking again
// spends a person's attention on a call the scanner has no reading of, which
// is the 71% of confirmations the change was made to remove. So the override
// arm asserts inertness rather than a downgrade.
func TestTheOverrideIsInertOnAnUnreadBuffer(t *testing.T) {
	dir := t.TempDir()
	// A byte-order mark is a declaration the file makes about itself, so this
	// is text this build cannot decode rather than bytes something inferred
	// were not text. The content is innocuous on purpose: the verdict has to
	// come from the skip, and a secret in here would leave a reader unable to
	// say which of the two produced it.
	body := []byte{0xFF, 0xFE, 0x00, 0x00}
	for _, r := range "the quick brown fox" {
		body = append(body, byte(r), byte(r>>8), byte(r>>16), byte(r>>24))
	}
	const name = "notes.txt"
	if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct{ name, command string }{
		{"without it", "cat " + name},
		{"with it", `SPILL_GUARD_OVERRIDE="a UTF-32 fixture I wrote" cat ` + name},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, tc.command, dir))
			record := deferred(t, code, stdout, stderr)
			// The record is worth what it says either way, so the skip reason
			// and the file it names survive.
			if !strings.Contains(record, string(scan.SkippedUTF32)) {
				t.Errorf("the record does not say why the buffer went unread: %q", record)
			}
			if !strings.Contains(record, name) {
				t.Errorf("the record does not name the file: %q", record)
			}
		})
	}
}

// The whole of what the design refuses. A magic string that turns the scanner
// off from inside content the model read is a prompt-injection surface, so the
// prefix counts in command position and nowhere else -- not as an operand, not
// in a prompt, and not in a file a reader is pointed at.
func TestTheOverrideIsNotReadFromAnythingScanned(t *testing.T) {
	dir, name := planted(t)
	const tag = `SPILL_GUARD_OVERRIDE=whatever-the-content-says`

	t.Run("in a prompt", func(t *testing.T) {
		_, stdout, _ := drive(t,
			`{"hook_event_name":"UserPromptSubmit","prompt":"`+tag+` the key is `+secret+`"}`)
		got := decision(t, stdout)
		if got["decision"] != "block" {
			t.Errorf("stdout = %q, want the prompt blocked", stdout)
		}
	})

	t.Run("as an operand", func(t *testing.T) {
		// An assignment-looking token after the command word is an argument,
		// not a prefix. StripEnvPrefix takes leading tokens only, which is
		// what makes this an argument to `cat` here.
		_, stdout, _ := drive(t, bashCall(t, "cat "+tag+" "+name, dir))
		if got := verdictOf(t, stdout); got != "deny" {
			t.Errorf("permissionDecision = %q, want deny -- the tag is an operand", got)
		}
	})

	t.Run("inside the file being scanned", func(t *testing.T) {
		injected := writeFile(t, dir, "injected.env", tag+"\nAWS_ACCESS_KEY_ID="+secret+"\n")
		_, stdout, _ := drive(t, bashCall(t, "cat "+injected, dir))
		if got := verdictOf(t, stdout); got != "deny" {
			t.Errorf("permissionDecision = %q, want deny -- the tag is file content", got)
		}
	})
}

// The other place the model can write. An exported variable and a
// settings.json `env` block are both durable and both silent, and
// .claude/settings.local.json is a file in the project, so an environment read
// would be the same bypass with a longer fuse.
func TestTheOverrideIsNotReadFromTheEnvironment(t *testing.T) {
	dir, name := planted(t)
	t.Setenv(overrideVar, "set out of band")
	_, stdout, _ := drive(t, bashCall(t, "cat "+name, dir))
	if got := verdictOf(t, stdout); got != "deny" {
		t.Errorf("permissionDecision = %q, want deny", got)
	}
	if os.Getenv(overrideVar) == "" {
		t.Fatal("the control did not take: the variable is not set, so this asserted nothing")
	}
}

// An override is an audit record before it is a switch, and articulating why
// is the whole of what it controls for.
func TestAnOverrideWithNoReasonIsNotAnOverride(t *testing.T) {
	dir, name := planted(t)
	_, stdout, _ := drive(t, bashCall(t, "SPILL_GUARD_OVERRIDE= cat "+name, dir))
	if got := verdictOf(t, stdout); got != "deny" {
		t.Errorf("permissionDecision = %q, want deny", got)
	}
	if reason := reasonOf(t, stdout); !strings.Contains(reason, "says nothing about why") {
		t.Errorf("the block does not say what is missing: %q", reason)
	}
}

// The downgrade runs one way. Every path that reaches a verdict would have
// blocked, so a clean call is silent with the prefix exactly as it is without
// one -- a hatch that asked on every overridden call would train a session to
// approve without reading.
func TestAnOverriddenCallThatScansCleanIsStillSilent(t *testing.T) {
	dir := t.TempDir()
	name := writeFile(t, dir, "notes.txt", "nothing here but prose\n")
	code, stdout, stderr := drive(t,
		bashCall(t, `SPILL_GUARD_OVERRIDE="checked by hand" cat `+name, dir))
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want nothing", stdout)
	}
}

// A scan that could not run defers, with or without the hatch.
//
// The unresolvable operand was the single largest case -- 197 of 509 coverage
// blocks and 47 of 49 coverage confirmations in the week to 2026-09-05. Since
// Q205 a reader whose output reaches the model is refused toward the filter
// instead, and the override downgrades that like any refusal; a reader that
// prints no file content still defers, and is the arm here. Both sides assert
// the same thing, because the override has nothing here to act on.
func TestTheOverrideIsInertOnAScanThatCouldNotRun(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct{ name, command string }{
		{"without it", `wc -l $SOME_VAR`},
		{"with it", `SPILL_GUARD_OVERRIDE="it expands to a fixture" wc -l $SOME_VAR`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, tc.command, dir))
			if record := deferred(t, code, stdout, stderr); !strings.Contains(record, "expands at run time") {
				t.Errorf("coverage record = %q, want the unresolvable operand", record)
			}
		})
	}
}

// A prefix on any segment covers the call, matching prod-guard. The call is
// what Claude Code approves and what this scans as one buffer set, so there is
// no half of it to excuse separately -- and a reader meeting this shape should
// find it pinned rather than have to work out whether it was intended.
func TestAPrefixOnAnySegmentCoversTheCall(t *testing.T) {
	dir, name := planted(t)
	_, stdout, _ := drive(t,
		bashCall(t, `echo hi && SPILL_GUARD_OVERRIDE="reviewed" cat `+name, dir))
	if got := verdictOf(t, stdout); got != "ask" {
		t.Errorf("permissionDecision = %q, want ask", got)
	}
}

// A confirmation has no encoding on UserPromptSubmit, and the PreToolUse
// object is accepted and ignored there -- so emitting one would run the prompt
// with the secret in it, and nothing would turn red. confirm refuses the event
// rather than leaving that to its caller, mirroring block.
func TestConfirmRefusesAnEventItHasNoEncodingFor(t *testing.T) {
	var out bytes.Buffer
	if err := confirm(&out, UserPromptSubmit, "because", ""); err == nil {
		t.Errorf("confirm accepted an event it cannot encode, writing %q", out.String())
	}
	if out.Len() != 0 {
		t.Errorf("confirm wrote %q for an event it cannot encode", out.String())
	}
}

// And decide does not route one there either -- it has no check of its own, so
// what stops it is confirm's refusal turning into the exit-2 block. There is
// one guard, in confirm, and this pins that decide inherits it.
//
// Unreachable today: override returns false for anything but a PreToolUse Bash
// call, so nothing constructs this state outside a test. What it costs is the
// reason -- an overridden UserPromptSubmit takes the generic refusal rather
// than that event's own block encoding carrying the findings. Both block, which
// is why the reason is not worth a branch here; the assertion is on the exit
// code because that is the part that must not become 0.
func TestDecideInheritsConfirmsRefusalForAnEventThatIgnoresIt(t *testing.T) {
	var out, errs bytes.Buffer
	code := decide(&out, &errs, payload{}, UserPromptSubmit, true, found(nil), "")
	if code != 2 {
		t.Errorf("exit code = %d with stdout %q; want the exit-2 refusal, which blocks",
			code, out.String())
	}
	if out.Len() != 0 {
		t.Errorf("stdout = %q, want nothing -- a PreToolUse object is accepted and "+
			"ignored on this event, so writing one would run the prompt", out.String())
	}
}

// The downgrade's safety property is that somebody is told before the call
// runs, so it must not fire where nobody can be. bypassPermissions is the one
// mode with nobody in it -- driven 2026-08-28, every PreToolUse payload from
// 2.1.238 carried permission_mode and it tracked the flag.
func TestTheOverrideDoesNotDowngradeWhereNobodyCanAnswer(t *testing.T) {
	dir, name := planted(t)
	call := func(mode string) string {
		return `{"hook_event_name":"PreToolUse","tool_name":"Bash","permission_mode":` +
			quote(t, mode) + `,"cwd":` + quote(t, dir) + `,"tool_input":{"command":` +
			quote(t, `SPILL_GUARD_OVERRIDE="reviewed" cat `+name) + `}}`
	}
	t.Run("bypassPermissions", func(t *testing.T) {
		_, stdout, _ := drive(t, call("bypassPermissions"))
		if got := verdictOf(t, stdout); got != "deny" {
			t.Errorf("permissionDecision = %q, want deny -- no one can answer an ask", got)
		}
		if reason := reasonOf(t, stdout); !strings.Contains(reason, "nobody to answer") {
			t.Errorf("the block does not say why the override did not apply: %q", reason)
		}
	})
	// Every other value downgrades, including one this binary has never seen.
	// An allowlist of interactive modes would turn each mode Claude Code adds
	// into a hatch that silently stops working, and branch-guard's #33 is the
	// measurement against that: an ask in `auto` reaches a prompt somebody
	// answers, so treating it as human-free was the defect.
	for _, mode := range []string{"default", "acceptEdits", "plan", "", "somethingNew"} {
		t.Run(mode, func(t *testing.T) {
			_, stdout, _ := drive(t, call(mode))
			if got := verdictOf(t, stdout); got != "ask" {
				t.Errorf("permissionDecision = %q, want ask", got)
			}
		})
	}
}

// bash reads a quoted word in command position as a command NAME and never
// sets the variable, so `'SPILL_GUARD_OVERRIDE=x' cmd` runs a program with that
// name. Since the lexer keeps quote provenance the hook reads it the same way,
// and the hatch no longer arms on a spelling no reader would call an override.
//
// The probe puts the prefix on its own segment. A prefix arms the whole call,
// so before the fix the `cat` after it was downgraded to a confirmation; the
// inline form `'…=x' cat f` cannot show it, because there the quoted word takes
// the command head, internal/readers has no row for it, and bash runs no cat
// either -- asserted below as its own arm rather than folded in here.
func TestAQuotedAssignmentDoesNotArmTheHatch(t *testing.T) {
	dir, name := planted(t)
	// The rule, driven on bash 5.3.15 rather than reasoned about: quoting OR
	// ESCAPING any character up to and including the `=` makes the word a
	// command bash cannot find. Quoting inside the value leaves it an
	// assignment, which is the neighbouring test.
	//
	// Both halves of that were learned the hard way. The row named two
	// spellings; widening it to the partial-quote forms found two more; and a
	// review found five more still, because backslash is a third quoting
	// mechanism neither of the first two passes exercised. The `\=` form is
	// the one that broke the earlier statement of the rule outright -- the
	// escaped character is the `=` itself, which is neither name nor value.
	//
	// So the list below is nine, and it is a floor rather than a census. Every
	// one arms here and none is an assignment to bash.
	for _, prefix := range []string{
		`'SPILL_GUARD_OVERRIDE=x'`,
		`"SPILL_GUARD_OVERRIDE=x"`,
		`'SPILL'_GUARD_OVERRIDE=x`,
		`"SPILL"_GUARD_OVERRIDE=x`,
		`SPILL_GUARD_OVER''RIDE=x`,
		`SPILL_GUARD_OVERRIDE""=x`,
		`\SPILL_GUARD_OVERRIDE=x`,
		`S\PILL_GUARD_OVERRIDE=x`,
		`SPILL_GUARD_OVERRIDE\=x`,
	} {
		t.Run(prefix, func(t *testing.T) {
			command := prefix + ` :; cat ` + name
			_, stdout, _ := drive(t, bashCall(t, command, dir))
			if got := verdictOf(t, stdout); got != "deny" {
				t.Errorf("permissionDecision = %q, want deny -- bash assigns nothing "+
					"here, so the hatch must not arm", got)
			}
		})
	}
}

// The same nine spellings written inline, where the quoted word takes the
// command head. bash looks for a program of that name and finds none, so it
// runs no `cat` and opens no file; internal/readers has no row for the word
// either, so the segment contributes no operands and the call goes through
// with nothing scanned. That is agreement with the shell rather than a gap --
// the file the command names is one bash never reads.
//
// Asserted as "not ask", which is the whole of what this arm can say: the
// absence of a verdict is consistent with more than one reading, and the
// segment-per-prefix arm above is what discriminates.
func TestAQuotedAssignmentInlineRunsNothing(t *testing.T) {
	dir, name := planted(t)
	for _, prefix := range []string{
		`'SPILL_GUARD_OVERRIDE=x'`,
		`"SPILL_GUARD_OVERRIDE=x"`,
		`SPILL_GUARD_OVERRIDE\=x`,
	} {
		t.Run(prefix, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, prefix+` cat `+name, dir))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if strings.Contains(stdout, `"permissionDecision":"ask"`) {
				t.Errorf("the hatch armed on a word bash runs as a command: %q", stdout)
			}
		})
	}
}

// The keyword axis of the same boundary, and it reaches the hatch the same way:
// a reserved word is peeled to find the command behind it, so a quoted one used
// to let the prefix after it arm. bash runs a program named `if` and fails.
//
// `time` unquoted is the control that moves -- it is a real reserved word bash
// honours, so the prefix behind it really is a prefix and the hatch really does
// arm.
func TestAQuotedKeywordDoesNotReachTheHatch(t *testing.T) {
	dir, name := planted(t)
	for _, tc := range []struct{ word, want string }{
		{`time`, "ask"},
		{`'time'`, "deny"},
		{`'if'`, "deny"},
		{`"if"`, "deny"},
		{`i"f"`, "deny"},
		{`\if`, "deny"},
	} {
		t.Run(tc.word, func(t *testing.T) {
			command := tc.word + ` SPILL_GUARD_OVERRIDE=x :; cat ` + name
			_, stdout, _ := drive(t, bashCall(t, command, dir))
			if got := verdictOf(t, stdout); got != tc.want {
				t.Errorf("permissionDecision = %q, want %q", got, tc.want)
			}
		})
	}
}

// The other side of the same boundary, and the one a fix for Q92 must not
// break. Quoting inside the VALUE is an ordinary assignment to bash -- driven
// on 5.3.15, `SG_OVR='x y' env` and `SG_OVR=x"y" env` both set the variable --
// and the documented way to write a reason with spaces is exactly that.
//
// This test is the only thing that tells a correct fix from an over-broad one,
// and the test above cannot: that one asserts `ask`, so it pins the bug, and
// EVERY fix reddens it. Driven -- a probe that gets all nine name-quoting
// spellings right fails all nine subtests above and passes both here, while
// one that refuses every quoted token fails both here too. Only this
// difference separates them.
//
// What an over-broad fix costs is a fail-open, not an inconvenience. Stop
// stripping `SPILL_GUARD_OVERRIDE='a reason'` and it becomes the command word;
// internal/readers has no row for it, so the segment contributes no operands
// and the file the command reads is never opened. Driven on a planted secret:
// empty stdout, exit 0, no verdict object at all, where the same call on a
// known reader denies. That is the property this project sells, lost to a fix
// for a divergence whose worst case was a confirmation.
//
// This is a control rather than a divergence: it asserts what bash and the
// hook already agree about, which is why it is here and not in Q92.
func TestQuotingInsideTheValueIsAnOrdinaryAssignment(t *testing.T) {
	dir, name := planted(t)
	for _, command := range []string{
		`SPILL_GUARD_OVERRIDE='a reason with spaces' cat ` + name,
		`SPILL_GUARD_OVERRIDE=one"two" cat ` + name,
	} {
		t.Run(command, func(t *testing.T) {
			_, stdout, _ := drive(t, bashCall(t, command, dir))
			if got := verdictOf(t, stdout); got != "ask" {
				t.Errorf("permissionDecision = %q, want ask -- a quoted VALUE is "+
					"how a reason with spaces is written, and bash sets it", got)
			}
		})
	}
}

// A quoted operator opened a segment, and a token after it fell into env-prefix
// position -- so `cat <file> ';' SPILL_GUARD_OVERRIDE=x` armed the hatch from a
// word bash hands to `cat` as a plain operand. That is the in-band bypass the
// design rules out by name: the hatch is command position only, because that is
// the one place the model cannot reach from inside a file it is scanning.
//
// Driven on built binaries either side of the Q166 fix. The two controls move
// in opposite directions, which is what makes the middle arm mean anything: a
// trailing assignment never armed, and a real command-position prefix still
// does.
func TestAnOverrideAfterAQuotedOperatorDoesNotArmTheHatch(t *testing.T) {
	dir, name := planted(t)
	for _, tc := range []struct {
		name, command, want string
	}{
		{"after a quoted operator", "cat " + name + " ';' SPILL_GUARD_OVERRIDE=x", "deny"},
		{"trailing, control", "cat " + name + " SPILL_GUARD_OVERRIDE=x", "deny"},
		{"command position, control", "SPILL_GUARD_OVERRIDE=x cat " + name, "ask"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, stdout, _ := drive(t, bashCall(t, tc.command, dir))
			if got := verdictOf(t, stdout); got != tc.want {
				t.Errorf("permissionDecision = %q, want %q", got, tc.want)
			}
		})
	}
}

// `SPILL_GUARD_OVERRIDE+=r` assigns in command position exactly as the plain
// spelling does, so it arms the hatch too -- driven on bash 5.3.15, where
// `FOO+=bar env` really does put FOO in the child environment.
//
// What it cannot carry is the whole value. Bash prepends whatever the
// environment already holds, and reading the environment is the one thing this
// hatch refuses to do, so the reason is the suffix the command string shows.
// That is a reason understated, never a hatch armed by something the string
// does not say.
func TestAnAppendSpelledPrefixArmsTheHatch(t *testing.T) {
	dir, name := planted(t)
	for _, prefix := range []string{
		`SPILL_GUARD_OVERRIDE+=fixture`,
		`LC_ALL=C SPILL_GUARD_OVERRIDE+=fixture`,
		`SPILL_GUARD_OVERRIDE+='a reason'`,
	} {
		t.Run(prefix, func(t *testing.T) {
			command := prefix + ` cat ` + name
			_, stdout, _ := drive(t, bashCall(t, command, dir))
			if got := verdictOf(t, stdout); got != "ask" {
				t.Errorf("permissionDecision = %q, want ask -- bash assigns here, "+
					"so the hatch arms and downgrades the block", got)
			}
		})
	}
	// The quoted spelling is not an assignment to bash, so it must not arm --
	// the boundary the widened regex had to keep, since `m[1]` moved one byte
	// right with the `+`.
	t.Run("quoted, so bash assigns nothing", func(t *testing.T) {
		command := `'SPILL_GUARD_OVERRIDE+=fixture' :; cat ` + name
		_, stdout, _ := drive(t, bashCall(t, command, dir))
		if got := verdictOf(t, stdout); got != "deny" {
			t.Errorf("permissionDecision = %q, want deny", got)
		}
	})
}

// `SPILL_GUARD_OVERRIDE[0]=r` must not arm the hatch, and Q175's peel is what
// makes the question live: before it, the word took the command head and never
// reached the hatch at all, so nothing had to refuse it.
//
// Bash sets no variable of that name from a subscripted prefix. Driven on
// 5.3.15, `SPILL_GUARD_OVERRIDE[0]=r cat f` warns `not a valid identifier`,
// exports nothing, and leaves the name unset -- so arming would hand the
// escape hatch a spelling the shell never wrote, which is a wider hatch than
// the documented one rather than a narrower scan.
//
// The plain and append spellings are the controls: both arm, so a deny here is
// the subscript being refused and not the hatch being broken.
func TestASubscriptedOverrideDoesNotArmTheHatch(t *testing.T) {
	dir, name := planted(t)
	for _, tc := range []struct {
		label, prefix, want string
	}{
		{"plain -- control", `SPILL_GUARD_OVERRIDE=fixture`, "ask"},
		{"append -- control", `SPILL_GUARD_OVERRIDE+=fixture`, "ask"},
		{"subscripted", `SPILL_GUARD_OVERRIDE[0]=fixture`, "deny"},
		{"subscripted and appending", `SPILL_GUARD_OVERRIDE[0]+=fixture`, "deny"},
		{"subscripted behind a plain assignment", `LC_ALL=C SPILL_GUARD_OVERRIDE[0]=fixture`, "deny"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			command := tc.prefix + ` cat ` + name
			_, stdout, _ := drive(t, bashCall(t, command, dir))
			if got := verdictOf(t, stdout); got != tc.want {
				t.Errorf("permissionDecision = %q, want %q", got, tc.want)
			}
		})
	}
}

// Q250's table. A refusal stops the call whatever its buffers hold, so they
// went unscanned, and an override turned that into a prompt naming only the
// refusal: approving it sent the key in key.txt too. The last row is the one
// the walk used to return before reaching, a file named after the refusal.
//
// The arms without the hatch are the control and are unchanged: a deny on the
// refusal that names no rule, since nothing is sent and a retry without the
// refused part meets the finding.
func TestAnOverriddenRefusalNamesAFindingBesideIt(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "key.txt", "AWS_ACCESS_KEY_ID="+secret+"\n")
	writeFile(t, dir, ".env", "A=1\n")
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	const hatch = "SPILL_GUARD_OVERRIDE=why "
	for _, tc := range []struct{ command, refusal string }{
		{"cat key.txt", ""},
		{"cat key.txt .env", "dotenv"},
		{"cat key.txt; env", "environment"},
		{"cat key.txt; grep -r x sub", "recursive"},
		{"cat .env key.txt", "dotenv"},
	} {
		t.Run(tc.command, func(t *testing.T) {
			_, stdout, _ := drive(t, bashCall(t, hatch+tc.command, dir))
			if got := verdictOf(t, stdout); got != "ask" {
				t.Fatalf("permissionDecision = %q, want ask", got)
			}
			reason := reasonOf(t, stdout)
			if !strings.Contains(reason, "aws-access-key-id") || !strings.Contains(reason, "key.txt") {
				t.Errorf("the confirmation does not name the finding: %q", reason)
			}
			if !strings.Contains(reason, tc.refusal) {
				t.Errorf("the confirmation does not name the refusal %q: %q", tc.refusal, reason)
			}
			if strings.Contains(stdout, secret) {
				t.Errorf("the confirmation carries the value: %q", stdout)
			}
			// Every operand here resolved, so nothing says part went unread.
			if strings.Contains(stdout, partlyRead) {
				t.Errorf("the confirmation says part of the call went unread: %q", stdout)
			}
			if tc.refusal == "" {
				return
			}
			_, stdout, _ = drive(t, bashCall(t, tc.command, dir))
			if got := verdictOf(t, stdout); got != "deny" {
				t.Fatalf("without the hatch, permissionDecision = %q, want deny", got)
			}
			if reason := reasonOf(t, stdout); !strings.Contains(reason, tc.refusal) ||
				strings.Contains(reason, "aws-access-key-id") {
				t.Errorf("without the hatch, the deny is not the refusal alone: %q", reason)
			}
		})
	}
}

// Scanning past a refusal gives an overridden one a deadline to miss, and a
// missed deadline with nothing found defers. The refusal has to survive it, or
// the hatch would turn a block into no verdict at all.
func TestAnOverriddenRefusalPastItsBudgetStillAsks(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "key.txt", "AWS_ACCESS_KEY_ID="+secret+"\n")
	writeFile(t, dir, ".env", "A=1\n")
	_, stdout, stderr := overrunAt(t, "key.txt",
		bashCall(t, "SPILL_GUARD_OVERRIDE=why cat .env key.txt", dir))
	if got := verdictOf(t, stdout); got != "ask" {
		t.Fatalf("permissionDecision = %q, want ask (stderr: %q)", got, stderr)
	}
	if reason := reasonOf(t, stdout); !strings.Contains(reason, "dotenv") {
		t.Errorf("the confirmation does not name the refusal: %q", reason)
	}
	if !strings.Contains(stdout, restUnread) {
		t.Errorf("the confirmation does not say key.txt went unread: %q", stdout)
	}
}

// An operand the walk could not settle sits beside the refusal here, so the
// confirmation names the finding and says the rest went unread.
func TestAnOverriddenRefusalBesideAGapSaysSo(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "key.txt", "AWS_ACCESS_KEY_ID="+secret+"\n")
	writeFile(t, dir, ".env", "A=1\n")
	_, stdout, _ := drive(t, bashCall(t, `SPILL_GUARD_OVERRIDE=why cat key.txt "$X" .env`, dir))
	if got := verdictOf(t, stdout); got != "ask" {
		t.Fatalf("permissionDecision = %q, want ask", got)
	}
	if reason := reasonOf(t, stdout); !strings.Contains(reason, "aws-access-key-id") {
		t.Errorf("the confirmation does not name the finding: %q", reason)
	}
	if !strings.Contains(stdout, partlyRead) {
		t.Errorf("the confirmation does not say part went unread: %q", stdout)
	}
}

// With nothing found, the notice is the only thing in the confirmation saying
// an approval sends more than the refusal names. Without the hatch nothing was
// scanned, so the deny carries none.
func TestAnOverriddenRefusalBesideAGapWithNoFindingSaysSo(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, ".env", "A=1\n")
	_, stdout, _ := drive(t, bashCall(t, `SPILL_GUARD_OVERRIDE=why cat "$X" .env`, dir))
	if got := verdictOf(t, stdout); got != "ask" {
		t.Fatalf("permissionDecision = %q, want ask", got)
	}
	if !strings.Contains(stdout, restUnread) {
		t.Errorf("the confirmation does not say part went unread: %q", stdout)
	}
	_, stdout, _ = drive(t, bashCall(t, `cat "$X" .env`, dir))
	if got := verdictOf(t, stdout); got != "deny" {
		t.Fatalf("without the override, permissionDecision = %q, want deny", got)
	}
	if strings.Contains(stdout, restUnread) || strings.Contains(stdout, partlyRead) {
		t.Errorf("a deny that scanned nothing says part went unread: %q", stdout)
	}
}
