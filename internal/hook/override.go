package hook

import (
	"regexp"

	"github.com/karlkfi/claude-spill-guard/internal/bash"
)

// overrideVar is the escape hatch the design names, and the command string is
// the only place it is read from: an inline assignment prefix on Bash, and a
// leading assignment statement on PowerShell.
//
// Never os.Getenv. An exported variable and a settings.json `env` block are
// both durable, both silent, and both writable by the model --
// .claude/settings.local.json is one of them -- so an environment read would
// turn a per-call hatch into a standing one that nothing reports. A prefix
// sits in the command string itself, which is a place the model cannot reach
// from inside a scanned buffer and which the human sees in the transcript
// beside the call it excuses.
const overrideVar = "SPILL_GUARD_OVERRIDE"

// override reports whether this call carries the hatch, and what the caller
// gave as the reason.
//
// PreToolUse Bash and PowerShell only. A prompt and a Read path have no
// command position, so there is nowhere on either that is not content, and
// reading it out of one would be the in-band tag the design refuses.
//
// A prefix on any segment covers the whole call, matching prod-guard, because
// the call is what Claude Code approves and what this scans: the command
// string and every operand of it are one verdict, and there is no half of it
// to excuse separately.
//
// Every unreadable payload here comes back as no override, and every one of
// them is a call scanCall fails on for the same reason -- so the call blocks,
// which is what a hatch nobody could find has to mean.
func override(call payload, event Event) (why string, present bool) {
	if event != PreToolUse || call.ToolName == nil {
		return "", false
	}
	if *call.ToolName == ToolPowerShell {
		var in powershellInput
		if err := unmarshalToolInput(ToolPowerShell, call.ToolInput, &in); err != nil || in.Command == nil {
			return "", false
		}
		why, _, present := powershellHatch(*in.Command)
		return why, present
	}
	if *call.ToolName != ToolBash {
		return "", false
	}
	var in bashInput
	if err := unmarshalToolInput(ToolBash, call.ToolInput, &in); err != nil || in.Command == nil {
		return "", false
	}
	segments, err := bash.Segments(*in.Command)
	if err != nil {
		return "", false
	}
	for _, segment := range segments {
		for _, assignment := range envPrefix(segment.Tokens, segment.QuotedFrom) {
			// `SPILL_GUARD_OVERRIDE+=r` is an assignment in command
			// position exactly as the plain spelling is, so it arms too. Its
			// value is the suffix alone: bash would prepend whatever the
			// environment holds, and reading that is the one thing this hatch
			// refuses to do.
			//
			// `SPILL_GUARD_OVERRIDE[0]=r` does not arm, and the peel that now
			// reaches it is why the line is here. Bash sets no variable of
			// that name from a subscripted prefix -- driven on 5.3.15, it
			// warns `not a valid identifier`, runs the command, and leaves the
			// name alone -- so arming would hand the hatch a spelling the
			// shell never wrote. Read off the form rather than the text: a
			// Cut on `=` leaves `SPILL_GUARD_OVERRIDE[0]`, which compares
			// unequal here by accident and would not if the subscript moved.
			name, form, value := bash.SplitAssignment(assignment)
			if name == overrideVar && form != bash.AssignSubscript {
				return value, true
			}
		}
	}
	return "", false
}

// powershellOverride is the one PowerShell spelling that arms: the first
// statement, single-quoted, ended by a semicolon. Anything near it -- double
// quotes, a doubled quote inside the value, a later statement -- does not
// arm, and the call is read as if the hatch were absent.
//
// The reason is printable ASCII without `'`. PowerShell also ends a
// single-quoted string on U+2018 to U+201B, so a value class wider than its
// string would swallow the statements after one into the reason, and the
// strip would hand powershellTargets none of them.
var powershellOverride = regexp.MustCompile(`^\s*\$env:` + overrideVar + `\s*=\s*'([\x20-\x26\x28-\x7E]*)'\s*;`)

// powershellHatch reports the reason a PowerShell command gives, and the
// command after the statement giving it, which is what powershellTargets reads
// files from.
func powershellHatch(command string) (why, rest string, present bool) {
	m := powershellOverride.FindStringSubmatchIndex(command)
	if m == nil {
		return "", command, false
	}
	return command[m[2]:m[3]], command[m[1]:], true
}
