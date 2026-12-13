// Package hook is what Claude Code invokes. It reads a hook payload on stdin,
// decides what of the call can be scanned, runs internal/scan over that, and
// writes a verdict.
//
// How this project fails, against its sibling guards, is decided here or
// nowhere. They fail silent, on the grounds that a hook on every call must
// never be the reason ordinary work breaks; a secret scanner cannot afford that
// trade, because one that fails quietly reports a safety it is not providing.
// So a finding blocks, a call refused on its shape blocks, and a payload that
// does not decode blocks on exit 2, as does a ruleset that will not load. A
// gap -- an operand that will not resolve, a buffer whose text the pipeline
// could not read, a scan past its budget -- defers with a coverage record
// instead; abstain is that path and coverage.go has the measurement that put it
// there. The one gap that writes no record is the binary skip, which the design
// chose with a measurement rather than for want of a decoder; blocks() is where
// that is argued. It is allowed and it is no longer silent: the call goes
// through carrying a systemMessage that names the buffer and says nothing
// decoded it, so the one gap here that is not recorded still tells the person
// it happened.
//
// On a prompt the match loop runs over those raw bytes anyway, because the
// harness splices such a file into the context whole and the skip's cost trade
// has nothing to trade against a buffer already on its way. That is coverage
// and not a verdict: the reason still allows, the notice still goes out, and
// scanCall is the only thing here that knows which event it is.
//
// Two events reach it. UserPromptSubmit and PreToolUse can withhold content;
// PostToolUse cannot, measured, so nothing is catchable after the fact. The
// two do not take the same block encoding -- see verdict.go, where getting
// that wrong is a call that runs with no warning anywhere.
//
// The ruleset is the one compiled into the binary, and it is the only one. The
// design retired the project ruleset at .claude/spill-guard.json rather than
// wiring it up: it is a file the model can write, so honouring a disablement
// from it is a two-step bypass, and internal/rules no longer has a merge to
// hand it to. docs/design/README.md, "Output discipline", has the argument.
//
// The design's other escape hatch is wired, in override.go. It is read from
// command position on a Bash call and nowhere else, and it downgrades a block
// to a confirmation rather than to an allow -- so the one thing this tool
// exists to provide, a moment where somebody is told a credential is about to
// leave the machine, survives the hatch being used.
package hook

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"time"

	"github.com/karlkfi/claude-spill-guard/internal/rules"
	"github.com/karlkfi/claude-spill-guard/internal/scan"
	embedded "github.com/karlkfi/claude-spill-guard/rules"
)

// The PreToolUse tools this package knows how to scan, which is the whole set.
// hooks.json's matcher has to name these and only these: a matcher naming a
// tool that is not here delivers calls this package waves through, and a hook
// that runs and scans nothing is the failure this project indicts its
// predecessor for.
const (
	ToolRead       = "Read"
	ToolBash       = "Bash"
	ToolGrep       = "Grep"
	ToolPowerShell = "PowerShell"
)

// What a finding is reported against when there is no file. The design lets a
// finding carry a path, and a prompt and a command string do not have one, so
// these stand in that field. Fixed text, so nothing from the call reaches the
// model through the label itself.
const (
	promptLabel  = "<prompt>"
	commandLabel = "<command>"
)

// shipped is the ruleset runPaced loads. A variable only so that a test can
// hand it one that will not load, since the embedded set always does.
var shipped = embedded.Shipped

// Run is the `hook` subcommand. It returns the process exit code.
func Run(stdin io.Reader, stdout, stderr io.Writer) int {
	return run(time.Now(), budget, stdin, stdout, stderr)
}

// run is Run with the clock and the budget handed in, so that a test can drive
// the deadline in milliseconds rather than in the forty-five seconds the hook
// ships with.
func run(start time.Time, budget time.Duration, stdin io.Reader, stdout, stderr io.Writer) int {
	return runPaced(context.Background(), func(string) {}, start, budget, stdin, stdout, stderr)
}

// runPaced is run with the scan's progress handed to the caller: pace is called
// before each buffer is read and again each time a rule settles a finding in
// one, with walkLabel as the walk starts and refusedLabel when it reaches a
// refusal; ending ctx is the deadline arriving. A test can then end the budget
// on a named buffer, where a timer would make it race the match loop over a
// fixture.
//
// start is taken before anything is read, so the budget covers the whole
// invocation and not just the scan. Reading stdin, decoding it and looking for
// an override are bounded by the payload. The walk that decides what to scan is
// not, since it stats what the call names and expands its globs. Charging all
// of it here costs nothing when it is fast and is the honest answer when it is
// not.
func runPaced(ctx context.Context, pace func(label string), start time.Time, budget time.Duration, stdin io.Reader, stdout, stderr io.Writer) int {
	raw, err := io.ReadAll(stdin)
	if err != nil {
		return refuse(stderr, fmt.Errorf("%w: stdin could not be read: %v", errNoEvent, err))
	}
	call, event, err := decode(raw)
	if err != nil {
		return refuse(stderr, err)
	}
	// Ahead of everything that can return: a ruleset that will not load is a
	// broken install rather than a gap in one call, since no call this binary
	// sees can be scanned. On exit 2, as for a payload that does not decode, so
	// no override reaches it.
	set, err := rules.Load(shipped)
	if err != nil {
		return refuse(stderr, fmt.Errorf("loading the compiled-in ruleset: %w", err))
	}

	// The scan runs either way. The override decides what a match does, never
	// whether this package looks -- a hatch that skipped the pipeline would
	// hand the human a confirmation prompt with nothing in it to confirm, and
	// what is in it is the whole of what an approval is worth.
	why, overridden := override(call, event)
	if overridden && why == "" {
		return deny(stdout, stderr, event, blockedLead+noReasonGiven, "")
	}

	// The walk is settled ahead of the scan, because a refusal comes out of it
	// and needs no buffer read: inside the scan, a budget spent before it or
	// ending while the walk still ran deferred an env dump or a `cat .env` with
	// no verdict (Q270). walk keeps it inside the budget and hands back a
	// refusal as it reaches one, so an `env` dump beside a slow glob is not
	// left to the deadline; docs/design/README.md, "The walk is settled before
	// the scan", has the arms.
	buffers, gap, walked := walk(ctx, pace, call, event, budget-scanReserve-time.Since(start), !overridden)
	var refused refusal
	errors.As(gap, &refused)
	if !overridden && refused != nil {
		return decide(stdout, stderr, call, event, false, refused.body(), "")
	}
	if !walked {
		// What the walk collected before the deadline is scanned in what is
		// left of the budget, which scanReserve keeps from the walk: the rest
		// going unwalked is no reason to wave through a key already in hand.
		// A finding blocks with no record, as one in what an overrun scan got
		// through does, and anything else defers with one.
		got, _ := within(ctx, pace, set, buffers, gap, event, budget-time.Since(start))
		if refused == nil {
			if len(got.findings) > 0 {
				return decide(stdout, stderr, call, event, overridden, found(got.findings), partlyRead)
			}
			return abstain(stdout, stderr, call, event, overran(budget), nil)
		}
		body, notice := refused.body(), restUnread
		if len(got.findings) > 0 {
			body, notice = body+" "+found(got.findings), partlyRead
		}
		return decide(stdout, stderr, call, event, true, body, notice)
	}
	got, finished := within(ctx, pace, set, buffers, gap, event, budget-time.Since(start))
	findings, skips, err := got.findings, got.skips, got.err
	// A refusal blocks whatever the buffers hold, so they are scanned only
	// under an override, where the confirmation has to name what approving
	// sends: without it a key in a file beside a `.env` crossed on a prompt
	// that mentioned only the `.env`. Ahead of the deadline, because a scan
	// that ran out is still a call stopped for its shape. Not failed(), whose
	// sentence is that the scan stopped short, which is not the reason.
	if refused != nil {
		body, notice := refused.body(), ""
		if len(findings) > 0 {
			body += " " + found(findings)
		}
		// Anything joined to the refusal is a gap beside it, and so is a scan
		// that did not finish.
		if !finished || err != error(refused) {
			notice = restUnread
			if len(findings) > 0 {
				notice = partlyRead
			}
		}
		if len(skips) > 0 {
			if notice != "" {
				notice += " "
			}
			notice += alsoUnread(skips)
		}
		return decide(stdout, stderr, call, event, overridden, body, notice)
	}
	if !finished {
		// A finding in a buffer the scan got through blocks, for the reason a
		// walk's failure below lets one: the rest going unread is no reason to
		// wave through what was read. No coverage record, for the same reason.
		if len(findings) > 0 {
			notice := partlyRead
			if len(skips) > 0 {
				notice += " " + alsoUnread(skips)
			}
			return decide(stdout, stderr, call, event, overridden, found(findings), notice)
		}
		if r := unfiltered(gap); r != nil {
			return decide(stdout, stderr, call, event, overridden, r.reason(), restUnread)
		}
		// Nothing matched in what the scan reached. The skips it passed get no
		// notice, because a list of them would read as the whole of what went
		// unread and the buffers it never reached are not on it. A coverage
		// failure like any other, and it defers with one.
		//
		// This is the branch where deferring is least comfortable, because a
		// buffer big enough or keyword-dense enough to exhaust 45 seconds is
		// also where a secret is most likely to be sitting unexamined. It
		// defers anyway, for consistency with the rule the other two follow:
		// the alternative is a prompt on the one call a person has least
		// context to judge. Its rates are in docs/design/README.md, "What 45 costs".
		return abstain(stdout, stderr, call, event, overran(budget), nil)
	}
	if err != nil {
		// What the walk collected before it failed was scanned, and a finding
		// in it blocks: the gap is in what could not be read, and deferring on
		// it is no reason to wave through what could. The notice says the
		// verdict stops short, because found() names matches in what this
		// call would have sent and part of that was never opened.
		//
		// No coverage record beside the block. failed() says the call was not
		// stopped, which would be false here, and the record exists because a
		// deferred call is quiet to the person -- this one is not.
		if len(findings) > 0 {
			notice := partlyRead
			if len(skips) > 0 {
				notice += " " + alsoUnread(skips)
			}
			return decide(stdout, stderr, call, event, overridden, found(findings), notice)
		}
		// A reader refused toward the filter, with nothing found beside it.
		// The notice is unconditional, because the file its operand names
		// is a buffer nothing here read.
		if r := unfiltered(err); r != nil {
			notice := restUnread
			if len(skips) > 0 {
				notice += " " + alsoUnread(skips)
			}
			return decide(stdout, stderr, call, event, overridden, r.reason(), notice)
		}
		// Nothing matched in what could be read, so nothing here is a reason
		// to stop the call, and failed() says what was read and that the scan
		// stopped short of the rest, which is the claim a coverage record makes.
		// No notice for the skips, which keeps this branch what it was.
		//
		// This is the class the measurement in coverage.go is about -- an
		// operand carrying a `$`, a glob, a directory, a relative path after a
		// `cd`. It is 94.3% of what this hook used to block and it defers.
		return abstain(stdout, stderr, call, event, failed(err), operandOf(err))
	}
	// Ahead of the skips, because a buffer nothing decoded is no reason to wave
	// through one that matched. found() says what the matches in this call
	// are, so every buffer it does not reach goes in the notice, whichever way
	// that buffer would have gone alone. No coverage record, for the reason the
	// walk's failure above writes none.
	//
	// Through decide, not deny: every other block this package writes can be
	// downgraded to a confirmation, and one that cannot is a class of refusal
	// with no way past it and nothing saying so. The design asks for it too --
	// "the reason names a remedy: convert the file, or override".
	//
	// A verdict that stops the call carries the notice too, on the channel
	// carry picks for the event. A multi-buffer call is where that matters: a
	// Bash segment naming a .env and a .png blocks on the first, and without
	// this the person never learns nothing opened the second.
	if len(findings) > 0 {
		notice := ""
		if len(skips) > 0 {
			notice = alsoUnread(skips)
		}
		return decide(stdout, stderr, call, event, overridden, found(findings), notice)
	}
	blocking, allowed := partition(skips)
	if len(blocking) > 0 {
		// A buffer that declared an encoding nothing here decodes. Coverage,
		// not content, so it defers -- and the allowed skips beside it still
		// get their notice, which is the one thing on this branch a person can
		// act on.
		return abstain(stdout, stderr, call, event, unread(blocking),
			skippedOperands(blocking), allowed...)
	}
	// An allowed skip, and nothing else to say. The design's step 6 has every
	// path that declines to read name its reason and the caller carry that as
	// far as the user; a block carries it in the deny, and this is the other
	// half -- allowed meant exit 0 on empty stdout, so the one silence here
	// that is not a scan which ran reached nobody at all.
	if len(allowed) > 0 {
		if err := notify(stdout, noticeLead+unscanned(allowed)); err != nil {
			return refuse(stderr, err)
		}
	}
	return 0
}

// partition splits the buffers whose text went unread into the ones that
// stop this call and the buffers it is allowed to carry. The reason is the
// whole rule, which is blocks() and is argued there.
func partition(skips []skipped) (blocking, allowed []skipped) {
	for _, s := range skips {
		if blocks(s.why) {
			blocking = append(blocking, s)
			continue
		}
		allowed = append(allowed, s)
	}
	return blocking, allowed
}

// decide writes the verdict for a call that cannot simply be allowed: a block,
// or the confirmation an override downgrades it to.
//
// The downgrade runs one way only. Every path that reaches here would have
// blocked, so the override can turn a block into a prompt and can never turn
// anything into an allow -- an overridden call that scans clean exits 0 above,
// as it would have without one.
func decide(stdout, stderr io.Writer, call payload, event Event, overridden bool, body, notice string) int {
	if !overridden {
		return deny(stdout, stderr, event, blockedLead+body, notice)
	}
	// A confirmation that reaches nobody is not a confirmation. Blocking here
	// takes nothing from the user -- an unanswerable ask stops the call too --
	// and it sends the reason to the model rather than stalling the session.
	if call.PermissionMode == bypassPermissions {
		return deny(stdout, stderr, event, blockedLead+unattended+body, notice)
	}
	// confirm refuses an event it has no encoding for, so this cannot emit the
	// shape that is accepted and ignored on UserPromptSubmit. Its error lands
	// on exit 2, which blocks.
	if err := confirm(stdout, event, confirmLead+body, notice); err != nil {
		return refuse(stderr, err)
	}
	return 0
}

// abstain defers: it writes no verdict, records the coverage failure, and
// exits 0. The call then meets whatever permission handling it would have met
// with this hook uninstalled.
//
// Writing nothing is the whole mechanism, and it is chosen over an explicit
// allow deliberately. `permissionDecision: "allow"` is an opinion -- it
// suppresses the rules the user configured and any prompt they would otherwise
// have seen. This package has no opinion here by definition: it could not read
// the call. Emitting nothing cannot change what any other mode does, which is
// the property that makes it safe to do on the busiest path in the binary.
//
// The override is not consulted. There is nothing to downgrade -- the call is
// already proceeding -- and a hatch that appeared to wave through a scan that
// never ran would be the most misleading string this package could print.
//
// allowed carries the skips that were permitted on the same call. They keep
// the notice they would have had, because that one names buffers a person can
// convert and is the pre-existing behaviour of every allowed call.
func abstain(stdout, stderr io.Writer, call payload, event Event, reason string, operands []string, allowed ...skipped) int {
	record(stderr, call, event, reason, operands)
	if len(allowed) > 0 {
		if err := notify(stdout, noticeLead+unscanned(allowed)); err != nil {
			return refuse(stderr, err)
		}
	}
	return 0
}

// The one permission mode with nobody in it. Named rather than inlined because
// the set having exactly one member is a measurement, not an oversight.
const bypassPermissions = "bypassPermissions"

// scanCall runs the pipeline over everything the call would have sent, and
// reports what it found beside what it declined to read.
//
// The loop runs to the end rather than returning at the first unread buffer. A
// call naming several files should name every one of them that went unread.
//
// Smallest first, and each file is read only when the scan reaches it, because
// the budget can run out partway and what is left reaches no verdict. The
// harness spliced nothing past 257 KiB in the design's drive, so size order gets
// to what crosses before what only costs time, under any such limit and with no
// number here to go stale. A big buffer is still read if the budget reaches it,
// so this is not the size cap the design refuses. docs/design/README.md, "The
// order the budget spends".
//
// publish gets a way to gather what is finished, once, before the first buffer,
// and within calls it when the deadline arrives first. Gathering walks every
// result, so doing it after each buffer would be quadratic in the buffers: a `for`
// over 150,000 files spent the whole budget on it.
//
// A walk that failed on an operand still hands back what it collected first --
// the prompt or command string, and any file resolved ahead of the failure --
// and those are scanned, with the error returned beside the findings. The
// failure is a reason the rest of the call cannot be decided, not a reason to
// skip the part that can: before Q204 a key typed beside an `@` token that
// would not resolve crossed with no verdict. A refusal blocks whatever the
// buffers hold, so runPaced hands one here only when it is overridden.
func scanCall(set []rules.Rule, buffers []target, gap error, event Event, pace func(label string), publish func(func() scanned)) ([]scan.Finding, []skipped, error) {
	var refused refusal
	isRefused := errors.As(gap, &refused)
	if len(buffers) == 0 {
		return nil, nil, gap
	}
	// A prompt is the one payload whose buffers are already on their way: the
	// harness splices a binary-looking `@` target into the model's context
	// carrying the whole file, so the binary skip's cost trade has nothing
	// left to trade here and the raw bytes get the match loop. Driven
	// 2026-09-03 on a built binary: `@` at a file whose first bytes hold a NUL
	// and whose body holds an AWS key exited 0 with a notice, and now blocks
	// naming the rule.
	//
	// The other two surfaces keep Buffer, and the reason is the population
	// rather than the event: the commonest binary Bash operand in the
	// transcript corpus is the Claude Code binary at 306 MiB, which is 36.5s
	// of match loop against a 60-second timeout, where no organic binary `@`
	// target has been observed in 881 tokens. scan.BufferIncludingBinary
	// carries that argument and why it is not a second verdict axis.
	read := scan.BufferEach
	if event == UserPromptSubmit {
		read = scan.BufferIncludingBinaryEach
	}
	order := make([]int, len(buffers))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int {
		return cmp.Compare(buffers[a].size, buffers[b].size)
	})
	results := make([]atomic.Pointer[scan.Result], len(buffers))
	publish(func() scanned {
		findings, skips, _ := settled(buffers, results)
		return scanned{findings: findings, skips: skips}
	})
	for _, i := range order {
		t := buffers[i]
		pace(t.label)
		buf, err := t.load()
		if err != nil {
			switch {
			case gap == nil:
				gap = err
			case isRefused:
				gap = errors.Join(gap, err)
			}
			continue
		}
		// A finding is stored as soon as its rule has been through the buffer,
		// because a deadline arriving while a later rule runs would otherwise
		// lose it with the rest of the buffer (Q249).
		got, err := read(t.label, buf, set, func(part scan.Result) {
			results[i].Store(&part)
			pace(t.label)
		})
		if err != nil {
			return nil, nil, err
		}
		results[i].Store(&got)
	}
	findings, skips, decoded := settled(buffers, results)
	if gap != nil && decoded != "" && !isRefused {
		gap = partlyDecoded{decoded, gap}
	}
	return findings, skips, gap
}

// settled gathers the results so far in the call's order rather than the scan's,
// so a verdict reads the same however the sizes fall. within can call this while
// the scan is still storing, which is why each slot is atomic. decoded is the
// first buffer whose text was read.
func settled(buffers []target, results []atomic.Pointer[scan.Result]) (findings []scan.Finding, skips []skipped, decoded string) {
	for i := range results {
		r := results[i].Load()
		if r == nil {
			continue
		}
		// Both, not one or the other. A raw match reports findings and still
		// reports that nothing decoded the buffer, because the two answer
		// different questions and only the second is about coverage.
		if r.Skipped != scan.Scanned {
			skips = append(skips, skipped{buffers[i].label, r.Skipped})
		} else if decoded == "" {
			decoded = buffers[i].label
		}
		findings = append(findings, r.Findings...)
	}
	return findings, skips, decoded
}

// A skipped is one buffer the pipeline could not read the text of, carried
// with the label a finding in it would have been reported against so a verdict
// can name it. Its text and not its bytes: one reason here is a buffer that did
// go through the match loop, raw, and a clean result on those bytes is still
// not a claim about what is written in them.
type skipped struct {
	label string
	why   scan.Skip
}

// blocks reports whether a skip reason means this call cannot be allowed on
// what was read. Such a call defers, and the buffer goes on its coverage
// record rather than in a notice.
//
// The axis is the one the decode stage already runs on: a byte-order mark is a
// declaration the buffer makes about itself, and a NUL in the sniff window is an
// inference drawn from its bytes. What this reports is a buffer that declared
// itself text and this build could not read.
//
// SkippedUTF32 is that. The class is text by declaration, so credential-shaped
// bytes can be in it, and internal/scan skips it because no measurement said the
// class was worth decoding -- a capability this build does not have rather than
// a trade it made. Recording it costs close to nothing, because close to
// nothing is written in UTF-32.
//
// SkippedBinary is the trade, and it was taken against a measurement: one PNG
// was 55% of the benchmark corpus. Denying every image read is not a
// convenience cost -- a hook that does it gets uninstalled, and an uninstalled
// scanner enforces nothing at all, which lands on the same side of the ledger as
// failing open.
//
// That argument is about Read, and a reason is all this function is given, so it
// governs a Bash operand and a prompt `@` target on a case that was never about
// them. Keying the verdict on the surface as well was measured rather than
// argued: over 1,580 local transcripts, 21 of 40,416 Bash operands are binary
// and every one is an executable or an image opened on purpose, and the only
// binary `@` targets in 881 prompt tokens are 4 fixtures this repo wrote. A
// split would fire 25 times and be wrong 23 of them, so the surface stays out.
// docs/design/README.md, "The verdict is per reason and not per surface", has
// the table and what the corpus cannot answer.
//
// The class is not all non-text, and it used to hold two text populations
// rather than one. UTF-16 written with no mark is the design's stated gap
// (docs/design/README.md, "Pipeline" step 2): nothing in such a buffer declares
// anything, so separating it is the heuristic the NUL check was chosen instead
// of, and it stays here. The second did declare itself -- a UTF-16 mark whose
// decoded sniff window holds a U+0000 -- and it satisfied the description of
// what this reports and was allowed anyway, because internal/scan routes on
// decoded content where this routes on declaration.
//
// That one is now scan.SkippedUTF16Binary and lands on the default arm below,
// which is the whole of the change: no case here, no signature, and the reason
// carries the declaration this switch was always keyed on. internal/scan still
// classifies the buffer binary and still does it on the decoded content, which
// is what TestBufferSkipsAUTF16BufferThatDecodesToBinary has pinned since
// before this verdict existed and still pins.
//
// The argument for it is not how often the class turns up -- measured, 2 of
// 40,416 Bash operands carry a UTF-16 mark and neither decodes to binary. It is
// that FF FE 00 00 is both the UTF-32LE mark and a UTF-16LE mark followed by
// U+0000, so before the split the same UTF-16 buffer blocked or was allowed
// depending on where its NUL sat. A verdict should not turn on an ambiguity the
// Unicode standard leaves open, and now it does not: both readings defer with a
// record, and they differ only over which encoding to name.
//
// scan.ScannedRaw is SkippedBinary's buffer after the match loop has run over
// its raw bytes, so it allows for SkippedBinary's reason and no other. It is a
// case here rather than a use of the default arm because the two verdicts are
// the same one: the sniff still says nothing decoded this, and the design's
// measurement says a hook that denies on that gets uninstalled. Reading the
// pair as evidence that the surface has crept into this switch inverts what
// happened -- scanCall picks the entry point and this function still never
// learns which event it was, so the extra coverage arrives with no second axis
// under it.
//
// Anything else defers. A Skip this switch does not know is internal/scan
// having grown a reason internal/hook was not taught, and allowing it would be
// the fail-open direction -- the reading passes() already takes in the
// pipeline for a validator name it does not run.
func blocks(why scan.Skip) bool {
	switch why {
	case scan.Scanned, scan.SkippedBinary, scan.ScannedRaw:
		return false
	default:
		return true
	}
}

// A target is one buffer to scan and what a finding in it is reported against.
//
// A file arrives as its size and a way to read it rather than as its bytes, so
// that what scanCall takes first is what it opens first: a read has no deadline
// of its own, and one ahead of the scan would spend the budget before any buffer
// was looked at.
type target struct {
	label string
	size  int64
	load  func() ([]byte, error)
}

// text is a target already in memory. It costs no read, so it sorts ahead of every
// file, whose read has no deadline, however short the file is.
func text(label string, buf []byte) target {
	return target{label, -1, func() ([]byte, error) { return buf, nil }}
}

// file is a target read when its turn comes. failed writes the error a read
// failure becomes, because each surface has its own rule for what one may name.
func file(path string, size int64, failed func(error) error) target {
	return target{path, size, func() ([]byte, error) {
		buf, err := os.ReadFile(path)
		if err != nil {
			return nil, failed(err)
		}
		return buf, nil
	}}
}

// targets is everything of this call that can be scanned before it is sent.
//
// No targets means there was nothing to scan, which is a different answer from
// an error and is why the two are separate returns. An error means something
// that should have been scannable could not be read, and it comes back with the
// targets collected ahead of it, which scanCall still reads.
func targets(call payload, event Event, heard *reach) ([]target, error) {
	switch event {
	case UserPromptSubmit:
		if call.Prompt == nil {
			return nil, errors.New("the UserPromptSubmit payload carries no prompt")
		}
		// The prompt text, and the files its `@` tokens name. Typing one
		// splices a file into the model's context with no hook of any kind
		// running for it, so this event is where that crossing is stopped or
		// nowhere -- see prompt.go.
		return promptTargets(*call.Prompt, call.CWD, heard)
	case PreToolUse:
		return toolTargets(call, heard)
	default:
		// decode returns errNoEvent rather than an event this switch does not
		// handle, so reaching here means the two disagree.
		return nil, fmt.Errorf("no scan defined for event %q", event)
	}
}

func toolTargets(call payload, heard *reach) ([]target, error) {
	// A tool this package has no strategy for is a matcher wider than the
	// scanner, and it is judged below. A payload that names no tool at all is
	// a different thing: there is nothing to decide with, so it defers.
	if call.ToolName == nil || *call.ToolName == "" {
		return nil, errors.New("the PreToolUse payload names no tool, so what " +
			"the call would send cannot be decided")
	}
	switch *call.ToolName {
	case ToolRead:
		var in readInput
		if err := unmarshalToolInput(ToolRead, call.ToolInput, &in); err != nil {
			return nil, err
		}
		if in.FilePath == nil || *in.FilePath == "" {
			return nil, errors.New("the Read call names no file_path")
		}
		// The path is text the call carries, as grepToolTargets scans a Grep
		// path, so a key in it blocks whether or not it opens.
		asText := []target{text(filePathLabel, []byte(*in.FilePath))}
		// Claude Code sends an absolute path -- driven 2026-08-27 against
		// 2.1.238, where it resolved one the model had only named -- except
		// on Windows for a path rooted without a drive, which it reads from
		// the working directory's drive (Q305). A relative one would resolve
		// against this process's directory rather than the tool's, so a miss
		// here would be a hit there and the file would go unscanned.
		path := harnessPath(*in.FilePath, call.CWD)
		if !filepath.IsAbs(path) {
			// The path is not named, for the reason bash.go's resolve does not
			// name an operand. The design allows a reason to carry a path this
			// binary resolved and attempted to open, and a relative file_path
			// is neither. That `file_path` is a path by contract where an
			// operand is a command-string token does not change that.
			return asText, unresolved{path, errors.New("the Read call names " +
				"a relative file_path, which this cannot resolve to the file the " +
				"tool would open")}
		}
		info, err := os.Stat(path)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				// A file that is not there sends nothing, so allowing the call
				// claims no safety that is missing -- the tool reports its own
				// error, which is more use than this one's. Every other read
				// failure is a file that exists and went unchecked.
				return asText, nil
			}
			return asText, unresolved{path,
				fmt.Errorf("reading the file this call would send: %w", osCause(err))}
		}
		// Only a regular file, for bash.go's reason: os.ReadFile on a fifo
		// blocks until something writes it, which hangs the call instead of
		// deciding it. os.Stat follows a symlink the way the tool does, so a
		// link to a fifo is caught; os.Lstat would report the link and could
		// not tell it from a link to a regular file.
		//
		// The decision that was close on the Bash surface is not close here.
		// A `/dev/null` operand is a real idiom there and had to be weighed;
		// a Read call carries one path, chosen because the model wants what
		// is in it, and a device is not that. Counted rather than asserted:
		// of 9,719 Read calls in this machine's transcripts, 0 name a path
		// under /dev/. So the whole class is refused with no carve-out.
		//
		// A directory says so, for bash.go's reason: it is the case a user
		// actually meets, and one reason for every mode would say less than
		// the OS error this replaced.
		if info.IsDir() {
			return asText, unresolved{path, errors.New("the Read call names " +
				"a directory, and this reads files rather than listing them, so " +
				"what it would send was not read")}
		}
		if !info.Mode().IsRegular() {
			return asText, unresolved{path, errors.New("the Read call names " +
				"something that is neither a file nor a directory, so what it " +
				"would send cannot be read here")}
		}
		// Ahead of the read, because the whole of this refusal is that the
		// file is not opened. There is no pipeline to read position in the way
		// bash.go does -- a Read call sends the file to the model and nothing
		// stands between the two -- so every member of the class is refused
		// here.
		if class := guardedClass(path); class != "" {
			return asText, &pathRefusal{path, class}
		}
		return append(asText, file(path, info.Size(), func(err error) error {
			return unresolved{path,
				fmt.Errorf("reading the file this call would send: %w", osCause(err))}
		})), nil
	case ToolBash:
		var in bashInput
		if err := unmarshalToolInput(ToolBash, call.ToolInput, &in); err != nil {
			return nil, err
		}
		if in.Command == nil {
			return nil, errors.New("the Bash call names no command")
		}
		// The command string, and the files its readers are pointed at.
		// internal/readers is what decides which token of a segment is a path.
		return bashTargets(*in.Command, call.CWD, heard)
	case ToolGrep:
		var in grepToolInput
		if err := unmarshalToolInput(ToolGrep, call.ToolInput, &in); err != nil {
			return nil, err
		}
		return grepToolTargets(in, call.CWD)
	case ToolPowerShell:
		var in powershellInput
		if err := unmarshalToolInput(ToolPowerShell, call.ToolInput, &in); err != nil {
			return nil, err
		}
		if in.Command == nil {
			return nil, errors.New("the PowerShell call names no command")
		}
		return powershellTargets(*in.Command, call.CWD, heard)
	default:
		// Not a tool this package scans. The set above is closed and named so
		// that hooks.json's matcher can be held to it; a tool arriving here is
		// a matcher wider than the scanner, which is a configuration question
		// rather than a call to judge.
		return nil, nil
	}
}

// What a finding in a Read call's own file_path is reported against.
const filePathLabel = "<file_path>"

// deny writes the event's block encoding, which blocks whatever this then
// exits with. Exit 0 is deliberate: on exit 2 stdout is discarded and the
// model is told the hook errored, so the reason never arrives.
func deny(stdout, stderr io.Writer, event Event, reason, notice string) int {
	if err := block(stdout, event, reason, notice); err != nil {
		// Nothing usable reached stdout, so nothing there blocks anything.
		return refuse(stderr, err)
	}
	return 0
}

// refuse blocks on exit 2, the signal that needs no event to encode. It is
// what is left when the payload does not say which event this is, or when the
// verdict could not be written -- both cases where there is no shape to write
// a decision object in.
//
// The reason travels on stderr, which the model receives wrapped in a hook
// error prefix. %q because it reaches a terminal too, and neither an OS error
// string nor a field echoed out of the payload is this binary's own text.
func refuse(stderr io.Writer, err error) int {
	fmt.Fprintf(stderr, "spill-guard: blocked, and nothing scanned this call "+
		"for secrets: %q\n", err.Error())
	return 2
}
