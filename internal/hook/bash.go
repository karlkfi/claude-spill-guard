package hook

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/karlkfi/claude-spill-guard/internal/bash"
	"github.com/karlkfi/claude-spill-guard/internal/readers"
)

// cdSubst is the two substitutions a `cd` target may carry and still be
// followed, because their value is computable here without running anything:
// `$(pwd)` is the tracked directory itself and `$(git rev-parse
// --show-toplevel)` is its nearest ancestor holding a `.git` entry. Upstream's
// CD_SUBST. Anything else with a `$` in it is a target this cannot know.
var cdSubst = map[string]string{
	"$(git rev-parse --show-toplevel)": "toplevel",
	"$(pwd)":                           "pwd",
}

// maxSubstDepth bounds the command-substitution recursion. internal/bash
// returns only the outermost bodies and says the cap belongs to whoever drives
// the loop, which is here. Upstream's MAX_SUBST_DEPTH is 25 and this matches
// it: a backstop against unbounded work on a pathological input rather than a
// limit anything real reaches.
const maxSubstDepth = 25

// What a finding in a heredoc body is reported against. It has no path, like a
// prompt and a command string, and the label is fixed text.
const heredocLabel = "<heredoc>"

// bashTargets is everything a Bash call would send: the command string itself,
// and the contents of the files its readers are pointed at.
//
// Heredoc bodies need no case of their own as CONTENT. They are literal text
// inside the command string, and the command string is scanned whole -- the
// strip that keeps them away from the tokenizer happens inside Segments and
// does not reach what is scanned. TestAHeredocBodyIsScanned pins that, because
// it is true by a property of the caller rather than by anything here, and a
// change to how the command string is scanned would take it away in silence.
//
// They do need one as a source of OPERANDS. Measured against internal/bash on
// 2026-08-27, `cat <<EOF` with a `$(cat secrets.env)` in its body segments to
// `[cat]` alone and CommandSubstitutions over the own-level strip returns
// nothing, because the strip is what removed the body. Only Heredocs.Expanded
// still holds it -- the unquoted-delimiter bodies bash would evaluate.
//
// The same measurement moved the substitution walk off what the row assumed.
// Segments already flattens an unquoted `$(…)`: `echo $(echo $(cat deep.env))`
// comes back with `cat deep.env` as its own segment, at every depth, so the
// recursion buys nothing there. It is needed for the two shapes Segments does
// not reach -- a backtick substitution, whose tokens come back with the
// backticks still on them, and a substitution inside a heredoc body. A `$(…)`
// inside single quotes is correctly reached by neither.
//
// A command with no row in internal/readers contributes no operands. That is
// the design's stated limitation rather than a fail-closed case: the Bash
// surface is the command string and the file operands of the common readers,
// and a command that synthesizes a secret at run time was never catchable.
// What IS fail-closed is an operand of a command we know reads files and whose
// path we cannot settle -- there the scanner would report a clean result for a
// file it never opened.
func bashTargets(command, cwd string, heard *reach) ([]target, error) {
	var targets []target
	collect := func(t target) {
		targets = append(targets, t)
		heard.collected(t)
	}
	collect(text(commandLabel, []byte(command)))
	// The loop below names its reader `command`, so the string is kept here
	// for the one reason that repeats it.
	whole := command
	seen := make(map[string]bool)
	// A guarded path is judged at every read of it, though opened once:
	// `cat .env | cut -d= -f1; cat .env` sends the file on the second (Q293).
	guarded := make(map[string]string)
	// The first coverage failure, kept while the walk goes on: an operand this
	// cannot settle is no reason to leave unread the ones it can, and a
	// refusal further on still refuses. hook.go scans what was collected and
	// lets a finding in it block.
	var gap error
	note := func(err error) {
		if gap == nil {
			gap = err
		}
	}
	// Said only where nothing narrower was, which names what to change.
	var unnamed error
	// The first reader refused toward the filter, which Run weighs after the
	// scan rather than before it; unsettled.go has why.
	var unsettledReader *readerRefusal
	// The first refusal, kept while the walk goes on for the gap's reason: an
	// override turns it into a confirmation, and that has to name a key in a
	// file the walk would otherwise have stopped short of. heard hears of it
	// at once, since the rest of the walk can outlast the budget.
	var refused error
	// The glob walks, run once every literal in the string is settled. The
	// walk is where a call is slow, and a refusal further on needs nothing it
	// reads, so `<home glob>; cat .env` is refused before the glob begins
	// (Q277).
	var later []func()
	stop := func(err error) {
		if refused == nil {
			refused = err
			heard.refused(err)
		}
	}

	// A body queued for a later pass runs in the state that was in force where
	// it was WRITTEN -- the directory, the variables assigned by then, and the
	// glob options in effect -- which substStates reads by marking each
	// substitution in the string and letting the tracker below answer for the
	// marker. All three are one walk's state at one position, so they are
	// carried together rather than each on its own footing.
	//
	// A body it could not place -- one found inside a heredoc body, which the
	// strip has already taken out of the string -- keeps what every body
	// inherited before the marking: the directory its parent ended in, or none
	// if the parent moved at all, an empty map, and the glob options the whole
	// segment loop settled on. Each of those is the conservative side, so an
	// unplaced body is answered no worse than it was.
	type job struct {
		text  string
		depth int
		state substState
	}
	queue := []job{{command, 0, substState{cwd, false, newVars(), false, nil, nil, ""}}}
	// Two zsh readings, taken once over the whole command because the shapes
	// need not sit at a segment's head, nor in the body they affect: a glob
	// qualifier, which Segments splits off as a subshell so that `cat *(D)`
	// reaches expand as `*`, and an option change -- `builtin setopt
	// globdots`, `options[globdots]=on`, a `setopt` in a function body, or
	// one before a `$(cat *)` whose body has only its own text.
	// internal/bash/zsh.go has both, and altersGlobbing still reads the
	// substituted head, which is where `o=setopt; $o globdots` resolves.
	qualified := bash.GluedParen(command)
	zshOptions := toolShellIsZsh() && bash.ChangesZshOptions(command)
	lastpipe := mayLastpipe(command)
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]

		segments, err := bash.Segments(cur.text)
		if err != nil {
			note(fmt.Errorf("the Bash command could not be parsed, so what "+
				"it would send is unknown: %w", err))
			continue
		}

		// Per pass, over the text with its heredoc bodies and comments gone,
		// since neither is run: a body's live substitutions are queued as
		// passes of their own below.
		if !toolShellIsBash() {
			live := bash.StripComments(bash.StripHeredocBodies(cur.text, nil, false))
			shape := bash.ZshOnlyWord(live)
			if shape == "" {
				shape = bash.ZshOnlyCompound(live)
			}
			if shape != "" {
				note(fmt.Errorf("the command holds %s, and the Bash tool's shell is not "+
					"bash, so which files it would read is not settled here", shape))
			}
		}

		// Ahead of the operands, because this refusal is not about them. A
		// command that writes the whole environment opens no file, so there is
		// nothing here for the loop below to find and nothing on disk for a
		// rule to match -- shape.go argues why that is a deny rather than a
		// gap. It runs on substitution bodies too, which is what this being
		// inside the queue loop buys: `echo $(env)` dumps as surely as `env`.
		if name := envDumped(segments); name != "" {
			stop(&shapeRefusal{name})
		}

		// The directory a relative operand resolves against, advanced through
		// the segments in order: `cd a && cat x && cd b && cat y` reads x under
		// a and y under b, and a `$(…)` body Segments flattened sits after the
		// cd it follows. The tracker is upstream's, from the group loop in
		// bash-workspace-guard.py, and it loses the directory the same way -- a
		// move with no literal to follow marks it unknown, and a relative
		// operand after that is a path this cannot settle rather than one it
		// guesses at. Where this port loses it and upstream does not, follow
		// says so at the arm.
		dir, dirUnknown := cur.state.dir, cur.state.unknown
		moved := false
		// Whether a pattern still expands under the options the shell started
		// with. glob.go says what changes them; once one has, every later
		// pattern in the string is a set this cannot compute.
		globsAltered := cur.state.globsAltered || zshOptions
		// The variables the string assigns, substituted into each segment
		// before anything reads it, as bash expands before it runs. vars.go
		// is the port and carries what it declines to resolve. A queued body
		// starts from the map its own position was reached with, cloned so this
		// pass's own assignments stay inside it.
		v := cur.state.vars.clone()
		// The and-or list, which says whether a conditional assignment or
		// move had run by the time a later segment does; vars.go has the rule.
		list := andOr{settled: true}
		var saved []savedShell
		funcs := cdFunctions(segments, cur.state.funcs, lastpipe)
		arms := definitionArms(segments, funcs)
		reached := maps.Clone(cur.state.reached)
		if reached == nil {
			reached = map[string]bool{}
		}
		leftUnknown := false
		for i, segment := range segments {
			// A last stage `lastpipe` may run in this shell left the
			// directory wherever its `cd` took it.
			dirUnknown = dirUnknown || leftUnknown
			leftUnknown = lastpipe && segment.LastStage
			moved = moved || leftUnknown
			list.enter(segment, v, &dirUnknown)
			dir, dirUnknown = enterShell(&saved, segment.Shells, dir, dirUnknown)
			if slices.ContainsFunc(segment.Tokens, opensFunsub) {
				moved, dirUnknown = true, true
				note(errors.New("a `${ …; }` substitution runs its body in this shell, " +
					"and nothing here reads that body, so what it reads and where it " +
					"leaves the directory are not settled here"))
			}
			body := segment.Body
			if body == "" {
				body = cur.state.within
			}
			if pastDefinition(reached, arms[i], body) {
				moved, dirUnknown = true, true
			}
			sub := v.expand(segment.Tokens)
			// Split before observe folds this segment in, as bash expands
			// before a prefix assignment applies: `V=y $V` reads the old V.
			keywords := bash.ShKeywordPeel(segment.Tokens, segment.QuotedFrom)
			head := keywords + bash.EnvPrefixPeel(segment.Tokens[keywords:], segment.QuotedFrom[keywords:])
			argv := v.splitWords(segment.Tokens[head:], segment.QuotedFrom[head:], sub[head:])
			inputs := v.expand(segment.Inputs)
			// An eval may assign anything, CDPATH included, so noteCDPATH and
			// observe both give it up as unknown; the body it runs starts from
			// the map as it stood before it.
			var beforeEval *vars
			if slices.Contains(argv, "eval") {
				beforeEval = v.clone()
			}
			v.noteCDPATH(segment.Tokens, sub, segment.QuotedFrom)
			// The head is decided on the segment's own tokens and applied to
			// the substituted copy by index. expand rebuilds token for token,
			// so the count indexes sub exactly, and the provenance stays
			// aligned with both -- no substitution can move where quoting
			// appeared in the word bash lexed.
			//
			// Deciding it on sub reads a word that becomes assignment-shaped
			// only after expansion, which bash never does: it settles what a
			// word IS before it expands anything, so `n=LC_ALL; $n=C cat f`
			// looks for a program called `LC_ALL=C`, fails, and reads no file
			// (Q167). The reserved-word half behaves the same way -- `k=if; $k
			// cat f` runs `if` as a program -- and one peel covers both,
			// because both are settled at the same point in the shell's own
			// order. Ported from claude-bouncer #110, which decides the count
			// on `g` and applies it to `restored`; its argument is the other
			// one, that its substituted tokens lose quote provenance entirely.
			if altersGlobbing(segment.Tokens, sub, segment.QuotedFrom) {
				globsAltered = true
			}
			switch names, observed := v.observe(segment.Tokens, sub, segment.QuotedFrom,
				list.persists(segment), list.binds(segment)); observed {
			case observedAssignments:
				list.assigned(segment, names)
				continue
			case observedLoopHeader:
				// A loop exits with its body's status, or 0 on an empty list,
				// and nothing here knows either -- so the list is unsettled the
				// way any other command unsettles it.
				list.ran()
				continue
			}
			tokens := argv
			if len(tokens) == 0 {
				if !readsBareInput(segment, cur.depth > 0 && len(segments) == 1) {
					continue
				}
				// bash documents `$(< f)` as the faster `$(cat f)`, so it is
				// read as that, inputs and all.
				tokens = []string{"cat"}
			}
			// A bare exec leaves its `<` targets open on the shell, for whatever
			// reads stdin or the descriptor after it.
			if len(tokens) == 1 && tokens[0] == "exec" {
				tokens = []string{"cat"}
			}
			// The command a wrapper runs is judged rather than the wrapper:
			// `command cat f`, `nice cat f` and `sudo cat f` each print f, and
			// read by the wrapper's name they had no row and crossed unread
			// (Q196). readers/wrappers.go is the port and carries the grammar.
			// A cd run by a separate program, `env cd x`, moves nothing in the
			// shell; `command cd x` and `builtin cd x` move it like a bare one.
			n := substitutionHeads(segment.Tokens[head:], segment.QuotedFrom[head:])
			wrap, prefixed := commandBehind(tokens[n:])
			prefixed = prefixed || n > 0
			if prefixed || substitutionNamesCommand(wrap.Argv) ||
				(wrap.Opaque && len(wrap.Argv) == 0 && slices.ContainsFunc(argv, holdsOpenExpansion)) {
				unnamed = errors.New("a command substitution stands where the command name " +
					"does, so which program runs and which files it would read is not " +
					"settled here")
			} else if unresolvedHead(wrap, argv) &&
				!slices.ContainsFunc(segment.Tokens[:keywords], subjectKeyword) {
				unnamed = errors.New("a variable stands where the command name does, so " +
					"which program runs and which files it would read is not settled here")
			}
			if kind, arg := classifyCd(wrap.Argv); kind != "" && !wrap.External {
				moved = true
				dir, dirUnknown = follow(kind, arg, dir, dirUnknown, segment, v.cdpath)
				dirUnknown = dirUnknown || prefixed
				list.moved(segment, dirUnknown)
				continue
			}
			// eval joins its words with spaces and runs them as a command
			// string, so they are a body like a substitution's, in the state
			// in force here (Q262). Queued ahead of the move below, which is
			// what a `cd` among them does to the segments after this one.
			if len(wrap.Argv) > 0 && wrap.Argv[0] == "eval" && !wrap.External && beforeEval != nil {
				words := wrap.Argv[1:]
				if len(words) > 0 && words[0] == "--" {
					words = words[1:]
				}
				queue = append(queue, job{strings.Join(words, " "), cur.depth + 1,
					substState{dir, dirUnknown, beforeEval, globsAltered, funcs, maps.Clone(reached), body}})
			}
			if !segment.Forked && (callsCdFunction(wrap, funcs) || runsInShell(wrap, funcs)) {
				moved, dirUnknown = true, true
			}
			list.ran()
			tokens = wrap.Argv
			operands, known := readers.Files(tokens)
			if !known || wrap.Builtin {
				continue
			}
			// The filter reads what this reader prints, whichever files that
			// turns out to be, so nothing below that this cannot settle is a
			// gap in what crossed (Q205).
			filtered := filteredLater(segments, i, dir, dirUnknown)
			record := func(err error) {
				if !filtered {
					note(err)
				}
			}
			// `xargs` hands the reader operands from its input, and a wrapper
			// whose options could not be read may have been handed any of them,
			// so the operands on the line are not all the files the command
			// reads. They are still files it reads -- `echo a | xargs cat f`,
			// `timeout $T cat f` and `sudo -u $(whoami) cat f` all print f -- so
			// they get their verdict and the note covers the rest (Q254). A
			// grep that prints no matched text sends nothing a hidden operand
			// would need read, for grep.go's reason.
			if wrap.Opaque {
				past := slices.ContainsFunc(argv, holdsOpenExpansion)
				if grepNames[filepath.Base(tokens[0])] && !past {
					if _, quiet := grepMode(tokens); quiet {
						continue
					}
				}
				record(fmt.Errorf("in the %q here, a command wrapper ahead of it "+
					"supplies operands or options this cannot read, so which files "+
					"it would read is not settled here", filepath.Base(tokens[0])))
			}
			// `env -C` and `sudo -D` move the command they run and nothing
			// else, so its operands resolve there and a `<` redirect, which the
			// shell opens before the wrapper runs, does not.
			cmdDir, cmdDirUnknown := dir, dirUnknown
			for _, d := range wrap.Chdirs {
				cmdDir, cmdDirUnknown = chdirTo(d, cmdDir, cmdDirUnknown)
			}
			isGrep := grepNames[filepath.Base(tokens[0])]
			noneRead := false
			if isGrep {
				operands, noneRead = grepFiles(tokens)
			}
			operands = slices.DeleteFunc(slices.Clone(operands), func(o string) bool {
				return o == bash.ProcessSubstitution
			})
			fileOperands := len(operands)
			// grep.go carries the argument for both: a recursive grep with no
			// operand reads `.`, and one whose output is filtered or carries no
			// matched text sends nothing a directory operand would need read.
			recursive, quiet := false, false
			if isGrep {
				recursive, quiet = grepMode(tokens)
				if recursive && noneRead && !wrap.Appends {
					operands = append(operands, ".")
				}
			}
			// A `<` target is a file the reader reads that Files cannot see:
			// Segments takes redirects out of the tokens first, so `cat <
			// deploy.env` reached here with no operand and crossed unread, past
			// content matching and the path refusal alike. It joins the operands
			// because everything below asks the same question of it. Known
			// readers only, every reader in the table, never a `<(…)`, and
			// docs/design/README.md, "An input redirect", has the week behind each.
			operands = append(operands, inputs...)
			// A flag whose value is a file naming other files, which cannot be
			// known without opening it. The list is read: GNU `wc` and `sort`
			// and `file -f` print each name it holds back when it does not open,
			// so its contents cross. The other operands are not, because GNU
			// `wc` and `sort` refuse one beside the flag and BSD `sort` ignores
			// it.
			indirect := readers.Indirect(tokens)
			if len(indirect) > 0 {
				record(fmt.Errorf("a file operand is named indirectly "+
					"through %q, so which files this command would read is not "+
					"settled here", strings.Join(indirect, ", ")))
				lists := readers.IndirectLists(tokens)
				operands = append(lists, inputs...)
				fileOperands = len(lists)
			}
			// An unquoted substitution becomes however many words its output
			// splits into, so one read here as a pattern or a flag's value can
			// still hand the command a file: `grep $(echo x key.env) plain.txt`
			// prints key.env. A grep that prints no matched text sends nothing
			// that would need read, for grep.go's reason.
			if !quiet && substitutionOffOperands(tokens, operands) {
				record(fmt.Errorf("in the %q here, an unquoted command substitution may "+
					"expand to several words, so which files this command would read "+
					"is not settled here", filepath.Base(tokens[0])))
			}
			// Safe to name, and the argument has to be exact because this is
			// the one caller-derived string the reason carries. Files matched
			// on path.Base(tokens[0]), so this basename is a key of the reader
			// table or of its alias map -- two closed sets this repo authored.
			// The directories above it never reach here: measured, a `cat`
			// invoked as /tmp/<a key>/cat reports `cat`.
			command := filepath.Base(tokens[0])
			// What the segment reads, opened in its own directory: a glob in it is
			// walked after every literal in the string, by which time the segments
			// after it may have moved the tracker.
			here, hereUnknown := dir, dirUnknown
			// An operand that will not settle is refused toward the filter
			// where what the reader prints reaches the model; unsettled.go has
			// the cases that keep deferring.
			unsettled := func(err error) {
				switch {
				case filtered:
				case isGrep && quiet, printsNoContent(tokens), follows(tokens),
					toFile(segment) && notReadBack(segment, segments, i, cur.depth == 0),
					pipedToFile(segments, i, cur.depth == 0):
					note(err)
				case unsettledReader == nil:
					rewrite := ""
					if cur.depth == 0 {
						rewrite = filteredRewrite(whole, segments, i, here, hereUnknown)
					}
					unsettledReader = &readerRefusal{command, err, rewrite, segment.StdoutAway}
				}
			}
			// A reader that prints none of what it reads sends nothing of a
			// guarded file, whatever is in it (Q298) -- unless the file is a
			// list of names, which GNU wc quotes back when it cannot open one.
			printsContent := len(indirect) > 0 || !(isGrep && quiet) && !printsNoContent(tokens)
			open := func(paths []string) {
				for _, path := range paths {
					if seen[path] {
						if class := guarded[path]; class != "" && printsContent && lastInPipeline(segments, i) {
							stop(&pathRefusal{path, class})
						}
						continue
					}
					seen[path] = true
					info, err := os.Stat(path)
					if err != nil {
						if errors.Is(err, fs.ErrNotExist) {
							// Nothing there sends nothing, and the command will
							// report its own error. Same reading as a Read of an
							// absent file.
							continue
						}
						record(unresolved{path, fmt.Errorf("reading a file this "+
							"command would send: %w", osCause(err))})
						continue
					}
					// Only a regular file. os.ReadFile on a fifo blocks until
					// something writes, which hangs the call rather than deciding it --
					// neither answer this project chooses between, and nothing in the
					// transcript to say which was reached.
					//
					// A device is refused with it rather than skipped, against the way
					// the row leaned, so the traffic was measured instead of guessed.
					// Over 129,000 Bash calls in this machine's transcripts `/dev/*`
					// reaches a reader's operand list 12 times, all of them `/dev/null`
					// named as a filename by grep (11) or awk (1) -- the 18,509
					// ordinary ones are redirect targets, which Segments keeps in
					// Redirects, and the `<` subset this loop reads named `/dev/*` 0
					// times in 219 over the week to 2026-09-04. Skipping instead would claim
					// nothing crossed, and /dev/zero and /dev/random return bytes for
					// as long as anything reads, with no bound on os.ReadFile.
					//
					// os.Stat, not os.Lstat: it is the reading `cat` takes, and Lstat
					// reports a symlink to a fifo and one to a regular file
					// identically -- driven, both Lrwxr-xr-x where Stat separates them.
					// The path can be swapped between this and the open below. Closing
					// that needs an fd and an fstat, which O_NONBLOCK makes portable
					// only off Windows, and nothing in a session races its own hook.
					// A directory gets its own reason, because it is the whole of
					// the traffic this refuses in practice -- `grep -rn pat docs/`
					// and `rg pat docs/`, 7.1% of the calls that carry an operand --
					// and "not a regular file" leaves a user working out which kind
					// they hit. Before this guard the OS error said `is a directory`,
					// so one reason for every mode would be strictly less to go on
					// than the tree already had. The path stays out of it, as it does
					// in every reason resolve writes; the OS error named it only
					// because %w carried it.
					//
					// Walking instead was measured and refused. The argument that
					// used to decide it -- an overrunning walk allows the call --
					// is gone now that the scan has a budget, so what decides it is
					// that a walk reads a different file set from the one the
					// command would send: ripgrep honours .gitignore and skips
					// hidden files, and over one checkout `rg --files` reports 211
					// where a walk finds 11,815 and 1,132 findings in them. Making
					// the walk agree means re-implementing each reader's traversal,
					// which is the class this repo refuses by name for shell
					// parsing. docs/design/README.md, "A directory operand is
					// refused rather than walked", has the tables.
					//
					// The subject of that clause is this scanner and it is named,
					// because the shorter form was read as a claim about the
					// command. It cost a friction report the day it was read that
					// way, spent hunting a flag parser that did not exist. grep's
					// recursion flags are parsed now, for the refusal below, but rg
					// walks with no flag at all and still reaches this return, so a
					// reason saying the command reads rather than walks would still
					// be false of the commonest form that meets it.
					//
					// A recursive grep is the exception, refused toward a filter on
					// its output rather than deferred; grep.go has why.
					if info.IsDir() && isGrep && recursive {
						if quiet || filteredLater(segments, i, here, hereUnknown) {
							continue
						}
						rewrite := ""
						if cur.depth == 0 {
							rewrite = filteredRewrite(whole, segments, i, here, hereUnknown)
						}
						stop(&grepRefusal{filepath.Base(tokens[0]), rewrite})
						continue
					}
					if info.IsDir() {
						record(unresolved{path, fmt.Errorf("in the %q here, a file "+
							"operand names a directory, and this scanner reads files rather "+
							"than walking a tree, so what that operand would send was not "+
							"read -- name the files instead", command)})
						continue
					}
					if !info.Mode().IsRegular() {
						record(unresolved{path, fmt.Errorf("in the %q here, a file "+
							"operand names something that is neither a file nor a "+
							"directory, so what this command would send cannot be read "+
							"here", command)})
						continue
					}
					// Ahead of the read, because not opening the file is the whole
					// of this refusal -- guarded.go carries why a path whose
					// contents the ruleset would not recognise is refused rather
					// than scanned and cleared.
					//
					// lastInPipeline for shape.go's reason, and it buys more here.
					// `cat .env | cut -d= -f1` sends the names alone, so refusing
					// it would fire on the careful form; and unlike `env`, the file
					// is a buffer, so the piped form is still read into targets
					// below and still matched against every rule. The careful form
					// keeps its content coverage rather than trading it away.
					class := guardedClass(path)
					guarded[path] = class
					if class != "" && printsContent && lastInPipeline(segments, i) {
						stop(&pathRefusal{path, class})
						continue
					}
					collect(file(path, info.Size(), func(err error) error {
						return unresolved{path, fmt.Errorf("reading a file this "+
							"command would send: %w", osCause(err))}
					}))
				}
			}
			var paths []string
			for i, operand := range operands {
				at, atUnknown := cmdDir, cmdDirUnknown
				if i >= fileOperands {
					at, atUnknown = dir, dirUnknown
				}
				// A `$f` bound to a `for f in <list>` stands for one path per
				// value bash iterates, and the loop body reads every one of
				// them, so every one is scanned. vars.go carries why that is
				// the file set the command sends rather than a walk of
				// anything, which is the reading the directory refusal below
				// turns on.
				cands, ok := v.candidates(operand)
				if !ok {
					unsettled(unresolved{operand, fmt.Errorf("in the %q here, a file "+
						"operand names loop variables standing for more than %d paths, so "+
						"which files this command would read was not enumerated here",
						command, maxLoopCandidates)})
					continue
				}
				for _, cand := range cands {
					path, glob, err := expansion(cand, at, atUnknown, globsAltered, qualified)
					named := cand
					if strings.Contains(cand, unsettledItem) {
						named = operand
					}
					switch {
					case err != nil:
						unsettled(unresolved{named, fmt.Errorf("in the %q here, %w", command, err)})
					case glob:
						later = append(later, func() {
							heard.globbing()
							files, err := globbed(path)
							switch {
							case errors.Is(err, errGitBashLink):
								unsettled(unresolved{named, fmt.Errorf("in the %q here, %w", command, err)})
								return
							case err != nil:
								record(unresolved{named, fmt.Errorf("in the %q here, %w", command, err)})
								return
							}
							open(files)
						})
					case path != "":
						paths = append(paths, path)
					}
				}
			}
			open(paths)
		}

		if cur.depth >= maxSubstDepth {
			// Over-blocks the nested-`$(…)` case, whose operands Segments has
			// already flattened into this same pass. That is deliberate: at
			// this depth the walk stopped, and it cannot tell which of the
			// bodies below it were reached by the flattening and which were
			// backticks or heredoc bodies that were not.
			note(fmt.Errorf("the Bash command nests command substitutions "+
				"more than %d deep, so what the innermost would send was not "+
				"scanned", maxSubstDepth))
			continue
		}
		var docs bash.Heredocs
		stripped := bash.StripHeredocBodies(cur.text, &docs, true)
		subs := bash.CommandSubstitutionSpans(stripped, true)
		bodies := make([]string, len(subs))
		for i, sub := range subs {
			bodies[i] = sub.Body
		}
		// The walk starts where this pass started, which for a nested body is
		// the state its own marker was recorded with -- upstream's `inherited`,
		// whose argument is that those names were assigned before this string
		// ran and so are usable from its first segment. A body it cannot place
		// keeps the inheritance every body had before the marking: the parent's
		// directory and none of it if the parent moved at all, an empty map,
		// and the glob options settled over the whole string.
		// The unplaced bodies keep CDPATH from anywhere in the string: an empty
		// map would otherwise be the one reading that forgot an assignment.
		unplaced := newVars()
		unplaced.cdpath = v.cdpath
		states := substStates(stripped, subs, cur.state, lastpipe,
			substState{cur.state.dir, cur.state.unknown || moved, unplaced, globsAltered, funcs, maps.Clone(reached), ""})
		for i, body := range bash.UnstrippedSubstBodies(cur.text, bodies) {
			queue = append(queue, job{body, cur.depth + 1, states[i]})
		}
		// A heredoc body is not quoted text, so a substitution in one is live
		// whatever apostrophes the body carries -- which is why the scan over
		// it runs with quoting off. These are the bodies substStates cannot place:
		// the strip lifted them out of the string before it was marked, so there
		// is no marker left to sit anywhere, and they keep the inheritance every
		// body had before the marking.
		for _, doc := range append(docs.Expanded, docs.Unterminated...) {
			for _, body := range bash.CommandSubstitutions(doc, false) {
				queue = append(queue, job{body, cur.depth + 1,
					substState{cur.state.dir, cur.state.unknown || moved, unplaced, globsAltered, funcs, maps.Clone(reached), ""}})
			}
		}
	}
	for _, pending := range later {
		pending()
	}
	if refused == nil && gap == nil {
		gap = unnamed
	}
	// A reader refused toward the filter is a gap beside a refusal, which
	// is what it reports under one: its operand was not read either.
	rest := gap
	if unsettledReader != nil {
		rest = errors.Join(unsettledReader, gap)
	}
	if refused != nil && rest != nil {
		return targets, errors.Join(refused, rest)
	}
	if refused != nil {
		return targets, refused
	}
	return targets, rest
}

// onlyExpansionsRE matches a word with no literal text in it, as Segments leaves
// one: `$(`, `${X:-$(}`, `$X$(`. Arithmetic is not one, being a word whatever it
// holds.
var onlyExpansionsRE = regexp.MustCompile(`^(?:\$\(|\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*)+$`)

// mayExpandToNothing reports whether a word holds a substitution and can make no
// word at all, which leaves the next word the command.
func mayExpandToNothing(word string) bool {
	return strings.Contains(word, "$(") && onlyExpansionsRE.MatchString(word)
}

// substitutionHeads counts the unquoted substitutions standing ahead of the
// command name. `$(prefix) cat f` prints f when the substitution makes no words
// or a wrapper's, and that is how the shape is used: 269 segments across the
// 35,011 real commands holding a substitution, measured 2026-11-05. One that
// makes a command's name instead runs that with these words as arguments, so a
// `cd` behind one may not move and the caller loses the directory. A nil
// quotedFrom reads every word as unquoted, for a caller past a wrapper's peel.
func substitutionHeads(tokens []string, quotedFrom []int) int {
	n := 0
	for n < len(tokens) && mayExpandToNothing(tokens[n]) &&
		(quotedFrom == nil || quotedFrom[n] == bash.NotQuoted) {
		n++
	}
	return n
}

// unresolvedHead reports whether a variable stands where the command name does:
// in the basename, which is what readers.Files looks up, so `$H/bin/cat f` keeps
// cat's row, or as the word a wrapper could not peel to, as in `command $V f`.
func unresolvedHead(wrap readers.Peel, argv []string) bool {
	if len(wrap.Argv) > 0 {
		return strings.Contains(filepath.Base(wrap.Argv[0]), "$")
	}
	return wrap.Opaque && slices.ContainsFunc(argv, func(w string) bool { return strings.Contains(w, "$") })
}

// subjectKeyword reports whether a peeled reserved word leaves a word in command
// position that runs nothing: a `case` subject or a `[[ … ]]` operand.
func subjectKeyword(word string) bool {
	return word == "case" || word == "[["
}

// commandBehind peels wrappers and the substitutions after them, as `timeout 5
// $(x) cat f` has it, and reports whether there were any.
func commandBehind(tokens []string) (readers.Peel, bool) {
	wrap, prefixed := readers.PeelWrappers(tokens), false
	for len(wrap.Argv) < len(tokens) {
		n := substitutionHeads(wrap.Argv, nil)
		if n == 0 {
			break
		}
		tokens = wrap.Argv[n:]
		next := readers.PeelWrappers(tokens)
		next.Opaque = next.Opaque || wrap.Opaque
		next.Appends = next.Appends || wrap.Appends
		next.External = next.External || wrap.External
		next.Chdirs = append(wrap.Chdirs, next.Chdirs...)
		wrap, prefixed = next, true
	}
	return wrap, prefixed
}

// substitutionNamesCommand reports whether the command word holds a substitution,
// so what it runs is the substitution's to say: `$(x)t f`, and `$(x)/cat f` too,
// whose directory can hold anything by that name.
func substitutionNamesCommand(argv []string) bool {
	return len(argv) > 0 && strings.Contains(argv[0], "$(")
}

// holdsOpenExpansion reports whether a word holds an unquoted `$(…)` or `$((…))`.
// Segments leaves such a word with the expansion unclosed, and a quoted one whole.
func holdsOpenExpansion(word string) bool {
	i := strings.LastIndex(word, "$(")
	return i >= 0 && !strings.Contains(word[i:], ")")
}

// isUnquotedSubstitution is holdsOpenExpansion for `$(…)` alone, the one that can
// become several words.
func isUnquotedSubstitution(word string) bool {
	return holdsOpenExpansion(strings.ReplaceAll(word, "$((", ""))
}

// substitutionOffOperands reports whether tokens holds an unquoted substitution
// the reader's grammar put somewhere other than its file operands.
func substitutionOffOperands(tokens, operands []string) bool {
	for _, t := range tokens[1:] {
		if isUnquotedSubstitution(t) && !slices.Contains(operands, t) {
			return true
		}
	}
	return false
}

// substMark brackets the index of a substitution lifted out of a command
// string, so the word left behind carries the substitution's position through
// the lexer. Upstream's SUBST_MARK, and `\x1e` for upstream's reason, measured
// here: 0 of 161,818 `Bash` commands over 1,962 of this machine's transcripts
// carry one, against 1 carrying a `U+0007`, which is the control that says the
// zero is a reading. A string carrying one anyway is left unmarked rather than
// mismarked.
const substMark = '\x1e'

var substMarkRE = regexp.MustCompile("\x1e([0-9]+)\x1e")

// A substState is what one queued body runs with: the directory, the variable
// map, and whether the glob options still hold. One position, three pieces of
// the same walk's state, so nothing here can carry one of them from a different
// point in the string than the others.
type substState struct {
	dir          string
	unknown      bool
	vars         *vars
	globsAltered bool
	funcs        map[string]bool
	// reached is the definitions of funcs passed where the body was written,
	// and within the function it was written in, for pastDefinition.
	reached map[string]bool
	within  string
}

// substStates says, for each substitution in subs, what was in force where it
// sits in text -- entry for one written before anything moved, assigned or
// altered globbing, and the advanced state for one written after. A
// substitution it cannot place gets fallback.
//
// All three travel together because all three are read at the same instant: the
// directory a relative operand joins to, the names an operand's `$NAME` stands
// for, and the options its pattern expands under are one shell state, and
// splitting them is how the glob flag came to be taken from the end of the
// string while the directory was taken from the marker (Q165).
//
// Neither half of the parse can name the other's place. The tracker in
// bashTargets walks post-lex tokens, which carry no position, and the scan that
// found these bodies read the RAW string, which is what reads quoting right.
// Marking joins them: each substitution is replaced, in the string, by a word
// standing in for it, so the token stream itself carries the position and the
// same `classifyCd`/`follow` pair answers for the marker. No offset arithmetic
// to survive a strip pass, and no keying on body text, which would collapse two
// identical bodies written at different points into one. Upstream's Q169, whose
// mark_substitutions this is.
//
// Three things fall back, and fallback is what every body inherited before the
// marking, so none of them is a new refusal: a string already carrying the
// sentinel, a span set that does not run forward, and a marked string the
// segmenter cannot read.
func substStates(text string, subs []bash.Substitution, entry substState, lastpipe bool, fallback substState) []substState {
	out := make([]substState, len(subs))
	for i := range out {
		out[i] = fallback
	}
	if len(subs) == 0 || strings.ContainsRune(text, substMark) {
		return out
	}
	marked, ok := markSubstitutions(text, subs)
	if !ok {
		return out
	}
	dir, unknown := entry.dir, entry.unknown
	globsAltered := entry.globsAltered
	// SegmentsOfStripped, because text has had its own-level heredoc bodies
	// taken out already and a second strip would re-arm the `<<WORD` left
	// behind and swallow the rest of the string.
	segments, err := bash.SegmentsOfStripped(marked)
	if err != nil {
		return out
	}
	v := entry.vars.clone()
	list := andOr{settled: true}
	var saved []savedShell
	funcs := cdFunctions(segments, entry.funcs, lastpipe)
	arms := definitionArms(segments, funcs)
	reached := maps.Clone(entry.reached)
	if reached == nil {
		reached = map[string]bool{}
	}
	leftUnknown := false
	for i, segment := range segments {
		unknown = unknown || leftUnknown
		leftUnknown = lastpipe && segment.LastStage
		// A restored copy, and everything below reads it rather than the marked
		// segment: every rule here is written for shell text, and a marker is a
		// bare word carrying neither a `$` nor a backtick, so one reaching a
		// rule that looks for either answers as though the substitution were not
		// there. Two of them do look: `v.observe` would read `SP=$(pwd)` as a
		// literal assignment where the walk in bashTargets poisons the name, and
		// `andOr.assigned` would not unsettle the list for a value that runs a
		// command -- which leaves a `cd` after it certain where bash may never
		// reach it. Restoring is also what keeps a whitelisted
		// `cd "$(git rev-parse --show-toplevel)"` recognisable to classifyCd.
		//
		// QuotedFrom rides along unchanged, which is the point rather than an
		// omission: restoreAll rebuilds token for token, so the two stay
		// aligned, and a marker's provenance is the provenance of the WORD the
		// substitution was written in. That is bash's own reading -- it settles
		// whether a word is an assignment or a keyword before it removes the
		// quotes -- and putting the substitution's text back cannot move where
		// quoting appeared in that word.
		seg := segment
		seg.Tokens = restoreAll(segment.Tokens, text, subs)
		seg.Redirects = restoreAll(segment.Redirects, text, subs)
		list.enter(seg, v, &unknown)
		dir, unknown = enterShell(&saved, seg.Shells, dir, unknown)
		unknown = unknown || slices.ContainsFunc(seg.Tokens, opensFunsub)
		// Kept for the bodies written here, which lose their own directory
		// in their own walk; a marker's directory is never read past one.
		body := seg.Body
		if body == "" {
			body = entry.within
		}
		pastDefinition(reached, arms[i], body)
		// Read the positions before this segment's own `cd`, assignments and
		// glob change apply, off the MARKED tokens, which are the only ones a
		// marker survives in. A substitution is expanded to build the command
		// line the segment then runs, so `cd $(dirname x)` resolves `x` where
		// the string started rather than where it lands -- and `SP=/x cat
		// "$(cat $SP/f)"` expands the body before the prefix assignment takes
		// effect, which is the same reading applied to the map.
		//
		// One clone per segment, shared by every marker in it and never
		// mutated afterwards: the pass that consumes it clones again.
		here := substState{dir, unknown, v.clone(), globsAltered, funcs, maps.Clone(reached), body}
		for _, tok := range segment.Tokens {
			recordMarks(out, tok, here)
		}
		for _, tok := range segment.Redirects {
			recordMarks(out, tok, here)
		}
		sub := v.expand(seg.Tokens)
		head := bash.ShKeywordPeel(seg.Tokens, seg.QuotedFrom)
		head += bash.EnvPrefixPeel(seg.Tokens[head:], seg.QuotedFrom[head:])
		argv := v.splitWords(seg.Tokens[head:], seg.QuotedFrom[head:], sub[head:])
		v.noteCDPATH(seg.Tokens, sub, seg.QuotedFrom)
		if altersGlobbing(seg.Tokens, sub, seg.QuotedFrom) {
			globsAltered = true
		}
		switch names, observed := v.observe(seg.Tokens, sub, seg.QuotedFrom,
			list.persists(seg), list.binds(seg)); observed {
		case observedAssignments:
			list.assigned(seg, names)
			continue
		case observedLoopHeader:
			list.ran()
			continue
		}
		tokens := argv
		if len(tokens) == 0 {
			continue
		}
		// substitutionHeads' reading, of heads that were marked and then restored
		// whole.
		n := 0
		for head+n < len(seg.Tokens) && seg.QuotedFrom[head+n] == bash.NotQuoted &&
			mayExpandToNothing(substMarkRE.ReplaceAllString(segment.Tokens[head+n], "$$(")) {
			n++
		}
		prefixed := n > 0
		wrap := readers.PeelWrappers(tokens[n:])
		if kind, arg := classifyCd(wrap.Argv); kind != "" && !wrap.External {
			dir, unknown = follow(kind, arg, dir, unknown, seg, v.cdpath)
			unknown = unknown || prefixed
			list.moved(seg, unknown)
			continue
		}
		if !seg.Forked && (callsCdFunction(wrap, funcs) || runsInShell(wrap, funcs)) {
			unknown = true
		}
		list.ran()
	}
	return out
}

// cdFunctions is upstream's cd_functions (its Q265): the names of the
// functions a call to which moves the caller's directory. A body runs in the
// shell that calls it, so a `cd` written at the body's own level moves the
// caller at every call and moves nothing at the definition. A body calling one
// of these moves its caller too, as does a body that runs code in this shell,
// and so does a last stage `lastpipe` may run in the body's shell. known names
// the ones an enclosing string defined, which a substitution inherits.
func cdFunctions(segments []bash.Segment, known map[string]bool, lastpipe bool) map[string]bool {
	funcs := maps.Clone(known)
	if funcs == nil {
		funcs = map[string]bool{}
	}
	// A function named for the cd family runs in place of the builtin, so
	// `cd() { :; }; cd w` moves nowhere and `cd w` is a call like any other.
	for _, seg := range segments {
		if seg.Body == "cd" || seg.Body == "pushd" || seg.Body == "popd" {
			funcs[seg.Body] = true
		}
	}
	for grew := true; grew; {
		grew = false
		for _, seg := range segments {
			name := seg.Function
			if name == "" || funcs[name] || seg.Forked && !(lastpipe && seg.LastStage) {
				continue
			}
			if !(lastpipe && seg.LastStage) {
				k := bash.ShKeywordPeel(seg.Tokens, seg.QuotedFrom)
				wrap := readers.PeelWrappers(seg.Tokens[k+bash.EnvPrefixPeel(seg.Tokens[k:], seg.QuotedFrom[k:]):])
				if wrap.External || len(wrap.Argv) == 0 {
					continue
				}
				if kind, _ := classifyCd(wrap.Argv); kind == "" && !funcs[wrap.Argv[0]] && !runsInShell(wrap, funcs) {
					continue
				}
			}
			funcs[name], grew = true, true
		}
	}
	return funcs
}

// callsCdFunction is upstream's calls_cd_function: whether a peeled segment
// runs a function from cdFunctions. The call leaves the directory unknown
// rather than followed, as upstream does. It is no longer the only reading: a
// call need not name the function, which pastDefinition answers instead.
func callsCdFunction(wrap readers.Peel, funcs map[string]bool) bool {
	return !wrap.External && len(wrap.Argv) > 0 && funcs[wrap.Argv[0]]
}

// runsInShell reports whether a peeled segment runs words as code in this
// shell, so a `cd` among them moves the caller: `eval cd w`, `source`, `.`, a
// trap's action and a mapfile callback each read w/x after them on bash 5.3.15
// (Q226). A file's text is not read, so the directory is lost, which upstream
// does not do: it poisons the variables there and keeps the directory.
func runsInShell(wrap readers.Peel, funcs map[string]bool) bool {
	if wrap.External || len(wrap.Argv) == 0 {
		return false
	}
	args := wrap.Argv[1:]
	switch wrap.Argv[0] {
	case "eval":
		return evalMoves(args, funcs)
	case "source", ".":
		return true
	case "trap":
		return trapRunsBeforeExit(args)
	case "mapfile", "readarray":
		return slices.ContainsFunc(args, func(a string) bool {
			return strings.HasPrefix(a, "-") && strings.Contains(a, "C")
		})
	}
	return false
}

// evalMoves reports whether eval's words may move the shell. Literal words are
// the command string bash re-parses, so `eval true` keeps the directory and
// `eval cd w` does not; a word the shell expands first could be anything.
func evalMoves(args []string, funcs map[string]bool) bool {
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if slices.ContainsFunc(args, func(a string) bool { return strings.ContainsAny(a, "$`") }) {
		return true
	}
	segments, err := bash.Segments(strings.Join(args, " "))
	if err != nil {
		return true
	}
	for _, seg := range segments {
		if slices.ContainsFunc(seg.Tokens, opensFunsub) {
			return true
		}
		k := bash.ShKeywordPeel(seg.Tokens, seg.QuotedFrom)
		wrap := readers.PeelWrappers(seg.Tokens[k+bash.EnvPrefixPeel(seg.Tokens[k:], seg.QuotedFrom[k:]):])
		if kind, _ := classifyCd(wrap.Argv); kind != "" && !wrap.External {
			return true
		}
		if callsCdFunction(wrap, funcs) || runsInShell(wrap, funcs) {
			return true
		}
	}
	return false
}

// trapRunsBeforeExit reports whether a trap sets an action that can fire while
// later commands are still to run. `-p`, `-l`, a reset and an ignore set none,
// and an EXIT trap fires once nothing is left to read.
func trapRunsBeforeExit(args []string) bool {
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) < 2 || args[0] == "" || strings.HasPrefix(args[0], "-") {
		return false
	}
	return slices.ContainsFunc(args[1:], func(sig string) bool {
		return sig != "EXIT" && sig != "0"
	})
}

// opensFunsub reports whether a token opens one of bash 5.3's substitutions
// that run in this shell, `${ list; }` and `${| list; }`. internal/bash does
// not lex them: it splits the body at its own `;` or `|` and leaves `${` at
// the end of a word, or whole inside double quotes. Tokens arrive with their
// quoting removed, so the escape in `\${` is gone and the backslash `\\${`
// leaves is a literal: no backslash here escapes, so every opener counts, and
// a literal one costs a record.
func opensFunsub(tok string) bool { return funsubRE.MatchString(tok) }

var funsubRE = regexp.MustCompile(`\$\{(?:[ \t\n|]|$)`)

// pastDefinition adds the definitions arms says are reached at this segment,
// and reports whether one other than body's own had been reached. Past such a
// definition no segment's move is followed, because a call need not name the
// function: review of Q212 found `eval f`, `${g:-f}`, `${ f; }` in an
// argument, `compgen -F f`, `trap f DEBUG` and `mapfile -C f`, each run on
// bash 5.3.15, in two rounds. Bash cannot run a function before its
// definition is reached, so position is the one reading no new path gets
// past. Measured 2026-11-01 over 235,553 real Bash calls: 10 define a moving
// function and 1 has a relative operand after it.
func pastDefinition(reached map[string]bool, arms []string, body string) bool {
	for _, name := range arms {
		reached[name] = true
	}
	for name := range reached {
		if name != body {
			return true
		}
	}
	return false
}

// definitionArms is where each definition of funcs counts as reached, by
// segment index: at the definition, or inside a for, while, until or select
// body at the first segment of the outermost loop around it, since a later
// pass runs what sits before it in the text. `for i in 1 2; do eval f; cat x;
// f() { cd w; }; done` reads w/x on its second pass (review of Q212, driven
// on bash 5.3.15, with `while`, `until` and `select` alike).
func definitionArms(segments []bash.Segment, funcs map[string]bool) map[int][]string {
	arms := map[int][]string{}
	var loops []int
	for i, seg := range segments {
		k := bash.ShKeywordPeel(seg.Tokens, seg.QuotedFrom)
		for _, t := range seg.Tokens[:k] {
			switch t {
			case "while", "until":
				loops = append(loops, i)
			case "done":
				if len(loops) > 0 {
					loops = loops[:len(loops)-1]
				}
			}
		}
		if k < len(seg.Tokens) && seg.QuotedFrom[k] == bash.NotQuoted &&
			(seg.Tokens[k] == "for" || seg.Tokens[k] == "select") {
			loops = append(loops, i)
		}
		if funcs[seg.Body] {
			at := i
			if len(loops) > 0 {
				at = loops[0]
			}
			arms[at] = append(arms[at], seg.Body)
		}
	}
	return arms
}

// mayLastpipe reports whether `shopt -s lastpipe` may be on for this command:
// set anywhere in the string, or in BASHOPTS. The hook's BASHOPTS is not the
// tool shell's options, so reading it can only add a deferral; what bounds the
// tool shell is its snapshot, and the Q212 review counted 196 of 197 on this
// machine running `shopt -u lastpipe`, none setting it. Upstream reads the
// `shopt` positionally and from the string alone; a substring is the superset
// of both, and costs a verdict only on a command that names the option.
func mayLastpipe(command string) bool {
	return strings.Contains(command, "lastpipe") ||
		strings.Contains(os.Getenv("BASHOPTS"), "lastpipe")
}

// markSubstitutions replaces each substitution in text with its marker, in
// order. It reports false for a span set that does not run forward inside the
// text, which nothing produces today and which would otherwise be a silent
// mis-slice.
func markSubstitutions(text string, subs []bash.Substitution) (string, bool) {
	var b strings.Builder
	last := 0
	for i, sub := range subs {
		if sub.Start < last || sub.End > len(text) || sub.End < sub.Start {
			return "", false
		}
		b.WriteString(text[last:sub.Start])
		fmt.Fprintf(&b, "%c%d%c", substMark, i, substMark)
		last = sub.End
	}
	b.WriteString(text[last:])
	return b.String(), true
}

// recordMarks writes here against every substitution one token stands for. A
// token can carry more than one -- `cat $(a)/$(b)` glues two into one word --
// and a marker outside the set is left alone rather than guessed at.
func recordMarks(out []substState, tok string, here substState) {
	for _, m := range substMarkRE.FindAllStringSubmatch(tok, -1) {
		if i, err := strconv.Atoi(m[1]); err == nil && i < len(out) {
			out[i] = here
		}
	}
}

// restoreAll is restoreMarks over a token list, returning a new slice: the
// caller's own is the marked one and recordMarks still reads it.
func restoreAll(tokens []string, text string, subs []bash.Substitution) []string {
	out := make([]string, len(tokens))
	for i, tok := range tokens {
		out[i] = restoreMarks(tok, text, subs)
	}
	return out
}

// restoreMarks puts each marker in tok back to the substitution text it stands
// for, so every rule below reads the text the session wrote.
func restoreMarks(tok, text string, subs []bash.Substitution) string {
	return substMarkRE.ReplaceAllStringFunc(tok, func(m string) string {
		i, err := strconv.Atoi(m[1 : len(m)-1])
		if err != nil || i >= len(subs) {
			return m
		}
		return text[subs[i].Start:subs[i].End]
	})
}

// resolve turns one operand into a path this process can open, or says why it
// cannot. An empty path with no error means the operand names no file.
//
// Every refusal here is a file a reader is pointed at and this cannot identify.
// Skipping one would report a clean scan for content nothing looked at, which
// is the failure the whole project is built around, so each is an error.
//
// # None of these reasons names the operand, and that is the whole point
//
// A reason reaches the API. An unresolvable operand is a fragment of a command
// string the model wrote, and on this path nothing has been scanned yet -- the
// reason is composed before the command string is looked at, and the operand
// is the word after substitution, which no scan reads -- so quoting the
// operand sends content the scan never examined. `cat $HOME/<a key>` put the
// key in the refusal verbatim.
//
// Clipping it the way decode clips an event name does not work here, and the
// difference is worth stating because the first fix anyone reaches for is the
// one that already exists two files away. An event name is a short identifier
// whose interesting part is its head; a secret can sit anywhere in an operand
// and usually sits at the start (`cat $AKIA…` is 24 bytes). A bound loose
// enough to leave a real path legible keeps a whole key, and one tight enough
// to cut a key mangles every path. There is no bound that does both.
//
// So the reason names the category and the command, and never the token. The
// command is safe to name because Files has already matched it: it is one of
// the table's own keys, a closed set this repo authored, rather than anything
// the caller chose. What that costs is which operand on a command with several,
// and the reason reaching the API is what the cost buys.
func resolve(operand, cwd string, cwdUnknown bool) (string, error) {
	switch {
	case operand == "" || operand == "-":
		// `-` is stdin to every reader in the table, not a file.
		return "", nil
	case strings.ContainsAny(operand, "$`"):
		return "", errors.New("a file operand expands at run time, so what this " +
			"command would read cannot be known before it runs")
	case braceExpansion.MatchString(operand):
		return "", errors.New("a file operand is a brace expansion, so which " +
			"files this command would read is not settled here")
	case strings.HasPrefix(operand, "~"):
		// A bare `~` or `~/…` is the home directory, which is resolvable; a
		// `~user` prefix is not, and neither is a `~` with no HOME.
		if operand != "~" && !strings.HasPrefix(operand, "~/") {
			return "", errors.New("a file operand names another user's home, " +
				"which this cannot resolve")
		}
		home := expandTilde("~")
		if home == "~" {
			return "", errors.New("a file operand is home-relative and there is " +
				"no home directory to resolve it against")
		}
		return physical(home + operand[1:])
	}

	operand, ok := gitBashPath(operand)
	if !ok {
		return "", errors.New("a file operand is rooted at Git Bash's own `/`, " +
			"which this cannot map to a Windows path, so which file it names is " +
			"not settled here")
	}
	if operand == os.DevNull {
		// `NUL` on Windows, which is not absolute but needs no directory.
		return operand, nil
	}
	if filepath.IsAbs(operand) {
		return physical(operand)
	}
	if cwdUnknown {
		return "", errors.New("a file operand is relative and the command " +
			"changes directory first to somewhere this cannot follow, so which " +
			"file it names is not settled here")
	}
	if cwd == "" {
		return "", errors.New("a file operand is relative and the payload names " +
			"no working directory to resolve it against")
	}
	return physical(cwd + string(filepath.Separator) + operand)
}

// physical is the path the kernel opens for an absolute path that has not been
// cleaned. A `..` is taken from wherever the links before it lead, so with
// `Z -> k/deep`, `Z/../key.txt` is `k/key.txt` where filepath.Clean gives
// `./key.txt`. The tracker's directory is logical, as bash's own is, so
// `cd Z && cat ../key.txt` needs the same reading.
//
// Everything through the last `..` is resolved and the rest is left to the
// open, so a dangling or looping link at the end keeps the answer it had. When
// the head itself does not resolve, the uncleaned path goes back unchanged and
// the open meets the same error bash would. A trailing separator is kept for
// the same reason: `cat file/` opens nothing, and the cleaned `file` would.
//
// Not on Windows, where the open cleans `..` before it reaches the link, and
// Git Bash follows links Go reports as missing: an MSYS system-file link, a
// `.lnk` and a junction all fail EvalSymlinks as not found, as a dangling link
// does, and Git Bash reads through each (Q304). So there an unresolved head is
// an operand that does not settle.
func physical(p string) (string, error) {
	p = filepath.FromSlash(p)
	sep := string(filepath.Separator)
	out := filepath.Clean(p)
	if i := strings.LastIndex(p+sep, sep+".."+sep); i >= 0 {
		head := p[:i+3]
		real, err := "", error(nil)
		if _, err = os.Stat(head); err == nil {
			real, err = filepath.EvalSymlinks(head)
		}
		if err != nil {
			// A pattern in the head is the glob walker's to refuse, by name.
			if runtime.GOOS == "windows" && !isGlob(head) {
				return "", errors.New("a file operand has a `..` after a link " +
					"or name this cannot follow as Git Bash does, so which file " +
					"it names is not settled here")
			}
			return p, nil
		}
		out = filepath.Join(real, p[i+3:])
	}
	if strings.HasSuffix(p, sep) && !strings.HasSuffix(out, sep) {
		out += sep
	}
	return out, nil
}

// classifyCd is the port of upstream's classify_cd. It says what a cd-family
// segment does to the working directory:
//
//	"arg", path     cd or pushd to a literal target, resolvable here
//	"subst", kind   cd or pushd to a cdSubst substitution, for follow to compute
//	"unknown", ""   a move with nothing to follow: bare cd, `cd -`, popd,
//	                `pushd +N`, a `~user` or `$`-bearing target
//	"", ""          not a cd-family command
//
// Two targets are "unknown" here and "arg" upstream, because each puts the
// shell somewhere other than where the literal says and the literal is what
// follow would go to. `-P` resolves `..` through symlinks where filepath.Join
// resolves it lexically, which is bash's default and the only reading taken
// here. `pushd -n` rotates the stack and does not move at all. A backtick in
// the target is the third: upstream tests for `$` alone, and a backtick body
// comes through the lexer with the backticks still on it.
func classifyCd(tokens []string) (kind, arg string) {
	if len(tokens) == 0 {
		return "", ""
	}
	name := filepath.Base(tokens[0])
	if name != "cd" && name != "pushd" && name != "popd" {
		return "", ""
	}
	if name == "popd" {
		return "unknown", "" // stack not tracked
	}
	for i, t := range tokens[1:] {
		if strings.HasPrefix(t, "-") {
			if strings.Contains(t, "P") || (name == "pushd" && strings.Contains(t, "n")) {
				return "unknown", ""
			}
			continue // option flag, keep looking
		}
		if sub, ok := cdSubst[normalizeSubst(t)]; ok {
			return "subst", sub
		}
		t = expandTilde(t) // `cd ~/proj` tracks via home
		// bash refuses `cd w x` with "too many arguments" and stays put; zsh
		// reads it as `cd old new` and moves somewhere else entirely.
		if strings.HasPrefix(t, "+") || strings.HasPrefix(t, "~") || strings.ContainsAny(t, "$`") || i+2 < len(tokens) {
			return "unknown", ""
		}
		return "arg", t
	}
	return "unknown", "" // bare `cd` -> $HOME
}

// readsBareInput reports whether a segment with no command word sends its `<`
// target anyway. bash does it only for a substitution body that is one bare
// redirect -- `$(<f)`, `$( < f )`, `$(<f;)` -- and a second redirect, a pipe,
// a `&`, a `!`, a `( )` or a `{ }` makes it an empty command that prints
// nothing; driven on 5.3.15. zsh runs $READNULLCMD on the file wherever the
// command word is missing, `<f` at the top level and `! <f` included; driven
// under `zsh -f` 5.9. Only an fd-1 redirect to a file keeps that output in,
// and Segments drops descriptors, so `<a >b` is read alongside `<a 2>/dev/null`
// and `<a >&2`, which both cross. It drops the digit of `3<f` too, so that one
// is read where neither shell does.
func readsBareInput(segment bash.Segment, wholeBody bool) bool {
	if len(segment.Inputs) == 0 {
		return false
	}
	if toolShellIsZsh() {
		return true
	}
	return wholeBody && len(segment.Tokens) == 0 && len(segment.Redirects) == 1 &&
		len(segment.Inputs) == 1 && !segment.Forked && len(segment.Shells) == 0
}

// A savedShell is one subshell entered and not yet left, holding the directory
// in force when it was entered.
type savedShell struct {
	shell   int
	dir     string
	unknown bool
}

// enterShell is upstream's enter_shell (its Q173): the directory a segment
// starts in, given the subshells it sits inside. Leaving a subshell restores
// the directory it was entered with, because a `cd` bash ran inside one never
// reached the shell outside it; entering one records the current directory
// for that restore. `(cd w && cat x)` reads x under w, and `(cd w); cat x`
// reads it where the string started.
//
// The caller runs it after andOr.enter, never before, because a `(` always
// opens a segment reached through no operator, and closing the list there is
// what turns a tentative move outside the subshell into a lost directory --
// `x && cd a && (cat f); cat g` has to save that, or the restore at `cat g`
// hands back a directory the shell may never have reached.
func enterShell(saved *[]savedShell, shells []int, dir string, unknown bool) (string, bool) {
	k := 0
	for k < len(*saved) && k < len(shells) && (*saved)[k].shell == shells[k] {
		k++
	}
	if k < len(*saved) {
		dir, unknown = (*saved)[k].dir, (*saved)[k].unknown
		*saved = (*saved)[:k]
	}
	for _, sh := range shells[k:] {
		*saved = append(*saved, savedShell{sh, dir, unknown})
	}
	return dir, unknown
}

// follow moves the tracked directory the way the segment's cd would, or loses
// it. Five arms lose it here and keep it upstream, each in the direction that
// records the operand after it rather than resolving it against a directory
// the shell may not be in:
//
//   - a move inside a `case` arm, which ran only on a pattern match. Upstream
//     does not read arms at all; Segment.CaseArm carries why this does.
//   - a move in a pipeline stage or a background job (Forked) moves a child
//     shell nothing after it runs in, so upstream keeps the directory it had.
//     This loses it, which costs the operands after it a verdict and nothing
//     else. A move in a subshell is followed, for the segments inside it, and
//     enterShell puts the directory back when the subshell closes.
//   - a relative target while the directory is already lost has nothing to
//     join to. Upstream joins it to the stale one and calls it found.
//   - a target that is not a directory here. Under `;` the shell stays where
//     it was and under `&&` the next command never runs, and the operator is
//     not in the segment model either.
//   - CDPATH, in the environment, on the segment, or anywhere earlier in the
//     string (searched, which vars.noteCDPATH sets), which bash searches
//     before the directory named. The hook and the tool inherit one
//     environment from Claude Code, so the reading here is the tool's.
func follow(kind, arg, dir string, unknown bool, segment bash.Segment, searched bool) (string, bool) {
	switch {
	case segment.Forked:
		return dir, true
	case segment.Conditional == "||", segment.CaseArm:
		return dir, true
	case kind == "arg":
		arg, ok := gitBashPath(arg)
		if !ok {
			return dir, true
		}
		if !filepath.IsAbs(arg) {
			if unknown || dir == "" || searched || os.Getenv("CDPATH") != "" ||
				assigns(segment.Tokens, segment.QuotedFrom, "CDPATH") {
				return dir, true
			}
			arg = filepath.Join(dir, arg)
		}
		if info, err := os.Stat(arg); err != nil || !info.IsDir() {
			return dir, true
		}
		return arg, false
	case kind == "subst" && !unknown && dir != "":
		if arg == "pwd" {
			return dir, false
		}
		if top := gitToplevel(dir); top != "" {
			return top, false
		}
	}
	return dir, true
}

// assigns reports whether the segment's inline prefix assigns name.
//
// A subscripted spelling does not, which is bash's own reading and not a
// conservatism: a prefix assignment to `NAME[sub]` sets nothing at all, so the
// command behind it runs with the name as it was. Driven on bash 5.3.15 with
// the only caller's variable, `CDPATH[0]=<dir> cd target` reports `CDPATH[0]:
// not a valid identifier` and leaves the shell where it started, while
// `CDPATH=<dir>` and `CDPATH+=:<dir>` both find target under dir. So the
// subscript is refused here for the reason the override hatch refuses it:
// both ask whether bash set something by this name, and it did not.
//
// The standalone spelling is a different question and not this one:
// `CDPATH[0]=<dir>; cd target` does search, and so does `CDPATH=<dir>; cd
// target`. vars.noteCDPATH answers that one.
func assigns(tokens []string, quotedFrom []int, name string) bool {
	for _, assignment := range envPrefix(tokens, quotedFrom) {
		if n, form, _ := bash.SplitAssignment(assignment); n == name &&
			form != bash.AssignSubscript {
			return true
		}
	}
	return false
}

// envPrefix is the inline `NAME=VALUE` assignments at the head of a segment.
// They are what StripEnvPrefix drops, so they are the head it did not return.
// Taking them by difference rather than by matching the shape again keeps the
// one assignment regex in internal/bash, which is a port and is not diverged
// from here -- and now the one reading of what a quoted word is, which is the
// whole of why `'SPILL_GUARD_OVERRIDE=x' cat f` no longer arms the hatch.
//
// Counted rather than sliced twice, because quotedFrom has to be cut by the
// same amount as tokens at each step and Go slicing carries neither along.
func envPrefix(tokens []string, quotedFrom []int) []string {
	k := bash.ShKeywordPeel(tokens, quotedFrom)
	head, headQF := tokens[k:], quotedFrom[k:]
	return head[:bash.EnvPrefixPeel(head, headQF)]
}

// chdirTo is the directory `env -C d` or `sudo -D d` runs its command in.
// Neither searches CDPATH, which is the shell's and not chdir(2)'s, so a
// relative target joins the directory it is written from. An empty target is
// one nothing here can know, and a target that is not a directory is one the
// wrapper refuses, so both lose it.
func chdirTo(d, dir string, unknown bool) (string, bool) {
	if d == "" {
		return dir, true
	}
	d, ok := gitBashPath(expandTilde(d))
	if !ok {
		return dir, true
	}
	if !filepath.IsAbs(d) {
		if unknown || dir == "" {
			return dir, true
		}
		d = filepath.Join(dir, d)
	}
	if info, err := os.Stat(d); err != nil || !info.IsDir() {
		return dir, true
	}
	return d, false
}

// expandTilde is upstream's expand_tilde: a leading `~` or `~/…` becomes the
// home directory, which bash resolves deterministically, and anything else
// comes back unchanged for the caller to refuse -- `~user`, `~+`, `~-`, or a
// `~` with no home to resolve against.
func expandTilde(tok string) string {
	if tok == "~" || strings.HasPrefix(tok, "~/") {
		if home := bashHome(); home != "" {
			return filepath.Join(home, tok[1:])
		}
	}
	return tok
}

// normalizeSubst collapses the whitespace bash allows inside `$( … )` so a
// target compares against cdSubst's keys. A token that still matches no key is
// simply not whitelisted.
func normalizeSubst(tok string) string {
	t := strings.Join(strings.Fields(tok), " ")
	if strings.HasPrefix(t, "$( ") {
		t = "$(" + t[3:]
	}
	if strings.HasSuffix(t, " )") {
		t = t[:len(t)-2] + ")"
	}
	return t
}

// gitToplevel is the value `git rev-parse --show-toplevel` prints from start:
// the nearest ancestor, start included, holding a `.git` entry -- a directory
// for a checkout, a file for a worktree. Empty when no boundary is found, or
// when a git-discovery variable is set, since those move git's answer away
// from the plain walk. A filesystem walk and nothing else: os/exec is
// forbidden across this build graph, which is also why cdSubst is two long.
func gitToplevel(start string) string {
	// Three literal reads rather than a loop over the names, because the
	// privacy gate derives PRIVACY.md's list of what the binary reads from
	// the source, and a variable it cannot name is one the page cannot say.
	if os.Getenv("GIT_DIR") != "" || os.Getenv("GIT_WORK_TREE") != "" ||
		os.Getenv("GIT_CEILING_DIRECTORIES") != "" {
		return ""
	}
	for d := start; ; {
		if _, err := os.Stat(filepath.Join(d, ".git")); err == nil {
			return d
		} else if !errors.Is(err, fs.ErrNotExist) {
			return ""
		}
		parent := filepath.Dir(d)
		if parent == d {
			return ""
		}
		d = parent
	}
}
