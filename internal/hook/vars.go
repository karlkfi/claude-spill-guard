package hook

import (
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/karlkfi/claude-spill-guard/internal/bash"
)

// The literal-variable propagation of bash-workspace-guard.py (its issues 58
// and 70), ported function for function: literal_assignment_value,
// literal_for_item, for_loop_binding, expand_loop_candidates, substitute_vars,
// apply_assignment_group, poison_vars, printf_assigns, unglue_printf_v and
// clobbers_ifs, with the constants they read. A `$NAME` in a reader's operand
// whose NAME the same command string assigned a literal -- or bound to a `for`
// list -- is what bash and this hook can both read off the string; everything
// else keeps the `$`, and resolve records it as it did before.
//
// Fail-closed direction is the port's own. A value that is not a provable
// literal, an assignment that cannot persist, a builtin that might assign, a
// name bash treats specially -- each POISONS the name, which only ever restores
// the unresolved operand. Nothing here guesses.
//
// What is not ported, and why, is at each site. The stable subset upstream's
// recursion starts from, and the loop bindings that subset seeds, are reached
// here by a different route rather than left out -- a snapshot of this walk's
// own map at the position the body was written, which `clone` takes and
// substStates records.

// varUseRE is a plain `$NAME` or `${NAME}`. A parameter-expansion operator
// (`${f:-x}`, `${f%.*}`) deliberately does not match, so its `$` stays and the
// operand stays unresolved.
var varUseRE = regexp.MustCompile(`\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))`)

// identRE matches at the head of a token, as Python's IDENT_RE.match does; a
// full-token test is identRE plus a length check at the site.
var identRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*`)

// assignishRE is a token that mutates a variable outside the plain form:
// `f=…` as a command prefix, `f+=…`, `f[0]=…`, `f++`, `f--`.
var assignishRE = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)(\+?=|\[|\+\+|--)`)

// impureValueChars make an assignment value unsafe to treat as a literal,
// checked after the lexer's quote removal: expansions, glob metacharacters
// (an unquoted use of the variable would glob), and word-splitting characters
// -- whitespace for the default IFS, and `:` so a PATH-shaped value cannot be
// split by an IFS this never saw.
const impureValueChars = " \t\n$`*?[:"

// impureItemChars is that set with the glob metacharacters back out, for a
// `for` list item, which bash expands as a pattern. literalLoopItem carries
// what makes a pattern safe to keep here.
const impureItemChars = " \t\n$`:"

// unsettledItem is the candidate a `for` list item stands as when this cannot
// say what it expands to. resolve refuses it for its `$`, and varUseRE never
// matches it, so no later substitution turns it into a path.
const unsettledItem = "$(unsettled for-list item)"

// maxLoopCandidates bounds what a loop variable expands to: the values one
// variable may be bound to, and the cross product a token naming several of
// them stands for. Upstream's MAX_LOOP_CANDIDATES, at its number.
//
// The scanner's own budget does not stand in for it, because what the cap
// bounds is where the time goes rather than how much there is. Three nested
// loops over 256 literals each make `cat $a/$b/$c` 16.7M tokens to build before
// a byte is read, so the budget would be spent producing paths instead of
// scanning what the call sends -- and the verdict at the end of it is the
// coverage record the cap reaches at once. Upstream measured that shape past
// two minutes, at which point its hook answered nothing at all.
//
// The product is known before any expansion happens, so the cap costs nothing
// to enforce, and it POISONS rather than truncating: checking a prefix of the
// candidates would report a clean scan for the files after it.
const maxLoopCandidates = 256

// neverPropagate are the names bash treats specially: assigning one does not
// make `$NAME` expand to the literal.
var neverPropagate = map[string]bool{
	"_": true, "IFS": true, "PWD": true, "OLDPWD": true, "RANDOM": true,
	"SRANDOM": true, "SECONDS": true, "LINENO": true, "BASHPID": true,
	"PPID": true, "UID": true, "EUID": true, "GROUPS": true,
	"EPOCHSECONDS": true, "EPOCHREALTIME": true, "BASH_SUBSHELL": true,
	"BASH_COMMAND": true, "PIPESTATUS": true, "FUNCNAME": true, "DIRSTACK": true,
}

// poisonAllCmds can assign any variable invisibly, so the whole map dies.
var poisonAllCmds = map[string]bool{"eval": true, "source": true, ".": true}

// makesNameref reports whether a `declare`, `typeset` or `local` carries `-n`,
// alone or in a cluster, among the options bash reads before the first name.
// An assignment through a nameref lands on the name it refers to, so `declare
// -n r=CDPATH; r=/x` sets CDPATH while every rule here sees `r` -- and so does
// `declare -n r; r=CDPATH; r=/x`, where the first assignment picks the target.
// Modelling the alias would mean tracking a target that can itself come from
// an expansion, so a nameref is treated as eval is (Q213). `export -n` is
// unexport and is not one.
func makesNameref(name0 string, args []string) bool {
	if name0 != "declare" && name0 != "typeset" && name0 != "local" {
		return false
	}
	for _, t := range args {
		if t == "--" || len(t) < 2 || (t[0] != '-' && t[0] != '+') {
			return false
		}
		if t[0] == '-' && strings.ContainsRune(t[1:], 'n') {
			return true
		}
	}
	return false
}

// argAssignerCmds assign to the variables their arguments name. `printf`
// assigns only under `-v`, which printfAssigns gates.
var argAssignerCmds = map[string]bool{
	"read": true, "readarray": true, "mapfile": true, "getopts": true,
	"declare": true, "typeset": true, "local": true, "readonly": true,
	"export": true, "unset": true, "let": true, "printf": true, "for": true,
	"select": true,
}

// vars is the live map for one command string, advanced a segment at a time.
// A queued substitution body starts from the map in force WHERE IT WAS WRITTEN,
// which substStates reads off the same marked walk that settles its directory.
// Consuming the end-of-string map instead would substitute a value assigned
// after the body into text bash expanded with the environment's, which is the
// direction this resolver must not take.
//
// Upstream reaches the same position with a `stable_vars`/`usable` pair -- the
// names holding one literal at every point in the string, folded in as its walk
// passes each assignment -- because its substitution walk carries no value map
// of its own. This one does, since Q147 gave it the tracker, so the snapshot is
// the state itself rather than a proxy for it, and it differs in both
// directions: narrower on value, since upstream may substitute a name's only
// literal from anywhere in the string, and WIDER on membership, since
// `stable_vars` drops a name assigned twice outright where this holds it at the
// value bash had where the body sits: a reassignment after the body resolves
// here and does not upstream, which is bash's own reading, since the body ran
// before the second assignment. That is the widening direction, so it is
// pinned rather than argued -- TestAnOperandFromALiteralAssignmentIsResolved
// carries the case, beside the row that keeps the value from AFTER the body
// out of it.
type vars struct {
	m map[string]string
	// loops is the candidate set each `for` variable stands for, kept apart
	// from m as upstream keeps it: the two poison each other, since a name
	// assigned a scalar is no longer a loop variable and a name a `for` binds
	// is no longer a scalar.
	loops map[string][]string
	// words holds a value whose only impurity is default-IFS whitespace, as
	// the fields bash splits an unquoted `$NAME` into (Q188). Kept apart from
	// m so no other reading of a value sees it: only a word that is the whole
	// expansion, unquoted, is split, and splitWords is the one reader.
	words     map[string][]string
	propagate bool
	// cdpath is whether anything earlier in the string may have assigned
	// CDPATH, in any spelling and at any depth. bash searches it before the
	// directory a relative `cd` names, and where both hold the target it takes
	// the CDPATH one (Q186), so follow treats it as it treats the environment's.
	// It is never cleared: an assignment in a subshell, or one later undone,
	// costs the operands after it a verdict and nothing else.
	cdpath bool
}

func newVars() *vars {
	return &vars{m: map[string]string{}, loops: map[string][]string{},
		words: map[string][]string{}, propagate: true}
}

// clone is the map as it stands, for a queued body to start from. A snapshot
// and not an alias: the body's own walk folds its own assignments in, and the
// enclosing walk goes on past the point the body was written at.
func (v *vars) clone() *vars {
	c := &vars{
		m:         make(map[string]string, len(v.m)),
		loops:     make(map[string][]string, len(v.loops)),
		words:     make(map[string][]string, len(v.words)),
		propagate: v.propagate,
		cdpath:    v.cdpath,
	}
	for name, val := range v.m {
		c.m[name] = val
	}
	for name, values := range v.loops {
		c.loops[name] = slices.Clone(values)
	}
	for name, fields := range v.words {
		c.words[name] = slices.Clone(fields)
	}
	return c
}

// expand substitutes what the map holds into tokens, so the readers and the
// cd tracker see the argv bash would have run.
func (v *vars) expand(tokens []string) []string {
	if len(v.m) == 0 {
		return tokens
	}
	out := make([]string, len(tokens))
	for i, t := range tokens {
		out[i] = substituteVars(t, v.m)
	}
	return out
}

// observation is what observe made of a segment: a command for the caller to
// judge, assignments alone, or a `for NAME in …` header. The three arms are
// upstream's, in its order -- an assignment group first, because bash decides
// what is an assignment before expansion, then the header, then the poison
// every other segment gets.
type observation int

const (
	observedCommand observation = iota
	observedAssignments
	observedLoopHeader
)

// observe folds one segment into the maps and says which of the three it was.
// raw is the segment's own tokens, which is what decides whether it is an
// assignment; sub is raw with the map substituted, which is what a builtin's
// arguments name and what a `for` list iterates. An IFS change stops
// propagation for the rest of the string: every later expansion is re-split by
// a value this never saw. binds is andOr's, and gates the header alone.
func (v *vars) observe(raw, sub []string, quotedFrom []int, persists, binds bool) ([]string, observation) {
	if !v.propagate {
		return nil, observedCommand
	}
	if names, ok := applyAssignmentGroup(raw, quotedFrom, v.m, v.words, persists); ok {
		for _, name := range names {
			delete(v.loops, name) // a name set as a scalar is no longer a loop variable
			if name == "IFS" {
				v.stop()
			}
		}
		return names, observedAssignments
	}
	// The keyword peel is decided on raw for the reason the assignment group
	// above is: bash settles what a word is before it expands it, so `k=for;
	// $k f in a; do ...` is a program bash cannot find and not a loop header
	// (Q167). The list items still come from sub, which is what bash iterates.
	if name, values, ok := forLoopBinding(sub[bash.ShKeywordPeel(raw, quotedFrom):], v.loops); ok {
		delete(v.m, name) // and a loop variable is not a scalar
		delete(v.words, name)
		if values == nil || !binds {
			delete(v.loops, name)
		} else {
			v.loops[name] = values
		}
		return nil, observedLoopHeader
	}
	if clobbers(raw, sub, quotedFrom, "IFS") {
		v.stop()
	} else {
		poisonVars(raw, sub, quotedFrom, v.m)
		poisonVars(raw, sub, quotedFrom, v.loops) // the same rules invalidate a binding
		poisonVars(raw, sub, quotedFrom, v.words)
	}
	return nil, observedCommand
}

// noteCDPATH records a segment that may assign CDPATH. The words bash peels
// as assignments go through SplitAssignment, so `CDPATH+=:/x` and
// `CDPATH[0]=/x` count as the plain spelling does -- `$CDPATH` is
// `${CDPATH[0]}`, and bash 5.3.15 searches both. A subscripted word in front
// of a command is the exception, since there bash sets nothing at all, which
// is assigns' reading. clobbers takes `export`, `declare`, `read` and the
// commands that can assign anything. Asked of every segment whether or not
// observe still propagates, since an IFS change stops the map and not the
// search.
func (v *vars) noteCDPATH(raw, sub []string, quotedFrom []int) {
	k := bash.ShKeywordPeel(raw, quotedFrom)
	e := bash.EnvPrefixPeel(raw[k:], quotedFrom[k:])
	alone := k+e == len(raw)
	for _, t := range raw[k : k+e] {
		if name, form, _ := bash.SplitAssignment(t); name == "CDPATH" &&
			(alone || form != bash.AssignSubscript) {
			v.cdpath = true
		}
	}
	if clobbers(raw, sub, quotedFrom, "CDPATH") {
		v.cdpath = true
	}
}

// candidates is the concrete tokens a loop variable in tok stands for, one per
// value bash iterates, or false when that set is over maxLoopCandidates.
func (v *vars) candidates(tok string) ([]string, bool) {
	return expandLoopCandidates(tok, v.loops)
}

// andOr is the and-or list a pass is inside, which is what says whether an
// assignment or a cd that bash reached through `&&` had run by the time a
// later segment does. Upstream does not ask: its Persists reads the separator
// after a segment, so `false && P=/x; cat $P/f` assigns P there and resolves a
// path bash never used. This resolver opens the file the path names, so it
// asks, and the answer is bash's own evaluation order rather than a guess in
// either direction:
//
//   - A segment reached through `&&` ran only if everything before it in the
//     list exited 0. That is certain while the list holds nothing but plain
//     assignments -- no substitution, whose status the assignment takes, and
//     no redirect, which fails the segment when it cannot open -- and moves
//     this tracker followed to a directory that exists; a command whose
//     status nothing here knows makes the rest of the list unsettled. `cd
//     "$(git rev-parse --show-toplevel)" && SP=/x; tail $SP/f` resolves, and
//     is 220 of the 655 conditional assignments in a week of this machine's
//     Bash calls; `mkdir -p x && SP=/x; tail $SP/f` does not.
//   - What an unsettled `&&` segment assigns still holds for the rest of its
//     own list -- a later `&&` segment runs only if this one did -- and is
//     dropped at the list's end, where a new statement runs on both branches.
//   - A `||` picks the branch nothing here can pick, so what it reaches is
//     poisoned outright and what was tentative before it is dropped: `false
//     && P=/x || cat $P/f` runs the cat on the branch where P was never set.
//
// A `case` arm is not an and-or list, and is read through Segment.CaseArm
// rather than through this operator: enter treats one as `||` does and
// persists refuses it outright, so what an arm assigns never leaves it.
type andOr struct {
	settled      bool
	tentative    []string
	tentativeDir bool
}

// enter opens the segment. One reached through neither operator starts a new
// list; `||` ends certainty for the rest of this one. Both drop what was
// tentative, because what follows runs on branches where it was never set.
// A `case` arm is checked ahead of both, because it holds whatever operator the
// segment is also reached through: `case x in y) cd a && P=/case;; esac` is an
// `&&` inside an arm, and the arm is what decides.
func (l *andOr) enter(segment bash.Segment, v *vars, dirUnknown *bool) {
	if segment.CaseArm {
		l.close(v, dirUnknown)
		l.settled = false
		return
	}
	switch segment.Conditional {
	case "":
		l.close(v, dirUnknown)
		l.settled = true
	case "||":
		l.close(v, dirUnknown)
		l.settled = false
	}
}

func (l *andOr) close(v *vars, dirUnknown *bool) {
	if !l.settled {
		for _, name := range l.tentative {
			delete(v.m, name)
			delete(v.words, name)
		}
		if l.tentativeDir {
			*dirUnknown = true
		}
	}
	l.tentative, l.tentativeDir = nil, false
}

func (l *andOr) persists(segment bash.Segment) bool {
	return segment.Persists && segment.Conditional != "||" && !segment.CaseArm
}

// binds is whether a `for` header here may record its candidate set. Narrower
// than persists, and asked separately: a binding is read by the operands
// INSIDE the loop and not only after it, so the tentative hold assigned gives
// an `&&` cannot serve it -- those names are dropped at the list's end, and the
// body sits after that end. So a header the shell may not have reached, or one
// whose loop runs where the segments after it are not -- a subshell, a pipeline
// stage, a background job -- poisons the name instead, which is how follow
// refuses a `cd`. l.settled is post-enter, so it is already false after a `||`.
//
// Upstream binds through all of those, because a candidate bash never took
// only ever adds a prompt there where here it decides which file gets opened.
func (l *andOr) binds(segment bash.Segment) bool {
	return segment.Persists && l.settled
}

// assigned records an assignment-only segment that applied names. One whose
// value runs a command exits with that command's status, and one with a
// redirect fails when the target cannot open, so either unsettles the list
// as a command would. Only the backtick spelling reaches this: Segments
// flattens an unquoted `$(…)` body into a segment of its own ahead of the
// assignment, and that segment is a command to ran().
func (l *andOr) assigned(segment bash.Segment, names []string) {
	if segment.Conditional == "&&" && !l.settled {
		l.tentative = append(l.tentative, names...)
	}
	if len(segment.Redirects) > 0 {
		l.settled = false
	}
	for _, tok := range segment.Tokens {
		if strings.ContainsAny(tok, "`") || strings.Contains(tok, "$(") {
			l.settled = false
		}
	}
}

// moved records a cd, followed or not.
func (l *andOr) moved(segment bash.Segment, unknown bool) {
	if unknown {
		l.settled = false
		return
	}
	if segment.Conditional == "&&" && !l.settled {
		l.tentativeDir = true
	}
}

// ran records a command, whose exit status nothing here knows.
func (l *andOr) ran() { l.settled = false }

func (v *vars) stop() {
	clear(v.m)
	clear(v.loops)
	clear(v.words)
	v.propagate = false
}

// isAssignment is upstream's is_assignment, asked of internal/bash so the one
// reading of what bash treats as an assignment stays there -- the regex, and
// the quoting that disarms it.
func isAssignment(tok string, quotedFrom int) bool {
	return bash.EnvPrefixPeel([]string{tok}, []int{quotedFrom}) == 1
}

// literalAssignmentValue is the literal an assignment's value resolves to, or
// false if bash might expand or word-split it into something this cannot
// predict. raw is post-lexer, quotes removed. A leading `~` or `~/…` expands
// as bash expands it in an assignment; `~user` and an unresolvable home stay
// unresolvable. An empty value is rejected because `f=(a b)` lexes as `f=`
// plus a paren run, and the scalar empty string would miss the array's real
// `$f`.
//
// allowGlob keeps `*?[` instead of rejecting them; only literalLoopItem passes
// it, and only it carries the argument for why a pattern is safe to keep.
//
// On Windows a leading drive prefix, `C:/` or `C:\`, is exempt from the `:`
// rule, as upstream's is; a second `:` anywhere still refuses the value. The
// separator has to follow the colon, because bash tilde-expands after a `:` in
// an assignment and `C:~/x` is not the literal it shows.
func literalAssignmentValue(raw string, allowGlob bool) (string, bool) {
	if raw == "" {
		return "", false
	}
	if raw == "~" || strings.HasPrefix(raw, "~/") {
		raw = expandTilde(raw)
	}
	if strings.HasPrefix(raw, "~") {
		return "", false
	}
	impure := impureValueChars
	if allowGlob {
		impure = impureItemChars
	}
	rest := raw
	if runtime.GOOS == "windows" && drivePrefixRE.MatchString(raw) {
		rest = raw[2:]
	}
	if strings.ContainsAny(rest, impure) {
		return "", false
	}
	return raw, true
}

var drivePrefixRE = regexp.MustCompile(`^[A-Za-z]:[\\/]`)

// literalFields is the fields an unquoted `$NAME` splits into, for a value
// literalAssignmentValue refused only for its default-IFS whitespace, or false.
// Each field is subject to pathname expansion and to nothing else, so a glob
// is kept as the pattern for glob.go, as a loop item's is, and a `~` refuses
// the value, because bash does not tilde-expand what a split produced: driven
// on 5.3.15, `V="cat ~/x"; $V` reports `~/x: No such file or directory`.
//
// An empty or blank value is zero fields, and bash drops the word: `V=; $V cat
// x` runs cat. A bare `V=` may be the head of `V=(a b)`, whose `$V` is `a`,
// and reading it as empty can only read a file the command does not.
func literalFields(raw string) ([]string, bool) {
	if raw != "" && !strings.ContainsAny(raw, " \t\n") {
		return nil, false
	}
	fields := strings.FieldsFunc(raw, func(r rune) bool { return r == ' ' || r == '\t' || r == '\n' })
	for _, f := range fields {
		if strings.HasPrefix(f, "~") {
			return nil, false
		}
		if _, ok := literalAssignmentValue(f, true); !ok {
			return nil, false
		}
	}
	return fields, true
}

// splitWords is bash's word splitting over the tokens after a segment's head
// peel: a token that is the whole of an unquoted `$NAME` or `${NAME}`, for a
// name words holds, becomes its fields, and every other token is sub's.
// After the peel because bash settles what an assignment is before it
// expands, so `V="LC_ALL=C cat f"; $V` runs a program named `LC_ALL=C`; and
// read off raw and its provenance, because a quoted `"$V"` is one word.
func (v *vars) splitWords(raw []string, quotedFrom []int, sub []string) []string {
	if len(v.words) == 0 {
		return sub
	}
	var out []string
	for i, t := range raw {
		name := strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(t, "${"), "$"), "}")
		fields, ok := v.words[name]
		if ok && quotedFrom[i] == bash.NotQuoted && (t == "$"+name || t == "${"+name+"}") {
			out = append(out, fields...)
			continue
		}
		out = append(out, sub[i])
	}
	return out
}

// literalLoopItem is the literal a `for NAME in <list>` item resolves to, or
// false when bash would expand it into paths this cannot predict (upstream's
// literal_for_item, its issue 70). It reuses the assignment-value purity test
// -- same tilde handling, same rejection of `$`, a backtick and whitespace --
// and then rejects a brace item: unlike an assignment value, a for-list item IS
// brace-expanded, so `{a,b}` kept as the literal string would miss the real `a`
// and `b`. A rejected item binds as unsettledItem, which is the coverage
// record the operand had before any of this, and the literals beside it are
// still read.
//
// A glob item is kept, as the pattern itself (upstream's issue 99), and what
// makes that sound here is not what makes it sound there. Upstream only asks
// where a path lands, and a pattern proxies its whole expansion because `*`,
// `?` and `[…]` never match `/`, so every path it expands to sits in the same
// directory. This opens the file, where a proxy settles nothing -- the
// candidate is sound because it goes on to expand, which globs it into the
// files bash would hand the command. A token built around the candidate keeps
// that: `cat "$f.bak"` over `docs/*.md` reaches expand as `docs/*.md.bak`,
// which matches every file bash reads that exists, and one that does not exist
// sends nothing either way.
func literalLoopItem(raw string) (string, bool) {
	val, ok := literalAssignmentValue(raw, true)
	if !ok || strings.ContainsAny(val, "{}") {
		return "", false
	}
	return val, true
}

// forLoopBinding classifies a segment as a `for NAME in <list>` header
// (upstream's for_loop_binding, its issue 70).
//
//	"", nil, false     not a `for NAME in` header: the caller's poison path
//	                   runs unchanged, which is where `for ((…))` goes, since
//	                   the arithmetic form lexes a `(` where the name would be
//	name, nil, true    a list this cannot expand -- a `for NAME` over "$@", an
//	                   empty list, or more values than the cap. The caller
//	                   drops NAME from both maps, which is the poison it had
//	                   before loops existed
//	name, values, true the candidate set, so a `$NAME` in a later operand is
//	                   one path per value bash iterates. A non-literal or brace
//	                   item is unsettledItem among them, which records
//
// Called on the post-substitution tokens with the reserved words already off:
// `SP=/x; for f in $SP/a` binds what bash iterates, and a nested loop's header
// shares its segment with the enclosing `do`.
//
// A list item may use an enclosing loop's variable -- `for d in docs/*; do for
// f in "$d"/*.md` -- so items are expanded over loops first and the inner
// variable binds one candidate per (outer candidate, item) pair, which is what
// bash visits. Expanding before the caller rebinds the name reads the outer
// value, which is what bash expands the list with even where the inner loop
// reuses the name. The count is capped per item as well as in total, so a list
// that would blow past the cap stops there rather than after materialising the
// whole cross product.
func forLoopBinding(tokens []string, loops map[string][]string) (string, []string, bool) {
	if len(tokens) < 2 || filepath.Base(tokens[0]) != "for" {
		return "", nil, false
	}
	name := tokens[1]
	if name == "" || identRE.FindString(name) != name || neverPropagate[name] {
		return "", nil, false
	}
	if len(tokens) < 3 || tokens[2] != "in" {
		return name, nil, true // `for NAME` over "$@"
	}
	items := tokens[3:]
	if len(items) == 0 {
		return name, nil, true // empty list -> the body never runs
	}
	var values []string
	for _, item := range items {
		cands, ok := expandLoopCandidates(item, loops)
		if !ok {
			return name, nil, true // over-cap item
		}
		for _, cand := range cands {
			val, ok := literalLoopItem(cand)
			if !ok {
				// The literals beside it are still values bash iterates, so
				// they are kept and this one stands in for what is not (Q254).
				// Upstream poisons the name here, where that only adds a
				// prompt; here it left a literal unread.
				val = unsettledItem
			}
			values = append(values, val)
			if len(values) > maxLoopCandidates {
				return name, nil, true // over-cap list
			}
		}
	}
	return name, values, true
}

// expandLoopCandidates expands every `$NAME`/`${NAME}` whose NAME is a loop
// variable into the concrete tokens bash iterates over (upstream's
// expand_loop_candidates, its issue 70). A token using one stands for one path
// per candidate and bash visits all of them, so the caller reads all of them --
// which is the file set the command sends rather than a walk of anything, the
// reading the directory refusal in bash.go turns on.
//
// Comes back as tok alone when the token uses no loop variable, or holds a
// backtick this will not evaluate. Several distinct loop variables in one token
// expand as the cross product; the order is variable order then candidate
// order, so a reason and a test read the same twice.
//
// False when that cross product would exceed maxLoopCandidates. Its size is the
// product of the per-variable counts, so it is known before any expansion
// happens and the work is never done; the caller records the operand, which is
// the verdict a runtime-expanded token had before loops existed.
func expandLoopCandidates(tok string, loops map[string][]string) ([]string, bool) {
	if len(loops) == 0 || !strings.Contains(tok, "$") || strings.Contains(tok, "`") {
		return []string{tok}, true
	}
	var names []string
	for _, m := range varUseRE.FindAllStringSubmatch(tok, -1) {
		name := m[1]
		if name == "" {
			name = m[2]
		}
		if _, ok := loops[name]; ok && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return []string{tok}, true
	}
	total := 1
	for _, name := range names {
		total *= len(loops[name])
		if total > maxLoopCandidates {
			return nil, false
		}
	}
	results := []string{tok}
	for _, name := range names {
		expanded := make([]string, 0, len(results)*len(loops[name]))
		for _, r := range results {
			for _, val := range loops[name] {
				expanded = append(expanded, substituteVars(r, map[string]string{name: val}))
			}
		}
		results = expanded
	}
	return results, true
}

// substituteVars replaces the plain `$NAME` and `${NAME}` uses whose literal
// is known. An unknown name is left in place, so the `$` keeps the operand
// unresolved. A token holding a backtick comes back untouched: it is a command
// substitution this does not evaluate, and leaving the `$` alone is the secure
// default.
func substituteVars(tok string, varmap map[string]string) string {
	if len(varmap) == 0 || !strings.Contains(tok, "$") || strings.Contains(tok, "`") {
		return tok
	}
	return varUseRE.ReplaceAllStringFunc(tok, func(m string) string {
		sub := varUseRE.FindStringSubmatch(m)
		name := sub[1]
		if name == "" {
			name = sub[2]
		}
		if val, ok := varmap[name]; ok {
			return val
		}
		return m
	})
}

// applyAssignmentGroup folds a segment that is nothing but assignments --
// `NAME=VAL …` or `export [-flag] NAME=VAL …` -- into varmap and reports the
// names it assigned, or false with varmap untouched when the segment is
// something else.
//
// Called on the PRE-substitution tokens: bash decides what is an assignment
// before expansion, so `$f` expanding to `g=x` runs a command named `g=x`.
// Values are substituted and applied left to right, matching bash (`a=x b=$a`
// sets b from the new a). A name is dropped rather than set when its value is
// not a provable literal, when the segment cannot persist (Persists false: a
// subshell, a pipeline stage, a background job), or when bash treats the name
// specially. A bare `export NAME` re-exports without changing the value, so
// it neither sets nor drops.
func applyAssignmentGroup(tokens []string, quotedFrom []int, varmap map[string]string, words map[string][]string, persists bool) ([]string, bool) {
	var pairs []string
	if len(tokens) > 0 && tokens[0] == "export" {
		for i, t := range tokens[1:] {
			switch {
			case strings.HasPrefix(t, "-"):
			case isAssignment(t, quotedFrom[i+1]):
				pairs = append(pairs, t)
			case identRE.FindString(t) != t:
				return nil, false
			}
		}
	} else {
		if len(tokens) == 0 {
			return nil, false
		}
		for i, t := range tokens {
			if !isAssignment(t, quotedFrom[i]) {
				return nil, false
			}
		}
		pairs = tokens
	}
	names := []string{}
	for _, t := range pairs {
		name, form, raw := bash.SplitAssignment(t)
		names = append(names, name)
		val, ok := literalAssignmentValue(substituteVars(raw, varmap), false)
		// `NAME+=v` resolves to the old value plus v, so the name is dropped
		// -- the same answer a value this cannot prove already gets, and
		// recording the suffix alone would resolve an operand to a path the
		// command never opens. Dropped in both directions rather than only
		// where the old value is unreachable: it is unreachable when the
		// segment inherits it, and the map holds it when the string assigned
		// it, which is the `f=sub` `f+=/x` row. The second could concatenate
		// and does not, because nothing here measured that it should.
		//
		// `NAME[sub]=v` is dropped on a stronger reading than the append's,
		// and not on the same one: the value IS in the token, and which
		// element it lands on is not. `$NAME` is `${NAME[0]}`, so `FOO=old;
		// FOO[0]=x` gives `x` and `FOO=old; FOO[1]=x` gives `old` -- driven on
		// bash 5.3.15 -- and the subscript can be arithmetic, which nothing
		// here evaluates. Recording v would resolve an operand to a path the
		// command opens only when the subscript happens to be 0.
		delete(words, name)
		if !ok || form != bash.AssignPlain || !persists || neverPropagate[name] {
			delete(varmap, name)
			if fields, split := literalFields(substituteVars(raw, varmap)); split &&
				form == bash.AssignPlain && persists && !neverPropagate[name] {
				words[name] = fields
			}
		} else {
			varmap[name] = val
		}
	}
	return names, true
}

// printfAssigns reports whether a printf invocation could assign: `-v NAME` is
// its only assigning form, and bash stops reading options at the first
// non-option word, so `printf "%s" "$f"` cannot assign however its arguments
// expand. Only the leading option region is scanned -- `--` ends it, `-v` and
// the glued `-vNAME` are the assigning form, and an option-region token still
// holding a `$` is unresolvable (unquoted, it word-splits into `-v NAME`), so
// it counts as one.
func printfAssigns(args []string) bool {
	for _, t := range args {
		if t == "--" {
			return false
		}
		if strings.HasPrefix(t, "-v") || strings.Contains(t, "$") {
			return true
		}
		if !strings.HasPrefix(t, "-") {
			return false
		}
	}
	return false
}

// ungluePrintfV strips a leading `-v` from a glued `printf -vNAME` argument, so
// the name behind it is where identRE can see it.
func ungluePrintfV(t string) string {
	if strings.HasPrefix(t, "-v") && t != "-v" {
		return t[2:]
	}
	return t
}

// poisonVars drops the entries a segment that is not an assignment might
// mutate. Called on the post-substitution tokens, so an expanded builtin name
// (`R=read; $R f`) is still recognised.
//
// `eval`, `source` and `.` can assign anything: the map dies. An arg-assigner
// builtin poisons every argument that could be a name, and an argument still
// holding a `$` names a variable this cannot identify, so the map dies there
// too (`read` and its kin also clobber their implicit result names). Any token
// shaped like a mutation poisons that name -- a `f=…` command prefix, `f+=…`,
// `f[0]=…`, `f++`, or an `f` followed by an `=…` token from a torn `(( f = x
// ))`. Poisoning only removes entries, so it can only leave an operand
// unresolved, never resolve one wrongly.
//
// The inline env prefix comes off before the dispatch, or it hides the
// command behind it: `LC_ALL=C read f` matched no rule upstream and left f at
// its stale literal (its Q69). The prefix names are still poisoned, because a
// special builtin under `set -o posix` keeps such an assignment.
//
// Generic over the value type because upstream runs it on both maps and this
// port has to as well: it only ever deletes keys, so what a map holds never
// reaches it.
func poisonVars[V any](raw, sub []string, quotedFrom []int, varmap map[string]V) {
	if len(varmap) == 0 {
		return
	}
	// Decided on raw and applied to sub by index (Q167). It is the command
	// name that turns on this, and bash reads one before it expands: with the
	// peel taken on sub, `n=LC_ALL; $n=C eval x` peels `LC_ALL=C` and finds
	// `eval`, so the whole map dies for a command bash never runs. On raw the
	// segment is a program named `LC_ALL=C`, which is what bash looks for and
	// fails to find, and the assignish sweep below still poisons `LC_ALL`, so
	// nothing that could have been assigned survives.
	k := bash.ShKeywordPeel(raw, quotedFrom)
	e := bash.EnvPrefixPeel(raw[k:], quotedFrom[k:])
	kw, rest := sub[k:], sub[k+e:]
	// StripEnvPrefix peels `NAME+=v` and `NAME[sub]=v` too, so the name comes
	// off both the way it does everywhere else. No test discriminates: the
	// assignish sweep at the foot of this function already recovers `NAME`
	// from either spelling, `assignishRE` carrying the `[` for that reason.
	for _, t := range kw[:e] {
		name, _, _ := bash.SplitAssignment(t)
		delete(varmap, name)
	}
	if len(rest) > 0 {
		name0 := filepath.Base(rest[0])
		args := rest[1:]
		if poisonAllCmds[name0] || makesNameref(name0, args) {
			clear(varmap)
			return
		}
		if argAssignerCmds[name0] && (name0 != "printf" || printfAssigns(args)) {
			for _, t := range args {
				if name0 == "printf" {
					t = ungluePrintfV(t)
				}
				if strings.Contains(t, "$") {
					clear(varmap)
					return
				}
				if m := identRE.FindString(t); m != "" {
					delete(varmap, m)
				}
			}
			for _, n := range []string{"REPLY", "MAPFILE", "OPTARG", "OPTIND"} {
				delete(varmap, n)
			}
			return
		}
	}
	// The sweep runs over sub rather than raw, and deliberately: it is the
	// backstop for every shape the dispatch above did not name, so a word that
	// only LOOKS assignment-shaped after expansion is one to poison rather
	// than one to reason about. Over-poisoning restores an unresolved operand
	// and nothing worse.
	for j, t := range sub {
		if m := assignishRE.FindStringSubmatch(t); m != nil {
			delete(varmap, m[1])
		} else if identRE.FindString(t) == t && j+1 < len(sub) && strings.HasPrefix(sub[j+1], "=") {
			delete(varmap, t)
		}
	}
}

// clobbers reports whether the segment may leave name holding a value this
// never saw. For IFS that re-splits every later expansion, so a value checked
// here as one word can reach the command as several; for CDPATH it sends a
// relative `cd` somewhere other than the directory named. applyAssignmentGroup
// catches the plain and `export` forms; this catches the rest -- the
// poison-all commands, which can set it invisibly, and the arg-assigner
// builtins whose arguments name it. The dispatch mirrors poisonVars so the two
// cannot disagree about what a segment assigns. `unset` is exempt: unset, IFS
// splits on the default this already models, and CDPATH searches nothing.
func clobbers(raw, sub []string, quotedFrom []int, name string) bool {
	k := bash.ShKeywordPeel(raw, quotedFrom)
	rest := sub[k+bash.EnvPrefixPeel(raw[k:], quotedFrom[k:]):]
	if len(rest) == 0 {
		return false
	}
	name0 := filepath.Base(rest[0])
	args := rest[1:]
	if poisonAllCmds[name0] || makesNameref(name0, args) {
		return true
	}
	if name0 == "unset" || !argAssignerCmds[name0] {
		return false
	}
	if name0 == "printf" && !printfAssigns(args) {
		return false
	}
	for _, t := range args {
		if name0 == "printf" {
			t = ungluePrintfV(t)
		}
		if strings.Contains(t, "$") {
			return true
		}
		if identRE.FindString(t) == name {
			return true
		}
	}
	return false
}
