package hook

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"github.com/karlkfi/claude-spill-guard/internal/bash"
	"github.com/karlkfi/claude-spill-guard/internal/readers"
	"github.com/karlkfi/claude-spill-guard/internal/rules"
	"github.com/karlkfi/claude-spill-guard/internal/scan"
	embedded "github.com/karlkfi/claude-spill-guard/rules"
)

// A recursive grep over a directory is the one reader whose input this hook
// cannot open, and its output is.
//
// The directory refusal in bash.go rests on two things: a walk reads a
// different file set from the one the command sends, and making it agree means
// re-implementing each reader's traversal. Neither reaches a scan of grep's
// OUTPUT, which is exactly what crosses -- so for grep the deny names a form
// that pipes it through `spill-guard filter`, and the filtered form is allowed
// with its directory operand unread here, because the filter reads what the
// walk produced.
//
// It is the largest class in the coverage log by a wide margin, as Q203
// counted it and this change did not re-take: of 2,400 records from 2026-09-07
// to 2026-10-01, 1,361 are a grep's directory operand, and of the 637 that
// replayed and parsed, 636 were recursive. The cost is a turn per unfiltered
// call, accepted 2026-10-01 against the 2026-09-05 measurement that made
// coverage failures defer.
//
// Position in the pipeline is the test, as it is for the `env` refusal: a
// filter stage after the grep in its own pipeline is the careful form. And the
// forms that print no matched text -- -q, -l, -L, -c -- are allowed bare,
// because nothing of a file's content crosses through them and they are the
// forms whose exit status a session tests, which a pipe would replace.
//
// A recursive grep with no file operand searches the working directory. It
// used to contribute no operands and cross silently, with nothing recorded;
// it is read as `.` now, so it reaches the same refusal.

// grepNames is the reader-table row and its aliases.
var grepNames = map[string]bool{"grep": true, "egrep": true, "fgrep": true,
	"ggrep": true, "gegrep": true, "gfgrep": true}

// The short options that take a value, attached or in the next token. Once one
// is reached in a cluster the rest of the cluster is its value: `-rnA3`.
const grepShortValued = "ABCDdefm"

// grepLong is every long option GNU grep 3.x or the BSD grep macOS ships
// accepts, and whether it takes its value from the next token when no `=`
// carries it. `--color` and `--colour` take one only with `=`.
var grepLong = map[string]bool{
	"--after-context": true, "--basic-regexp": false, "--before-context": true,
	"--binary": false, "--binary-files": true, "--byte-offset": false,
	"--bz2decompress": false, "--color": false, "--colour": false,
	"--context": true, "--count": false, "--decompress": false,
	"--dereference-recursive": false, "--devices": true, "--directories": true,
	"--exclude": true, "--exclude-dir": true, "--exclude-from": true,
	"--extended-regexp": false, "--file": true, "--files-with-matches": false,
	"--files-without-match": false, "--fixed-regexp": false,
	"--fixed-strings": false, "--group-separator": true, "--help": false,
	"--ignore-case": false, "--include": true, "--include-dir": true,
	"--initial-tab": false, "--invert-match": false, "--label": true,
	"--line-buffered": false, "--line-number": false, "--line-regexp": false,
	"--lzma": false, "--max-count": true, "--mmap": false,
	"--no-filename": false, "--no-group-separator": false,
	"--no-ignore-case": false, "--no-messages": false, "--null": false,
	"--null-data": false, "--only-matching": false, "--perl-regexp": false,
	"--quiet": false, "--recursive": false, "--regexp": true, "--silent": false,
	"--text": false, "--unix-byte-offsets": false, "--version": false,
	"--with-filename": false, "--word-regexp": false, "--xz": false,
}

// grepLongDisputed are the long options whose greps disagree on whether a
// value comes from the next token, so the token after one is read both ways
// and the call takes the less quiet, more recursive answer. Driven 2026-11-01,
// `grep --context -r x` walks `.` on BSD grep 2.6.0, which takes the value
// only after `=`, while ugrep 7.8.4 takes `-r` as the value and fails; every
// other option grepLong marks consuming consumed `-r` on BSD too.
var grepLongDisputed = map[string]bool{"--context": true}

// resolveLong names the long option a key stands for, or "" where this cannot
// say. getopt_long takes any unique prefix, so `--exclude-d` is `--exclude-dir`
// and consumes the token after it -- and matching keys exactly read that token
// as a flag, so `grep -r --exclude-d -l x d` was taken for `-l` and allowed
// with nothing recorded while grep printed the matched lines (Q203's review,
// driven on BSD grep 2.6.0).
func resolveLong(key string) string {
	if _, ok := grepLong[key]; ok {
		return key
	}
	found := ""
	for name := range grepLong {
		if strings.HasPrefix(name, key) {
			if found != "" {
				return ""
			}
			found = name
		}
	}
	return found
}

// grepQuietLong are the long spellings of the forms that print no matched text.
var grepQuietLong = map[string]bool{
	"--quiet": true, "--silent": true, "--files-with-matches": true,
	"--files-without-match": true, "--count": true,
}

// grepMode reads a grep's flags for whether it recurses and whether it prints
// matched text. Three greps are read at once: GNU, the BSD grep macOS ships,
// and ugrep, which is what `grep` runs in Claude Code's Bash tool on a machine
// whose shell snapshot carries its grep function.
//
// A flag counts wherever it sits, because all three permute: driven
// 2026-10-01, `grep hello d -r -l` on BSD grep 2.6.0 lists the file, and
// 2026-11-01 ugrep 7.8.4 did the same. GNU grep with POSIXLY_CORRECT set stops
// at the first operand and would take that `-l` for a file; honouring it
// anyway is a measured choice, argued in docs/design/README.md.
func grepMode(tokens []string) (recursive, quiet bool) {
	unsure := false
	defer func() {
		if unsure {
			recursive, quiet = true, false
		}
	}()
	for i := 1; i < len(tokens); i++ {
		tok := tokens[i]
		if tok == "--" {
			break
		}
		if strings.HasPrefix(tok, "--") {
			key, value, inline := strings.Cut(tok, "=")
			name := resolveLong(key)
			if name == "" {
				// Unknown or ambiguous: whether it consumed the next token is
				// not knowable, so nothing after it can be trusted to say the
				// call prints no text. Refused rather than allowed, and read as
				// recursive too, because an option this table lacks can be one
				// that walks: ugrep's `--depth=3` does.
				unsure = true
				continue
			}
			switch {
			case name == "--recursive" || name == "--dereference-recursive":
				recursive = true
			case grepQuietLong[name]:
				quiet = true
			case name == "--directories":
				if !inline && i+1 < len(tokens) {
					value = tokens[i+1]
				}
				recursive = recursive || recurses(value)
			}
			if grepLongDisputed[name] && !inline && i+1 < len(tokens) {
				r1, q1 := grepMode(append(tokens[:i:i], tokens[i+2:]...))
				r2, q2 := grepMode(append(tokens[:i:i], tokens[i+1:]...))
				return r1 || r2, q1 && q2
			}
			if grepLong[name] && !inline {
				i++
			}
			continue
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			continue
		}
		for j := 1; j < len(tok); j++ {
			c := tok[j]
			switch c {
			case 'r', 'R':
				recursive = true
			case 'q', 'l', 'L', 'c':
				quiet = true
			case '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
				// A context width in GNU and BSD grep, and a depth in ugrep,
				// which turns recursion on: driven 2026-11-01, `grep -2 x`
				// with no operand walked `.` on ugrep 7.8.4.
				recursive = true
			}
			if strings.IndexByte(grepShortValued, c) >= 0 {
				value := tok[j+1:]
				if value == "" && i+1 < len(tokens) {
					i++
					value = tokens[i]
				}
				if c == 'd' && recurses(value) {
					recursive = true
				}
				break
			}
		}
	}
	return recursive, quiet
}

// recurses reads a `--directories` value. Both greps take an abbreviation of
// one here too, so anything that is not plainly `read` or `skip` is read as
// recursion, which refuses toward the filter rather than allowing.
func recurses(value string) bool {
	return value != "read" && value != "skip"
}

// grepFiles is readers.Files for a grep, read the way grepMode reads it: a
// long option abbreviated to a unique prefix is spelled out first, because the
// table matches names exactly and `--exclude-d node_modules x` otherwise read
// node_modules as the pattern and x as the file, and a disputed option's next
// token is read both ways. The files are the union of the readings, and none
// is true when either reading has none, which is the case a recursive grep
// searches `.` in. A pattern file is among the files, since grep opens it, and
// is not an operand, so none is judged with it read as a pattern: `grep -r -f
// pats` walks `.` as surely as `grep -r -e x` does (Q255). Driven 2026-11-01:
// `grep --context id key.env` prints the key on BSD grep 2.6.0, and `grep -r
// --context 3 x` walks `.` on ugrep 7.8.4.
func grepFiles(tokens []string) (files []string, none bool) {
	spelled := make([]string, len(tokens))
	copy(spelled, tokens)
	disputed := -1
	for i := 1; i < len(spelled); i++ {
		tok := spelled[i]
		if tok == "--" {
			break
		}
		if !strings.HasPrefix(tok, "--") {
			continue
		}
		key, value, inline := strings.Cut(tok, "=")
		name := resolveLong(key)
		switch {
		case name == "":
		case inline && value == "" && i+1 < len(spelled) &&
			spelled[i+1] == bash.ProcessSubstitution:
			// `--file=<(…)` is one word to bash, and the lexer splits it
			// at the `<(`, so the option takes the next token as its value.
			spelled[i] = name
		case inline:
			spelled[i] = name + "=" + value
		default:
			spelled[i] = name
			if grepLongDisputed[name] && disputed < 0 && i+1 < len(spelled) {
				disputed = i
			}
		}
	}
	readings := [][]string{spelled}
	if disputed >= 0 {
		consumed := append(spelled[:disputed+1:disputed+1], spelled[disputed+2:]...)
		readings = append(readings, consumed)
	}
	seen := map[string]bool{}
	for _, r := range readings {
		got, _ := readers.Files(r)
		operands, _ := readers.Files(patternsInline(r))
		none = none || len(operands) == 0
		for _, f := range got {
			if !seen[f] {
				seen[f] = true
				files = append(files, f)
			}
		}
	}
	return files, none
}

// patternsInline is tokens with each pattern file spelled as a pattern, `-f`
// as `-e` and `--file` as `--regexp`, which take their value the same way.
// The tokens are spelled out already, so an abbreviation reaches here whole.
func patternsInline(tokens []string) []string {
	out := slices.Clone(tokens)
	for i := 1; i < len(out); i++ {
		switch tok := out[i]; {
		case tok == "--":
			return out
		case tok == "-f":
			out[i] = "-e"
		case tok == "--file":
			out[i] = "--regexp"
		case strings.HasPrefix(tok, "--file="):
			out[i] = "--regexp=" + strings.TrimPrefix(tok, "--file=")
		}
	}
	return out
}

// filteredLater reports whether a stage after segment i in its own pipeline is
// `spill-guard filter`, with or without its flags.
//
// Any later stage rather than the last one: `grep -rn x . | spill-guard filter
// | head` sends only what the filter passed. The name is matched on its base so
// the absolute path a reason writes is recognised, and the tokens are peeled
// the way envDumped peels them. dir is where the grep runs, which is where a
// relative name a later stage writes is resolved.
func filteredLater(segments []bash.Segment, i int, dir string, dirUnknown bool) bool {
	// `grep -r x d >&2 | filter` sends the matches to stderr, which the tool
	// result carries, and the filter reads nothing.
	if segments[i].StdoutAway {
		return false
	}
	for j := i + 1; j < len(segments); j++ {
		later := segments[j]
		if later.Pipe != segments[i].Pipe {
			continue
		}
		k := bash.ShKeywordPeel(later.Tokens, later.QuotedFrom)
		tokens := bash.StripEnvPrefix(later.Tokens[k:], later.QuotedFrom[k:])
		if len(tokens) < 2 || tokens[1] != "filter" {
			continue
		}
		name := filepath.Base(tokens[0])
		if name == "spill-guard" || name == "spill-guard.exe" ||
			filepath.ToSlash(tokens[0]) == self() {
			return !copiedAround(segments, i, j, dir, dirUnknown, false) && !unknownStage(segments, i, j) &&
				!bodiesAround(segments, i, j, true)
		}
	}
	return false
}

// copiedAround reports whether a stage between the grep at i and the filter at
// j writes what it reads somewhere the filter does not see (Q233). `grep -rn x
// d | tee /dev/stderr | spill-guard filter` puts every matched line in the
// tool result before the filter reads it, and `| cat >&2 |` gives it nothing.
//
// A copy to a regular file is allowed only where nothing else in the string
// can read it: a later call that reads it is scanned then, but a `cat out.log`
// later in this string is resolved before the file is written. With anyFile it
// is never allowed, because that later scan clears a copy no rule recognises,
// which is what an `env` dump or a guarded read is (Q272). A name is
// judged where it lands rather than how it is spelled, so `//dev/stderr`,
// `../../dev/stderr` and a symlink to a device count as the device: anything
// under /dev or /proc other than stdout and /dev/null, anything that exists and
// is not a regular file, and a name this cannot settle -- a `$`, a glob, a `>(`,
// a relative name where the directory is lost -- are refused outright.
func copiedAround(segments []bash.Segment, i, j int, dir string, dirUnknown, anyFile bool) bool {
	toFile := false
	for k := i; k < j; k++ {
		s := segments[k]
		if s.Pipe != segments[i].Pipe {
			continue
		}
		if k > i && s.StdoutAway {
			return true
		}
		type write struct {
			name, dir  string
			dirUnknown bool
		}
		var written []write
		if k > i && downstream(segments, i, k) && substitutedAround(segments, i, k) {
			return true
		}
		// Only fd 1 carries what the next stage reads, so a `2>err.log` is no
		// copy of it, and a `<(` body is read above.
		if f := s.StdoutFile; f != "" {
			written = append(written, write{f, dir, dirUnknown})
		}
		p := bash.ShKeywordPeel(s.Tokens, s.QuotedFrom)
		wrap := readers.PeelWrappers(bash.StripEnvPrefix(s.Tokens[p:], s.QuotedFrom[p:]))
		// A wrapper whose grammar was lost may hide the writer behind it.
		if k > i && wrap.Opaque {
			return true
		}
		// `env -C` and `sudo -D` move the command, so its operands land there;
		// the shell opened the redirects before the wrapper ran.
		cmdDir, cmdDirUnknown := dir, dirUnknown
		for _, d := range wrap.Chdirs {
			cmdDir, cmdDirUnknown = chdirTo(d, cmdDir, cmdDirUnknown)
		}
		for _, w := range writesTo(wrap.Argv) {
			written = append(written, write{w, cmdDir, cmdDirUnknown})
		}
		for _, wr := range written {
			w := wr.name
			if strings.ContainsAny(w, "$`()<>*?[{~") {
				return true
			}
			// A leading slash is absolute to the shell on every platform,
			// Git Bash included, where filepath.IsAbs would say otherwise.
			if !strings.HasPrefix(w, "/") && !filepath.IsAbs(w) {
				if wr.dirUnknown || wr.dir == "" {
					return true
				}
				w = filepath.Join(wr.dir, w)
			}
			w = path.Clean(filepath.ToSlash(w))
			switch {
			case w == "/dev/null" || w == "/dev/stdout" || w == "/dev/fd/1":
				continue
			case strings.HasPrefix(w, "/dev/") || strings.HasPrefix(w, "/proc/"):
				return true
			}
			// Stat follows a symlink, as the writer's open does.
			if info, err := os.Stat(filepath.FromSlash(w)); err == nil && !info.Mode().IsRegular() {
				return true
			}
			if anyFile {
				return true
			}
			toFile = true
		}
	}
	if !toFile {
		return false
	}
	for k, s := range segments {
		inSpan := k >= i && k <= j && s.Pipe == segments[i].Pipe
		if !inSpan && (k > i || s.Forked) {
			return true
		}
	}
	return false
}

// writesTo is the names a tee or dd in argv writes what it reads to, besides
// its stdout.
func writesTo(argv []string) []string {
	if len(argv) == 0 {
		return nil
	}
	var out []string
	switch filepath.Base(argv[0]) {
	case "tee", "gtee":
		flags := true
		for _, a := range argv[1:] {
			if flags && a == "--" {
				flags = false
			} else if !flags || !strings.HasPrefix(a, "-") || a == "-" {
				out = append(out, a)
			}
		}
	case "dd", "gdd":
		for _, a := range argv[1:] {
			if o, ok := strings.CutPrefix(a, "of="); ok {
				out = append(out, o)
			}
		}
	}
	return out
}

// unknownStage reports whether a stage between the grep at i and the filter at
// j runs a command passThrough does not know (Q257), since an awk or sed
// program can write anywhere and its text is not read. tee and dd are
// copiedAround's to judge. A command beside the grep in a `{ …; }` or `( … )`
// piped as a whole is not a stage. It is kept out of copiedAround, which judges
// writes alone.
func unknownStage(segments []bash.Segment, i, j int) bool {
	for k := i + 1; k < j; k++ {
		s := segments[k]
		if s.Pipe != segments[i].Pipe || !downstream(segments, i, k) {
			continue
		}
		if unknownBody(segments, i, k) {
			return true
		}
		p := bash.ShKeywordPeel(s.Tokens, s.QuotedFrom)
		argv := readers.PeelWrappers(bash.StripEnvPrefix(s.Tokens[p:], s.QuotedFrom[p:])).Argv
		if len(argv) == 0 {
			continue
		}
		switch name := filepath.Base(argv[0]); name {
		case "tee", "gtee", "dd", "gdd":
		default:
			if !passThrough(name, argv[1:]) {
				return true
			}
		}
	}
	return false
}

// downstream reports whether segment k, later in the pipe of the grep at i,
// reads what the grep writes. Inside a group piped as a whole the pipe number
// is the group's, so `{ grep -rn x . | head; ls d | head; } | f` numbers every
// command alike: the grep's own pipeline ends at its LastStage, or at the
// grep where it is not a stage at all, and the group's closer hands what the
// group wrote to the stages outside it, which sit in fewer shells.
func downstream(segments []bash.Segment, i, k int) bool {
	depth := len(segments[i].Shells)
	ended := !segments[i].Forked || segments[i].LastStage
	for m := i + 1; m < k; m++ {
		if s := segments[m]; s.Pipe == segments[i].Pipe && len(s.Shells) == depth && s.LastStage {
			ended = true
		}
	}
	return k > i && (len(segments[k].Shells) < depth || !ended)
}

// substitutedAround reports whether a `<(…)` on the stage at k writes what it
// reads somewhere else. The body inherits the stage's stdin, which is the
// grep's output: driven on bash 5.3.15, `grep -rn x . | grep -v -f <(cat >
// /dev/stderr) | spill-guard filter` put a planted key on stderr. Its segments
// are the ones just ahead of the stage, in shells deeper than it and pipes of
// their own. What the body runs is unknownBody's to judge.
func substitutedAround(segments []bash.Segment, i, k int) bool {
	for _, body := range bodyOf(segments, i, k) {
		if bodyWrites(body) {
			return true
		}
	}
	return false
}

// bodyWrites reports whether a body segment writes anywhere but its stdout:
// a redirect, a wrapper whose grammar was lost, or a tee or dd operand, which
// is what `env | cut -d$(tee /dev/stderr) -f1 | sort` writes the dump through.
func bodyWrites(body bash.Segment) bool {
	if body.StdoutAway || body.StdoutFile != "" {
		return true
	}
	p := bash.ShKeywordPeel(body.Tokens, body.QuotedFrom)
	wrap := readers.PeelWrappers(bash.StripEnvPrefix(body.Tokens[p:], body.QuotedFrom[p:]))
	return wrap.Opaque || len(writesTo(wrap.Argv)) > 0
}

// bodiesAround reports whether a substitution body on a stage after i, through
// the stage at j, writes what it reads somewhere else, and for a grep whether
// it runs anything passThrough does not know. A body on any stage reads that
// stage's stdin, the last stage and the filter's own included: driven on bash
// 5.3.15, `env | cut -d"$(cat >&2)" -f1` and `grep -rn x . | grep -v "$(cat
// >&2)" | spill-guard filter` each put what they read on stderr (Q274).
//
// A body bash.Segments split out sits ahead of its stage, where bodyOf finds
// it; one a word holds is on the stage's Held.
func bodiesAround(segments []bash.Segment, i, j int, grep bool) bool {
	for k := i + 1; k <= j && k < len(segments); k++ {
		s := segments[k]
		if s.Pipe != segments[i].Pipe || !downstream(segments, i, k) {
			continue
		}
		if substitutedAround(segments, i, k) || grep && unknownBody(segments, i, k) || heldBodies(s, grep) {
			return true
		}
		for _, body := range bodyOf(segments, i, k) {
			if heldBodies(body, grep) {
				return true
			}
		}
	}
	return false
}

// heldBodies reports whether a substitution a segment's words hold would be
// refused as a split-out body is. A body that holds another expansion is
// refused, as unknownBody refuses one, and so is a word holding a `${ …; }` or
// `${| …; }`, which nothing here scans; that test reads the word after its
// quotes are gone, so a `'${ '` is refused too.
func heldBodies(s bash.Segment, grep bool) bool {
	for _, tok := range s.Tokens {
		for _, open := range []string{"${ ", "${\t", "${\n", "${|"} {
			if strings.Contains(tok, open) {
				return true
			}
		}
	}
	for _, held := range s.Held {
		segs, err := bash.Segments(held)
		if err != nil {
			return true
		}
		for _, body := range segs {
			if bodyWrites(body) || strings.ContainsAny(strings.Join(body.Tokens, " "), "$`") {
				return true
			}
			if !grep {
				continue
			}
			p := bash.ShKeywordPeel(body.Tokens, body.QuotedFrom)
			argv := readers.PeelWrappers(bash.StripEnvPrefix(body.Tokens[p:], body.QuotedFrom[p:])).Argv
			if body.Here || len(argv) > 0 && !passThrough(filepath.Base(argv[0]), argv[1:]) {
				return true
			}
		}
	}
	return false
}

// unknownBody reports whether a `<(…)` on the stage at k runs anything but
// commands passThrough knows, for the grep's stages as unknownStage does. A
// word bash expands can run a command no token names: with `SUB='a[$(cat
// >&2)]'` in the environment, `${HOME:SUB}`, `${a[SUB]}` and `${P@P}` each
// put the key on stderr, and so do `a[SUB]=1` and `printf -v "a[SUB]"`, which
// evaluate a subscript. So any `$` or backtick in a body word, whatever its
// quoting, any assignment, and any heredoc or here-string refuse it.
func unknownBody(segments []bash.Segment, i, k int) bool {
	for _, body := range bodyOf(segments, i, k) {
		if body.Here {
			return true
		}
		for _, tok := range body.Tokens {
			if strings.ContainsAny(tok, "$`") {
				return true
			}
		}
		p := bash.ShKeywordPeel(body.Tokens, body.QuotedFrom)
		words := bash.StripEnvPrefix(body.Tokens[p:], body.QuotedFrom[p:])
		if len(words) < len(body.Tokens)-p {
			return true
		}
		// A segment left with no command is a reserved word or a closer.
		argv := readers.PeelWrappers(words).Argv
		if len(argv) > 0 && !passThrough(filepath.Base(argv[0]), argv[1:]) {
			return true
		}
	}
	return false
}

// bodyOf is the segments of the `<(…)` bodies on the stage at k.
func bodyOf(segments []bash.Segment, i, k int) []bash.Segment {
	m := k - 1
	for m > i && segments[m].Pipe != segments[i].Pipe &&
		len(segments[m].Shells) > len(segments[k].Shells) {
		m--
	}
	return segments[m+1 : k]
}

// passThrough reports whether a stage named name, run with args, writes what it
// reads nowhere but its stdout and its redirects. It is a short list rather
// than a list of writers, because the writers have no end: awk's `print >`,
// sed's `w`, `perl`, `python3 -c` and `cp /dev/stdin /dev/stderr` each put the
// matches on stderr ahead of the filter, driven 2026-11-27.
//
// Each member's options that open an output, run a program or report a line on
// stderr are refused by name: sort's `-o`, `--compress-program` and `-c`, GNU
// sort's and wc's `--files0-from=-`, which echoes the input back as a missing
// file name, uniq's second operand, and any long option of a grep stage that
// resolveLong cannot name, which takes in ugrep's `--filter` and `--pager`.
func passThrough(name string, args []string) bool {
	// GNU's tools as Homebrew installs them, a g ahead of the name (Q263).
	switch n := strings.TrimPrefix(name, "g"); n {
	case "head", "tail", "cut", "tr", "wc", "cat", "grep", "egrep", "fgrep", "sort", "uniq":
		name = n
	}
	switch name {
	case "head", "tail", "cut", "tr", "cat", "echo":
		return true
	case "printf":
		// `-v NAME` assigns, and a subscript in NAME is evaluated.
		return len(args) == 0 || !strings.HasPrefix(args[0], "-v")
	case "wc":
		for _, a := range args {
			if a == "--" {
				break
			}
			if key, _, _ := strings.Cut(a, "="); len(key) > 2 && strings.HasPrefix("--files0-from", key) {
				return false
			}
		}
		return true
	case "grep", "egrep", "fgrep":
		for _, a := range args {
			if a == "--" {
				break
			}
			if key, _, _ := strings.Cut(a, "="); strings.HasPrefix(key, "--") && resolveLong(key) == "" {
				return false
			}
		}
		return true
	case "sort":
		for _, a := range args {
			if a == "--" {
				break
			}
			key, value, _ := strings.Cut(a, "=")
			if long, ok := strings.CutPrefix(key, "--"); ok {
				if long == "" || strings.HasPrefix("output", long) ||
					strings.HasPrefix("compress-program", long) ||
					strings.HasPrefix("files0-from", long) ||
					strings.HasPrefix("check", long) && value != "quiet" && value != "silent" {
					return false
				}
			} else if strings.HasPrefix(a, "-") && strings.ContainsAny(a, "oc") {
				return false
			}
		}
		return true
	case "uniq":
		operands := 0
		for n := 0; n < len(args); n++ {
			a := args[n]
			if a == "--" {
				operands += len(args) - n - 1
				break
			}
			switch {
			case a == "-" || !strings.HasPrefix(a, "-"):
				operands++
			case strings.HasPrefix(a, "--"):
				if !strings.Contains(a, "=") && (strings.HasPrefix(a, "--s") || strings.HasPrefix(a, "--ch")) {
					n++
				}
			default:
				if c := strings.IndexAny(a[1:], "fsw"); c >= 0 && c == len(a)-2 {
					n++
				}
			}
		}
		return operands < 2
	}
	return false
}

// self is this binary's path, which is what filterCommand writes into a reason.
// It is recognised whatever it is called, because a reason naming a command
// this test then refuses hands the model a fix that loops -- which the test
// binary, named hook.test, did before this.
//
// Forward slashes, so a Windows path reads as Git Bash -- which is what the Bash
// tool runs there -- takes one: a backslash is an escape to it unquoted and a
// path separator only inside quotes. The comparison in filteredLater converts
// the token the same way, so either spelling of the path is recognised.
func self() string {
	path, err := os.Executable()
	if err != nil {
		return ""
	}
	return filepath.ToSlash(path)
}

// A grepRefusal is a recursive grep over a directory, refused for its form:
// what it would send is output this cannot open ahead of the call, and the
// filtered form scans it where it is.
type grepRefusal struct {
	command string
	// rewrite is the whole command with the filter appended, or "" where
	// appending one to the string would not pipe this grep through it.
	rewrite string
}

func (r *grepRefusal) Error() string {
	return fmt.Sprintf("a recursive %q over a directory sends output nothing here "+
		"can read ahead of the call", r.command)
}

func (r *grepRefusal) body() string { return walked(r.command, r.rewrite) }

// filterCommand is how a reason spells the filter: this binary's own path, since
// nothing says `spill-guard` is on PATH, quoted for the shell where it needs it.
func filterCommand() string {
	path := self()
	if path == "" {
		return "spill-guard filter"
	}
	return shellQuote(path) + " filter"
}

// shellQuote leaves a path of ordinary characters as it is and single-quotes
// anything else, so the command a reason names runs as written.
func shellQuote(s string) string {
	for _, c := range s {
		if !(c == '/' || c == '.' || c == '_' || c == '-' || c == '+' || c == ':' ||
			c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
		}
	}
	return s
}

// filteredRewrite appends the filter to command, or returns "" where that
// would not put this grep's output through it.
//
// Appending pipes the string's last pipeline, so the grep has to be in it, and
// the string has to end where a `|` can follow: not after a `;` the trim does
// not reach, a `&`, or a comment, and not across lines, where a heredoc or a
// second command may sit after the grep. Anything else gets the instruction
// without the rewrite rather than a rewrite that does something else.
//
// It is the one place a reason here carries the caller's own string, so two
// more conditions keep it to a string that is safe to repeat. Every rune is
// printable, which excludes C0, DEL and the bidi overrides that %q escapes
// everywhere else -- escaping would change the command, so a string needing it
// gets no rewrite. And the string matches no rule: the refusal is reached before
// scanCall scans the command, so a key written into the pattern would otherwise
// go back out in the reason.
func filteredRewrite(command string, segments []bash.Segment, i int, dir string, dirUnknown bool) string {
	if segments[i].Pipe != segments[len(segments)-1].Pipe {
		return ""
	}
	trimmed := strings.TrimRight(strings.TrimSpace(command), ";")
	trimmed = strings.TrimSpace(trimmed)
	if trimmed == "" || strings.ContainsAny(trimmed, "#\n") ||
		strings.HasSuffix(trimmed, "&") || strings.HasSuffix(trimmed, "|") {
		return ""
	}
	for _, r := range trimmed {
		if !unicode.IsPrint(r) {
			return ""
		}
	}
	set, err := rules.Load(embedded.Shipped)
	if err != nil {
		return ""
	}
	if got, err := scan.Buffer(commandLabel, []byte(trimmed), set); err != nil ||
		got.Skipped != scan.Scanned || len(got.Findings) > 0 {
		return ""
	}
	rewrite := "set -o pipefail; " + trimmed + " | " + filterCommand()
	if !allFiltered(rewrite, dir, dirUnknown) || !filteredAt(rewrite, segments, i, dir, dirUnknown) {
		return ""
	}
	return rewrite
}

// filteredAt reports whether the reader at segments[i] has the filter after it
// in rewrite, which is segments with one `set` ahead and the filter behind.
// allFiltered asks that of every recursive grep, and this asks it of the
// reader refused, whatever it is (Q205): `cat "$F" >&2` gains a filter stage
// and sends the file to stderr past it.
func filteredAt(rewrite string, segments []bash.Segment, i int, dir string, dirUnknown bool) bool {
	got, err := bash.Segments(rewrite)
	if err != nil || len(got) != len(segments)+2 ||
		!slices.Equal(got[i+1].Tokens, segments[i].Tokens) {
		return false
	}
	return filteredLater(got, i+1, dir, dirUnknown)
}

// allFiltered reports whether every recursive grep the string runs has a filter
// stage after it, which is the test the refusal applies.
//
// The rewrite is checked against it rather than trusted, because appending a
// stage pipes the last pipeline and a grep can sit somewhere that is not:
// `echo $(grep -r x .)` segments the grep into the string's own list, and the
// rewrite of it was refused in turn -- driven, before this check existed -- so
// the model would have been handed a fix that loops.
//
// dir is where the refused grep ran. It stands for every grep in the string
// only while nothing in it changes directory; past a cd it is dropped, which
// can cost a rewrite and cannot offer one the hook then refuses.
func allFiltered(command, dir string, dirUnknown bool) bool {
	segments, err := bash.Segments(command)
	if err != nil {
		return false
	}
	for _, segment := range segments {
		for _, t := range segment.Tokens {
			if n := filepath.Base(t); n == "cd" || n == "pushd" || n == "popd" {
				dirUnknown = true
			}
		}
	}
	for i, segment := range segments {
		k := bash.ShKeywordPeel(segment.Tokens, segment.QuotedFrom)
		tokens := readers.PeelWrappers(bash.StripEnvPrefix(segment.Tokens[k:], segment.QuotedFrom[k:])).Argv
		if len(tokens) == 0 || !grepNames[filepath.Base(tokens[0])] {
			continue
		}
		if recursive, quiet := grepMode(tokens); recursive && !quiet &&
			!filteredLater(segments, i, dir, dirUnknown) {
			return false
		}
	}
	return true
}

// grepToolTargets is what a Grep tool call would send.
//
// The tool is ripgrep run inside the harness, so there is no pipeline to put a
// filter in and no command to rewrite: a search in `content` mode over a
// directory is refused, and the reason names the Bash form that pipes the same
// search through the filter. The other two modes, `files_with_matches` and
// `count`, return paths and numbers and no line of any file, which is the
// argument that exempts `-l` and `-c` above. A path naming one file is the case
// that needs no walk at all, so that file is read and scanned whole, the way a
// Read of it is.
//
// An absent mode is `files_with_matches`, which is the default the tool's own
// schema declares in Claude Code 2.1.290, and a call driven without one there
// returned a path list.
//
// The pattern is scanned, as a Bash command string is: it is text the call
// carries, and a key typed into one is a key in the transcript. So it comes back
// beside a path that will not settle, as a command string does beside an operand
// that will not. A refusal comes back beside them too, for an override's prompt.
func grepToolTargets(in grepToolInput, cwd string) ([]target, error) {
	var targets []target
	if in.Pattern != nil {
		targets = append(targets, text(patternLabel, []byte(*in.Pattern)))
	}
	// The call's other strings are text it carries too, and a path is matched
	// here ahead of being opened.
	for _, f := range []struct {
		label string
		text  *string
	}{{"<path>", in.Path}, {"<glob>", in.Glob}, {"<type>", in.Type}} {
		if f.text != nil {
			targets = append(targets, text(f.label, []byte(*f.text)))
		}
	}
	mode := "files_with_matches"
	if in.OutputMode != nil && *in.OutputMode != "" {
		mode = *in.OutputMode
	}
	if mode == "files_with_matches" || mode == "count" {
		return targets, nil
	}
	path := cwd
	if in.Path != nil && *in.Path != "" {
		path = *in.Path
		// The tool is Claude Code's, not a shell's, so its home is the
		// harness's: os.UserHomeDir, which is USERPROFILE on Windows.
		if home, err := os.UserHomeDir(); err == nil && (path == "~" || strings.HasPrefix(path, "~/")) {
			path = filepath.Join(home, path[1:])
		}
		path = harnessPath(path, cwd)
		if !filepath.IsAbs(path) {
			if cwd == "" {
				return targets, errors.New("the Grep call names a relative path and " +
					"the payload carries no working directory to resolve it against")
			}
			path = filepath.Join(cwd, path)
		}
	}
	if path == "" {
		return targets, errors.New("the Grep call names no path and the payload " +
			"carries no working directory, so where it searches is unknown")
	}
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			// Nothing there sends nothing, as for a Read of an absent file.
			return targets, nil
		}
		return targets, unresolved{path,
			fmt.Errorf("reading the path this Grep call searches: %w", osCause(err))}
	}
	if info.IsDir() {
		return targets, &grepToolRefusal{}
	}
	if !info.Mode().IsRegular() {
		return targets, errors.New("the Grep call names something that is neither " +
			"a file nor a directory, so what it would send cannot be read here")
	}
	if class := guardedClass(path); class != "" {
		return targets, &pathRefusal{path, class}
	}
	return append(targets, file(path, info.Size(), func(err error) error {
		return unresolved{path,
			fmt.Errorf("reading the file this Grep call searches: %w", osCause(err))}
	})), nil
}

// What a finding in a Grep call's pattern is reported against.
const patternLabel = "<pattern>"

// A grepToolRefusal is a Grep tool search in content mode over a directory.
type grepToolRefusal struct{}

func (r *grepToolRefusal) Error() string {
	return "a Grep search in content mode over a directory sends output nothing " +
		"here can read ahead of the call"
}

func (r *grepToolRefusal) body() string { return searched() }
