// Package readers decides which tokens of one simple command name files the
// command READS. internal/bash splits a command string into its simple
// commands and says nothing about what the tokens mean; this is the layer that
// answers `cat a b` has two operands, `grep pat f` has one and the token
// before it is a pattern, and `sort -o out in` has one that is not `out`.
//
// It is a port of the argument table in karlkfi/claude-bouncer,
// plugins/workspace-guard/scripts/bash-workspace-guard.py -- SPEC, ALIASES,
// OUTPUT_POSITIONALS, and the _split_args/files_in_command pair beside them.
// Ported at workspace-guard/v1.11.0, the version internal/bash was taken from,
// so the two layers agree about the same upstream.
//
// The rows were extracted from that file structurally rather than retyped. A
// spec entry naming the wrong argument position produces a scanner that reads
// the wrong file, reports clean, and looks like it ran, and 22 rows carrying
// some 200 flags is more than a transcription survives. What is hand-written
// here is the read/write split, which is the part that is not upstream's.
//
// # Where this repo's question differs from upstream's
//
// workspace-guard asks which files a command touches, writes included. This
// asks what content is about to leave the machine, which is the reads. The
// divergence is not a filter over upstream's answer -- it changes what belongs
// in the table -- so it is recorded at each site rather than left to be
// inferred from behaviour:
//
//   - cp, mv, tee and rm have no row. Every operand they take is a write, and
//     `cp inside outside` is an offender upstream and not a spill here: the
//     bytes land in a file, not in the model's context. The `unlink` alias
//     goes with rm.
//   - `sort -o OUT`, `base64 -o OUT` and the `--output OUT` of each move out
//     of their row's fileFlags and into its consume list. The flag names a file the
//     command writes, so it is not an operand -- but deleting the entry is the
//     wrong edit, and a test caught it: an unknown flag is assumed to take no
//     argument, so OUT then falls through as a positional and lands in the
//     read list, which is the opposite of the intent. Consuming the value is
//     what removes it.
//   - `uniq IN OUT` and `xxd IN OUT` write their second positional, so
//     firstOutput marks where a row's operands stop being reads.
//   - Upstream's WRITE_MODE_FLAGS is deliberately NOT ported. There, `sed -i`
//     and friends make a check stricter, so its matching is loose on purpose
//     -- a false positive downgrades a silent allow to a prompt and never the
//     reverse. Here the polarity inverts: honouring a write-mode flag would
//     EXEMPT an operand from being scanned, so a loose match would wave a real
//     spill through. `sed -i 's/x/y/' f` therefore keeps f as a read. That
//     over-scans a command whose output goes to a file rather than to the
//     model, which is the safe direction and the only one this project accepts.
//   - grep's row consumes the nine long options that take their value from the
//     next token on GNU, BSD and ugrep alike, which upstream's lacks, and does
//     not consume `--color` or `--colour`, which take one only after `=`.
//     Upstream's version costs it a prompt; here it read a pattern as the file
//     operand, so `grep --color id key.env` printed the key and the hook
//     allowed it unread (driven 2026-11-01). `--context` is in neither list:
//     the greps disagree, and internal/hook/grep.go reads it both ways.
//
// A program or pattern file -- `grep -f patterns`, `sed -f script`, `awk -f
// prog` -- is kept as a read for the same reason. Its contents reach the tool
// rather than the model, so scanning it is over-scanning; a file of patterns
// that trips a credential rule is somebody grepping for a credential, and
// blocking that is not the wrong answer.
//
// wrappers.go is the other half of the lookup: a wrapper that runs the next
// word as the command is peeled off the head before the table is asked.
//
// # What it cannot resolve, which is the caller's problem
//
// `sort --files0-from=LIST`, `wc --files0-from=LIST` and `file --files-from
// LIST` name a file whose CONTENTS are the paths the command then reads. LIST
// itself is returned as a read. The files it names are not, and cannot be
// without reading it. Unresolved is not the same as absent, which is why Files
// reports it rather than returning a short list.
package readers

// flagFiles is a flag that takes tokens, some of which are files: how many it
// consumes, and which of those are paths. `jq --rawfile VAR FILE` consumes two
// and the file is the second.
type flagFiles struct {
	consumed int
	files    []int
}

// A spec is one command's argument layout.
type spec struct {
	// consume maps a flag to how many following tokens are its value. Those
	// tokens are never file operands.
	consume map[string]int
	// fileFlags maps a flag to the tokens it takes and which of them are read.
	fileFlags map[string]flagFiles
	// prog is how many leading positionals are a program or a pattern rather
	// than a file. `grep pat f` has one.
	prog int
	// suppressProg names the flags that move the program elsewhere. With any
	// of them present, prog drops to 0 and the first positional is a file.
	suppressProg []string
	// prefixes says the command reads long options with getopt_long, which
	// takes any unique prefix: `--files0` is `--files0-from`. jq does not, and
	// its `--slurp` is a prefix of the `--slurpfile` this row knows. The GNU
	// tool decides it: macOS cut, diff, sed and awk reject or ignore a prefix,
	// so resolving one there over-scans a call that reads nothing, which is
	// the direction `sed -i` takes in the package comment. grep is not marked:
	// internal/hook/grep.go reads its options against grep's own table.
	prefixes bool
	// longs is every long option the tool takes, GNU's and macOS's, from each
	// one's --help where installed and GNU's manual for sed, gawk and diff. A
	// prefix is resolved against all of them, so an exact name wins and an
	// ambiguous one stays ambiguous: grep's `--binary` is not `--binary-files`.
	longs []string
	// skipAssignments drops `VAR=value` positionals, which awk takes as
	// variable assignments between file operands.
	skipAssignments bool
	// firstOutput is the index, among the positional operands, of the first
	// one the command writes rather than reads; -1 when every one is a read.
	// `uniq IN OUT` is 1.
	firstOutput int
	// emptyValue names the flags that consume the next token only when it is
	// empty, unless emptyValueUnless appears among the options. See the sed
	// row.
	emptyValue       []string
	emptyValueUnless string
}

// specs is the table. Only readers are here -- see the package comment for
// what upstream carries that this does not, and why.
var specs = map[string]spec{
	"awk": {
		prefixes:        true,
		longs:           []string{"--assign", "--bignum", "--characters-as-bytes", "--copyright", "--csv", "--debug", "--dump-variables", "--exec", "--field-separator", "--file", "--gen-pot", "--help", "--include", "--lint", "--lint-old", "--load", "--no-optimize", "--non-decimal-data", "--optimize", "--posix", "--pretty-print", "--profile", "--re-interval", "--sandbox", "--source", "--trace", "--traditional", "--use-lc-numeric", "--version"},
		consume:         map[string]int{"--assign": 1, "--field-separator": 1, "--source": 1, "-F": 1, "-e": 1, "-v": 1},
		fileFlags:       map[string]flagFiles{"--file": {1, []int{0}}, "-f": {1, []int{0}}},
		prog:            1,
		suppressProg:    []string{"-f", "--file", "-e", "--source"},
		skipAssignments: true,
		firstOutput:     -1,
	},
	// --ignore-garbage is GNU's and is left out of longs: with it there, `--i`
	// is ambiguous and reads nothing, where macOS base64 takes it for --input.
	"base64": {
		prefixes:    true,
		longs:       []string{"--break", "--decode", "--help", "--input", "--output", "--version", "--wrap"},
		consume:     map[string]int{"--output": 1, "--wrap": 1, "-b": 1, "-o": 1, "-w": 1},
		fileFlags:   map[string]flagFiles{"--input": {1, []int{0}}, "-i": {1, []int{0}}},
		firstOutput: -1,
	},
	// GNU's base64, which Homebrew installs as gbase64. The row above is BSD's
	// with GNU's -w added, and its -i takes the input file; GNU's -i is
	// --ignore-garbage and takes nothing, so `gbase64 -i -w0 f` read under it
	// takes -w0 for a file.
	"gbase64": {
		prefixes:    true,
		longs:       []string{"--decode", "--help", "--ignore-garbage", "--version", "--wrap"},
		consume:     map[string]int{"--wrap": 1, "-w": 1},
		firstOutput: -1,
	},
	"cat": {
		firstOutput: -1,
	},
	"cut": {
		prefixes:    true,
		longs:       []string{"--bytes", "--characters", "--complement", "--delimiter", "--fields", "--help", "--no-partial", "--only-delimited", "--output-delimiter", "--version", "--whitespace-delimited", "--zero-terminated"},
		consume:     map[string]int{"--bytes": 1, "--characters": 1, "--delimiter": 1, "--fields": 1, "--output-delimiter": 1, "-b": 1, "-c": 1, "-d": 1, "-f": 1},
		firstOutput: -1,
	},
	"diff": {
		prefixes:    true,
		longs:       []string{"--binary", "--brief", "--changed-group-format", "--color", "--context", "--ed", "--exclude", "--exclude-from", "--expand-tabs", "--forward-ed", "--from-file", "--group-format", "--help", "--horizon-lines", "--ifdef", "--ignore-all-space", "--ignore-blank-lines", "--ignore-case", "--ignore-file-name-case", "--ignore-matching-lines", "--ignore-space-change", "--ignore-tab-expansion", "--ignore-trailing-space", "--initial-tab", "--label", "--left-column", "--line-format", "--minimal", "--new-file", "--new-group-format", "--new-line-format", "--no-dereference", "--no-ignore-case", "--no-ignore-file-name-case", "--normal", "--old-group-format", "--old-line-format", "--paginate", "--palette", "--rcs", "--recursive", "--report-identical-files", "--show-c-function", "--show-function-line", "--side-by-side", "--speed-large-files", "--starting-file", "--strip-trailing-cr", "--suppress-blank-empty", "--suppress-common-lines", "--tabsize", "--text", "--to-file", "--unchanged-group-format", "--unchanged-line-format", "--unidirectional-new-file", "--unified", "--version", "--width"},
		consume:     map[string]int{"--changed-group-format": 1, "--context": 1, "--exclude": 1, "--exclude-from": 1, "--group-format": 1, "--horizon-lines": 1, "--ifdef": 1, "--ignore-matching-lines": 1, "--label": 1, "--line-format": 1, "--new-group-format": 1, "--new-line-format": 1, "--old-group-format": 1, "--old-line-format": 1, "--show-function-line": 1, "--starting-file": 1, "--tabsize": 1, "--unchanged-group-format": 1, "--unchanged-line-format": 1, "--unified": 1, "--width": 1, "-C": 1, "-D": 1, "-F": 1, "-I": 1, "-L": 1, "-S": 1, "-U": 1, "-W": 1, "-X": 1, "-x": 1},
		fileFlags:   map[string]flagFiles{"--from-file": {1, []int{0}}, "--to-file": {1, []int{0}}},
		firstOutput: -1,
	},
	"file": {
		prefixes:    true,
		longs:       []string{"--brief", "--checking-printout", "--compile", "--debug", "--dereference", "--exclude", "--exclude-quiet", "--extension", "--files-from", "--help", "--keep-going", "--list", "--magic-file", "--mime", "--mime-encoding", "--mime-type", "--no-buffer", "--no-dereference", "--no-pad", "--no-sandbox", "--parameter", "--preserve-date", "--print0", "--raw", "--separator", "--special-files", "--uncompress", "--uncompress-noreport", "--version"},
		consume:     map[string]int{"--exclude": 1, "--exclude-quiet": 1, "--magic-file": 1, "--parameter": 1, "--separator": 1, "-F": 1, "-P": 1, "-e": 1, "-m": 1},
		fileFlags:   map[string]flagFiles{"--files-from": {1, []int{0}}, "-f": {1, []int{0}}},
		firstOutput: -1,
	},
	"grep": {
		consume:      map[string]int{"--after-context": 1, "--before-context": 1, "--binary-files": 1, "--devices": 1, "--directories": 1, "--exclude": 1, "--exclude-dir": 1, "--exclude-from": 1, "--group-separator": 1, "--include": 1, "--include-dir": 1, "--label": 1, "--max-count": 1, "--regexp": 1, "-A": 1, "-B": 1, "-C": 1, "-D": 1, "-d": 1, "-e": 1, "-m": 1},
		fileFlags:    map[string]flagFiles{"--file": {1, []int{0}}, "-f": {1, []int{0}}},
		prog:         1,
		suppressProg: []string{"-e", "--regexp", "-f", "--file"},
		firstOutput:  -1,
	},
	"head": {
		prefixes:    true,
		longs:       []string{"--bytes", "--help", "--lines", "--quiet", "--silent", "--verbose", "--version", "--zero-terminated"},
		consume:     map[string]int{"--bytes": 1, "--lines": 1, "-c": 1, "-n": 1},
		firstOutput: -1,
	},
	"hexdump": {
		consume:     map[string]int{"-e": 1, "-n": 1, "-s": 1},
		fileFlags:   map[string]flagFiles{"-f": {1, []int{0}}},
		firstOutput: -1,
	},
	"jq": {
		consume:      map[string]int{"--arg": 2, "--argjson": 2, "--indent": 1},
		fileFlags:    map[string]flagFiles{"--from-file": {1, []int{0}}, "--rawfile": {2, []int{1}}, "--slurpfile": {2, []int{1}}, "-f": {1, []int{0}}},
		prog:         1,
		suppressProg: []string{"-f", "--from-file"},
		firstOutput:  -1,
	},
	"rg": {
		consume:      map[string]int{"--after-context": 1, "--before-context": 1, "--color": 1, "--colors": 1, "--context": 1, "--context-separator": 1, "--dfa-size-limit": 1, "--encoding": 1, "--engine": 1, "--field-context-separator": 1, "--field-match-separator": 1, "--glob": 1, "--hostname-bin": 1, "--iglob": 1, "--max-columns": 1, "--max-count": 1, "--max-depth": 1, "--max-filesize": 1, "--path-separator": 1, "--pre": 1, "--regex-size-limit": 1, "--regexp": 1, "--replace": 1, "--sort": 1, "--sortr": 1, "--type": 1, "--type-add": 1, "--type-clear": 1, "--type-not": 1, "-A": 1, "-B": 1, "-C": 1, "-E": 1, "-M": 1, "-T": 1, "-e": 1, "-g": 1, "-m": 1, "-r": 1, "-t": 1},
		fileFlags:    map[string]flagFiles{"--file": {1, []int{0}}, "--ignore-file": {1, []int{0}}, "-f": {1, []int{0}}},
		prog:         1,
		suppressProg: []string{"-e", "--regexp", "-f", "--file"},
		firstOutput:  -1,
	},
	// BSD sed takes the token after -i or -I as the backup suffix; GNU takes
	// only an attached one, so to GNU `sed -i '' X f` has the empty script and
	// reads X and f. Neither reading can be chosen without running sed, but an
	// empty script prints nothing and an in-place edit sends its input to the
	// file, so X carries nothing out under GNU either. Consuming the empty
	// token gives BSD's reading, which loses nothing GNU's would have sent.
	// A non-empty token is left alone: as GNU's script it can be
	// `w /dev/stdout`. So is any token after GNU's --debug, which prints every
	// input line even under an empty script, wherever it sits before `--` and
	// abbreviated to as little as `--d` (driven on GNU sed 4.9).
	"sed": {
		prefixes:         true,
		longs:            []string{"--binary", "--debug", "--expression", "--file", "--follow-symlinks", "--help", "--in-place", "--line-length", "--null-data", "--posix", "--quiet", "--regexp-extended", "--sandbox", "--separate", "--silent", "--unbuffered", "--version", "--zero-terminated"},
		consume:          map[string]int{"--expression": 1, "--line-length": 1, "-e": 1, "-l": 1},
		fileFlags:        map[string]flagFiles{"--file": {1, []int{0}}, "-f": {1, []int{0}}},
		prog:             1,
		suppressProg:     []string{"-e", "--expression", "-f", "--file"},
		firstOutput:      -1,
		emptyValue:       []string{"-i", "-I"},
		emptyValueUnless: "--debug",
	},
	"sort": {
		prefixes:    true,
		longs:       []string{"--batch-size", "--buffer-size", "--check", "--compress-program", "--debug", "--dictionary-order", "--field-separator", "--files0-from", "--general-numeric-sort", "--heapsort", "--help", "--human-numeric-sort", "--ignore-case", "--ignore-leading-blanks", "--ignore-nonprinting", "--key", "--merge", "--mergesort", "--mmap", "--month-sort", "--numeric-sort", "--output", "--parallel", "--qsort", "--radixsort", "--random-sort", "--random-source", "--reverse", "--sort", "--stable", "--temporary-directory", "--unique", "--version", "--version-sort", "--zero-terminated"},
		consume:     map[string]int{"--batch-size": 1, "--buffer-size": 1, "--compress-program": 1, "--field-separator": 1, "--key": 1, "--output": 1, "--parallel": 1, "--random-source": 1, "--temporary-directory": 1, "-S": 1, "-T": 1, "-k": 1, "-o": 1, "-t": 1},
		fileFlags:   map[string]flagFiles{"--files0-from": {1, []int{0}}},
		firstOutput: -1,
	},
	"tail": {
		prefixes:    true,
		longs:       []string{"--bytes", "--debug", "--follow", "--help", "--lines", "--max-unchanged-stats", "--pid", "--quiet", "--retry", "--silent", "--sleep-interval", "--verbose", "--version", "--zero-terminated"},
		consume:     map[string]int{"--bytes": 1, "--lines": 1, "-c": 1, "-n": 1},
		firstOutput: -1,
	},
	"uniq": {
		prefixes:    true,
		longs:       []string{"--all-repeated", "--check-chars", "--count", "--group", "--help", "--ignore-case", "--repeated", "--skip-chars", "--skip-fields", "--unique", "--version", "--zero-terminated"},
		consume:     map[string]int{"--check-chars": 1, "--skip-chars": 1, "--skip-fields": 1, "-f": 1, "-s": 1, "-w": 1},
		firstOutput: 1,
	},
	"wc": {
		prefixes:    true,
		longs:       []string{"--bytes", "--chars", "--debug", "--files0-from", "--help", "--lines", "--max-line-length", "--total", "--version", "--words"},
		fileFlags:   map[string]flagFiles{"--files0-from": {1, []int{0}}},
		firstOutput: -1,
	},
	"xxd": {
		consume:     map[string]int{"-R": 1, "-c": 1, "-cols": 1, "-g": 1, "-groupsize": 1, "-l": 1, "-len": 1, "-n": 1, "-name": 1, "-o": 1, "-s": 1, "-seek": 1},
		firstOutput: 1,
	},
	"yq": {
		consume:      map[string]int{"--arg": 2, "--argjson": 2},
		fileFlags:    map[string]flagFiles{"--from-file": {1, []int{0}}, "--rawfile": {2, []int{1}}, "--slurpfile": {2, []int{1}}, "--split-exp-file": {1, []int{0}}, "-f": {1, []int{0}}},
		prog:         1,
		suppressProg: []string{"-f", "--from-file", "--expression"},
		firstOutput:  -1,
	},
}

// aliases are commands whose argument shape another row already describes.
// Upstream's `unlink` -> `rm` is dropped with rm itself.
//
// The g names are GNU coreutils, grep and sed as Homebrew installs them on a
// Mac (Q263). No row they land on takes a value GNU's tool would read as a
// file, and sed's one BSD reading, the empty -i suffix, drops only a file GNU
// edits in place and prints nothing of. base64's -i is the one that differs,
// so gbase64 has a row of its own.
var aliases = map[string]string{
	"bzcat":   "cat",
	"cmp":     "cat",
	"egrep":   "grep",
	"fgrep":   "grep",
	"gawk":    "awk",
	"gcat":    "cat",
	"gcut":    "cut",
	"gegrep":  "grep",
	"gfgrep":  "grep",
	"ggrep":   "grep",
	"ghead":   "head",
	"gnl":     "cat",
	"god":     "cat",
	"gsed":    "sed",
	"gsort":   "sort",
	"gtac":    "cat",
	"gtail":   "tail",
	"guniq":   "uniq",
	"gwc":     "wc",
	"gzcat":   "cat",
	"less":    "cat",
	"mawk":    "awk",
	"more":    "cat",
	"nl":      "cat",
	"od":      "cat",
	"rev":     "cat",
	"strings": "cat",
	"tac":     "cat",
	"xzcat":   "cat",
	"zcat":    "cat",
}

// lookup returns the spec for a command name, following one alias hop.
func lookup(name string) (spec, bool) {
	if target, ok := aliases[name]; ok {
		name = target
	}
	s, ok := specs[name]
	return s, ok
}
