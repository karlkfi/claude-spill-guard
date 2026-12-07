package readers

import (
	"path"
	"slices"
	"strings"
)

// Files returns the tokens of one simple command that name files it reads, and
// whether the command is one this package knows.
//
// A false second return is not an empty first: an unknown command may read
// anything, and treating "no spec" as "no operands" is the fail-open direction
// this project is built around refusing. The caller decides what to do about a
// command nobody has a table for; this only says it has none.
//
// The order is upstream's -- flag-named files first, then the positionals --
// because firstOutput indexes into the positional run and the two have to line
// up. specs with a firstOutput carry no fileFlags and prog 0, so for those the
// return is exactly the positional operands in order; TestOutputRowsHaveTheShapeFirstOutputAssumes
// pins that.
func Files(tokens []string) ([]string, bool) {
	if len(tokens) == 0 {
		return nil, false
	}
	s, ok := lookup(path.Base(tokens[0]))
	if !ok {
		return nil, false
	}

	files, seen, positionals := splitArgs(tokens, s)

	prog := s.prog
	for _, flag := range s.suppressProg {
		if seen[flag] {
			prog = 0
			break
		}
	}
	if prog > len(positionals) {
		prog = len(positionals)
	}
	operands := positionals[prog:]

	if s.skipAssignments {
		// awk takes `var=value` between file operands. Upstream splits on `/`
		// first so a path containing `=` below a directory is still a path.
		kept := operands[:0:0]
		for _, p := range operands {
			if !strings.Contains(strings.SplitN(p, "/", 2)[0], "=") {
				kept = append(kept, p)
			}
		}
		operands = kept
	}

	// Where the row says the command writes its trailing operands, they carry
	// nothing to the model and are not this package's business. `uniq IN OUT`
	// keeps IN.
	if s.firstOutput >= 0 && s.firstOutput < len(operands) {
		operands = operands[:s.firstOutput]
	}

	return append(files, operands...), true
}

// indirect maps a command to the flags whose value is a file naming OTHER
// files the command then reads. `sort --files0-from=LIST` reads LIST for a
// NUL-separated list of paths and reads each of them.
//
// Files returns LIST, because LIST is read. It cannot return what LIST names
// without opening it, and a caller that scanned LIST alone would report a
// clean result for every file in it. So the flags are named here and Indirect
// reports them, which is what lets the caller block instead of under-reporting.
var indirect = map[string][]string{
	"sort": {"--files0-from"},
	"wc":   {"--files0-from"},
	"file": {"-f", "--files-from"},
}

// Indirect returns the flags in this command whose value names files it cannot
// enumerate. Empty means every file the command reads is in Files' return.
func Indirect(tokens []string) []string {
	if len(tokens) == 0 {
		return nil
	}
	name := path.Base(tokens[0])
	if target, ok := aliases[name]; ok {
		name = target
	}
	flags, ok := indirect[name]
	if !ok {
		return nil
	}
	s := specs[name]
	_, seen, _ := splitArgs(tokens, s)
	var found []string
	for _, flag := range flags {
		if seen[flag] {
			found = append(found, flag)
		}
	}
	return found
}

// IndirectLists returns the files the flags Indirect reports are given. Every
// flag-named file of these commands is such a list, so it is splitArgs' files.
func IndirectLists(tokens []string) []string {
	if len(Indirect(tokens)) == 0 {
		return nil
	}
	name := path.Base(tokens[0])
	if target, ok := aliases[name]; ok {
		name = target
	}
	files, _, _ := splitArgs(tokens, specs[name])
	return files
}

// splitArgs walks one simple command's arguments against its spec, returning
// the files named by flags, the flags it saw, and the positionals.
//
// The three come back together because the caller needs to know where flag
// values ended before it can say which positionals are files, and deriving
// that twice is how the two answers stop agreeing.
func splitArgs(tokens []string, s spec) (files []string, seen map[string]bool, positionals []string) {
	seen = make(map[string]bool)
	endOpts := false
	consumeEmpty := s.emptyValue != nil && !hasLongOption(tokens[1:], s.emptyValueUnless)
	for i := 1; i < len(tokens); {
		tok := tokens[i]
		if !endOpts && tok == "--" {
			endOpts = true
			i++
			continue
		}
		if !endOpts && strings.HasPrefix(tok, "-") && tok != "-" {
			key, inline, hasInline := splitEq(tok)
			if s.prefixes && strings.HasPrefix(key, "--") {
				key = s.longFlag(key)
			}
			seen[key] = true
			if ff, ok := s.fileFlags[key]; ok {
				if hasInline {
					// `--file=x`: the value is the flag's first token, so it
					// is a file only when index 0 is one.
					for _, at := range ff.files {
						if at == 0 {
							files = append(files, inline)
						}
					}
					i++
					continue
				}
				args := tokens[i+1:]
				if len(args) > ff.consumed {
					args = args[:ff.consumed]
				}
				for at, arg := range args {
					for _, want := range ff.files {
						if at == want {
							files = append(files, arg)
						}
					}
				}
				i += 1 + ff.consumed
				continue
			}
			if n, ok := s.consume[key]; ok {
				if hasInline {
					i++
				} else {
					i += 1 + n
				}
				continue
			}
			if consumeEmpty && slices.Contains(s.emptyValue, tok) && i+1 < len(tokens) && tokens[i+1] == "" {
				i += 2
				continue
			}
			// An unknown flag is assumed to take no argument. Guessing the
			// other way would swallow the operand after it.
			i++
			continue
		}
		positionals = append(positionals, tok)
		i++
	}
	return files, seen, positionals
}

// longFlag is the long option key abbreviates, or key itself when it
// abbreviates none or more than one, which getopt_long refuses and the tool
// then reads nothing.
func (s spec) longFlag(key string) string {
	known := make(map[string]string)
	for _, k := range s.longs {
		known[k] = k
	}
	if long, ok := longOption(key, known); ok {
		return long
	}
	return key
}

// splitEq turns `--opt=val` into its two halves. A short flag is not split:
// `-o=x` is `-o` with the value `=x` to most tools, and upstream splits only
// on the long form.
func splitEq(tok string) (key, value string, ok bool) {
	if strings.HasPrefix(tok, "--") {
		if k, v, found := strings.Cut(tok, "="); found {
			return k, v, true
		}
	}
	return tok, "", false
}

// hasLongOption reports whether args carries opt, or a prefix of it getopt_long
// would expand, ahead of any `--`. GNU tools permute, so the position among the
// operands does not matter.
func hasLongOption(args []string, opt string) bool {
	if opt == "" {
		return false
	}
	for _, a := range args {
		if a == "--" {
			return false
		}
		if len(a) > 2 && strings.HasPrefix(opt, a) {
			return true
		}
	}
	return false
}
