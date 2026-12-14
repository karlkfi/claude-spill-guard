package hook

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// A PowerShell call is read when it is made of plain words, and recorded when
// it is not.
//
// On a Windows machine with no Git Bash the model's shell is the PowerShell
// tool rather than Bash, and that tool can open any file: driven 2026-11-04 on
// Claude Code 2.1.290 on windows-latest, `Get-Content planted.txt` returned the
// planted key to the model. The command string is scanned the way a Bash
// command is, and a key in it blocks.
//
// This is not a PowerShell parser and must not grow into one. CLAUDE.md
// forbids hand-rolled shell parsing because quote and expansion state is where
// such a parser fails silently, so the reading below accepts only the commands
// in which PowerShell has no quote or expansion state to track: ASCII letters,
// digits and `._-/\:`, separated by spaces, tabs, `;`, newlines and `|`. In
// that alphabet every word is a `-Parameter` or reaches the cmdlet as its own
// text -- a number-shaped word included, which check-hook-harness.py asserts --
// so splitting on whitespace is the tokenizer PowerShell itself would be. A
// quote, `$`, a
// backtick, a bracket, a brace, `&`, `>`, `#`, `,`, `*` and every non-ASCII
// character -- PowerShell reads Unicode dashes and quotes as its own -- put the
// whole call back on the record, unread.
//
// Inside that alphabet a stage is read only when its command is one of the
// tables below. Any other command is a record too, unlike Bash, where a command
// with no row contributes no operands: PowerShell resolves names through
// aliases and functions at run time, and dozens of cmdlets take a -Path whose
// contents they emit, so a name this has not listed is not a name this knows
// to be harmless.
var errPowerShellOperands = errors.New("which files this PowerShell command " +
	"opens cannot be determined here")

// The commands whose bare words are files they send back. Every word that is
// not a -Parameter is taken as a path, the pattern Select-String is handed and
// a parameter's value included: one that names no file opens nothing, and one
// that does is scanned. Telling them apart means knowing which parameters take
// a value, under the prefix abbreviation PowerShell allows, and a miss there is
// a file left unread.
var powershellReaders = map[string]bool{
	"get-content": true, "gc": true, "cat": true, "type": true,
	"select-string": true, "sls": true,
}

// The commands that list names rather than contents, which this reads for an
// environment dump and nothing else.
var powershellListers = map[string]bool{
	"get-childitem": true, "gci": true, "ls": true, "dir": true,
}

// The commands that open nothing a word names: they sort, count, select and
// print what the stage before them handed on.
var powershellNeutral = map[string]bool{
	"select-object": true, "sort-object": true, "measure-object": true,
	"write-output": true, "write-host": true,
}

var (
	powershellParam = regexp.MustCompile(`^-[A-Za-z][A-Za-z0-9]*$`)
	// A drive-qualified absolute path. Any other colon names a PowerShell
	// drive -- env:, variable:, HKCU: -- or a path relative to a drive's
	// current directory, neither of which is a file this can open.
	powershellDrive = regexp.MustCompile(`^[A-Za-z]:[\\/][^:]*$`)
	powershellEnv   = regexp.MustCompile(`(?i)^env:[\\/]?$`)
)

// readsStream reports a -Stream parameter, under any abbreviation, which makes
// Get-Content read an NTFS alternate data stream rather than the file.
func readsStream(words []string) bool {
	for _, word := range words {
		name, _, _ := strings.Cut(word, ":")
		if len(name) > 1 && name[0] == '-' && strings.HasPrefix("stream", strings.ToLower(name[1:])) {
			return true
		}
	}
	return false
}

// powershellTargets is the command string, and the files the readers in it are
// pointed at when it is plain enough to tell.
func powershellTargets(command, cwd string, heard *reach) ([]target, error) {
	targets := []target{text(commandLabel, []byte(command))}
	heard.collected(targets[0])
	_, command, _ = powershellHatch(command)
	for _, r := range command {
		if !plainPowershell(r) {
			return targets, fmt.Errorf("%w: it holds %q, and this reads only "+
				"commands made of plain words", errPowerShellOperands, r)
		}
	}

	var gap, refused error
	note := func(err error) {
		if gap == nil {
			gap = err
		}
	}
	stop := func(err error) {
		if refused == nil {
			refused = err
			heard.refused(err)
		}
	}
	seen := make(map[string]bool)
	// Past a command this does not know, a relative word may name a file
	// somewhere else: Set-Location, and any alias or function, moves the
	// directory it resolves against.
	moved := false
	for _, statement := range strings.FieldsFunc(command, func(r rune) bool {
		return r == ';' || r == '\n'
	}) {
		stages := strings.Split(statement, "|")
		if len(strings.Fields(statement)) == 0 {
			continue
		}
		for i, stage := range stages {
			words := strings.Fields(stage)
			if len(words) == 0 {
				note(fmt.Errorf("%w: a pipeline here has an empty stage", errPowerShellOperands))
				continue
			}
			head := strings.ToLower(words[0])
			last := i == len(stages)-1
			switch {
			case powershellNeutral[head]:
				continue
			case powershellListers[head]:
				for _, word := range powershellOperands(words[1:], note) {
					if powershellEnv.MatchString(word) {
						// The careful form has a stage after it, as `env |
						// cut -d= -f1` does, and shape.go's bar holds: it
						// must not fire there.
						if last {
							stop(&powershellShapeRefusal{shapeRefusal{head + " env:"}})
						}
					} else if strings.Contains(word, ":") && !powershellDrive.MatchString(word) {
						note(fmt.Errorf("in the %q here, a word names a PowerShell "+
							"drive rather than a directory, and what it lists is not "+
							"read here", head))
					}
				}
				continue
			case !powershellReaders[head]:
				note(fmt.Errorf("%w: it runs a command this has no table for", errPowerShellOperands))
				moved = true
				continue
			}

			if i > 0 {
				// Get-ChildItem | Select-String reads the files the stage
				// before names, and no word here says which.
				note(fmt.Errorf("in the %q here, the command also reads what the "+
					"stage before it hands on, which is not read here", head))
			}
			if readsStream(words[1:]) {
				note(fmt.Errorf("in the %q here, -Stream reads an alternate data "+
					"stream rather than the file, which is not read here", head))
				continue
			}
			operands := powershellOperands(words[1:], note)
			if len(operands) == 0 && i == 0 {
				note(fmt.Errorf("in the %q here, no word names a file, so what it "+
					"reads is not settled here", head))
			}
			for _, word := range operands {
				path, err := powershellPath(word, cwd, moved)
				if err != nil {
					note(fmt.Errorf("in the %q here, %w", head, err))
					continue
				}
				info, err := os.Stat(path)
				class := guardedClass(path)
				switch {
				case errors.Is(err, fs.ErrNotExist):
					// A pattern, a count, an encoding name: a word that names
					// no file opens nothing.
				case err != nil:
					note(unresolved{path, fmt.Errorf("reading a file this "+
						"command would send: %w", osCause(err))})
				case info.IsDir():
					note(unresolved{path, fmt.Errorf("in the %q here, a word names "+
						"a directory, and this reads files rather than walking a "+
						"tree, so what it would send was not read", head)})
				case !info.Mode().IsRegular():
					note(unresolved{path, fmt.Errorf("in the %q here, a word names "+
						"something that is neither a file nor a directory, so what "+
						"this command would send cannot be read here", head)})
				case class != "" && last:
					// Judged at every read though opened once, as bash.go does.
					stop(&powershellPathRefusal{pathRefusal{path, class}})
				case !seen[path]:
					seen[path] = true
					t := file(path, info.Size(), func(err error) error {
						return unresolved{path, fmt.Errorf("reading a file this "+
							"command would send: %w", osCause(err))}
					})
					targets = append(targets, t)
					heard.collected(t)
				}
			}
		}
	}
	if refused != nil && gap != nil {
		return targets, errors.Join(refused, gap)
	}
	if refused != nil {
		return targets, refused
	}
	return targets, gap
}

func plainPowershell(r rune) bool {
	switch {
	case 'a' <= r && r <= 'z', 'A' <= r && r <= 'Z', '0' <= r && r <= '9':
		return true
	}
	return strings.ContainsRune("._-/\\: \t\r\n;|", r)
}

// powershellOperands is every word of a stage that is not a parameter name,
// with the value of a `-Name:value` word among them.
func powershellOperands(words []string, note func(error)) []string {
	var out []string
	for _, word := range words {
		if !strings.HasPrefix(word, "-") {
			out = append(out, word)
			continue
		}
		name, value, _ := strings.Cut(word, ":")
		if !powershellParam.MatchString(name) {
			// `--`, `-5`, `-a.b`: not a parameter, and not a word this can
			// say PowerShell reads as a string either.
			note(fmt.Errorf("%w: a word beginning with - is not a parameter "+
				"name this can read", errPowerShellOperands))
			continue
		}
		if value != "" {
			out = append(out, value)
		}
	}
	return out
}

// powershellPath resolves a reader's word to the file it names, or says why it
// cannot.
func powershellPath(word, cwd string, moved bool) (string, error) {
	switch {
	case strings.Contains(word, ":") && !powershellDrive.MatchString(word):
		return "", errors.New("a word names a PowerShell drive or a " +
			"drive-relative path rather than a file this can open")
	case filepath.IsAbs(word):
	case strings.HasPrefix(word, `\`), strings.HasPrefix(word, "/"):
		return "", errors.New("a word is rooted at the current drive, which " +
			"this cannot resolve")
	case moved:
		return "", errors.New("a word is relative and a command before it may " +
			"have changed directory, so which file it names is not settled here")
	}
	// Not resolve, whose `..` follows the link before it as bash does.
	// PowerShell takes `..` as text: `Get-Content Z\..\key.txt` read
	// .\key.txt through every link Git Bash follows to another file (Q304).
	if !filepath.IsAbs(word) {
		if cwd == "" {
			return "", errors.New("a word is relative and the payload names no " +
				"working directory to resolve it against")
		}
		word = cwd + string(filepath.Separator) + word
	}
	word = filepath.FromSlash(word)
	out := filepath.Clean(word)
	// Kept, as resolve keeps it: `key.txt\` names no file.
	if sep := string(filepath.Separator); strings.HasSuffix(word, sep) && !strings.HasSuffix(out, sep) {
		out += sep
	}
	return out, nil
}

// A powershellPathRefusal is a pathRefusal whose remedy is written in
// PowerShell, because a session with no Git Bash cannot run the Bash one.
type powershellPathRefusal struct{ pathRefusal }

func (r *powershellPathRefusal) body() string { return guardedPowershell(r.path, r.class) }

// A powershellShapeRefusal is shape.go's refusal for Get-ChildItem env:.
type powershellShapeRefusal struct{ shapeRefusal }

func (r *powershellShapeRefusal) body() string { return dumpedPowershell(r.command) }
