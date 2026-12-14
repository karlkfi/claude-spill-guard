package hook

import "strings"

// A copy of os.environ handed to a child process as its environment is the
// careful form, not a dump: the child sees what it would inherit with no env=
// at all, so whatever it prints it would print without one. Two spellings are
// read as one (Q295):
//
//	subprocess.run(cmd, env={**os.environ, "K": v})
//	env = dict(os.environ); env["K"] = v; subprocess.run(cmd, env=env)
//
// The second binds the copy to a name, and a name can be printed later, so it
// is declined only while every other use of the name is an item assignment or
// the env= of a subprocess call. `e = dict(os.environ); print(len(e))` stays
// refused, as does anything else this cannot place.

// childEnvCallees are the subprocess entry points whose env= keyword is the
// child's environment, spelled as the call spells them: a bare `run` or an
// alias of the module can be a local function that prints its env= (Q295's
// review).
var childEnvCallees = map[string]bool{
	"subprocess.run": true, "subprocess.Popen": true, "subprocess.call": true,
	"subprocess.check_call": true, "subprocess.check_output": true,
	"asyncio.create_subprocess_exec": true, "asyncio.create_subprocess_shell": true,
}

// pyScript is a Python script with its strings and comments marked and its
// brackets paired, which is all the reading below needs. It is not a parser,
// and it does not follow an f-string that nests its own quote. A reference is
// declined only from what it reads as code, and a use of a bound name it reads
// as string refuses, so a misread string boundary cannot hide a use.
type pyScript struct {
	text string
	// code is false for a byte inside a string literal or a comment.
	code []bool
	// opener is the index of the innermost open bracket around each byte, or
	// -1 at depth 0. A bracket's own entry is its enclosing one.
	opener []int
	// closer maps an open bracket's index to its partner's, or -1.
	closer map[int]int
}

func scanPython(text string) *pyScript {
	p := &pyScript{text: text, code: make([]bool, len(text)), opener: make([]int, len(text)), closer: map[int]int{}}
	var stack []int
	for i := 0; i < len(text); i++ {
		p.opener[i] = -1
		if len(stack) > 0 {
			p.opener[i] = stack[len(stack)-1]
		}
		c := text[i]
		switch {
		case c == '#':
			for i < len(text) && text[i] != '\n' {
				p.opener[i] = p.opener[max(i-1, 0)]
				i++
			}
			i--
		case c == '\'' || c == '"':
			quote := text[i : i+1]
			if strings.HasPrefix(text[i:], strings.Repeat(quote, 3)) {
				quote = strings.Repeat(quote, 3)
			}
			end := strings.Index(text[i+len(quote):], quote)
			for end >= 0 && escaped(text, i+len(quote)+end) {
				next := strings.Index(text[i+len(quote)+end+1:], quote)
				if next < 0 {
					end = -1
					break
				}
				end += 1 + next
			}
			last := len(text) - 1
			if end >= 0 {
				last = i + len(quote) + end + len(quote) - 1
			}
			for k := i + 1; k <= last; k++ {
				p.opener[k] = p.opener[i]
			}
			i = last
		case strings.IndexByte("([{", c) >= 0:
			p.code[i] = true
			p.closer[i] = -1
			stack = append(stack, i)
		case strings.IndexByte(")]}", c) >= 0:
			p.code[i] = true
			if len(stack) > 0 {
				p.closer[stack[len(stack)-1]] = i
				stack = stack[:len(stack)-1]
			}
		default:
			p.code[i] = true
		}
	}
	return p
}

// escaped reports whether the byte at i follows an odd run of backslashes.
func escaped(text string, i int) bool {
	n := 0
	for k := i - 1; k >= 0 && text[k] == '\\'; k-- {
		n++
	}
	return n%2 == 1
}

func isIdent(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// before is the index of the last non-blank byte ahead of i, or -1.
func (p *pyScript) before(i int) int {
	for i--; i >= 0 && (p.text[i] == ' ' || p.text[i] == '\t'); i-- {
	}
	return i
}

// after is the index of the first non-blank byte from i, or len(text).
func (p *pyScript) after(i int) int {
	for ; i < len(p.text) && (p.text[i] == ' ' || p.text[i] == '\t'); i++ {
	}
	return i
}

// handedToChild reports whether the os.environ reference at [start, end) is
// copied, whole, into a child process's environment and nowhere else.
func (p *pyScript) handedToChild(start, end int) bool {
	if !p.code[start] {
		return false
	}
	open := p.opener[start]
	if open < 0 || p.closer[open] < 0 {
		return false
	}
	b, a := p.before(start), p.after(end)
	if a >= len(p.text) {
		return false
	}
	var copyAt int
	switch {
	// {**os.environ, …}
	case p.text[open] == '{' && b >= 1 && p.text[b-1:b+1] == "**" &&
		(p.before(b-1) == open || p.text[p.before(b-1)] == ','):
		if p.text[a] != ',' && p.text[a] != '}' {
			return false
		}
		copyAt = open
	// dict(os.environ, …)
	case p.text[open] == '(' && b == open && p.calleeAt(open) == "dict":
		if p.text[a] != ',' && p.text[a] != ')' {
			return false
		}
		copyAt = open - len("dict")
	default:
		return false
	}
	if p.childEnvValue(copyAt) {
		return true
	}
	name, ok := p.assignedTo(copyAt, p.closer[open])
	return ok && !p.reflects() && p.onlyHandedOn(name, copyAt)
}

// reflectiveReads reach a bound name without spelling it, so a copy behind one
// can be printed by `print(locals())` with no use of the name to see.
// Matched in strings too, for the reason a use of the name is.
var reflectiveReads = []string{"locals", "globals", "vars", "eval", "exec", "compile",
	"getattr", "__dict__", "modules", "inspect"}

func (p *pyScript) reflects() bool {
	for _, word := range reflectiveReads {
		for i := 0; ; {
			j := strings.Index(p.text[i:], word)
			if j < 0 {
				break
			}
			at, end := i+j, i+j+len(word)
			i = end
			if (at == 0 || !isIdent(p.text[at-1])) && (end == len(p.text) || !isIdent(p.text[end])) {
				return true
			}
		}
	}
	return false
}

// calleeAt is the dotted name written directly ahead of the open bracket at i.
func (p *pyScript) calleeAt(i int) string {
	k := i
	for k > 0 && (isIdent(p.text[k-1]) || p.text[k-1] == '.') {
		k--
	}
	return p.text[k:i]
}

// childEnvValue reports whether the expression starting at i is the value of
// an env= keyword in a subprocess call.
func (p *pyScript) childEnvValue(i int) bool {
	eq := p.before(i)
	if eq < 3 || p.text[eq] != '=' || p.text[eq-3:eq] != "env" {
		return false
	}
	if eq >= 4 && isIdent(p.text[eq-4]) {
		return false
	}
	lead := p.before(eq - 3)
	open := p.opener[i]
	if lead < 0 || open < 0 || p.text[open] != '(' || (lead != open && p.text[lead] != ',') {
		return false
	}
	return childEnvCallees[p.calleeAt(open)]
}

// assignedTo is the name a statement-level `NAME = <copy>` binds, for a copy
// spanning [from, to].
func (p *pyScript) assignedTo(from, to int) (string, bool) {
	if p.opener[from] >= 0 {
		return "", false
	}
	if a := p.after(to + 1); a < len(p.text) && p.text[a] != '\n' && p.text[a] != ';' {
		return "", false
	}
	eq := p.before(from)
	if eq < 1 || p.text[eq] != '=' || strings.IndexByte("=!<>+-*/%&|^:", p.text[eq-1]) >= 0 {
		return "", false
	}
	last := p.before(eq)
	k := last + 1
	for k > 0 && isIdent(p.text[k-1]) {
		k--
	}
	if k > last || !p.statementStart(k) {
		return "", false
	}
	return p.text[k : last+1], true
}

// statementStart reports whether only blanks separate i from the start of a
// line or a `;`.
func (p *pyScript) statementStart(i int) bool {
	b := p.before(i)
	return b < 0 || p.text[b] == '\n' || p.text[b] == ';'
}

// onlyHandedOn reports whether every use of name outside its binding at bound
// is an item assignment or the env= of a subprocess call.
func (p *pyScript) onlyHandedOn(name string, bound int) bool {
	defined := strings.LastIndex(p.text[:bound], name)
	for i := 0; ; {
		j := strings.Index(p.text[i:], name)
		if j < 0 {
			return true
		}
		at, end := i+j, i+j+len(name)
		i = end
		if at > 0 && (isIdent(p.text[at-1]) || p.text[at-1] == '.') ||
			end < len(p.text) && isIdent(p.text[end]) || at == defined {
			continue
		}
		// f"{name}" prints it, and so may any string holding the name.
		if !p.code[at] {
			return false
		}
		a := p.after(end)
		switch {
		// a keyword's name inside a call, as in env=env
		case p.opener[at] >= 0 && a < len(p.text) && p.text[a] == '=' && !strings.HasPrefix(p.text[a:], "=="):
		// name[key] = value
		case a < len(p.text) && p.text[a] == '[' && p.closer[a] >= 0 && p.statementStart(at) &&
			p.itemAssigned(p.closer[a]):
		// env=name
		case p.childEnvValue(at) && a < len(p.text) && strings.IndexByte(",)", p.text[a]) >= 0:
		default:
			return false
		}
	}
}

// itemAssigned reports whether a subscript closing at i is the target of `=`.
func (p *pyScript) itemAssigned(i int) bool {
	a := p.after(i + 1)
	return a < len(p.text) && p.text[a] == '=' && !strings.HasPrefix(p.text[a:], "==")
}
