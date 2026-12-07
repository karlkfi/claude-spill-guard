package hook

import (
	"fmt"
	"path/filepath"
	"strings"
	"unicode"
)

// A second class of call refused on its shape, and its argument is not the
// environment's.
//
// shape.go refuses `env` because there is nothing anywhere to open: the values
// live in the tool process and no rule could ever reach them. These paths are
// files. The reader table resolves them, the pipeline opens them, and a value
// in one that matches a shipped rule blocks today with no help from here. So
// this is a smaller claim, and stating it exactly is most of the work: what a
// path refusal adds is the values the ruleset does *not* recognise.
//
// # The gap is measured, not assumed
//
// Driven 2026-09-04 on a binary built from 21f15a6, against a fixture holding
// the `aws-secret-access-key` vector from testdata/corpus/vectors:
//
//	the call                              | today
//	cat matches.env      (an AWS key id)  | blocked, "aws-access-key-id"
//	cat unmatched.env    (a password)     | exit 0, silent
//	cat .aws/credentials (an AWS secret)  | exit 0, silent
//	Read unmatched.env                    | exit 0, silent
//
// The shipped set is 16 high-precision shapes and none of them matches an AWS
// *secret* access key, a netrc password, a base64 registry auth or a
// kubeconfig's client-key-data. Those are the contents of this class, so a
// clean scan of one of these files is a report about the thirteen of those shapes
// enabled by default and not about the file.
//
// # What is in the class, and what is deliberately out
//
// Paths whose contents are credentials by convention, which is why membership
// can be read off the name. `.claude/settings.json` is the member the row that
// filed this named first, and it is out -- measured, below. The `.env.example`
// spelling is out too: that file exists to be committed and to hold
// placeholders. That one is reasoned from the convention rather than measured,
// because the sweep found no `.env` read of any spelling to measure.
//
// `deploy.env` and the rest of the `*.env` family are out. The class is paths
// that are credentials by convention; a suffix is a name somebody chose, and
// widening to it means taking a position on every `example.env` and `test.env`
// in every fixture directory. Under-firing on a spelling is the same trade
// shape.go takes for `env -0`.
//
// # Why `.claude/settings.json` is not here
//
// It was the row's first-named member and it is the one the measurement threw
// out. Swept over 24,381 Bash calls and 521 Read calls in 238 transcript files
// on this machine, the seven days to 2026-09-04, driving internal/bash and
// internal/readers over the real command strings: 29 calls resolve a reader
// operand or a Read path to a `.claude/settings.json` or
// `.claude/settings.local.json`. Not one of them reads a credential. 26 are
// `cat` of the file the session had just written one line into --
// `printf '{"env":{"CLAUDE_CODE_EFFORT_LEVEL":"high"}}' > .claude/settings.local.json
// && cat .claude/settings.local.json` -- which is a worker session confirming
// its own write landed.
//
// So the rule the row proposed would fire 29 times a week, every one of them
// on somebody checking their own config, and most of them on the read-back
// half of a write-then-verify. That is the shape shape.go calls worse than no
// rule: a guard that fires on the careful form teaches the session to stop
// being careful, and here the careful form is verifying a write.
//
// The rest of the class went the other way. Over the same sweep, 0 calls
// resolve to a `.env`, an `~/.aws/credentials`, a `.netrc`, a
// `.git-credentials`, a `~/.docker/config.json` or a kubeconfig. Twelve
// planted calls appended to the same corpus fire 11 times -- the twelfth is
// `tail -5 ~/.aws/config`, deliberately out of the class -- so the zero is a
// measurement and not a sweep that cannot come back non-empty.
//
// # It refuses the readers it knows, and that is the whole of its reach
//
// Membership is decided on a path internal/readers already resolved, so this
// inherits that table's cap: `python3 -c "print(open('~/.aws/credentials').read())"`
// names no operand this package can see and is not refused. Q87 drove the
// reader class and no new member landed, so the table is not about to grow
// into the hole. The reason says so, because a reader who takes this for a
// guarantee that the path is protected will trust it further than it goes.

// A pathRefusal is a read of a path whose contents are credentials by
// convention, refused before anything opened it.
//
// It travels as an error for shapeRefusal's reason and is separated from a
// failed scan the same way -- failed() says the scan could not be completed,
// which is not why the call stopped.
type pathRefusal struct{ path, class string }

func (r *pathRefusal) Error() string {
	return fmt.Sprintf("%q is %s, which this refuses to read on its shape", named(r.path), r.class)
}

func (r *pathRefusal) body() string { return guarded(r.path, r.class) }

// A splicedRefusal is a pathRefusal on an `@` token, whose reason is read by
// the person who typed it rather than by a model with a command to rewrite.
type splicedRefusal struct{ pathRefusal }

func (r *splicedRefusal) body() string { return spliced(r.path, r.class) }

// The spellings of a dotenv file that exist to be committed. A closed set of
// four, because every entry is a claim that a file named this way holds
// placeholders, and that is a convention rather than a rule anything enforces.
var dotenvTemplates = map[string]bool{
	".env.example":  true,
	".env.sample":   true,
	".env.template": true,
	".env.dist":     true,
}

// guardedClass names the class this path belongs to, in the words a reason
// uses, or "" for a path outside it.
//
// It asks of the path as spelled and of where its symlinks lead, and either
// being a member is enough: `notes.txt -> .aws/credentials` opens the
// credentials, and `.env -> elsewhere` is named like them. A hard link or a
// bind mount has nowhere to lead, so a credential file under another name that
// way is still out -- membership is read off a name, and those give it only
// the one the call spelled.
func guardedClass(path string) string {
	if class := classOf(path); class != "" {
		return class
	}
	if real, err := filepath.EvalSymlinks(path); err == nil {
		if class := classOf(real); class != "" {
			return class + " reached through a symlink"
		}
	}
	return ""
}

// classOf is guardedClass on the name alone.
//
// The parent directory is read for three of them because the basename alone is
// ordinary: `config` and `credentials` and `config.json` are names anything
// might have, and it is `.aws/credentials` rather than `credentials` that is
// credentials by convention.
//
// Both are compared case-folded, the templates included, and without asking the
// volume. Driven on APFS here, `.ENV`, `.git-credentialſ` and `.Kube/config`
// (a Kelvin sign) each open the lowercase file. On a case-sensitive volume the
// fold refuses a file literally named `.ENV`, which is credentials by the same
// convention. A resolved path needs the fold as much: EvalSymlinks returns a
// link's target as the link spells it, so `-> .AWS/Credentials` comes back in
// that case whatever the directory on disk is called.
func classOf(path string) string {
	base := foldCase(filepath.Base(path))
	dir := foldCase(filepath.Base(filepath.Dir(path)))
	switch {
	case base == ".env" || strings.HasPrefix(base, ".env."):
		if dotenvTemplates[base] {
			return ""
		}
		return "a dotenv file"
	case dir == ".aws" && base == "credentials":
		return "an AWS credentials file"
	case base == ".netrc" || base == "_netrc":
		return "a netrc file"
	case base == ".git-credentials":
		return "a git credential store"
	case dir == ".docker" && base == "config.json":
		return "a Docker registry auth file"
	case dir == ".kube" && base == "config",
		base == "kubeconfig",
		strings.HasSuffix(base, ".kubeconfig"):
		return "a kubeconfig"
	}
	return ""
}

// fullFolds are the CaseFolding.txt status-F entries whose expansion is ASCII.
// SimpleFold maps one rune to one and cannot reach them, and APFS opens
// `.kube/config` as `.kube/conﬁg`.
var fullFolds = map[rune]string{
	'ß': "ss", 'ẞ': "ss",
	'ﬀ': "ff", 'ﬁ': "fi", 'ﬂ': "fl", 'ﬃ': "ffi", 'ﬄ': "ffl",
	'ﬅ': "st", 'ﬆ': "st",
}

// foldCase maps every rune to one member of its Unicode case-folding orbit,
// lowercase where the orbit has one. strings.ToLower is not enough: it leaves
// `ſ` alone, which APFS reads as `s`, and takes `İ` to `i`, which APFS does not.
func foldCase(s string) string {
	var b strings.Builder
	for _, r := range s {
		if full, ok := fullFolds[r]; ok {
			b.WriteString(full)
			continue
		}
		if unicode.SimpleFold(r) == r {
			b.WriteRune(r)
			continue
		}
		least := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			least = min(least, f)
		}
		b.WriteRune(unicode.ToLower(least))
	}
	return b.String()
}
