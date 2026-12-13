package hook

import (
	"errors"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/karlkfi/claude-spill-guard/internal/bash"
)

// A reader whose file operand will not settle -- a `$VAR` the string never
// assigned, a relative path past a `cd` this cannot follow, a glob or a brace
// it cannot expand -- sends its output to the model all the same, and that
// output is a buffer the filter can read whichever file the operand names. So
// it is refused toward `<this binary> filter`, as a recursive grep is, rather
// than deferred (Q205).
//
// It reverses the 2026-09-05 defer-on-a-gap decision for this class, on Q203's
// argument: the refusals that measurement priced were walked around by the next
// call, where this one names a next call that is scanned. docs/design/README.md,
// "An unsettled reader operand is scanned through the same filter", has the
// count.
//
// Three cases keep deferring, because a refusal would cost a turn and scan
// nothing: a reader that prints no file content, one whose stdout goes to a
// file, and `tail -f`, which never closes the pipe the filter waits on. A
// reader already piped into the filter writes no coverage record at all, since
// the filter read what it printed.

// A readerRefusal is a reader whose operand did not settle, refused toward the
// filter on its output.
type readerRefusal struct {
	command string
	// why is the resolver's own sentence, which names the reader and the
	// category and never the operand.
	why error
	// rewrite is the whole command with the filter appended, or "".
	rewrite string
	// away is the reader's own stdout redirected elsewhere, which a pipe into
	// the filter would not receive.
	away bool
}

func (r *readerRefusal) Error() string { return r.why.Error() }

func (r *readerRefusal) reason() string { return unsettledRead(r.command, r.why, r.rewrite, r.away) }

// unfiltered is the reader refused toward the filter in err, or nil.
//
// It is decided after the scan where every other refusal is decided before it,
// because a finding in what the walk did read is the better reason (Q204): the
// rewrite would only be refused again on that finding. So it has no body()
// and never reaches the walk's early return, and Run asks for it where it
// would otherwise defer.
func unfiltered(err error) *readerRefusal {
	var r *readerRefusal
	if errors.As(err, &r) {
		return r
	}
	return nil
}

// printsNoContent reports whether a reader's output carries nothing of the
// files it reads, on the rule grep.go applies to `-l` and `-c`: a refusal that
// pipes counts or a yes-or-no through the filter scans nothing. cmp's `-l`,
// `-b` and BSD's `-x` print the bytes that differ, and diff without `-q`
// prints lines.
func printsNoContent(tokens []string) bool {
	switch strings.TrimPrefix(filepath.Base(tokens[0]), "g") {
	case "wc":
		return true
	case "cmp":
		return !hasFlag(tokens, "lbx", "in", "--verbose", "--print-bytes")
	case "diff":
		return hasFlag(tokens, "q", "CDFILSUWxX", "--brief")
	}
	return false
}

// follows reports whether a tail stays open on its file. The filter holds
// everything back until its input closes, so a filtered `tail -f` would print
// nothing ever.
func follows(tokens []string) bool {
	if strings.TrimPrefix(filepath.Base(tokens[0]), "g") != "tail" {
		return false
	}
	return hasFlag(tokens, "fF", "bcns", "--follow")
}

// hasFlag reports whether tokens carry one of the short letters in want, in a
// cluster read up to the first letter in valued, or one of the long options,
// spelled whole or with an `=` value. An abbreviated long option is not
// recognised, which reads the call as carrying no such flag.
func hasFlag(tokens []string, want, valued string, long ...string) bool {
	for i := 1; i < len(tokens); i++ {
		tok := tokens[i]
		if tok == "--" {
			return false
		}
		if strings.HasPrefix(tok, "--") {
			key, _, _ := strings.Cut(tok, "=")
			for _, l := range long {
				if key == l {
					return true
				}
			}
			continue
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			continue
		}
		for j := 1; j < len(tok); j++ {
			if strings.IndexByte(want, tok[j]) >= 0 {
				return true
			}
			if strings.IndexByte(valued, tok[j]) >= 0 {
				if j == len(tok)-1 {
					i++
				}
				break
			}
		}
	}
	return false
}

// pipedToFile reports whether the pipeline segment i feeds ends in a command
// whose stdout lands in a file nothing reads back, with no stage copying around
// it on the way, as `cat "$F" | sort > out.txt` does. A reader inside a group or
// a subshell is not read here, and stays refused.
func pipedToFile(segments []bash.Segment, i int, top bool) bool {
	end, outer := enclosing(segments, i)
	if outer != nil || segments[i].StdoutAway {
		return false
	}
	view, last := pipelineFrom(segments[:end], i)
	if last == 0 {
		return false
	}
	final := finalCommand(view, last)
	return toFile(view[final]) && notReadBack(view[final], segments, i, top) &&
		!copiedAround(view, 0, final, "", true, true) &&
		!bodiesAround(view, 0, len(view)-1, false)
}

// notReadBack reports whether the file s writes cannot be read back by the same call:
// /dev/null, or any file when nothing runs after the pipeline segment i is in
// and nothing before it may run in the background, where it can read it later.
// A `( … ) &` leaves no segment Forked, so anything earlier in a shell counts.
// A later `cat out.txt` is resolved before the file exists, so it is never
// scanned, and the string around a substitution body is not in segments.
func notReadBack(s bash.Segment, segments []bash.Segment, i int, top bool) bool {
	if path.Clean(filepath.ToSlash(s.StdoutFile)) == "/dev/null" {
		return true
	}
	if !top {
		return false
	}
	for _, later := range segments[i+1:] {
		if later.Pipe != segments[i].Pipe {
			return false
		}
	}
	return !slices.ContainsFunc(segments[:i], func(s bash.Segment) bool { return s.Forked || len(s.Shells) > 0 })
}

// toFile reports whether a segment's stdout lands in a file rather than in the
// tool result: `> out`, `> /dev/null`, but not `> /dev/stdout` or a tty.
func toFile(s bash.Segment) bool {
	if s.StdoutAway || s.StdoutFile == "" {
		return false
	}
	f := path.Clean(filepath.ToSlash(s.StdoutFile))
	return f == "/dev/null" || !strings.HasPrefix(f, "/dev/") && !strings.HasPrefix(f, "/proc/")
}
