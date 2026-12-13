package hook

import (
	"os"
	"path/filepath"
	"strings"
)

// gitBashPath is the file a path bash calls absolute names here. Everywhere
// but Windows that is the path itself. On Windows the Bash tool's shell is Git
// Bash, which reads a leading `/` from its own root, and filepath.IsAbs is
// false for every such path, so joining one to the working directory names a
// file that is not there (Q299).
//
// A drive spelling, `/c` or `/C/…`, is `C:\` and below, in either case. That
// is Git for Windows' default cygdrive prefix of `/`, and it is the one
// assumption here nothing reads: an `/etc/fstab` cygdrive line, a Cygwin or
// MSYS2 bash whose prefix is `/cygdrive`, or a mount at a one-letter path all
// make `/c/` name something else, and then this opens the wrong file. Any
// other rooted path is wherever Git's mount table puts it -- `/` is Git's
// install directory and `/tmp` the user's temp directory -- which this does
// not read either, so it reports false and the caller loses the path rather
// than guess at it. `/dev/null` is the exception, as Windows' NUL, so a
// reader handed it meets the device it would meet on Unix.
func gitBashPath(p string) (string, bool) {
	if !strings.HasPrefix(p, "/") || filepath.IsAbs(p) {
		return p, true
	}
	if p == "/dev/null" {
		return os.DevNull, true
	}
	return driveSpelling(p)
}

// driveSpelling maps `/c` and `/c/…` to `C:/` and below, and refuses the rest.
// It is gitBashPath without the platform test, so every platform's tests can
// reach it. A `..` above the drive is refused too: Git Bash takes it to its
// own `/`, where Windows stays at the drive's root.
func driveSpelling(p string) (string, bool) {
	if len(p) < 2 || p[0] != '/' || !isDriveLetter(p[1]) || (len(p) > 2 && p[2] != '/') {
		return "", false
	}
	depth := 0
	for _, part := range strings.Split(p[2:], "/") {
		switch part {
		case "", ".":
		case "..":
			if depth--; depth < 0 {
				return "", false
			}
		default:
			depth++
		}
	}
	return strings.ToUpper(p[1:2]) + ":/" + strings.TrimPrefix(p[2:], "/"), true
}

func isDriveLetter(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
}

// bashHome is the directory bash expands `~` to: HOME, as bash reads it. Git
// Bash sets HOME from USERPROFILE only when the environment it inherits has
// none, so os.UserHomeDir -- USERPROFILE on Windows -- is the fallback rather
// than the answer. Empty when there is no home this can name.
func bashHome() string {
	home := os.Getenv("HOME")
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	if home == "" {
		return ""
	}
	if p, ok := gitBashPath(home); ok {
		return p
	}
	return ""
}
