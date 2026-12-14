package hook

import (
	"path"
	"runtime"
	"strings"
)

// harnessPath is the file Claude Code opens for a path it resolves itself, an
// `@` token or a tool's path field, where that differs from the path as
// written. Everywhere but Windows it does not.
//
// On Windows it does, three ways, and the answer is Claude Code's own rather
// than Git Bash's: driven on windows-latest against 2.1.261 and 2.1.290, it
// was the same with Git Bash out of reach (Q305).
//
//   - `/c/…` is `C:\…`, with a `..` held at the drive's root. A bare `/c` is
//     not a drive spelling.
//   - Any other path rooted without a drive, `/x` or `\x`, is on the working
//     directory's drive. Git Bash would put `/x` under its install directory.
//   - `D:x` on the working directory's drive is relative to the working
//     directory. On another drive it spliced nothing, and it is left as
//     written.
func harnessPath(p, cwd string) string {
	if runtime.GOOS != "windows" {
		return p
	}
	return windowsHarnessPath(p, cwd)
}

// windowsHarnessPath is harnessPath without the platform test, so every
// platform's tests reach it.
func windowsHarnessPath(p, cwd string) string {
	slashed := strings.ReplaceAll(p, `\`, "/")
	drive := cwdDrive(cwd)
	switch {
	// Only `/` on both sides of the letter, as written: `\c\x` and `/c\x`
	// are rooted on the working directory's drive.
	case len(p) >= 3 && p[0] == '/' && isDriveLetter(p[1]) && p[2] == '/':
		return onDrive(slashed[1:2], slashed[2:])
	case strings.HasPrefix(slashed, "//"):
		// A UNC path, which carries its own root.
	case strings.HasPrefix(slashed, "/"):
		if drive != "" {
			return onDrive(drive, slashed)
		}
	case len(slashed) >= 2 && isDriveLetter(slashed[0]) && slashed[1] == ':' &&
		!strings.HasPrefix(slashed[2:], "/") && strings.EqualFold(drive, slashed[:1]):
		return onDrive(drive, strings.ReplaceAll(cwd[2:], `\`, "/")+"/"+slashed[2:])
	}
	return p
}

// cwdDrive is the letter of a working directory that starts at a drive's root,
// or empty.
func cwdDrive(cwd string) string {
	if len(cwd) >= 3 && isDriveLetter(cwd[0]) && cwd[1] == ':' && (cwd[2] == '\\' || cwd[2] == '/') {
		return cwd[:1]
	}
	return ""
}

func onDrive(letter, rooted string) string {
	return strings.ToUpper(letter) + ":" + strings.ReplaceAll(path.Clean(rooted), "/", `\`)
}
