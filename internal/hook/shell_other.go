//go:build !unix

package hook

import "io/fs"

// Always true, because executableFile has already asked the harness's own
// Windows test: the file exists and is regular. Go gives a regular file there
// no execute bit, so reading the mode bits refuses bash.exe.
func executableBy(string, fs.FileMode) bool { return true }
