package hook

import (
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// cygwinCookie opens every link `MSYS=winsymlinks:sys ln -s` writes.
const cygwinCookie = "!<symlink>"

// gitBashLink reports whether path passes through a link Git Bash follows and
// Go does not: a system file opening with Cygwin's cookie, which Go stats as a
// regular file, or a missing name beside a `.lnk` of the same name, which Go
// does not find at all (Q309). A glob stops at its first wild element, since
// only the part before it is a path yet.
func gitBashLink(path string, glob bool) bool {
	vol := filepath.VolumeName(path)
	at := vol
	for _, e := range strings.Split(path[len(vol):], `\`) {
		if e == "" {
			continue
		}
		if glob && isGlob(e) {
			return false
		}
		at += `\` + e
		info, err := os.Lstat(at)
		switch {
		case err != nil:
			_, err := os.Lstat(at + ".lnk")
			return err == nil
		case info.Mode().IsRegular():
			return cygwinLink(at, info)
		}
	}
	return false
}

func cygwinLink(path string, info fs.FileInfo) bool {
	attrs, ok := info.Sys().(*syscall.Win32FileAttributeData)
	if !ok || attrs.FileAttributes&syscall.FILE_ATTRIBUTE_SYSTEM == 0 {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	head := make([]byte, len(cygwinCookie))
	_, err = io.ReadFull(f, head)
	return err == nil && string(head) == cygwinCookie
}
