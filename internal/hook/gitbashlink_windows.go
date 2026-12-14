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
// regular file, or a read-only `.lnk`, which Git Bash follows by its own name
// and by the name without the suffix (Q309). os.Stat, not Lstat, so a native
// link or a junction is read as what it names: Git Bash reaches a system file
// through either. A glob stops at its first wild element, since only the part
// before it is a path yet.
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
		real := linkTarget(at)
		info, err := os.Stat(real)
		switch {
		case err != nil:
			info, err := os.Stat(at + ".lnk")
			return err == nil && cygwinShortcut(info)
		case info.Mode().IsRegular():
			return strings.EqualFold(filepath.Ext(real), ".lnk") && cygwinShortcut(info) ||
				cygwinLink(real, info)
		}
	}
	return false
}

// linkTarget is what a native link at path names, or path itself. os.Stat
// alone does not do: a directory link to a file, `mklink /d ND SYS`, did not
// reach SYS's attributes through it on windows-latest.
func linkTarget(path string) string {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&fs.ModeSymlink == 0 {
		return path
	}
	target, err := os.Readlink(path)
	if err != nil {
		return path
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(filepath.Dir(path), target)
	}
	return target
}

// cygwinShortcut reports whether a `.lnk` carries the read-only attribute,
// without which Git Bash reads it as an ordinary file: a copy of its own link
// with the attribute cleared was not followed in run 49232344293. Necessary
// rather than sufficient, since a WScript shortcut given it was not followed
// either, so a read-only shortcut costs a turn it need not.
func cygwinShortcut(info fs.FileInfo) bool {
	return attributes(info)&syscall.FILE_ATTRIBUTE_READONLY != 0
}

func attributes(info fs.FileInfo) uint32 {
	if attrs, ok := info.Sys().(*syscall.Win32FileAttributeData); ok {
		return attrs.FileAttributes
	}
	return 0
}

func cygwinLink(path string, info fs.FileInfo) bool {
	if attributes(info)&syscall.FILE_ATTRIBUTE_SYSTEM == 0 {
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
