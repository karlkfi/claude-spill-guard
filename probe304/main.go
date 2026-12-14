package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	dir := os.Args[1]
	for _, x := range os.Args[2:] {
		link := filepath.Join(dir, x)
		head := dir + `\` + x + `\..`
		p := head + `\key.txt`
		fi, lerr := os.Lstat(link)
		mode := "?"
		if lerr == nil {
			mode = fi.Mode().String()
		}
		target, rerr := os.Readlink(link)
		_, serr := os.Stat(head)
		ev, eerr := filepath.EvalSymlinks(head)
		b, ferr := os.ReadFile(p)
		fmt.Printf("== %s lstat=%s/%v readlink=%q/%v stat(head)=%v eval=%q err=%v notexist=%v read=%q/%v\n",
			x, mode, lerr, target, rerr, serr, ev, eerr, errors.Is(eerr, fs.ErrNotExist),
			strings.TrimSpace(string(b)), ferr)
	}
}
