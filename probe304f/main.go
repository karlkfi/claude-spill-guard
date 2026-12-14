//go:build windows

// Throwaway: make the three link kinds the way a Go test can, without Git Bash.
package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"unicode/utf16"
)

func sysLink(name, target string) error {
	b := []byte("!<symlink>\xff\xfe")
	for _, u := range utf16.Encode([]rune(target)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	b = append(b, 0, 0)
	if err := os.WriteFile(name, b, 0o644); err != nil {
		return err
	}
	p, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	return syscall.SetFileAttributes(p, syscall.FILE_ATTRIBUTE_SYSTEM)
}

func main() {
	dir := os.Args[1]
	deep := filepath.Join(dir, "k", "deep")
	fmt.Println("SYS2:", sysLink(filepath.Join(dir, "SYS2"), "k/deep"))
	out, err := exec.Command("cmd", "/c", "mklink", "/j", filepath.Join(dir, "J2"), deep).CombinedOutput()
	fmt.Printf("J2: %v %s\n", err, out)
	script := "$s=(New-Object -ComObject WScript.Shell).CreateShortcut('" + filepath.Join(dir, "LNK2.lnk") + "'); $s.TargetPath='" + deep + "'; $s.Save()"
	out, err = exec.Command("powershell", "-NoProfile", "-Command", script).CombinedOutput()
	fmt.Printf("LNK2: %v %s\n", err, out)
}
