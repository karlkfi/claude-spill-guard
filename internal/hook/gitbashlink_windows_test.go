package hook

import (
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"unicode/utf16"
)

// gitBashExe is Git for Windows' bash where a default install and a GitHub
// runner both put it.
const gitBashExe = `C:\Program Files\Git\bin\bash.exe`

// gitBash runs script under Git Bash in dir, or reports false where there is
// none to run.
func gitBash(t *testing.T, dir, script string, env ...string) (string, bool) {
	t.Helper()
	if _, err := os.Stat(gitBashExe); err != nil {
		return "", false
	}
	cmd := exec.Command(gitBashExe, "-c", script)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	out, _ := cmd.CombinedOutput()
	return string(out), true
}

// sysLink writes what `MSYS=winsymlinks:sys ln -s` writes: Cygwin's cookie,
// the target in UTF-16 behind a byte-order mark, and the system attribute.
// Byte-identical to Git Bash's own in run 49221586418, and followed by it.
func sysLink(t *testing.T, name, target string) {
	t.Helper()
	b := []byte("!<symlink>\xff\xfe")
	for _, u := range utf16.Encode([]rune(target)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	if err := os.WriteFile(name, append(b, 0, 0), 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.SetFileAttributes(p, syscall.FILE_ATTRIBUTE_SYSTEM); err != nil {
		t.Fatal(err)
	}
}

// Git Bash follows an MSYS system-file link and a `.lnk` link. Go reads the
// first as a regular file and finds nothing at the second, so the hook opened
// a path that was not there and allowed the call with no record (Q309). Git
// Bash also reaches either through a native link to it, and a `.lnk` by its
// own filename, both driven in run 49224812654.
func TestOnWindowsAPathThroughALinkOnlyGitBashFollowsIsRefused(t *testing.T) {
	bashShell(t)
	dir := t.TempDir()
	plant(t, dir, "k/deep/key.txt", "AWS_ACCESS_KEY_ID="+secret+"\n")
	plant(t, dir, "file.txt", "PORT=3000\n")
	sysLink(t, filepath.Join(dir, "SYS"), "k/deep")
	sysLink(t, filepath.Join(dir, "SYSF"), "k/deep/key.txt")
	for name, target := range map[string]string{"NF": "SYS", "NO": "file.txt", "DANG": "nowhere"} {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := exec.Command("cmd", "/c", "mklink", "/d", filepath.Join(dir, "ND"), "SYS").CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v %s", err, out)
	}
	// A shortcut WScript.Shell writes is not one Git Bash follows, so only
	// Git Bash can make this kind; the two written here are the precision arms.
	_, lnk := gitBash(t, dir, "ln -s k/deep LNK && ln -s k/deep/key.txt LNKF", "MSYS=winsymlinks:lnk")
	shortcut := "$w=New-Object -ComObject WScript.Shell; foreach ($p in @(@('SC','k\\deep\\key.txt'),@('SCD','k\\deep'))) " +
		"{ $s=$w.CreateShortcut((Join-Path '" + dir + "' ($p[0]+'.lnk'))); $s.TargetPath=(Join-Path '" + dir + "' $p[1]); $s.Save() }"
	if out, err := exec.Command("powershell", "-NoProfile", "-Command", shortcut).CombinedOutput(); err != nil {
		t.Fatalf("shortcut: %v %s", err, out)
	}
	if !lnk && os.Getenv("CI") != "" {
		t.Fatal("no Git Bash on this runner, so the .lnk arms would skip unseen")
	}

	for _, operand := range []string{"SYS/key.txt", "SYSF", "SYS/*.txt", "NF/key.txt", "ND/key.txt",
		"LNK/key.txt", "LNKF", "LNK.lnk/key.txt", "LNKF.lnk"} {
		t.Run("cat "+operand, func(t *testing.T) {
			if strings.HasPrefix(operand, "LNK") && !lnk {
				t.Skip("no Git Bash here to make a .lnk link")
			}
			// The control: a fixture Git Bash does not read through would
			// pass the refusal off as a finding.
			if got, ok := gitBash(t, dir, "cat "+operand); ok && !strings.Contains(got, secret) {
				t.Fatalf("Git Bash printed %q, want the key: not a link it follows", got)
			}
			code, stdout, stderr := drive(t, bashCall(t, "cat "+operand, dir))
			refusedUnsettled(t, code, stdout, stderr)
		})
	}
	// The precision the check costs: none of these opens a key under Git
	// Bash, a native link is read as what it names, and an ordinary shortcut
	// lacks the read-only attribute Git Bash's own `.lnk` carries.
	for _, operand := range []string{"nosuch/x", "file.txt/x", "NO", "DANG", "DANG/x", "SC", "SCD/key.txt"} {
		t.Run("cat "+operand, func(t *testing.T) {
			if got, ok := gitBash(t, dir, "cat "+operand); ok && strings.Contains(got, secret) {
				t.Fatalf("Git Bash printed the key: %q", got)
			}
			allowed(t, bashCall(t, "cat "+operand, dir))
		})
	}
}

// A `..` after a junction: Git Bash reads k/key.txt through it, and Go's
// EvalSymlinks reports the junction as missing, so before Q304 the hook
// scanned ./key.txt and the key crossed (run 49189738077).
func TestOnWindowsADotDotAfterAJunctionIsRefused(t *testing.T) {
	bashShell(t)
	dir := linkFixture(t)
	if out, err := exec.Command("cmd", "/c", "mklink", "/j", filepath.Join(dir, "J"), filepath.Join(dir, "k", "deep")).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v %s", err, out)
	}
	if got, ok := gitBash(t, dir, "cat J/../key.txt"); ok && !strings.Contains(got, secret) {
		t.Fatalf("Git Bash printed %q, want the key: not a link it follows", got)
	}
	code, stdout, stderr := drive(t, bashCall(t, "cat J/../key.txt", dir))
	refusedUnsettled(t, code, stdout, stderr)
}
