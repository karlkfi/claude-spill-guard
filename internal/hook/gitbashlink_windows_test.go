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

// shortcuts writes two ordinary Windows shortcuts in dir, SC.lnk to
// k\deep\key.txt and SCD.lnk to k\deep, which Git Bash does not follow.
func shortcuts(t *testing.T, dir string) {
	t.Helper()
	script := "$w=New-Object -ComObject WScript.Shell; foreach ($p in @(@('SC','k\\deep\\key.txt'),@('SCD','k\\deep'))) " +
		"{ $s=$w.CreateShortcut((Join-Path '" + dir + "' ($p[0]+'.lnk'))); $s.TargetPath=(Join-Path '" + dir + "' $p[1]); $s.Save() }"
	if out, err := exec.Command("powershell", "-NoProfile", "-Command", script).CombinedOutput(); err != nil {
		t.Fatalf("shortcut: %v %s", err, out)
	}
}

// noVerdict is a call the hook neither refused nor blocked. A notice may ride
// along, as it does for a shortcut's own bytes.
func noVerdict(t *testing.T, payload string) {
	t.Helper()
	code, stdout, stderr := drive(t, payload)
	if code != 0 {
		t.Fatalf("exit code = %d (stderr %q)", code, stderr)
	}
	if stdout != "" {
		if _, ok := decision(t, stdout)["hookSpecificOutput"]; ok {
			t.Fatalf("stdout carries a PreToolUse verdict, want none: %q", stdout)
		}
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
	plant(t, dir, "sub/.keep", "")
	sysLink(t, filepath.Join(dir, "sub", "SYS"), "../k/deep")
	for _, args := range [][]string{{"/d", "ND", "SYS"}, {"/d", "ND2", "ND"}, {"/j", "J", filepath.Join(dir, "sub")}} {
		if out, err := exec.Command("cmd", "/c", "mklink", args[0], filepath.Join(dir, args[1]), args[2]).CombinedOutput(); err != nil {
			t.Fatalf("mklink: %v %s", err, out)
		}
	}
	if err := os.Symlink("ND", filepath.Join(dir, "NF2")); err != nil {
		t.Fatal(err)
	}
	// A shortcut WScript.Shell writes is not one Git Bash follows, so only
	// Git Bash can make this kind; the two written here are the precision arms.
	_, lnk := gitBash(t, dir, "ln -s k/deep LNK && ln -s k/deep/key.txt LNKF", "MSYS=winsymlinks:lnk")
	shortcuts(t, dir)
	if !lnk && os.Getenv("CI") != "" {
		t.Fatal("no Git Bash on this runner, so the .lnk arms would skip unseen")
	}

	for _, operand := range []string{"SYS/key.txt", "SYSF", "SYS/*.txt", "NF/key.txt", "ND/key.txt",
		"NF2/key.txt", "ND2/key.txt", "J/SYS/key.txt", "LNK/key.txt", "LNKF", "LNK.lnk/key.txt", "LNKF.lnk"} {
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

// A wildcard Git Bash expands through one of its links names a file the glob
// walk never reaches: filepath.Glob reads SYS as a file and finds LNK only as
// LNK.lnk, so `*/key.txt` matched nothing, and `SYSF*` matched the link file
// itself, whose bytes the hook scanned (run 49225073265, Q310).
func TestOnWindowsAWildcardMatchingAGitBashLinkIsRefused(t *testing.T) {
	bashShell(t)
	for _, tc := range []struct{ name, link, operand string }{
		{"SYS", "sys", "*/key.txt"},
		{"LNK", "lnk", "*/key.txt"},
		{"SYSF", "sys", "SYSF*"},
		{"LNKF", "lnk", "LNKF*"},
		// Git Bash lists LNK.lnk as LNK, and these match only that name:
		// each expanded to the link and printed the key in run 49247734308.
		{"LNK", "lnk", "*K/key.txt"},
		{"LNK", "lnk", "L?K/key.txt"},
		{"LNK", "lnk", "LN[K]/key.txt"},
		{"LNKF", "lnk", "*KF"},
		{"LNKF", "lnk", "LNK?"},
	} {
		t.Run(tc.name+" "+tc.operand, func(t *testing.T) {
			dir := t.TempDir()
			plant(t, dir, "k/deep/key.txt", "AWS_ACCESS_KEY_ID="+secret+"\n")
			target := "k/deep"
			if strings.HasSuffix(tc.name, "F") {
				target = "k/deep/key.txt"
			}
			if tc.link == "sys" {
				sysLink(t, filepath.Join(dir, tc.name), target)
			} else if _, ok := gitBash(t, dir, "ln -s "+target+" "+tc.name, "MSYS=winsymlinks:lnk"); !ok {
				if os.Getenv("CI") != "" {
					t.Fatal("no Git Bash on this runner, so the .lnk arm would skip unseen")
				}
				t.Skip("no Git Bash here to make a .lnk link")
			}
			if got, ok := gitBash(t, dir, "cat "+tc.operand); ok && !strings.Contains(got, secret) {
				t.Fatalf("Git Bash printed %q, want the key: not a link it follows", got)
			}
			code, stdout, stderr := drive(t, bashCall(t, "cat "+tc.operand, dir))
			refusedUnsettled(t, code, stdout, stderr)
		})
	}
	// The cost on a directory of ordinary shortcuts, which Git Bash lists
	// and reads as files: neither wildcard may be refused.
	dir := t.TempDir()
	plant(t, dir, "k/deep/key.txt", "PORT=3000\n")
	shortcuts(t, dir)
	for _, operand := range []string{"*.lnk", "*/key.txt"} {
		t.Run("shortcuts "+operand, func(t *testing.T) {
			noVerdict(t, bashCall(t, "cat "+operand, dir))
		})
	}
}
