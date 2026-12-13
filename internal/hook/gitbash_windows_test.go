package hook

import (
	"path/filepath"
	"strings"
	"testing"
)

// gitBashSpelling is how Git Bash names a Windows path: `C:\x\y` is `/c/x/y`.
func gitBashSpelling(t *testing.T, p string) string {
	t.Helper()
	vol := filepath.VolumeName(p)
	if len(vol) != 2 || vol[1] != ':' {
		t.Fatalf("%s is not on a drive letter", p)
	}
	return "/" + strings.ToLower(vol[:1]) + filepath.ToSlash(p[len(vol):])
}

// The cwd is elsewhere, so a path joined to it finds nothing and only the
// drive spelling's own file can block.
func TestOnWindowsAGitBashDriveSpellingIsTheFileItNames(t *testing.T) {
	dir, name := planted(t)
	posix := gitBashSpelling(t, dir)
	for _, command := range []string{
		"cat " + posix + "/" + name,
		"cd " + posix + " && cat " + name,
		"env -C " + posix + " cat " + name,
	} {
		t.Run(command, func(t *testing.T) {
			if reason := denyReason(t, bashCall(t, command, t.TempDir())); !strings.Contains(reason, "aws-access-key-id") {
				t.Errorf("reason = %q, want it to name aws-access-key-id", reason)
			}
		})
	}
}

// Git Bash's `/tmp` is wherever its mount table puts it, which nothing here
// reads, so the reader is refused toward the filter rather than allowed.
func TestOnWindowsAPathRootedOutsideADriveIsRefusedTowardTheFilter(t *testing.T) {
	for _, command := range []string{"cat /tmp/deploy.env", "cd /tmp && cat deploy.env"} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, t.TempDir()))
			refusedUnsettled(t, code, stdout, stderr)
		})
	}
}

// The answer Unix gives a device operand: a record, and the call proceeds.
func TestOnWindowsDevNullIsTheDeviceItIsOnUnix(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "f.txt", "nothing here\n")
	for _, command := range []string{
		"cat /dev/null",
		"cat < /dev/null",
		"grep x f.txt /dev/null",
		"diff /dev/null f.txt",
		"cat f.txt - </dev/null",
		`cd "$X" && cat /dev/null`,
	} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			deferred(t, code, stdout, stderr)
		})
	}
}

// Git Bash expands `~` from HOME and falls back to USERPROFILE only when HOME
// is unset, so a HOME of either spelling is the one read.
func TestOnWindowsATildeIsHOMEWhereItDiffersFromUSERPROFILE(t *testing.T) {
	dir, name := planted(t)
	t.Setenv("USERPROFILE", t.TempDir())
	for _, home := range []string{dir, gitBashSpelling(t, dir)} {
		t.Run(home, func(t *testing.T) {
			t.Setenv("HOME", home)
			if reason := denyReason(t, bashCall(t, "cat ~/"+name, t.TempDir())); !strings.Contains(reason, "aws-access-key-id") {
				t.Errorf("reason = %q, want it to name aws-access-key-id", reason)
			}
		})
	}
}

// `env -C /` lands in Git Bash's root, where dev/stderr is the device, so the
// tee copies grep's output around the filter.
func TestOnWindowsACopyAroundTheFilterFromTheGitBashRootIsRefused(t *testing.T) {
	denyReason(t, bashCall(t, "grep -rn foo . | env -C / tee dev/stderr | spill-guard filter", t.TempDir()))
}
