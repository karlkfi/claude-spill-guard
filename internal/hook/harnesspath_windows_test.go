package hook

import (
	"path/filepath"
	"strings"
	"testing"
)

// rootedSpellings are the ways Claude Code was driven to name a file on the
// working directory's drive without naming the drive. The working directory
// is elsewhere on that drive, so a path joined to it finds nothing and only
// the file the harness opens can block.
func rootedSpellings(t *testing.T, dir, name string) []string {
	t.Helper()
	full := filepath.Join(dir, name)
	rooted := full[len(filepath.VolumeName(full)):]
	return []string{
		gitBashSpelling(t, full),
		rooted,
		filepath.ToSlash(rooted),
	}
}

func TestOnWindowsAPromptRootedAtADriveScansTheFileTheHarnessSplices(t *testing.T) {
	dir, name := planted(t)
	cwd := t.TempDir()
	for _, spelling := range rootedSpellings(t, dir, name) {
		t.Run(spelling, func(t *testing.T) {
			code, stdout, stderr := drive(t, `{"hook_event_name":"UserPromptSubmit","cwd":`+
				quote(t, cwd)+`,"prompt":`+quote(t, "summarise @"+spelling)+`}`)
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if reason := reasonOf(t, stdout); !strings.Contains(reason, "aws-access-key-id") {
				t.Errorf("reason = %q, want it to name aws-access-key-id", reason)
			}
		})
	}
}

// `C:deploy.env` with the working directory on C: is the working directory's
// file, as the harness spliced it.
func TestOnWindowsADriveRelativePromptTokenIsTheWorkingDirectorysFile(t *testing.T) {
	dir, name := planted(t)
	token := filepath.VolumeName(dir) + name
	code, stdout, stderr := drive(t, `{"hook_event_name":"UserPromptSubmit","cwd":`+
		quote(t, dir)+`,"prompt":`+quote(t, "summarise @"+token)+`}`)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if reason := reasonOf(t, stdout); !strings.Contains(reason, "aws-access-key-id") {
		t.Errorf("reason = %q, want it to name aws-access-key-id", reason)
	}
}

// The Grep tool's payload carries every spelling as written, `/c/…` included,
// and the tool searches the file the other two surfaces open.
func TestOnWindowsAGrepPathRootedAtADriveIsTheFileTheToolSearches(t *testing.T) {
	dir, name := planted(t)
	cwd := t.TempDir()
	for _, spelling := range rootedSpellings(t, dir, name) {
		t.Run(spelling, func(t *testing.T) {
			payload := grepToolCall(t, cwd, map[string]string{
				"pattern": "AWS", "path": spelling, "output_mode": "content"})
			if reason := denyReason(t, payload); !strings.Contains(reason, "aws-access-key-id") {
				t.Errorf("reason = %q, want it to name aws-access-key-id", reason)
			}
		})
	}
}

// Claude Code hands the hook `\x` as written and reads it from the working
// directory's drive, where before this deferred it as relative.
func TestOnWindowsAReadRootedWithoutADriveIsTheFileTheToolReads(t *testing.T) {
	dir, name := planted(t)
	cwd := t.TempDir()
	for _, spelling := range rootedSpellings(t, dir, name)[1:] {
		t.Run(spelling, func(t *testing.T) {
			payload := `{"hook_event_name":"PreToolUse","tool_name":"Read","cwd":` +
				quote(t, cwd) + `,"tool_input":{"file_path":` + quote(t, spelling) + `}}`
			if reason := denyReason(t, payload); !strings.Contains(reason, "aws-access-key-id") {
				t.Errorf("reason = %q, want it to name aws-access-key-id", reason)
			}
		})
	}
}
