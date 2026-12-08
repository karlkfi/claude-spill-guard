package hook

import (
	"os"
	"path/filepath"
	"testing"
)

// The filename keeps this to GOOS=windows, so a green run elsewhere says
// nothing about it. The `test` job's windows leg requires its PASS line.
func TestOnWindowsAnExistingBashIsTheToolShell(t *testing.T) {
	for _, tc := range []struct {
		name   string
		file   string
		exists bool
		want   bool
	}{
		{"bash.exe", "bash.exe", true, true},
		// Git for Windows' sh.exe is bash in POSIX mode, and whether that mode
		// globs as glob.go expands is unmeasured.
		{"sh.exe", "sh.exe", true, false},
		{"a bash.exe that is not there", "bash.exe", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The directory holds `bash` so that sh.exe passes shellNames and
			// is refused on its base name.
			dir := filepath.Join(t.TempDir(), "git-bash")
			if err := os.Mkdir(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, tc.file)
			if tc.exists {
				if err := os.WriteFile(path, nil, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("CLAUDE_CODE_SHELL", "")
			t.Setenv("SHELL", path)
			if got := toolShellIsBash(); got != tc.want {
				t.Errorf("toolShellIsBash() = %v, want %v for SHELL=%s", got, tc.want, path)
			}
		})
	}
}
