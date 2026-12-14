package hook

import "testing"

// Every row is what Claude Code opened on windows-latest, read from which of
// several planted files reached the API (Q305).
func TestTheHarnessPathIsWhatClaudeCodeOpenedOnWindows(t *testing.T) {
	const onD, onC = `D:\w\project`, `C:\w\project`
	for _, tc := range []struct{ p, cwd, want string }{
		{"/c/q305b/probe.txt", onD, `C:\q305b\probe.txt`},
		{"/D/q305b/probe.txt", onC, `D:\q305b\probe.txt`},
		{"/c/../q305b/probe.txt", onD, `C:\q305b\probe.txt`},
		{"/c/x/../q305b/probe.txt", onD, `C:\q305b\probe.txt`},
		{"/c/q305b", onD, `C:\q305b`},
		{"/q305b/probe.txt", onD, `D:\q305b\probe.txt`},
		{"/q305b/probe.txt", onC, `C:\q305b\probe.txt`},
		{`\q305b\probe.txt`, onD, `D:\q305b\probe.txt`},
		{"/cd/q305b/probe.txt", onD, `D:\cd\q305b\probe.txt`},
		{"/c", onD, `D:\c`},
		{`\c\q305b\probe.txt`, onD, `D:\c\q305b\probe.txt`},
		{`\c\q305b\probe.txt`, onC, `C:\c\q305b\probe.txt`},
		{`\C\q305b\probe.txt`, onD, `D:\C\q305b\probe.txt`},
		{`/c\q305b\probe.txt`, onD, `D:\c\q305b\probe.txt`},
		{`/c/q305b\probe.txt`, onD, `C:\q305b\probe.txt`},
		{"D:q305b/probe.txt", onD, `D:\w\project\q305b\probe.txt`},
		{"c:q305b/probe.txt", onC, `C:\w\project\q305b\probe.txt`},
		// What spliced nothing, or needs nothing, is left as written.
		{"C:q305b/probe.txt", onD, "C:q305b/probe.txt"},
		{`C:\q305b\probe.txt`, onD, `C:\q305b\probe.txt`},
		{"q305b/probe.txt", onD, "q305b/probe.txt"},
		{`\\server\share\k.txt`, onD, `\\server\share\k.txt`},
		{"/q305b/probe.txt", "", "/q305b/probe.txt"},
	} {
		if got := windowsHarnessPath(tc.p, tc.cwd); got != tc.want {
			t.Errorf("windowsHarnessPath(%q, %q) = %q, want %q", tc.p, tc.cwd, got, tc.want)
		}
	}
}
