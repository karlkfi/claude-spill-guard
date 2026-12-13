package hook

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// linkFixture is the row's tree: a key under k/, a clean ./key.txt beside it,
// a credentials file no rule matches and an ordinary ./credentials, and links
// that put a `..` somewhere filepath.Clean does not.
func linkFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	plant(t, dir, "k/key.txt", "AWS_ACCESS_KEY_ID="+secret+"\n")
	plant(t, dir, "k/deep/.keep", "")
	plant(t, dir, "key.txt", "PORT=3000\n")
	plant(t, dir, ".aws/sso/.keep", "")
	plant(t, dir, ".aws/credentials", "PORT=3000\n")
	plant(t, dir, "credentials", "PORT=3000\n")
	plant(t, dir, "F", "PORT=3000\n")
	for name, target := range map[string]string{
		"Z":    "k/deep",
		"L":    ".aws/sso",
		"D":    "nowhere",
		"LOOP": "LOOP",
	} {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Skipf("no symlink here: %v", err)
		}
	}
	return dir
}

// Each `cat` below was driven under bash 5.3.15 over the same tree, and each
// one with a link before its `..` prints what the hook must refuse. The
// absolute spelling was already right, because nothing cleaned it.
func TestADotDotAfterALinkIsTakenWhereTheLinkLeads(t *testing.T) {
	dir := linkFixture(t)
	t.Setenv("HOME", dir)
	bashShell(t)
	for _, tc := range []struct{ command, want string }{
		{"cat Z/../key.txt", "aws-access-key-id"},
		{"cd Z && cat ../key.txt", "aws-access-key-id"},
		{"cat " + filepath.ToSlash(dir) + "/Z/../key.txt", "aws-access-key-id"},
		{"cat ~/Z/../key.txt", "aws-access-key-id"},
		{"cat L/../credentials", "an AWS credentials file"},
		{"cat Z/../*.txt", "aws-access-key-id"},
		// The control: no link before the `..`, so the lexical reading was right.
		{"cat k/../k/key.txt", "aws-access-key-id"},
	} {
		t.Run(tc.command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, tc.command, dir))
			if code != 0 {
				t.Fatalf("exit code = %d (stderr %q)", code, stderr)
			}
			if stdout == "" {
				t.Fatalf("allowed in silence, want a block naming %q (stderr %q)", tc.want, stderr)
			}
			if reason := reasonOf(t, stdout); !strings.Contains(reason, tc.want) {
				t.Errorf("reason = %q, want it to name %q", reason, tc.want)
			}
		})
	}
}

// What bash meets when the head does not resolve, kept: it opens nothing, so
// these must not fall back to the cleaned ./key.txt. A dangling link sends
// nothing and stays silent; a loop is an error nothing here can read past and
// stays a coverage record, as it is without the `..`.
func TestADotDotAfterALinkThatDoesNotResolveOpensWhatBashOpens(t *testing.T) {
	dir := linkFixture(t)
	bashShell(t)
	plant(t, dir, "key.txt", "AWS_ACCESS_KEY_ID="+secret+"\n")
	for _, command := range []string{"cat D/../key.txt", "cat D"} {
		t.Run(command, func(t *testing.T) {
			if runtime.GOOS == "windows" && strings.Contains(command, "..") {
				t.Skip("Win32 cleans `..` before the link, so the open reaches key.txt where Git Bash reads nothing: Q304")
			}
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			if code != 0 || stdout != "" || stderr != "" {
				t.Errorf("got exit %d, stdout %q, stderr %q, want silence", code, stdout, stderr)
			}
		})
	}
	// A file named with a trailing slash is ENOTDIR to the open, as it is to
	// bash, rather than the file. `cat F` is the control in the test above's
	// shape: the slash is the only difference.
	for _, command := range []string{"cat LOOP/../key.txt", "cat LOOP", "cat k/key.txt/",
		"cat " + dir + "/k/key.txt/", "cat Z/../key.txt/"} {
		t.Run(command, func(t *testing.T) {
			if runtime.GOOS == "windows" && command == "cat LOOP/../key.txt" {
				t.Skip("Win32 cleans `..` before the link, so the open reaches key.txt where Git Bash fails: Q304")
			}
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			deferred(t, code, stdout, stderr)
		})
	}
	// A pattern in the head has no path to resolve, and bash reads k/key.txt
	// through it. The glob walker refuses it first; this keeps it refused
	// rather than read as the clean ./key.txt.
	t.Run("cat Z*/../key.txt", func(t *testing.T) {
		plant(t, dir, "key.txt", "PORT=3000\n")
		code, stdout, stderr := drive(t, bashCall(t, "cat Z*/../key.txt", dir))
		if reason := refusedUnsettled(t, code, stdout, stderr); !strings.Contains(reason, "glob") {
			t.Errorf("coverage reason = %q, want it to name the glob", reason)
		}
	})
}
