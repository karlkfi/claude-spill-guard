package hook

import (
	"strings"
	"testing"
)

// A bare `exec` opens its `<` targets on the shell itself, and each command here
// then prints deploy.env through the descriptor or stdin it left open: under
// both shells, except the last, which bash 5.3.15 leaves empty and zsh 5.9 prints.
func TestAFileABareExecOpensIsRead(t *testing.T) {
	for _, shell := range []string{"bash", "zsh"} {
		t.Run(shell, func(t *testing.T) {
			shellNamed(t, shell)
			dir, name := planted(t)
			for _, command := range []string{
				`exec 3<` + name + `; cat <&3`,
				`exec <` + name + `; cat`,
				`exec 3< ` + name + ` 4>/dev/null; read -u3 L; echo "$L"`,
				`exec 3<` + name + `; echo $(<&3)`,
			} {
				t.Run(command, func(t *testing.T) {
					code, stdout, stderr := drive(t, bashCall(t, command, dir))
					if code != 0 {
						t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
					}
					if reason := reasonOf(t, stdout); !strings.Contains(reason, "aws-access-key-id") {
						t.Errorf("reason does not name the rule: %q", reason)
					}
				})
			}
		})
	}
}

func TestABareExecWithNoKeyInWhatItOpensIsSilent(t *testing.T) {
	bashShell(t)
	dir := t.TempDir()
	plant(t, dir, "clean.txt", "nothing here\n")
	for _, command := range []string{
		`exec 3<clean.txt; cat <&3`,
		`exec 3>out.txt; echo hi >&3`,
		`exec 2>/dev/null; cat clean.txt`,
		`exec 3<&0`,
	} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			if code != 0 || stdout != "" || stderr != "" {
				t.Errorf("got exit %d, stdout %q, stderr %q; want a silent allow", code, stdout, stderr)
			}
		})
	}
}
