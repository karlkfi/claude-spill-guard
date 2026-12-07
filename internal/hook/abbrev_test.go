package hook

import (
	"strings"
	"testing"
)

// The Q273 table at the hook: a list or program file named by a prefix blocks
// or records as the full spelling does, where the row drove each of the
// blocking arms to no verdict and no record.
func TestAnAbbreviatedLongOptionIsReadAsTheFlag(t *testing.T) {
	dir, name := planted(t)
	writeFile(t, dir, "s.sed", "p\n")
	writeFile(t, dir, "p.awk", "{ print }\n")
	for _, command := range []string{
		"gsort --files0=" + name,
		"sort --files0=" + name,
		"gwc --files0=" + name,
		"sed --fil=s.sed " + name,
		"awk --fil=p.awk " + name,
	} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			if code != 0 || !strings.Contains(reasonOf(t, stdout), name) {
				t.Errorf("exit %d, stdout %q, want a block naming %s (stderr: %q)", code, stdout, name, stderr)
			}
		})
	}
	for _, command := range []string{"gsort --files0=list.txt", "gsort --files0-f list.txt"} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			if reason := deferred(t, code, stdout, stderr); !strings.Contains(reason, "named indirectly") {
				t.Errorf("coverage reason = %q, want it to name the indirection", reason)
			}
		})
	}
}
