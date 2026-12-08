package hook

import (
	"strings"
	"testing"
)

const unsettledHead = "a variable stands where the command name does"

// Each of these prints deploy.env under bash 5.3.15, and none of them names the
// program it runs in a way the walk can settle, so `internal/readers` has no row
// to look up and the call would cross with no record of it.
func TestAnUnresolvedVariableAsTheCommandNameIsRecorded(t *testing.T) {
	dir, name := planted(t)
	for _, command := range []string{
		`C=$(command -v cat); $C ` + name,
		`true && V="cat ` + name + `"; $V`,
		`IFS=:; V="cat:` + name + `"; $V`,
		`IFS=" "; V="cat ` + name + `"; $V`,
		`"$@" ` + name,
		`$@ ` + name,
		`$* ` + name,
		`$1 ` + name,
		`A="cat ` + name + `"; B="$A"; $B`,
		`declare V="cat ` + name + `"; $V`,
		`typeset V="cat ` + name + `"; $V`,
		`readonly V="cat ` + name + `"; $V`,
		`V=cat; V+=" ` + name + `"; $V`,
		`${V:-cat} ` + name,
		`N=V; ${!N} ` + name,
		`declare -n R=V; $R ` + name,
		`a=(cat); ${a[0]} ` + name,
		`f() { V="cat ` + name + `"; }; f; $V`,
		`V=; $V""cat ` + name,
		`V=(); $V cat ` + name,
		`V=( ); $V cat ` + name,
		`$X $(true) cat ` + name,
		`${X} $(true) cat ` + name,
		`$* $(true) cat ` + name,
		`$@ $(true) cat ` + name,
		`$1 $(true) cat ` + name,
		"$X `true` cat " + name,
		`command $V ` + name,
		`eval $V ` + name,
	} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			line := deferred(t, code, stdout, stderr)
			if !strings.Contains(line, unsettledHead) {
				t.Errorf("coverage record = %q, want it to say %q", line, unsettledHead)
			}
		})
	}
}

// A `case` subject and a `[[ … ]]` operand reach the walk in command position once
// the reserved word is peeled, and neither runs anything. A variable only in the
// directory leaves a basename with a row, so there is nothing unsettled to record.
func TestAWordThatNamesNoUnsettledCommandIsNotRecorded(t *testing.T) {
	dir := t.TempDir()
	plant(t, dir, "clean.txt", "nothing here\n")
	for _, command := range []string{
		`$H/bin/cat clean.txt`,
		`case $x in a) ;; esac`,
		`[[ $x == y ]]`,
		`if [[ $x == y ]]; then :; fi`,
		`while [[ $x ]]; do :; done`,
		`for i in 1; do case $i in a) ;; esac; done`,
	} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, dir))
			if code != 0 || stdout != "" || stderr != "" {
				t.Errorf("got exit %d, stdout %q, stderr %q; want a silent allow", code, stdout, stderr)
			}
		})
	}
}

// What the walk can settle keeps its verdict: a value the map holds is the
// command, and a variable only in the directory leaves the basename to look up.
func TestASettledCommandNameStillBlocks(t *testing.T) {
	dir, name := planted(t)
	for _, command := range []string{
		`V="cat ` + name + `"; $V`,
		`$H/bin/cat ` + name,
		`V=cat; $V"" ` + name,
		`V=cat; ""$V ` + name,
		`V=cat; ${V}"" ` + name,
		`$V x; cat ` + name,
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
}
