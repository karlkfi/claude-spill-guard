package hook

import (
	"slices"
	"strings"
	"testing"
)

// The corpus, in both directions.
//
// This rule matches no bytes, so it has no file in testdata/corpus/ -- what
// stands in for the clean corpus is the second table, and its entries are the
// shapes a week of real sessions actually wrote. All 18 `env` calls in the
// seven days to 2026-08-31 were filtered, and the row that filed this says
// why that matters more than the positives: a guard that fires on the careful
// form teaches the session to stop being careful, which is worse than no guard.
var (
	dumps = []string{
		"env",
		"printenv",
		"genv",
		"gprintenv",
		"set",
		"export",
		"export -p",
		"declare -p",
		"typeset -p",
		"/usr/bin/env",
		"cd /tmp && env",
		"env > vars.txt",
		"env; echo done",
		"echo $(env)",
		`python3 -c "print(dict(os.environ))"`,
		`python3 -c 'print(os.environ)'`,
		`node -e "console.log(process.env)"`,
		`python3 -c "import os; e=dict(os.environ); print(e)"`,
	}
	// Every entry here is a command that names or filters, and none of them
	// writes the environment where the model reads it.
	filtered = []string{
		"env | cut -d= -f1",
		"env | grep -E '^CCTEST_'",
		"env | wc -l",
		"env | sort | head -20",
		"printenv PATH",
		"printenv PATH HOME",
		"env FOO=1 make",
		"env -i sh -c 'echo hi'",
		"set -euo pipefail",
		"set -e",
		"declare -p PATH",
		"export FOO=1",
		"echo hi",
		`python3 -c "print(os.environ['PATH'])"`,
		`python3 -c "print(os.environ.get('PATH'))"`,
		`node -e "console.log(process.env.PATH)"`,
		`node -e "console.log(process.env['PATH'])"`,
		`python3 -c "import os,subprocess; subprocess.run(['true'], env={**os.environ, 'K': '1'})"`,
		`python3 -c "import os,subprocess; subprocess.run(['true'], env=dict(os.environ, K='1'))"`,
		"python3 -c \"import os,subprocess\nenv=dict(os.environ); env['K']='1'\nsubprocess.run(['true'], env=env)\"",
	}
)

func TestAnEnvironmentDumpIsRefusedOnItsShape(t *testing.T) {
	for _, command := range append(slices.Clone(dumps), "$(true) env", "$(true) $(true) env", "X=<(echo a) env") {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, t.TempDir()))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if got := verdictOf(t, stdout); got != "deny" {
				t.Errorf("permissionDecision = %q, want deny", got)
			}
		})
	}
}

// The half that decides whether this rule is worth having. A deny here is not
// a false positive to be traded off -- it is the rule doing the thing the row
// says is worse than doing nothing.
func TestTheFilteredFormsAreNotRefused(t *testing.T) {
	for _, command := range filtered {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := drive(t, bashCall(t, command, t.TempDir()))
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
			}
			if stdout != "" {
				t.Errorf("stdout = %q, want nothing -- this call carries no "+
					"secret and dumps nothing, so nothing should be written",
					stdout)
			}
		})
	}
}

// A deny that only says no costs a turn and teaches nothing. The whole
// argument for denying rather than asking is that the model can apply what the
// reason names, so the reason has to name it.
func TestTheRefusalNamesTheFilteredForm(t *testing.T) {
	_, stdout, _ := drive(t, bashCall(t, "env", t.TempDir()))
	reason := reasonOf(t, stdout)
	for _, want := range []string{"printenv PATH HOME", "env | cut -d= -f1", "${FOO:+set}"} {
		if !strings.Contains(reason, want) {
			t.Errorf("the reason does not name %q: %q", want, reason)
		}
	}
	// The whole reason, not a prefix and not a substring. decide() is what
	// prepends the opener, so a body carrying its own arrives doubled -- and
	// every assertion around this one passes either way, because HasPrefix and
	// Contains are both satisfied by `spill-guard: blocked. spill-guard:
	// blocked. a "env" here ...`, which is what shipped until the binary was
	// driven. Equality is what has nowhere for a second copy to hide, and it
	// is not brittle here because both sides are this package's own code: the
	// assertions above are what pin the text, and this pins the composition.
	if want := blockedLead + dumped("env"); reason != want {
		t.Errorf("the reason is not the body with one opener on it:\n got %q\nwant %q",
			reason, want)
	}
	// Not failed()'s sentence. That one says the scan could not be completed,
	// which is not why the call was refused; a reader who meets it goes looking
	// for a scan that broke.
	if strings.Contains(reason, "could not be completed") {
		t.Errorf("the reason reads as a scan that failed: %q", reason)
	}
}

// The hatch reaches this refusal like any other block. A session that has said
// out loud why it needs the dump gets a confirmation rather than a wall, which
// is what keeps the control proportionate to a threat model of accident.
func TestTheOverrideDowngradesAShapeRefusal(t *testing.T) {
	code, stdout, stderr := drive(t, bashCall(t,
		`SPILL_GUARD_OVERRIDE="checking what the harness injects" env`, t.TempDir()))
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %q)", code, stderr)
	}
	if got := verdictOf(t, stdout); got != "ask" {
		t.Errorf("permissionDecision = %q, want ask", got)
	}
	reason := reasonOf(t, stdout)
	if !strings.Contains(reason, "env | cut -d= -f1") {
		t.Errorf("the confirmation does not name the filtered form: %q", reason)
	}
	// A confirmation that also says "blocked" is telling the person being
	// asked two different things about what happened to their call.
	if strings.Contains(reason, blockedLead) {
		t.Errorf("the confirmation reads as a block: %q", reason)
	}
}

// The discriminator in an inline script is the character after the object, so
// these are the cases that decide it. Driven through the function rather than
// the hook because the hook cannot show which of the two spellings matched.
func TestWholeEnvironmentSeparatesTheMapFromOneVariable(t *testing.T) {
	for _, tc := range []struct {
		script string
		want   bool
	}{
		{"print(dict(os.environ))", true},
		{"print(os.environ)", true},
		{"console.log(process.env)", true},
		{"import os,json;print(json.dumps(dict(os.environ)))", true},
		{"print(os.environ['PATH'])", false},
		{"print(os.environ.get('PATH'))", false},
		{"console.log(process.env.PATH)", false},
		{"console.log(process.env['PATH'])", false},
		{"print('nothing here')", false},
		// One reference either way in the same script: the map still crosses.
		{"print(os.environ['PATH']);print(os.environ)", true},
	} {
		if got := wholeEnvironment(tc.script); got != tc.want {
			t.Errorf("wholeEnvironment(%q) = %v, want %v", tc.script, got, tc.want)
		}
	}
}

// A copy of os.environ handed to a child as its environment is the careful
// form (Q295): the first five are the shapes this machine's traffic took, and
// the rest are a copy that reaches somewhere else, or one this cannot place.
func TestACopyHandedToAChildIsNotADump(t *testing.T) {
	for _, tc := range []struct {
		script string
		want   bool
	}{
		{"p=subprocess.run(cmd,input=d,capture_output=True,text=True,env={**os.environ,'K':ws})", false},
		{"p=subprocess.run(cmd,cwd=ws,env=dict(os.environ,K=ws))", false},
		{"env=dict(os.environ); env['K']=os.getcwd()\nr=subprocess.run(cmd, env=env)", false},
		{"def f():\n    env = dict(os.environ, K=ws)\n    p = subprocess.run(cmd, env=env)\n", false},
		{"env=dict(os.environ,A=\"4\",B=\"0\")\np=subprocess.Popen(cmd,env=env)", false},
		{"subprocess.check_output(cmd, env={**os.environ})", false},

		{"e=dict(os.environ)\nprint('n', len(e))", true},
		{"e=dict(os.environ); print(e)", true},
		{"env=dict(os.environ); subprocess.run(cmd, env=env); print(env)", true},
		{"env=dict(os.environ); other=env", true},
		{"env=dict(os.environ)\nenv=1\nprint(env)", true},
		{"env=dict(os.environ); subprocess.run(cmd, env=env); print(locals())", true},
		{"print(dict(env=dict(os.environ)))", true},
		{"print(env={**os.environ})", true},
		{"f(env=dict(os.environ))", true},
		{"subprocess.run(cmd, env={**os.environ, 'K': str(os.environ)})", true},
		{"x = 1 if a else dict(os.environ)", true},
		{"self.env = dict(os.environ); print(self.env)", true},
		{"print('subprocess.run(cmd, env={**os.environ})')", true},
		{"env = dict(os.environ) # copy\nsubprocess.run(cmd, env=env)", true},
		// A use inside a string prints the copy as surely as one outside it,
		// and an f-string nesting its own quote must not hide the next line.
		{"e=dict(os.environ)\nsubprocess.run(cmd, env=e)\nprint(f\"env: {e}\")", true},
		{"e=dict(os.environ)\nsubprocess.run(cmd, env=e)\nprint(f\"{'\"'}\")\nprint(e)", true},
		{"e=dict(os.environ)\nsubprocess.run(cmd, env=e)\nprint(f\"{'\"'}\")\nprint(locals())", true},
		// The callee as the call spells it: a bare or aliased name can be local.
		{"def run(env=None): print(env)\nrun(env=dict(os.environ))", true},
		{"call=lambda env: print(env)\ncall(env={**os.environ})", true},
		{"sp.check_output(cmd, env={**os.environ})", true},
	} {
		if got := wholeEnvironment(tc.script); got != tc.want {
			t.Errorf("wholeEnvironment(%q) = %v, want %v", tc.script, got, tc.want)
		}
	}
}

// A dump inside a pipeline is the careful form and a dump at the end of one is
// not, which is the whole of what Segment.Pipe is read for here. The second
// arm is the one no plausible session writes and the one a rule keyed on
// position has to get right anyway.
func TestPositionInThePipelineDecidesIt(t *testing.T) {
	for command, wantRefused := range map[string]bool{
		"env | cut -d= -f1":       false,
		"cat /etc/hosts | env":    true,
		"env | cut -d= -f1 | env": true,
		// A stage after the dump is a filter only where the dump's stdout
		// reaches it; each of these puts it on stderr, which the tool returns.
		"env >&2 | cut -d= -f1":            true,
		"env >/dev/stderr | cut -d= -f1":   true,
		"{ env >&2; } | cut -d= -f1":       true,
		"{ env; } >&2 | cut -d= -f1":       true,
		"(env) >&2 | cut -d= -f1":          true,
		"(env >&2) | cut -d= -f1":          true,
		"{ export -p >&2; } | cut -d= -f1": true,
		"{ printenv; } >&2 | cut -d= -f1":  true,
		"env 2>&1 | cut -d= -f1":           false,
		"env >&2 2>&1 | cut -d= -f1":       true,
		"{ env; } | cut -d= -f1":           false,
		"(env) | cut -d= -f1":              false,
		// A stage between the dump and the filter that copies it around (Q258).
		"env | tee /dev/stderr | cut -d= -f1":                           true,
		"env | cat >&2 | cut -d= -f1":                                   true,
		"genv | tee /dev/stderr | cut -d= -f1":                          true,
		"genv | cut -d= -f1":                                            false,
		"env | tee vars.txt | cut -d= -f1":                              true,
		"env > vars.txt | cut -d= -f1":                                  true,
		"env | tee /tmp/vars.txt | cut -d= -f1":                         true,
		"env | tee -a /tmp/vars.txt | cut -d= -f1":                      true,
		"env > /tmp/vars.txt | cut -d= -f1":                             true,
		"env | dd of=/tmp/vars.txt status=none | cut -d= -f1":           true,
		"cd /tmp && env | tee vars.txt | cut -d= -f1":                   true,
		"env | tee /dev/null /dev/stdout | cut -d= -f1":                 false,
		"env | sort | cut -d= -f1":                                      false,
		"env | tee /dev/null | cut -d= -f1":                             false,
		"env | cut -d= -f1 | tee /dev/stderr":                           false,
		"env | grep -v ^PATH= 2>&1 | cut -d= -f1":                       false,
		"env 2>err.log | cut -d= -f1":                                   false,
		"env | sort 2>err.log | cut -d= -f1":                            false,
		"env | grep -i -E 'claude|tmpdir' | sed 's/=.*/=<set>/' | sort": false,
		// An under-fire, kept so the line above is never refused.
		"env | sed 'w /dev/stderr' | cut -d= -f1": false,
		// A `<(…)` body reads the stage's stdin, which is the dump (Q264).
		"env | grep -f <(cat >&2) | cut -d= -f1":      true,
		"env | grep -f <(cat 1<>o.log) | cut -d= -f1": true,
		"env | grep -f <(echo n) | cut -d= -f1":       false,
		// Refused on a target the lexer reads as `>`, not on the body; pinned
		// so a change to how `> >(` lexes cannot allow it unseen (Q279).
		"env > >(cat >&2) | cut -d= -f1": true,
		// A substitution on any stage reads the stage's stdin, the last
		// stage's included, and one in a word is read from the word (Q274).
		"env | cut -d$(tee /dev/stderr) -f1 | sort": true,
		`env | cut -d"$(cat >&2)" -f1 | sort`:       true,
		"env | cut -d`cat >&2` -f1 | sort":          true,
		`env | cut -d"${ cat >&2; }" -f1 | sort`:    true,
		`env | cut -d"${| cat >&2; }" -f1 | sort`:   true,
		`env | cut -d"$(cat >&2)" -f1`:              true,
		"env | cut -d$(cat >&2) -f1":                true,
		"env | cut -d= -f1 <(cat >&2)":              true,
		"env | cut -d= -f$(echo 1) | sort":          false,
		`env | cut -d= -f"$(echo 1)"`:               false,
		`env | grep "^$(whoami)" | cut -d= -f1`:     false,
		`env | cut -d= -f"$((0+1))"`:                false,
		// Quoting is read from the command, not from the word it leaves.
		`env | grep -v "a'$(cat >&2)'b" | cut -d= -f1`:       true,
		`env | cut -d$(echo "$(cat >&2)") -f1 | sort`:        true,
		"env | cut -d= -f$(echo `cat >&2`) | sort":           true,
		`env | cut -d= -f"$(( $(cat >&2; echo 1) ))" | sort`: true,
		`env | cut -d= -f"$(( '$(cat >&2)' ))" | sort`:       true,
		`env | grep -v '$(cat >&2)' | cut -d= -f1`:           false,
		`env | grep -v $'$(cat >&2)' | cut -d= -f1`:          false,
		"env | grep -v '`cat >&2`' | cut -d= -f1":            false,
		// A group as a later stage is read whole, though a `;` in it renumbers
		// the stages behind it (Q275).
		"env | { tee /dev/stderr; } | cut -d= -f1":            true,
		"env | { cat >&2; } | cut -d= -f1":                    true,
		"env | { cat; } >&2 | cut -d= -f1":                    true,
		"env | { head -c0; tee /dev/stderr; } | cut -d= -f1":  true,
		"env | ( head -c0; cat >&2 ) | cut -d= -f1":           true,
		"env | { cut -d= -f1; }":                              false,
		"env | { cut -d= -f1; } | sort":                       false,
		"env | ( cut -d= -f1; true ) | sort":                  false,
		"env | cut -d= -f1; ( tee /dev/stderr; true ) | sort": false,
		"env | cut -d$(echo =) -f1":                           false,
		// A dump in a group of its own is judged as that group, one level
		// out, whichever stage the group is (Q284).
		"{ env; } | { tee /dev/stderr; } | cut -d= -f1":                 true,
		"{ env; } | { cat >&2; } | cut -d= -f1":                         true,
		"{ env; } | ( tee /dev/stderr ) | cut -d= -f1":                  true,
		"(env) | { tee /dev/stderr; } | cut -d= -f1":                    true,
		"true | { env; } | { tee /dev/stderr; } | cut -d= -f1":          true,
		"true | (env; true) | { tee /dev/stderr; } | cut -d= -f1":       true,
		"{ env; true; } | { tee /dev/stderr; } | cut -d= -f1":           true,
		"{ env; } | { true; tee /dev/stderr; } | cut -d= -f1":           true,
		"{ env; } | { tee /dev/stderr; } | { cut -d= -f1; }":            true,
		"{ { env; } | { tee /dev/stderr; }; } | cut -d= -f1":            true,
		"{ { env; } | { tee /dev/stderr; } | cut -d= -f1; }":            true,
		"{ env | tee /dev/stderr; } | cut -d= -f1":                      true,
		"for x in 1; do env; done | { tee /dev/stderr; } | cut -d= -f1": true,
		"true | { env; } >&2 | cut -d= -f1":                             true,
		"(env); cut -d= -f1 /dev/null":                                  true,
		"{ (env); }":                                                    true,
		"{ env; } | { cut -d= -f1; }":                                   false,
		"(env) | (cut -d= -f1)":                                         false,
		"{ env; } | ( cut -d= -f1 )":                                    false,
		"{ env; } | { sort; } | cut -d= -f1":                            false,
		"{ env; true; } | cut -d= -f1":                                  false,
		"(env; true) | cut -d= -f1":                                     false,
		"true | { env; } | cut -d= -f1":                                 false,
		"true | { env; } | { cut -d= -f1; }":                            false,
		"true | (env; true) | cut -d= -f1":                              false,
		"for x in 1; do env; done | cut -d= -f1":                        false,
		"true | for x in 1; do env; done | cut -d= -f1":                 false,
		"if true; then env; fi | cut -d= -f1":                           false,
		"{ env | cut -d= -f1; } | { tee /dev/stderr; } | cut -d= -f1":   false,
		"{ { env; } | cut -d= -f1; }":                                   false,
		"{ { env; }; } | cut -d= -f1":                                   false,
		"{ env > /dev/null; } | cut -d= -f1":                            false,
		// A `( … )` has no closer, so whether a `|` follows it is read off
		// the segment after it rather than off any flag of its own.
		"{ ( env ) | tee /dev/stderr; } | cut -d= -f1":              true,
		"{ ( env; true ) | tee /dev/stderr; } | cut -d= -f1":        true,
		"{ ( true; env ) | tee /dev/stderr; } | cut -d= -f1":        true,
		"{ ( env; true ) | { tee /dev/stderr; }; } | cut -d= -f1":   true,
		"( ( env; true ) | tee /dev/stderr ) | cut -d= -f1":         true,
		"{ { env; true; } | tee /dev/stderr; } | cut -d= -f1":       true,
		"{ ( env ); true | sort; } | tee /dev/stderr | cut -d= -f1": true,
		"{ env & true; } | tee /dev/stderr | cut -d= -f1":           true,
		"{ ( env; true ) | cut -d= -f1; } | tee /dev/stderr":        false,
		"{ ( env ); tee /dev/stderr; } | cut -d= -f1":               false,
		// A newline after `|` continues the pipeline.
		"{ env |\ntee /dev/stderr; } | cut -d= -f1": true,
		"env |\n\ntee /dev/stderr | cut -d= -f1":    true,
		"{ env\ntee /dev/stderr; } | cut -d= -f1":   false,
		"env |\ncut -d= -f1":                        false,
		// A body is judged inside its substitution, whatever the command it
		// interrupted does with the words, so `cat <( env ) | cut` is refused
		// as `echo $( env ) | cut` is, an over-fire docs/design/README.md keeps.
		"{ echo $( env ) | tee /dev/stderr; } | cut -d= -f1":    true,
		"echo $( env ) | tee /dev/stderr | cut -d= -f1":         true,
		"echo $(true) $( env ) | tee /dev/stderr | cut -d= -f1": true,
		"echo $( env )": true,
		"cat <( env ) | tee /dev/stderr | cut -d= -f1": true,
		"cat <( env )":                  true,
		"cat <( env ) | cut -d= -f1":    true,
		"( env ) | cut $(echo -d=) -f1": false,
		"{ echo $( env | cut -d= -f1 ) | tee /dev/stderr; } | cut -d= -f1": false,
		// A group as the last stage hands the dump to every command in it, and
		// only the final one writes the tool result.
		"env | { tee /dev/stderr | cut -d= -f1; }":                 true,
		"env | { ( tee /dev/stderr ) | cut -d= -f1; }":             true,
		"env | ( tee /dev/stderr | cut -d= -f1 )":                  true,
		"{ env; } | { ( tee /dev/stderr ) | cut -d= -f1; }":        true,
		"( env ) | { ( tee /dev/stderr ) | cut -d= -f1; }":         true,
		"{ env; } | ( tee /dev/stderr | cut -d= -f1 )":             true,
		"true | { env; } | { tee /dev/stderr | cut -d= -f1; }":     true,
		"{ env; } | { cat >&2 | cut -d= -f1; }":                    true,
		"env | { ( cut -d= -f1 ) | sort; }":                        false,
		"{ env; } | { cut -d= -f1 | sort; }":                       false,
		"( env ) | ( cut -d= -f1 | sort )":                         false,
		"env | { tee /dev/stderr; }":                               false,
		"env | { tee /dev/stderr; true; }":                         true,
		"env | { cat >&2; cut -d= -f1; }":                          true,
		"env | { { tee /dev/stderr | cut -d= -f1; }; }":            true,
		"env | { cat; true; }":                                     false,
		"env | { cut -d= -f1; echo done; }":                        false,
		"env | { cut -d= -f1; tee /dev/stderr; }":                  false,
		"env | if true; then tee /dev/stderr | cut -d= -f1; fi":    true,
		"env | if true; then cut -d= -f1; fi":                      false,
		`env | while read l; do echo "$l" >&2; done | cut -d= -f1`: true,
		`env | while read l; do echo "$l"; done | cut -d= -f1`:     false,
	} {
		t.Run(command, func(t *testing.T) {
			_, stdout, _ := drive(t, bashCall(t, command, t.TempDir()))
			// A reader refused toward the filter is not the dump refused.
			refused := stdout != "" && !strings.Contains(stdout, unsettledMark)
			if refused != wantRefused {
				t.Errorf("refused = %v, want %v (stdout: %q)", refused, wantRefused, stdout)
			}
		})
	}
}
