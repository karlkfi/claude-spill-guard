# Working in this repo

spill-guard is a Claude Code hook that stops secrets and US Social Security numbers from reaching the API through a session.
It is a static Go binary with an empty supply chain.

The design is in [`docs/design/`](docs/design/) and the scanner is not built yet.
Read `docs/design/README.md` before writing code; read `docs/design/language-choice.md` before re-opening any decision it already measured.

## Layout

| Path | What it is |
|---|---|
| `docs/design/README.md` | The proposed design. Threat model through CI. |
| `docs/design/distribution.md` | The launcher, signed release assets, install channels. |
| `docs/design/language-choice.md` | Why Go, with the measurements. Do not re-litigate. |
| `docs/design/brief.md` | The origin brief, as written. |
| `docs/installing.md` | What the install scripts verify, the `go install` route, and how to read `selftest`. The README keeps the commands and the live check. |
| `docs/development/release-process.md` | Cutting a release: what a person does, and what the tag does. |
| `docs/img/` | The social preview and the mark, as SVG masters and the one PNG rendered from them. [`rendering-images.md`](docs/development/rendering-images.md) says how. |
| `cmd/spill-guard/` | The entry point. `hook`, `filter`, `selftest`, `coverage` and `version`; the rest land with the rows that specify them. |
| `internal/filter/` | The `filter` subcommand: the shipped ruleset over stdin, run as the last stage of a recursive grep. Writes the output when nothing matched and withholds all of it when something did; `--redact` is the exception a session asks for by name. |
| `internal/validate/` | The eight validators, and the one extent. Precision lives here, not in the regex — and so does the only answer to *how far does this run*, which a bounded repeat cannot give past 1,003 bytes. |
| `internal/rules/` | The loader. Decode, merge the project's overrides, compile, and fail closed on anything it cannot settle. |
| `internal/hook/` | The entry Claude Code invokes. Decode a payload, choose what of the call is scannable — including the `@` tokens a prompt carries — encode a verdict. `coverage.go` is the other half: what to do when there is no verdict to reach, and where the gap gets recorded. |
| `internal/scan/` | The pipeline over one buffer. The BOM decode, the binary skip, the literal prefilter, the match loop, findings — and the reason, when it could not read the text. |
| `internal/bash/` | Shell segmentation, ported from `claude-workspace-guard` rather than written. Splits a command string into the simple commands it runs, so a reader's file operands can be found. |
| `internal/readers/` | Which token of a segment is a path. The per-command table, ported from the same upstream; the read/write split is this repo's and is written at each site. `wrappers.go` peels `command`, `nice`, `env`, `sudo` and the rest off the head first, by upstream's grammar. |
| `internal/selftest/` | The `selftest` subcommand. Canary payloads through `hook.Run` in-process, an allowing arm per surface, and a report that says what it cannot establish. |
| `internal/version/` | The release version, set by one `-X` flag. The `version` subcommand and every coverage record read it, so `coverage --since v0.6.0` can tell builds apart. |
| `internal/testvec/` | The loader for `testdata/corpus/vectors/`. Test-only, linked into no binary, and it takes a `TB` rather than `*testing.T` so nothing outside a test imports `testing`. |
| `rules/` | The shipped ruleset, and [`rules/README.md`](rules/README.md) for what each rule turns on. The JSON is data; `embed.go` beside it is the `go:embed` that compiles it in, which has to live here because the directive reaches only its own directory. |
| `testdata/corpus/` | The precision corpus. `clean/` must produce nothing; `planted/` must produce exactly one finding each. `vectors/` is neither: it is the credential-shaped strings the unit tests read. `.github/secret_scanning.yml` is what keeps the whole corpus out of GitHub's push protection; spill-guard has no path arm and refuses these files like any other, which is what `self-scan` accounts for. |
| `scripts/` | The gate scripts CI runs, the three only a workflow can run -- `check-install-scripts.py` in the release workflow, `check-prompt-oracle.py` which re-takes the harness census, `check-hook-harness.py` which drives the plugin through a real `claude` -- and the backlog tooling. `vendor/` is somebody else's code, grouped by source — [`scripts/README.md`](scripts/README.md) says what came from where, and `make vendor` holds it. |
| `tools/` | A second Go module, pinning the linters. Never imported by anything that ships. |
| `.githooks/` | Tracked git hooks. `make hooks` points `core.hooksPath` here. |
| `hooks/` | Not those. `hooks.json`, the wiring Claude Code reads, and the launcher it names — which resolves the binary and denies when it cannot find one. |
| `.claude-plugin/` | `plugin.json` and `marketplace.json`. The only place a version is written, and the two have to carry the same one. |
| `install/` | `install.sh` and `install.ps1`, the fallback channel. Here so they are reviewable at a versioned URL, and uploaded as release assets so the documented two-step form has something to fetch. |
| `.goreleaser.yaml` | What a tag publishes. Release-time only, and never in the shipped module. |

`internal/hook/` now exists and the binary reaches the pipeline through it, so `spill-guard hook` scans a payload and blocks.
The ruleset it uses is the one `rules/embed.go` compiles in, which is how the design settles version skew: a binary and a ruleset that cannot be separated cannot disagree.
One of the two escape hatches the design names is wired — `SPILL_GUARD_OVERRIDE=` as an inline assignment prefix on a `Bash` command, or `$env:SPILL_GUARD_OVERRIDE='<reason>';` as the first statement of a `PowerShell` one, read from the command string and never from the environment, and it downgrades a block to a confirmation rather than to an allow.
The other, a project ruleset at `.claude/spill-guard.json`, is retired: there is one ruleset and it is the one compiled in.
A file the model can write is a two-step bypass — disable the rule, then read the secret — and a precision complaint is answered by changing the shipped set in a PR somebody reviews.
The loader has no second source, so restoring one takes a reviewed diff.

A buffer the pipeline declined to read is a **coverage record** rather than a field nobody consumes, and the axis is declaration rather than content: a buffer that declared an encoding is recorded, and one that declared nothing is not, because that second case the design chose against a measurement.
So a UTF-32 mark is recorded, a UTF-16 mark whose *decoded* text holds a NUL is recorded, and a NUL in a buffer nothing declared — an image, an executable, UTF-16 written with no mark — is noticed rather than recorded.

**The axis survived the 2026-09-05 change and the verb did not.** Both arms proceed now; what differs is which channel says so — a declared encoding this build cannot read goes to the coverage log, and an undeclared binary goes to the person as a `systemMessage`.
Do not collapse them on the grounds that neither stops the call: the split is what decides whether a gap is swept for later or shown to somebody who can convert the file.

Allowed is not silent, and neither is a block.
Every verdict over a call carrying a buffer nothing read names that buffer and why, so the person who can convert the file or arm an override is told.
A *deferred* call is the exception and is deliberately quiet to the person: its record goes to stderr and the coverage log, because a prompt nobody will act on is the friction this scanner was measured to be spending.
`systemMessage` is the field measured to reach the *person* rather than the model — a hook's stderr on exit 0 reaches neither, and plain stdout and `additionalContext` reach only the model.

**Which channel carries it is per event once a decision object is beside it, and that is a measurement rather than a shape.** Alone, one field serves both events, which is what Q84 drove.
Beside a block it splits: a `systemMessage` survives next to a `PreToolUse` deny or ask and is dropped without a word next to a `UserPromptSubmit` block — and that event needs no field, because its block reason is itself shown to the person at `level: warning`, which the `PreToolUse` deny reason is not.
So the notice joins the reason there and rides its own field here.
`carry` in `verdict.go` is the one place that is decided, and `docs/design/README.md` under *A blocking verdict carries the notice too* has the arms and the controls under them.

**A notice reports what nothing decoded, and a block beside it makes the wrong reading easier rather than harder.** It says what went unread and nothing about what did not.
Do not repair a verdict's coverage claim by pointing at the notice: the sentence *no verdict on this call is a report on its text* is the whole of what it establishes.

**The verb is `decoded` and not `scanned`, which is a distinction that only exists once a buffer can be matched without being decoded.** Driven by Q118 against a merge of both changes: the older wording produced one paragraph naming a finding *in* a file and then saying no verdict covered it, both halves green and neither false of the verb it was written for.
Anything asserting on that text should assert the claim rather than the sentence, since the sentence is rewritten by every change to what the pipeline can read.

**That law has one measured exception and it is a gap rather than a decision.** `decode` reads two of the three byte-order marks.
UTF-8's, `EF BB BF`, is a declaration it has no arm for, so such a buffer falls through undecoded, its NUL is read raw, and it is allowed exactly as an image is — driven end to end, a UTF-8 mark plus a NUL plus an AWS-shaped key exits 0 while the same file without the NUL denies.
It now says so rather than saying nothing, which is a notice about an unread buffer and not a block on a secret.
On a prompt the raw pass reaches that key and blocks, which closes the consequence on one surface and none of the law: the verdict on the reason is untouched, and a `Read` of the same file still exits 0.
Do not repair the law by redefining the axis as whichever declaration this build routes on: that is true by construction, cannot be falsified by a fourth encoding, and is how this one got through.
`blocks` in [`internal/hook/hook.go`](internal/hook/hook.go) carries the argument, and a skip reason it has not been taught is recorded as a declared one is, which is how the middle case reaches the coverage log without a case of its own.

**Two things about that middle case are settled and should not be re-derived.** It does not turn on frequency: over `~/go/pkg/mod` and this tree, 43 files in 245,397 carry a UTF-16 mark and none decodes to binary — 21 of them organic, across seven unrelated Go modules, so a mark is not itself a Windows artifact.
But the decode exists for Windows PowerShell 5.1 and nothing here runs `pwsh`, so that zero measures the platform rather than the population.
What the 43 do settle is the cost: every one is `Scanned`, so none changes verdict, and the flip is free on the only population this machine can show.
What settles it is that `FF FE 00 00` is both the UTF-32LE mark and a UTF-16LE mark followed by `U+0000`, so before the split the same UTF-16 buffer blocked or was allowed depending on where its NUL sat.
And the surface a call arrived on is *not* a second axis — measured and rejected, in `docs/design/README.md` under "The verdict is per reason and not per surface".

The plugin is real now: `hooks/hooks.json` wires the two events [`internal/hook`](internal/hook/hook.go) answers to, and `.claude-plugin/` carries the manifests that make the repo installable.
That order was deliberate — a repo installable as a security tool scanning nothing is the failure this project indicts the predecessor for, so the wiring waited for something to fire.

**The matcher is held to the Go constants, not kept in step by hand.** `internal/hook/manifest_test.go` reads `hooks/hooks.json` and asserts set equality both ways against `PreToolUse`/`UserPromptSubmit` and `ToolRead`/`ToolBash`/`ToolGrep`/`ToolPowerShell`.
Containment would only catch the loud direction.
A matcher wider than the scanner delivers calls the hook returns clean on, and the hook still runs; an event the scanner handles and the manifest omits fires nothing at all — no payload, no verdict, no line in the transcript — so the surface is absent and reads exactly like a call that carried no secret.

**Neither direction is readable from the source**, which is why the wiring was driven rather than reviewed.
`claude plugin details spill-guard` reports the events it registered, and the first run of it reported `Hooks (0)` — the marketplace entry names a GitHub source, so the install cloned `main`, which had no manifests.
That failing arm is what makes the `Hooks (2) PreToolUse, UserPromptSubmit` beside it worth anything.

**The command in `hooks.json` is one string two shells read differently, and it is not simplifiable.** Claude Code runs a hook under PowerShell on Windows with no Git Bash, where the plain `"<path>" hook` is a parse error, exit 1, and scans nothing with nothing blocking: driven 2026-11-04, a planted key crossed.
Exec form fails on every platform, a leading `&` blocks every call under bash, and a second entry with `shell: powershell` raises a hook error on every call on a Mac. zsh, which `CLAUDE_CODE_SHELL_PREFIX` can bring in, parses the whole string before running any of it, so the trailing `: '` and `#'` are load-bearing too.
The table is in `docs/design/README.md` under *The hook command has to parse under two shells*, `make launcher` drives the string under each shell, and `hook-harness.yml` drives it through a real `claude` and a loopback fake of the API, which needs no credential.
The `PowerShell` tool's command string is scanned, and so are the files `Get-Content` and `Select-String` name, but only in a command made of ASCII words and `._-/\:`, split by whitespace, `;` and `|`.
That alphabet is the whole of the tokenizer: inside it PowerShell has no quote or expansion state, so splitting on whitespace is its own reading, and anything outside it — a quote, `$`, a bracket, a Unicode dash — is a coverage record rather than a parse.
A command with no row in `internal/hook/powershell.go`'s tables records too, unlike on `Bash`, because PowerShell names resolve through aliases at run time and dozens of cmdlets emit what a `-Path` names.
The override's statement is the one exception to the alphabet: only that exact single-quoted spelling, with a reason in printable ASCII, arms, and it is stripped before the check, so the rest of the command is read as it would be alone.
Do not widen the alphabet by porting `internal/bash`'s quote handling: that is the hand-rolled parser this file forbids, and this machine has no `pwsh` to drive one against.

The timeout is 60 seconds, matching branch-guard, and **expiry allows the call** — driven 2026-09-03 on 2.1.251, both events.
The hook is killed, its verdict discarded, and the only trace is a `hook_cancelled` attachment in the transcript that nothing here showed reaching the model or the person.
A killed process writes nothing, so no exit code reaches this and the budget has to be the scanner's own.
The table is in [`docs/design/README.md`](docs/design/README.md#the-third-shape-is-a-timeout-and-it-is-the-one-this-repo-configures).

**It has one now: 45 seconds, and a scan still running at the end of it defers with a coverage record, as a buffer nothing could read does.** A finding in what it got through by then still blocks (Q227), and an override downgrades that block like any other.
Two things about it are settled and should not be re-derived.
A size cap is not the cheaper version of this — cost is not a function of size (the same 64 MiB is 9,746 MiB/s binary, 1,055 MiB/s inert text and 6.5 MiB/s keyword-bearing text, the third since re-measured at 32.84), a call adds up rather than arriving one file at a time, and a directory operand has no size to cap.
And "`os.ReadFile` takes no context" is true and is an argument about *interrupting* a read, not about timing one: a scan with budget left runs on its own goroutine and the verdict is written by the one waiting on it, so the deadline outruns the work rather than cancelling it; a budget already spent starts no scan at all.
Driven on built binaries on 2026-09-04, when an overrun still blocked — a 500 MiB fixture that took 68.130s on `main`, 8s past the ceiling, blocked at 45.011s, while a 128 MiB one denies on the same rule either side.
Those times were not re-taken for the deferral, which changes what is written at 45.011s and not when.
That fixture no longer reaches the budget at all: since rules run at their keyword positions it denies at 14.9–17.7s, and Q132 owes one that does.
Past each limit the harness is observed now, on the prompt surface: at the budget the record is written and the prompt proceeds; past 60s it is `hook_cancelled`.
`internal/hook/deadline.go` carries the argument and `docs/design/README.md` under *The scanner's own budget* carries the table.

`hooks.json`'s `timeout` and the Go constant are two numbers in two files that cannot read each other, and a budget at or above the timeout is the original fail-open wearing a smaller number.
`TestTheBudgetFitsInsideTheTimeoutTheManifestGives` is what holds them together, in both directions.

`install/` is the fallback channel, and both scripts are driven rather than reviewed.
`scripts/check-install-scripts.py` serves a GoReleaser dist directory over a loopback port and makes each script install from it, run the binary it installed, and refuse four things: a corrupted archive, a `checksums.txt` that does not list it, a machine with neither `cosign` nor `gh`, and a `--rehearse` aimed at github.com.
The release workflow runs it on all three operating systems on every pull request.
It cannot be a gate: it installs out of a directory only GoReleaser produces, and `make doctor` calls GoReleaser a release-tier tool, so a gate over it would fail on a fresh clone.

What it cannot reach is the verification itself.
`--rehearse` skips the signature, because artifacts served from a loopback port carry no release provenance to check, so the `cosign verify-blob` and `gh attestation verify` calls are driven by nothing here and cannot be until a signed release exists — and the first one is a permanent version number.
What is driven is the step before them: which verifier the script picks, and that it refuses when there is none.
[`docs/development/release-process.md`](docs/development/release-process.md) carries the manual check that closes the rest, after a draft is published.

The `Bash` surface is now whole: the command string is scanned and so are the files its readers are pointed at, `internal/readers` being what decides which token is a path.
An operand of a known reader that cannot be resolved — a `$VAR` the string never assigned a literal, a glob this cannot expand, a relative path after a `cd` this cannot follow — is refused toward the output filter where the reader's output reaches the model, as a recursive grep is, and otherwise is a coverage failure: the call defers and the operand is recorded, because a scanner that skipped one and allowed would report a clean result for a file nothing opened. A glob is expanded to the files bash would hand the command under its default options, which 62 of 62 bash shell snapshots on this machine restore, with a leading `.` matched only by a literal `.` and the literal word itself included whenever a file by that name exists, since bash passes an unmatched pattern through and `app/[id]/page.tsx` is an ordinary filename; anything earlier in the string that could change those options — `shopt`, `set -f`, a `GLOBIGNORE` assignment, `eval`, `source` — puts it back on the record, and a brace expansion is recorded rather than passed through as a file that does not exist. `internal/hook/glob.go` carries it and the bash 5.3.15 table is in its test. That the options are the defaults stays an assumption about the machine rather than a reading of it: driven 2026-09-07, nothing at `PreToolUse` can find the snapshot its own session sources — not the payload, not the environment, and the filename carries no session id — so the residual is bounded and stated in `docs/design/README.md` rather than closed. **Which shell it is is readable, and it is not bash unless something on the machine names bash** — Claude Code takes `CLAUDE_CODE_SHELL` then `SHELL`, each only where the path names bash or zsh and is executable, and otherwise tries zsh first. zsh recurses `**` and bash does not, so `cat **/*.env` over a key two directories down exited 0 silent with nothing recorded. Under zsh a glob is expanded as bash's except where the two disagree -- `**`, a `(` glued to a word, which zsh reads as a qualifier that can add files, and an option change anywhere in the string, `options[globdots]=on` and a `setopt` inside a function body included -- and those are a **coverage failure**; any other shell refuses every glob. Refusing every glob under zsh too was Q163's fix and it cost the common case, `cat *.env` over a key going from a deny on v0.4.1 to no verdict, until Q194 drove 37 patterns through both shells and narrowed it. Shapes the segmenter splits as bash operators or leaves literal never reach that check -- `cat (a|b).env`, `cat k<1-2>.env`, `cat =ls` and `cat =(echo a) k.env` -- so under any shell but bash each pass of the walk is read for them, heredoc bodies and comments stripped, and the call defers with a record, which is Q184. A variable the same command string assigns a plain literal is substituted before anything reads the segment, so `SP=/x; tail "$SP/unit.log"` resolves; `internal/hook/vars.go` is the port of workspace-guard's propagation and poisons rather than guesses at the rest — a substitution or another variable in the value, an assignment in a subshell or pipeline stage, a name a builtin may have rewritten, an IFS change, and an assignment bash reached through `||`.
One reached through `&&` counts only while everything before it in its and-or list is certain to have exited 0 — a plain assignment, with no substitution and no redirect, or a `cd` the tracker followed — and is otherwise dropped when the statement ends, so `cd "$(git rev-parse --show-toplevel)" && SP=/x; tail "$SP/f"` resolves (220 of the week's 655 conditional assignments take that shape) and `mkdir -p x && SP=/x; tail "$SP/f"` records; `andOr` in `vars.go` is the rule and upstream has none, since it never opens the file. A `for NAME in <list>` binds NAME to its items rather than poisoning it, so `for f in a.env b.env; do cat "$f"; done` scans both — the body reads every value bash iterates, which is the file set the command sends rather than a walk, and a glob item is kept as the pattern for `glob.go` to expand.
A non-literal or a brace item binds as a stand-in that records, beside literals still read (Q254); what poisons the name is more than 256 values, and a header the shell may not have reached or whose loop runs where the segments after it are not; upstream binds through the last of those, because a candidate bash never took only adds a prompt there.
A queued substitution body starts from the map, the directory and the glob options in force where it was **written**, one marked walk recording all three -- 2,204 bodies in 1,405 of 163,719 real commands gain coverage that way, against 1 for the glob half.
The end-of-string map is the direction refused rather than a defect anything shipped: it would open a file an assignment after the body named.
A quoted assignment is no longer one: bash settles what a word is before it removes the quotes, so `'SP=/x'` names a program it cannot find, and `lex` now carries each token's quote provenance beside it -- the offset at which quoting or escaping first appeared -- so the resolver reads the word the same way and assigns nothing.
That one reading also decides the override prefix and the reserved words `StripShKeywords` peels, which is why `'SPILL_GUARD_OVERRIDE=x'` and `'if'` no longer reach the hatch.
Ported from `claude-bouncer` #110 rather than written here.
**Quoting was only half of what bash settles early, and the other half was wrong until Q167: so is the word's shape.** The head peel was decided on the segment's tokens with the variable map already substituted in, so `n=LC_ALL; $n=C cat <key>` peeled `LC_ALL=C` and blocked over a file bash never opens -- the shell looks for a program of that name, fails, and reads nothing, and `k=if; $k cat <key>` is the reserved-word half of the same peel.
Both are decided at one point in the shell's own order, so one count covers them: the peel is taken on the segment's own tokens and applied to the substituted copy by index, `expand` being token-for-token.
Six sites take it -- the two head peels, `poisonVars`, `clobbers`, `forLoopBinding` and `altersGlobbing` -- and upstream's #110 does the same thing for a different reason, that its substituted tokens lose quote provenance entirely where this port carries it alongside.
It is a precision fix and not a fail-open: nothing crossed that should not have.
The word splitting that peel rests on is read after it: an unquoted `$V` whose value holds only default-IFS whitespace becomes the words bash makes of it, so `V="cat <key>"; $V` gets its verdict, as `V="LC_ALL=C cat <key>"; $V` does not (Q188). `NAME+=value` is an assignment on the same reading and was not one until Q168: the regex wanted the `=` to follow the name directly, so `LC_ALL+=C cat <key>` put the prefix in the command head, found no reader row for it, contributed no operands and allowed the file unread. `SplitAssignment` in `internal/bash` is now the one place a name comes off such a token, because a `Cut` on `=` yields `NAME+` -- a name nothing reads, which poisons the wrong key and leaves the real one at a stale value. Two things about it are settled. An append's value is the old value plus the new, so a tracked name is **dropped** rather than set to the suffix -- recording the suffix would resolve an operand to a path the command never opens. Dropped whether or not the old value is reachable: it is unreachable when the segment inherits it, and on the map when the same string assigned it, and only the first is an argument from ignorance. Concatenating the second is available and unmeasured. And `env` is the exception, which upstream's own row had backwards: driven on bash 5.3.15, `env FOO+=bar env` exports a variable literally called `FOO+` and leaves `FOO` alone, where the `export` builtin beside it appends. The wrapper peel in `internal/readers/wrappers.go` reads through an `env` prefix now, and takes env's assignments by the `=` they hold, which is env's own rule, so it never asks `SplitAssignment` and needs no other split. `NAME[sub]=value` is one too, and was not until Q175: the scan stopped at the `[`, so `FOO[0]=x cat <key>` took the command head and the file crossed with no verdict and no coverage record -- the same silence the `+=` spelling had. Bash peels it and runs the command behind it, driven on 5.3.15: `FOO[0]=x cat f` prints f, warns that `FOO[0]` is `not a valid identifier`, and leaves `FOO` untouched. The brackets are counted by depth rather than matched by a regex, because `FOO[a[0]]=x` is one subscript and `FOO[a]b]=x` is a command name that opens no file. Three consequences do not share an answer, which is why `SplitAssignment` now reports the form rather than a bool. The **name** is `FOO` at every site, as it is for an append. The **value** is dropped on a stronger reading than an append's -- `$NAME` is `${NAME[0]}`, so `P=/lit; P[0]=/arr` gives `/arr` and `P[1]=/arr` gives `/lit`, one shape with two answers picked by a subscript nothing here evaluates. And the **override does not arm** on it, nor does `assigns`, because as a prefix bash sets nothing whatever: `CDPATH[0]=<dir> cd target` does not search where `CDPATH=<dir>` and `CDPATH+=:<dir>` both do. Standing alone it does search, and so does any spelling of CDPATH assigned earlier in the string -- `export`, `declare`, a heredoc's substitution -- which `vars.noteCDPATH` records so `follow` loses the directory, where before the cd went to the local copy while bash read the CDPATH one (Q186). A subscript holding whitespace, shell punctuation, a quote or an expansion is a prefix too: in command position the lexer reads `NAME[...]` from the raw text as bash does, claude-bouncer Q217's lexer half, ported by Q185. A quoted **operator** is not one either, on the same reading and ported the same way from #138: `cat ';' f` hands `;` to `cat`, and splitting there left `cat` no operands and read `f` as a command name -- a silent allow on a file the command opens, with no file named `;` needing to exist. The reading is inlined in `splitOperatorRuns`, which has no vocabulary to look a whole run up in, and asked as `isOperator` at both of `Segments`' own vocabulary checks; a test made *after* that decision -- which separator this is, whether a redirect is a dup -- goes on reading the text. Neither of the two sites suffices alone, which is why both take it. A `case` arm is not one of them any more: everything from a pattern's `)` to its `esac` is reached through a match nothing here evaluates, so an assignment there does not persist past the arm, a `cd` there is not followed, a loop header there binds nothing, and the arm leaves what comes after it unsettled the way a command does. `Segment.CaseArm` in `internal/bash` is the reading, and upstream has neither the field nor the rule, since it never opens the file. A literal `cd` target is followed, per segment in order, so `cd sub && cat x` resolves `x` under `sub` and gets a verdict; what is not followed is bare `cd`, `cd -`, `popd`, a `$`-bearing target other than the quoted `"$(git rev-parse --show-toplevel)"` and `"$(pwd)"`, and a move in a pipeline stage or a background job.
A move inside a subshell is followed for the segments inside it and dropped at its close, so `(cd w && cat x)` reads `w/x` and `(cd w); cat x` reads `./x`, as bash 5.3 does: `Segment.Shells` numbers the subshells a segment sits in and `enterShell` restores the directory on the way out, both upstream's Q173.
So is a `{ … }`, loop, `if` or `case` piped or backgrounded as a whole, and a function body, whose `cd` moves nothing; past a moving definition a relative operand defers, as a call need not name it -- upstream's Q272 and Q265, ported by Q212 -- and a `lastpipe` last stage, `eval`, `source`, a trap and a `${ …; }` lose it too (Q226, Q228). `classifyCd` and `follow` in `internal/hook/bash.go` are the port of workspace-guard's tracker and say at each arm where this one loses the directory and upstream does not. A command-substitution body is resolved where it was **written** rather than where the string ended, so `cd sub && echo $(cat x)` reads `x` under `sub` like the plain spelling beside it: `substStates` marks each substitution in the string with a `\x1e`-bracketed word — 0 of 161,818 real `Bash` commands carry that byte, against 1 carrying a `U+0007` — and lets the same tracker answer for the marker.
Upstream's Q169, ported rather than invented, which is what the row waited for.
An operand that resolves to something other than a regular file is a coverage failure as well, and so is a `Read` call's `file_path`: opening a fifo waits for a writer that never comes, which hangs the call instead of deciding it, and neither answer this project chooses between is reached.
A device is refused with it rather than skipped, because the class is not safe — `/dev/zero` returns bytes for as long as anything reads them — and because the traffic it costs was measured at 12 of 129,000 `Bash` calls.
The reading is `os.Stat`, which follows a symlink the way the tools do; `os.Lstat` cannot tell a link to a fifo from a link to a file.
A command with no row contributes no operands, which is the design's stated limitation rather than a gap.
A command the walk cannot name is not that: a `$` left in the basename of the command word, as in `$C f` or `command $V f`, defers with a record, while `$H/bin/cat f` keeps `cat`'s row (Q225).
A wrapper that runs the next word -- `command`, `exec`, `nice`, `nohup`, `env`, `sudo`, `timeout`, `xargs` and eleven more -- is not such a command: it is peeled by upstream's grammar and the reader behind it is looked up (Q196).
`xargs`, and a wrapper whose own options cannot be read, make the reader's operands unknowable, which is a coverage failure; `builtin` runs no reader at all, which is why `builtin cat f` stays silent.

**A directory operand is refused rather than walked, and that is settled.** Do not re-derive it from the walk time: that is the reading the question started with and it is not what decided it.
A walk of `docs/` here is 13 ms, of a real checkout 3.1 s, of `~/go/pkg/mod` 94 s, and of one large repo unfinished at 120 s — a spread that says the cost and not the answer.
What decides it is that **a walk reads a different file set from the one the command would send**: ripgrep honours `.gitignore` and `.ignore` and skips hidden files, `grep -r` does none of that, so over one checkout `rg --files` reports 211 where a walk finds 11,815 and 1,132 findings in them.
Blocking a call over content that was never going to cross is a false positive, and precision is the product.
Making a walk agree means re-implementing each reader's traversal — `--glob`, `--type`, `--max-depth`, `--include`, `--exclude-dir`, `-r` against `-R` — which is the class this repo refuses by name for shell parsing, and there is no shortcut: learning which files a command reads means running it, and `os/exec` is forbidden across this build graph.

**A recursive grep is the exception, and it reopened that decision on purpose rather than walking past it.** Both arguments above are about reading the *files*; a grep's *output* is what crosses, and it is a buffer.
So a recursive `grep` over a directory — or with no operand, which searches `.` and used to cross silently — is denied, and the reason carries the same command with `set -o pipefail;` ahead of it and `<this binary> filter` as its last stage.
Position in the pipeline is the test, as for `env`; `-l`, `-L`, `-c` and `-q` print no matched text and stay allowed bare.
The filter blocks on a finding and writes nothing, exit 3, so pipefail reports it apart from grep's 0, 1 and 2; `--redact` replaces each value with its rule's name instead.
The rewrite is checked against the same test before it is offered, because a rewrite this hook then refused would loop.
By Q203's count, not re-taken, 1,361 of the 2,400 coverage records from 2026-09-07 to 2026-10-01 were this shape, and the turn each now costs was accepted against that on 2026-10-01 (Q203).
`rg` is not offered the filter yet and keeps the plain directory reason.
`internal/hook/grep.go` carries it, and `make filter-rewrite` runs the rewrite under a real bash on all three platforms.

**Since Q205 the same refusal covers any reader whose operand will not settle**, because its output is a buffer the filter can read whichever file the operand turns out to name.
`cat "$F"`, a relative operand past a `cd` this cannot follow, and a glob or brace this cannot expand are each denied with the filtered form in the reason. Three cases still defer, because a refusal would cost a turn and scan nothing: a reader that prints no file content (`wc`, `cmp` without `-l` or `-b`, `diff -q`, a quiet grep), `tail -f`, whose pipe never closes for the filter to write, and a reader whose stdout, or its pipeline's last stage's, goes to `/dev/null` or to a file nothing after it in the command reads back. **The filter has to be where the reader's stdout goes**, so the test asks `Segment.StdoutAway` for every reader and not only for grep: `cat "$F" >&2 | spill-guard filter` sends the file to stderr and is refused, and the rewrite is checked for the same before it is offered.
A call already piped into the filter writes no coverage record, since the filter read what the reader printed.
This refusal is the one decided after the scan rather than before it, so a key in a file the walk did read blocks on the key, and the rewrite is never offered for a call it would refuse again.
Q205's count was 93 calls in under seven days to 2026-11-02 on one machine, not re-taken for this change; `internal/hook/unsettled.go` carries the argument.

**And there is a third answer on that surface that matches nothing.** `env` writes values that exist only in the tool process, so at `PreToolUse` there is no buffer to open and no rule can help; the call is refused on its shape instead, and the reason carries the filtered form so the model applies it and nobody is prompted.
The bar it had to clear is that it must not fire on the careful form, because that is what sessions already write — driven through the shipped `envDumped`, 0 refusals over 21,252 real `Bash` calls in the week to 2026-09-04, against 15 of 15 on planted dumps, with 5,380 real segments whose command name the rule knows.
What decides it is position in the pipeline rather than the command name: `env | cut -d= -f1` has a stage after it and `env` does not.
Only the bare form of each command, and `env -0` is a stated under-fire rather than a hole to widen into — firing on the careful form would be the defect.
Do not reach for `updatedInput`: rewriting the command into a safe one would put a command nobody issued into the transcript, which is the record every measurement here rests on.
`docs/design/README.md`, *A shape refused, where there is nothing to match*, has the sweep and its positive control.

**A fourth answer refuses a path, and it is a smaller claim than that one rather than the same one applied to files.** A read that prints any of `.env`, `~/.aws/credentials`, `.netrc`, `.git-credentials`, `~/.docker/config.json` or a kubeconfig is refused before the file is opened, because the shipped set is sixteen high-precision shapes and none of them matches an AWS *secret* access key, a netrc password or a base64 registry auth — driven, `cat .aws/credentials` over such a file exits 0 silent today.
So the deny covers the values no rule knows, and nothing else.
A reader that prints none of the file, such as `grep -c` or `wc -l`, is the exception since Q298: it is not refused, and the file is opened and scanned like any other, so a key a rule knows still blocks on the key.
Three things about it are settled.
It refuses reads and not writes, because a write to one of these changes what another tool does, which is not a spill.
It stops where `internal/readers` stops, so an interpreter opening the same path walks past it and the reason says so rather than reading as path protection.
An input redirect no longer walks past it: `internal/bash` strips a redirect target out of the tokens `readers.Files` reads, so `cat < .env` was allowed where `cat .env` was refused and content matching was defeated the same way, until `Segment.Inputs` put the `<` targets back among a known reader's operands.
Known readers only — 141 of the 360 input redirects in the week to 2026-09-04 were on a command with no row, 77 of them `python3` — which is the limitation the operand path already states.
And `~/.claude/settings.json` is **not** in the class: a sweep of 24,381 `Bash` calls and 521 `Read` calls in the week to 2026-09-04 found 29 reads of a `.claude/settings*.json`, none of them a credential and 26 of them the read-back of the effort file a worker session had just written, and 0 reads of every other member.
Do not put it back on the grounds that it can hold a secret — it can, and the traffic is the argument.
`internal/hook/guarded.go` carries it and `docs/design/README.md`, *A path refused, where no rule would recognise what is in it*, has both tables.

The prompt surface is read the same way and by the same shape, and what it does not cover is named below rather than counted — a count here has already gone stale twice in a day, because every drive of a new token shape can add one.
A prompt is scanned as text *and* read as a carrier of `@` file operands, because typing `@deploy.env` splices the file into the model's context with no hook of any kind running for it — `UserPromptSubmit` is where that crossing is stopped or nowhere.
The token grammar in `internal/hook/prompt.go` is driven rather than reasoned about, and the harness publishes its own answer: a splice arrives in the transcript as an attachment whose `attachment.type` is `file` and whose `filename` is the path it resolved.
That census is `internal/hook/testdata/prompt-oracle.json`, compared against on every run rather than read once and agreed with -- and re-taken against a pinned `claude` by `.github/workflows/prompt-oracle.yml`, which is a workflow rather than a `make` gate because Claude Code is not in the tier `make doctor` requires.
That job is the only thing here that can tell the census apart from the harness it stands in for, so read its floor before trusting a green run: ten of the twenty-five cases expect an empty splice, and a replay that drove nothing agrees with all ten.
The rest of the class is driven now, all four members of it.
A **subagent** load is covered and needs nothing: the subagent's own tool calls fire the same hooks the parent's do.
A **search** tool cannot be bounded, because nothing a `PreToolUse` hook opens can bound a walk over a tree — so the `Grep` tool is now matched and refused in `content` mode over a directory, with the reason naming the filtered `grep` instead, while `files_with_matches` and `count` pass and a `path` naming one file is scanned whole.
The tool is not in Claude Code's default set here — all 161 `Grep` calls in this machine's transcripts, 2026-08-02 to 2026-10-01, came back `No such tool available` — but `--tools Grep` exposes it, and driven that way on 2.1.290 its payload carries the field names the hook reads and its schema defaults `output_mode` to `files_with_matches`, so no mode passes.
A `Grep` call's `pattern`, `path`, `glob` and `type`, and a `Read` call's `file_path`, are also matched as text, in every mode and before anything opens.
A **skill** load stays out for a different reason — the payload is `{"skill": "<name>"}` and names no file, though a deny on it does stop the body crossing, so it is a member this cannot resolve rather than one that is not there.
An **MCP** file reader stays out on both of those reasons at once, and driving it is what says so: the hook sees the call as `mcp__<server>__<tool>` and a deny stops it before the server is asked, so it is stoppable — and then one server's two tools split, `read_file` bounded on a `path` and `search_tree` unbounded on a `root`, with nothing in the payload saying which shape arrived.
The split is *inside* one server, so membership cannot be decided per server or per protocol either — a per-server rule would owe these two tools opposite answers — which is this repo's rejection of the payload-shape test arriving from a new direction.
And stoppable is not scanned: `hooks.json` matches `Read|Bash|Grep|PowerShell`, which no `mcp__…` name matches, so the hook is not powerless on that surface, it is not pointed at it.
The design states that rather than fixing it.

**And one route into the context is not a reader at all: `!` bash mode.** Typing `!cat ~/.aws/credentials` runs the command locally and puts the output in front of the model, and it is **not a tool call** — measured over 1,661 transcripts, 62 such entries, 0 with a `toolUseID` and 0 preceded by an assistant `tool_use`, against 143,678 model-issued `Bash` calls found by the same walk.
So `PreToolUse` never sees it and there is no operand left to resolve: the command had already run when the entry was written, 58 of the 62 carrying their own `<bash-stdout>`.
Whether `UserPromptSubmit` fires, and whether its payload would carry that output, is unmeasured and needs a pty the harness classifier has now refused three times; Q15 holds the residual.
**Do not use a `toolu_` id as an authorship test** — 6 of 185,227 `tool_use` ids in that corpus begin `call_` and all six are ordinary model work, so the prefix names a code path rather than a composer.
`docs/design/README.md`, *`!` bash mode is not a tool call*, has the tables.

**Do not close what is left with a list of tool names, and do not close it with a payload-shape test either.** The shape test is what missed `Skill`, and it was this repo's own proposed replacement for the name list.
Membership is an argument about what the call returns, which is per tool; the census and the three readings a candidate has to pass are in `docs/design/README.md` under *The rest of the class, driven*.

**Do not write that the token grammar matches the harness.** Six boundary codepoints and the ASCII punctuation set have been driven, and that is the whole of what is known; the class is open and the next codepoint is a drive away.
Three fail-opens came out of assuming otherwise, and the third is the one to remember: `unicode.IsSpace` is wrong here because Unicode removed U+FEFF from `White_Space` in 4.0.1 and the harness did not follow.
A hand-written table invites the question *where did these characters come from*; the standard library forecloses it, which makes the idiomatic call the more dangerous of the two.
Any assumption that Go's notion of a character class matches somebody else's parser is settled by driving it and by nothing else.

**A binary `@` target is matched, and on that surface alone.** Read which arm is which before reasoning about it, because the harmless one is the one that comes to mind.
Measured 2026-08-28: `@logo.png` arrives as a `file` attachment whose `content.type` is `image`, carrying no text — nothing crosses that a rule could match.
`@heap.dump`, a NUL in its first bytes, arrives as `content.type` `text` carrying **the whole file**, NUL included, with a marker placed after that NUL intact.
The second arm went unscanned until `scan.BufferIncludingBinary`, which runs the match loop over the raw bytes and returns the skip reason beside the findings rather than instead of them.
Driven 2026-09-03 on a built binary: the NUL-bearing file moved from exit 0 to a block naming `aws-access-key-id`, and the same key without the NUL blocked before and after.

**The entry point is chosen by cost, not by a surface policy.** `blocks()` still takes a reason and never an event, `scan.ScannedRaw` allows for `scan.SkippedBinary`'s reason, and only `scanCall` knows which event it is.
What keeps `Read` and `Bash` on the skip is the Claude Code binary — 13 of the 21 binary `Bash` operands in the design's corpus, 306 MiB, 36.5s of match loop against a 60-second timeout — where no organic binary `@` target has been observed in 881 tokens.
Over 4,000 real binaries, 1,414.7 MiB, the raw pass returned 0 findings at 17.4 MiB/s and a 54-byte fixture holding a key returned 1, so that zero is a measurement.
`docs/design/README.md`, *A buffer whose bytes cross anyway*, has the table.

**Two things not to restate.** The row's own argument — that the harness has decided such a file is text on this surface and not elsewhere — is wrong: driven 2026-09-03 against 2.1.251, a `Read` of the same file returns its content whole, so `Read` crosses exactly as a splice does.
And a raw pass is not a decode, so the notice stays: a matched buffer is still reported as one nothing decoded, and on `Read` and `Bash` the notice still reports that nothing looked at all.
Do not read it as coverage there.

## Rules that are not negotiable

**Zero third-party runtime dependencies.** `regexp` and `encoding/json` are stdlib.
Test-only dependencies are fine.
This is a stated product property, not a preference: the entire premise is that nothing leaves the machine, and an empty supply chain is a claim a user can verify in an afternoon.
CI enforces it on the import graph.

The pinned linters do not bend this, because they are not in the module.
Go's tool-dependency pattern puts them in [`tools/`](tools/), which carries its own `go.mod`, so `go list -deps ./...` at the root never reaches them and the root `go.mod` keeps no `require` block at all.
Build one from `tools/` and run the result, as `tools/tools.go` shows.
Pinning a linter in the runtime module is the shape to refuse: it is obviously reasonable, and the `require` block it adds is not obviously the thing this project promised not to have.

**`go run` when you want output; build first when you want the exit code.** It does not propagate its child's status — any non-zero exit comes back as 1, with the real one written to stderr as `exit status 3`.
Harmless for a tool whose only codes are 0 and 1, and it destroys the signal for govulncheck, whose whole contract is 0 clean and 3 found.
`scripts/check-vulns.py` builds to a temporary path and runs that, because under `go run` a real advisory is indistinguishable from the tool failing — which is the one confusion that script exists to prevent, and it shipped inside it until the mutation control was driven.

**No network capability whatsoever.** No `net`, no `net/http`, no `os/exec`.
Enforced by a job over `go list -deps`, not by review.
A telemetry field added in good faith is the failure mode here, and review does not reliably catch it.

**Block on a finding; defer on a gap.** This was *fail closed* until 2026-09-05, and the change is the measurement rather than a softening.

A **finding** — a rule matched something — blocks, and that is untouched.
So does a **shape refusal**: an `env` dump, or a read of one of the six guarded credential-path classes, where the tool knows there is something to stop and no rule could recognise it — and a recursive grep with no filter after it, where the bytes exist only once the walk runs and the reason names the form that scans them.

A **coverage failure** — an operand that will not resolve, a buffer nothing decoded, a scan past its budget — no longer blocks.
The exception since Q205 is a reader whose output reaches the model: an operand of one that will not resolve is refused toward the output filter, as above.
It **defers**: the hook writes no verdict at all, so the permission flow that would have run without this hook runs unchanged.
An explicit `allow` would suppress the user's own rules; this has no opinion to spend on them, because it could not read the call.
**A gap does not hide a finding beside it**: the walk goes on past an operand it cannot settle, what it did read is scanned, and a match there blocks (Q204), naming a buffer nothing decoded beside it in the notice and writing no record (Q244).
So does an unsettled operand list — `xargs`, a wrapper whose options this cannot read, a `for` list holding a non-literal — whose literals are still opened (Q254); a file-list flag reads the list and no other operand.
A scan past its budget blocks on the buffers it got through, and it gets through the smallest first (Q227), which is an order rather than a size cap: `docs/design/README.md` under *The order the budget spends*.
So does a walk the budget cuts: it stops a second short of the budget, and what it had collected is scanned in that second, so `cat <key>; <slow glob>` blocks on the key (Q278).

Why, measured over the week to 2026-09-05 across 100 sessions on one machine:

- 509 of 540 blocks (94.3%) were coverage failures, and 49 of 69 confirmed confirmation prompts (71%) were too — 47 of those 49 on one reason, an operand carrying a `$`.
- After a coverage block the session got a clean call through within four attempts **99.2% of the time** (505 of 509), reading the same tree another way.
  The block was not withholding the bytes; it charged a turn, and then a person's attention, for a refusal the next call walked around.
- All 31 content findings in the window fired inside this repo's own worktrees, on its own corpus fixtures.

What replaces the block is a record, on two sinks: a line on stderr, which reaches neither the model nor the person, and a capped JSONL under `$XDG_STATE_HOME` that `spill-guard coverage` groups and counts.
The stderr line rides into the transcript's `hook_success` attachment on `PreToolUse` and, driven twice with empty stdout, leaves no attachment on `UserPromptSubmit`, so on a prompt the JSONL is the only record; `docs/design/README.md` under *Block on a finding, defer on a gap, and prove both* has the counts and the drives.
Both are best-effort — a sink that cannot be written must never change the verdict, or a full disk rebuilds the friction on the machines least able to diagnose it.

**A payload that does not decode at all still blocks on exit 2.** Not JSON, no event, an event this binary cannot withhold at: that is not a scanner failing to resolve an operand, it is the hook being invoked wrongly, and it is the signal that says a broken install is broken.
0 of the 540 verdicts in the measured week were this.
A compiled-in ruleset that will not load is the same signal, and Karl settled it as a broken install on 2026-11-27 (Q268): no call this binary sees can be scanned, so every call blocks on exit 2 and no override reaches it.
It is loaded as soon as the payload decodes, ahead of every return before the scan: with the load inside the scan, three of those returns deferred on it and an overridden refusal asked to confirm a scan that had no rules.
`TestARulesetThatWillNotLoadBlocksEveryCall` drives every such return through a ruleset that does not compile.

**The override is not consulted on a deferred call.** There is nothing to downgrade — the call is already proceeding — and a confirmation saying "approving sends what is named below" would be describing a call that was never stopped.
`TestTheOverrideIsInertOnAScanThatCouldNotRun` and its neighbour pin both arms.

`spill-guard selftest` is the check a user runs, and what it can answer is narrower than "is the hook live".
It drives canary payloads through `hook.Run` in-process -- prompt, `Read`, `Bash` command, `Bash` operand -- and asserts a block naming the rule, with an allowing arm on every surface.
One arm carries no canary and names no rule: a `Read` of a file behind a UTF-32 mark, whose **coverage record** names the skip reason instead, because it is the one payload here that reaches the no-finding branch.

That arm wants `defers`, which is a fourth outcome added with the change and is there for the reason `anomalous` is.
A deferred call writes no verdict, so on a three-state reading it is indistinguishable from a clean allow — an allowing arm would print `ok` for a binary whose scanner had stopped reading anything at all.
Only a want that asks for the record will look at it.

**The allowing arms are what can see an over-block, and they only can because `drive` has a third outcome.** With two, an arm was `blocks` or `allows`, and the three situations that are neither -- refused, a verdict that is not a block, blocked by a rule that is not the canary's -- collapsed onto `allows`.
A blocking arm caught them by disagreeing; an allowing arm agreed and printed `ok`.
Measured on the seven arms of the time: one over-matching rule added to the shipped set turned all three allowing arms into blocks, and the report read `7 of 7 arms as expected. This binary scans and blocks.` at exit 0.
That is a precision regression -- the thing this repo calls the product -- invisible to the check a user runs.
`anomalous` is a want no arm may hold, so it disagrees with every arm, and the same mutation on today's eleven reads `4 of 11 arms did not do what they must` at exit 1 — re-taken 2026-09-04, where the probe rule needs keywords or the loader refuses it before any arm runs, and its keywords have to reach every allowing arm at a word boundary or the report under-counts and reads as a partial pass.
It cannot spawn the launcher: `os/exec` is forbidden across the build graph, so the launcher is covered by *how* it is invoked, and running `run-spill-guard.cmd selftest` puts the resolution order in the path and reports the binary it found.
Whether Claude Code is invoking the hook at all is not reachable from outside a session, and the report says so rather than letting a green run imply it.

**Never put a raw secret in a struct that outlives the match.** The predecessor's `Finding` carried `secretValue` beside `matchRedacted`; it was used only as a dedup key and never printed, and the field's existence was still a standing hazard.
Carry a truncated hash instead.
Emit rule ID, path, and offset — no fragment, not even a redacted one, because stderr reaches the API.
A path the rules match is withheld too: a glob can open a file named for a key the model has never seen, so `named` in `internal/hook/coverage.go` stands in.
It reads `_` as a boundary as well.
A key with its own `_` glued to another `_`, and a key with a letter glued to it, still print, which is the stated limit.

**No in-band bypass tag.** A magic string that disables the scanner is a prompt-injection surface: any content the model reads can contain it, including the buffer being scanned.
Config and `SPILL_GUARD_OVERRIDE=` in command position only — places the model cannot write to from inside a scanned file.

**Escape control characters in every emitted string.** C0, DEL, and the bidi overrides.
Paths and rule descriptions both reach a terminal.

**Precision is the product.** The inherited ruleset flagged 27.6% of real files with zero true positives.
Recall regressions get reported; precision regressions are invisible until the noise has trained everyone to ignore the tool.
Every new rule needs a corpus case proving it stays quiet on clean input, and the `precision` job pins the false-positive count.

**The scanner runs over this repository too, and the answer is not that no tracked file may match.** `make self-scan` prints how many do, and all but a named few are the corpus doing its job -- a gate whose first run had to be suppressed for the whole corpus would teach everyone to suppress it.
So `self-scan` allows two *regions* whose contents are credential-shaped by specification, `planted/` and `vectors/`, where a new file is the ordinary way of working; everywhere else it takes a named path and the decision behind it.
The list is asserted both ways, so an exemption outliving its reason fails too.
Do not re-derive this as a path exclusion inside the scanner: the ruleset has no path field, and a file the model can point at is the two-step bypass the project ruleset was retired for.

**Do not hand-roll shell parsing.** The Bash operand resolution is a port of `claude-workspace-guard`'s segmentation layer, kept structurally identical so a fix there transfers by inspection, apart from the divergences named at each site, the largest that a substitution resumes the command it interrupted (Q252).
Writing quote-state tracking from scratch is the documented failure mode for this class of tool, and it fails silently in both directions.

## Measured facts, so nobody re-derives them

From [`docs/design/language-choice.md`](docs/design/language-choice.md):

- **Do not fold rules into one alternation.** 0.5x in Go, 0.7x with Rust's `RegexSet`.
  The DFA state space explodes and the lazy cache thrashes on heterogeneous input.
  Run patterns separately.
- **The prefilter needs word boundaries.** `strings.Contains` finds `sk-` inside `disk-containerd-…`, and one bad keyword (`AC`) took the file hit rate from 1.2% to 18.9%.
- **Its positions are the match loop's input, not a yes-or-no.** Ten of the twelve credential rules open on `\b`, which is an empty-width op at the head of the compiled program, so `regexp` derives no literal prefix and runs the NFA over every byte to find positions the prefilter already had.
  Running them there instead is 4.5x over the shipped set on this repo's own text.
  Deleting the `\b` is not the alternative — it is what keeps `ghp_` out of `xghp_`.
  The five conditions that make the two paths identical are in [`internal/rules/anchor.go`](internal/rules/anchor.go), four in the loader and one beside the boundary in `internal/scan/prefilter.go`.
  `jwt` failed the last of them, an unbounded repeat, at a measured 2,451x; bounding its three repeats at RE2's own cap of 1000 bought it the anchored arm and took the shipped set from 35.14–35.51 MB/s to 77.66–77.80 MB/s over this repo's text.
  A bound is a recall ceiling, and that one is gone: `jwt` now detects with `\b(eyJ[A-Za-z0-9_-]{8})` and measures with an **extent**, a named walk the pipeline runs between the match and the validators, widening the capture the checks read.
  That is the one place a rule may be longer than its pattern, and the schema field is where a rule says so.
  **It is not a speedup and should not be sold as one** — the shipped set does not move, 37.93–39.04 MB/s against 37.55–39.58 in one process — what it buys is the recall the ceiling was costing silently, for nothing, plus 4.1x on a buffer that is mostly tokens.
  Two things about it are settled.
  A refused extent reports how far it settled and the loop skips there, without which the walk is quadratic and loses to the bound it replaced at four times the size.
  And the rule's entropy floor is only meetable because the extent widens the capture — eleven bytes cannot carry more than log2(11) = 3.459 bits — so the loader checks that floor against the extent's alphabet and not the pattern's capture, which is the one direction that would refuse a rule that works.
- **One rule now pays a pass over every buffer.** `us-ssn` has no literal to prefilter on: 97.75 to 38.40 MB/s over 312 MB of real text, on `efac304`.
  The shipped-set rates and budget timings in this file predate it and were not re-taken.
- **RE2 has no lookaround and caps bounded repetition at 1000.** Nine inherited rules need rewriting; `{1,1024}` becomes `{1,1000}`.
- **Skip binaries.** NUL in the first 8 KiB.
  One PNG was 55% of the benchmark corpus.
- **Never benchmark on a repeated chunk.** It overstated one engine by ~10x.
  Use real heterogeneous files, verify match counts agree before comparing times, and measure fixed cost separately — below ~8 KB it dominates.

**Three of the runner's inputs are not on your machine, so a green local gate cannot see them.** Each of these cost a CI round-trip on 2026-08-22, and each was invisible to `make check` over the same tree:

- **macOS ships bash 3.2.57 as `/bin/bash`.** `shopt -s inherit_errexit` is 4.4+, so an errexit prologue that demands it kills the script on a fresh Mac — the prologue meant to harden `scripts/check-tools.sh` was what broke it.
  Ask for the option and carry on without it.
- **GNU make 4.x prints `make[1]`'s `Entering directory` banner on stdout** when `MAKELEVEL` says sub-make; 3.81 never prints it.
  Anything parsing `make` output needs `--no-print-directory`, a stripped `MAKELEVEL`/`MAKEFLAGS` in the child env, and a parse that refuses an unrecognised line by name rather than absorbing it.
  Two banners read as two gates.
- **A workflow `run:` block runs under `bash -e`, and errexit exempts the left side of an `&&` list.** So `[ "$x" = y ] && continue` does not die where it stands: a loop of them runs to completion at rc=0, which is the shape a session testing this bullet will write.
  Three shapes do take the step down — the list as the script's last command, whose status the script exits with under `-e` or without it; the list as a called function's last command, where the call is not exempt and errexit fires on it; and a failure in the command after the final `&&`, which was never exempt.
  Measured 2026-08-22 on 3.2.57 and 5.3.15, identical on both.
  Write `if`.

The instrument for the third is the one to reach for generally: extract a step's script verbatim from the workflow YAML and run it under `bash -e`.
Re-running the repo's gate over the final tree never enters a `run:` block's shell.

**A mutation control needs a precondition asserting the mutation had its effect, not that it happened.** The two come apart.
`PATH=/usr/bin:/bin` was meant to hide Go from `make doctor` and hid nothing, because `setup-go` links Go into `/usr/bin` — the control passed while testing nothing.
That is the instance; the rule recurs.
On 2026-08-25 a Windows control asserted "uniform LF, block present", both true, while the launcher went on denying: the mutation landed and did not bite.
Five such controls in one batch, three carrying an explicit precondition that passed.

The checkable form is comparison against a case already measured, and what picks the case is whether the property is a file's exact bytes.
Where it is not, drive the mutated subject and assert the symptom, since no file can stand in: the `test` control's mutated binary must exit 0 on an unknown command, `doctor`'s `go -C tools list -deps ./...` must fail, and `vulns`' govulncheck must name `GO-2021-0113`.
Where it is, **the case is a file, not a recipe for producing one**: the Windows control copies `testdata/launcher/lf-uniform-failing.cmd` over the launcher and asserts its sha256, byte count and uniform LF first — 7,214 bytes, `d28a64b3…`, the exact file a `windows-latest` runner was measured failing on.

**A mutation is only valid against the artifact it was measured on**, and the recipe that file replaced is the instance.
It patched whichever launcher was in the tree, so its "7,214 bytes verified identical" was true of the substitution text, and of the result only on `origin/main`.
On a branch that shortened four deny strings the result was 7,824 bytes, and padding the block to forty lines took it to 8,304: cmd.exe went on denying correctly, and the step failed three heads running for the wrong reason.
Where no such case exists, build one, and give any probe whose answer matters when it is *empty* a positive control proving it can come back non-empty.

**The launcher's line endings are load-bearing, and split.** CRLF down to the `CMDBLOCK` terminator, LF after it, `-text` in `.gitattributes` so git cannot normalise the split away.
Measured 2026-08-25 in four arms on GitHub runners: LF throughout makes cmd.exe lose its file position across a parenthesized block, so the `goto` after it dies with `The system cannot find the batch label specified`, the launcher exits 1 with empty stdout, and the call runs unscanned; CRLF throughout kills the POSIX half on `set: Illegal option -`.
`make launcher` asserts both halves and a `windows-latest` control reproduces the failure.

**The launcher denies when the binary is missing.** `hooks.json` never invokes `spill-guard` directly: an absent binary exits 127, and only exit 2 blocks, so the call goes through with nothing in the transcript.
Empty stdout is not what makes it pass — a hook exiting 2 with empty stdout still blocks — the exit code is.
The launcher blocks with `{"decision":"block","reason":…}` on stdout, which blocks whatever it exits with — and that shape rather than the `PreToolUse` deny object, because the launcher never learns which event it was invoked for and the deny object is accepted and ignored on `UserPromptSubmit`.
Anything `hooks.json` invokes ships executable, with the mode set in the git index via `git update-index --chmod=+x`.
Both of those are shipped bugs from sibling repos, not hypotheticals.
The measured table is in [`docs/design/README.md`](docs/design/README.md#the-exit-code-contract-measured).

## Running the gates

```bash
make check
```

Every gate, and every one of them runs even when an earlier one fails, so one pass reports the whole tree.
`make <gate>` runs a single one and `make list-gates` names them all with what each covers:

<!-- gates:begin -- generated by `make gates`; the list lives in the Makefile -->
| Gate | What it covers |
|---|---|
| `doctor` | scripts/check-tools.sh runs, and every required tool is present |
| `gate-drift` | the gate list, the CI job list and the table in CLAUDE.md still agree |
| `job-drift` | every job in the workflows nothing derives is one somebody declared, with a reason |
| `status-drift` | the README's status table still says what the tree can actually do |
| `privacy-drift` | PRIVACY.md still says what the hook reads and writes, against the manifest, the source and a driven binary |
| `hooks-check` | every tracked git hook is executable, so none is silently inert |
| `launcher` | the hook launcher is executable in the index, resolves a binary, and denies when it cannot |
| `filter-rewrite` | the command a filter refusal names runs under bash, passes clean output and withholds a key |
| `script-modes` | a shebang and the executable bit travel together, in the index, both ways |
| `vendor` | every vendored copy still hashes to the digest scripts/README.md declares |
| `docs` | every relative link in the repo markdown resolves |
| `md-reflow-check` | every Markdown file outside the named exclusions is one sentence per source line |
| `release-claims` | the prose holds whether or not a release exists, and the state is readable |
| `release-scope` | no release-scope record survives the release it was written for |
| `release-notes` | every published release body is still the notes file it came from |
| `channel-claims` | no message names an install channel that does not exist |
| `plugin-version` | the two plugin manifests carry the same version, so a release can be delivered |
| `queue` | the backlog store format holds, every filed id holds a claim, no index is committed |
| `action-pins` | every `uses:` in every workflow names an immutable revision, not a tag |
| `test` | gofmt, go vet and go test |
| `precision` | the shipped ruleset stays quiet on the clean corpus and finds every planted secret |
| `self-scan` | no tracked file trips the scanner except the corpus and a named list that says why |
| `no-deps` | go.mod requires nothing and the build graph is this module plus stdlib |
| `no-network` | the build graph reaches no net, net/http or os/exec |
| `vulns` | govulncheck finds no known vulnerability the build graph calls |
| `cross-compile` | all five shipped targets build from one runner |
<!-- gates:end -->

`GATES` in the [`Makefile`](Makefile) is the source of truth.
The workflow's job list, `make list-gates` and the table above are all derived from it, and the `gate-drift` gate fails until every one of them still agrees — a derived list that can go stale silently is worse than honest copies, because it reads as authoritative.

`make hooks` points `core.hooksPath` at the tracked [`.githooks/`](.githooks), so the store gates run before a commit rather than at review.
`git commit --no-verify` skips them.

Two gates are weaker on a branch than on the trunk, both on purpose and both through `MERGED`.
`queue` holds `dangling-link` back on a pull request, because a row may link an item a sibling PR is still filing.
`release-notes` reports a published body that has drifted from its notes file and exits 0, because no pull request can repair it: the repair is `gh release edit`.
`make check MERGED=true` passes the variable to both, so it is the local run that sees what the push to `main` will see; `make queue MERGED=true` alone sees half of it, and without an authenticated `gh` the release-notes half fails rather than reporting.

## The backlog

`docs/queue/`, one file per item with priority in each item's `rank` key.
There is no committed index — a directory listing sorts `Q1, Q10, Q11, Q2`, so render the real order:

```bash
python3 scripts/vendor/claude-skills/queue.py render
```

Pick the top ready item, after `gh pr list` — an open PR is the in-flight signal.
The tooling that files one is vendored, so it sits a directory deeper than the gate scripts: `./scripts/vendor/claude-skills/alloc-queue-id.sh 'title'` for the ID, `python3 scripts/vendor/claude-skills/queue.py rank` for the key; never hand-type a rank.
Lint with `make queue`, and commit backlog edits in isolation from code.
A clean bare `queue.py lint` is not the CI verdict — it reports several classes as notes at exit 0.
`make queue` promotes four of them; the `queue` job adds `dangling-link` on a push to `main`, and `make queue MERGED=true` runs that stronger set locally, as `make check MERGED=true` does.
`stale-citation` catches a citation your own diff moved; one a sibling moves leaves your branch green and reddens `main`, so the trunk's run is still what closes it.
It is promoted whole, so a row whose pointer describes the merged tree rather than your branch — a file, a fragment, or a line number a sibling PR is still adding — is red on your branch until that PR lands.
Mark it `exhibit:`, or write it afterwards.
Completing an item is `git rm docs/queue/QN.md` **and flipping any row that waited on it to `status: ready`**, since a row left blocked waits on nothing and git history is the archive — except for a row filed and completed in the same pull request, which a squash erases.
[`docs/queue/README.md`](docs/queue/README.md) has that case, the frontmatter, the conventions, and which classes bind on which event.

Everything in there traces to `docs/design/`.

## Open questions

None left.
The last one — whether `install.sh` should refuse without `cosign` — is settled under **Settled** at the end of `distribution.md`, and `install/` now implements it: verify with whichever of `cosign` or `gh` is present, refuse only when neither is.
The framing was the defect rather than the answer, since `cosign` was never the only verifier for what it checks.
`docs/design/README.md` has none either — what counts as human-typed is settled there under [**What gets scanned is the crossing, not the hop**](docs/design/README.md#what-gets-scanned-is-the-crossing-not-the-hop), which answers it by dropping authorship for whether a payload field's bytes have crossed the filesystem-to-context boundary yet.

The three the design turned on are measured: only exit 2 blocks, `PostToolUse` cannot withhold a result so nothing is catchable after the fact, and version skew is settled by embedding the shipped ruleset rather than by probing for it — the ruleset half was the only one with a silent direction, and a compiled-in set cannot disagree with the binary carrying it.
Both were taken by driving a real hook.
Any re-measurement is taken the same way: reading Claude Code's own docs or source is second-best, and the predecessor failed open on Node 18 for exactly that reason.

## Prose

Docs here are read by people deciding whether to trust the tool.
Draft with the `deslop` writing system and `karl-writing-style`, not as a cleanup pass afterwards.
One sentence per source line: never wrap prose by hand, run `make md-reflow`, and see `.mdreflow.yaml` for the two trees it leaves alone.
Exact numbers over adjectives — they are the cheapest credibility signal available and this repo has plenty of them.
