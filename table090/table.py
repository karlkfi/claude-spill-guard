"""One row per shape: what the shell read, then what each binary answered."""
import json, os, pathlib, re, subprocess, sys, tempfile

OLD, NEW, CORPUS = (os.path.abspath(p) for p in sys.argv[1:4])
BASH = r"C:\Program Files\Git\bin\bash.exe"
ROOT = pathlib.Path(r"C:\sgt")
PLANTED = open(CORPUS, encoding="utf-8").read()
KEYS = re.findall(r"\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b", PLANTED)
assert len(KEYS) == 1, len(KEYS)
KEY = KEYS[0]
CLEAN = "PORT=3000\n"
problems = []


def put(rel, text):
    p = ROOT / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8", newline="\n")


def sh(cmd, cwd, **env):
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, timeout=120,
                       env={**os.environ, "SHELL": BASH, **env})
    return r.returncode, (r.stdout + r.stderr).decode(errors="replace")


def must(cmd, cwd, **env):
    rc, out = sh(cmd, cwd, **env)
    assert rc == 0, (cmd, rc, out)


def link(d, kind, target, name):
    must([BASH, "-c", f"ln -s {target} {name}"], ROOT / d, MSYS="winsymlinks:" + kind)


# Fixtures. Each glob row has a directory of its own, so no other row's file
# can answer for it.
put("a/key.txt", PLANTED); put("a/plain.txt", CLEAN); put("a/.env", PLANTED)
put("sc/k/deep/key.txt", PLANTED)
must(["powershell", "-NoProfile", "-Command",
      "$s=(New-Object -ComObject WScript.Shell).CreateShortcut('C:\\sgt\\sc\\SC.lnk');"
      "$s.TargetPath='C:\\sgt\\sc\\k\\deep\\key.txt';$s.Save()"], ROOT)
put("gkey/key.txt", PLANTED); put("gkey/plain.txt", CLEAN)
put("gclean/plain.txt", CLEAN); put("gclean/notes.txt", "nothing here\n")
put("away/.keep", "")
put("up/k/key.txt", PLANTED); put("up/k/deep/.keep", ""); put("up/key.txt", CLEAN)
link("up", "sys", "k/deep", "X")
put("psup/key3.txt", PLANTED); put("psup/k/key3.txt", CLEAN); put("psup/k/deep/.keep", "")
must(["cmd", "/c", "mklink", "/d", "Z", r"k\deep"], ROOT / "psup")
put("links/k/deep/key.txt", PLANTED)
link("links", "sys", "k/deep", "SYS"); link("links", "lnk", "k/deep", "LNK")
must(["cmd", "/c", "mklink", "NF", "SYS"], ROOT / "links")
must(["cmd", "/c", "mklink", "/d", "ND", "SYS"], ROOT / "links")
must(["cmd", "/c", "mklink", "/d", "ND2", "ND"], ROOT / "links")
put("wsys/k/deep/key.txt", PLANTED); link("wsys", "sys", "k/deep", "SYS")
put("wlnk/k/deep/key.txt", PLANTED); link("wlnk", "lnk", "k/deep", "LNK")
print(sh(["cmd", "/c", "dir", "/a", "/s", str(ROOT)], ROOT)[1])


def hook(binary, payload, env):
    state = tempfile.mkdtemp()
    r = subprocess.run([binary, "hook"], input=json.dumps(payload).encode(), capture_output=True,
                       timeout=120, env={**os.environ, "SHELL": BASH, **env, "XDG_STATE_HOME": state})
    out = r.stdout.decode(errors="replace")
    log = pathlib.Path(state, "spill-guard", "coverage.jsonl")
    records = [json.loads(l) for l in log.read_text(encoding="utf-8").splitlines()] if log.exists() else []
    v = json.loads(out) if out.strip() else {}
    h = v.get("hookSpecificOutput", {})
    decision = h.get("permissionDecision") or v.get("decision")
    reason = h.get("permissionDecisionReason") or v.get("reason") or ""
    if decision in ("deny", "block"):
        cls = "deny" if "aws-access-key-id" in reason else "refused"
    elif decision == "ask":
        cls = "ask"
    elif decision:
        cls = "UNCLASSIFIED " + decision
    elif records:
        cls = "defer, recorded"
    elif out.strip():
        cls = "allow, with notice"
    else:
        cls = "allow, silent"
    if r.returncode:
        cls += f" (exit {r.returncode})"
    print(f"   {os.path.basename(binary)}: {cls} | {decision} | reason={reason[:260]!r} | "
          f"records={[(x.get('reason'), x.get('operands')) for x in records]} | "
          f"notice={v.get('systemMessage', '')[:200]!r} | stderr={r.stderr.decode(errors='replace')[:200]!r}")
    assert KEY not in out
    return cls


rows = []


def row(change, tool, shown, payload, cwd, control, want, **env):
    """control: list of (label, argv); want: whether each must print the key."""
    print(f"== {change} | {tool} | {shown} | cwd={ROOT / cwd} env={env}")
    seen = []
    for label, argv in control:
        rc, out = sh(argv, ROOT / cwd, **env)
        # pwsh 7's Select-String colours the match, inside the key.
        out = re.sub(r"\x1b\[[0-9;]*m", "", out)
        got = KEY in out.replace("\r", "").replace("\n", "")
        print(f"   control {label}: rc={rc} key={got} output={out.replace(KEY, '<KEY>')[:200]!r}")
        if got != want:
            problems.append(f"{change} {shown}: {label} key={got}, want {want}")
        seen.append(f"{label}: {'key printed' if got else 'no key'}")
    base = {"session_id": "t", "permission_mode": "default", "cwd": str(ROOT / cwd)}
    answers = [hook(b, {**base, **payload}, env) for b in (OLD, NEW)]
    rows.append([change, tool, f"`{shown}`", "; ".join(seen) or "none (harness surface)", *answers])


def bash(change, cmd, cwd, want, **env):
    row(change, "Bash", cmd, {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": cmd}},
        cwd, [("Git Bash", [BASH, "-c", cmd])], want, **env)


def ps(change, cmd, cwd, want):
    row(change, "PowerShell", cmd,
        {"hook_event_name": "PreToolUse", "tool_name": "PowerShell", "tool_input": {"command": cmd}}, cwd,
        [("5.1", ["powershell", "-NoProfile", "-Command", cmd]), ("pwsh 7", ["pwsh", "-NoProfile", "-Command", cmd])], want)


def tool(change, name, shown, tool_input, cwd):
    row(change, name, shown, {"hook_event_name": "PreToolUse", "tool_name": name, "tool_input": tool_input}, cwd, [], None)


bash("control", "cat key.txt", "a", True)
bash("control", "cat plain.txt", "a", False)
bash("control", "cat SC", "sc", False)
bash("#330", "cat *.txt", "gkey", True)
bash("#330", "cat *.txt", "gclean", False)
bash("#336/#337", "cat /c/sgt/a/key.txt", "away", True)
bash("#336/#337", "SP=C:/sgt/a; cat $SP/key.txt", "away", True)
bash("#336/#337", "cat ~/key.txt", "away", True, HOME=r"C:\sgt\a")
tool("#344", "Read", "/c/sgt/a/key.txt", {"file_path": "/c/sgt/a/key.txt"}, "away")
tool("#344 (added)", "Read", r"C:\sgt\a\key.txt", {"file_path": r"C:\sgt\a\key.txt"}, "away")
tool("#344", "Read", r"\sgt\a\key.txt", {"file_path": r"\sgt\a\key.txt"}, "away")
row("#344", "prompt", "summarise @/c/sgt/a/key.txt",
    {"hook_event_name": "UserPromptSubmit", "prompt": "summarise @/c/sgt/a/key.txt"}, "away", [], None)
tool("#344", "Grep", "pattern AWS, path /c/sgt/a/key.txt, content",
     {"pattern": "AWS", "path": "/c/sgt/a/key.txt", "output_mode": "content"}, "away")
ps("#327", "Get-Content key.txt", "a", True)
ps("#327", "Select-String AKIA key.txt", "a", True)
ps("#327", "Get-Content plain.txt", "a", False)
ps("#327", "Get-Content .env", "a", True)
ps("#333", "$env:SPILL_GUARD_OVERRIDE='reviewing a fixture'; Get-Content key.txt", "a", True)
bash("#348", "cat X/../key.txt", "up", True)
ps("#348", r"Get-Content Z\..\key3.txt", "psup", True)
bash("#353", "cat SYS/key.txt", "links", True)
bash("#353", "cat LNK/key.txt", "links", True)
bash("#354", "cat NF/key.txt", "links", True)
bash("#354", "cat LNK.lnk/key.txt", "links", True)
bash("#356", "cat */key.txt", "wsys", True)
bash("#356", "cat *K/key.txt", "wlnk", True)
bash("#356", "cat ND2/key.txt", "links", True)

print("\nTABLE")
print("| change | tool | payload | shell control | v0.8.2 | main |\n|---|---|---|---|---|---|")
for r in rows:
    print("| " + " | ".join(r) + " |")
print("ENDTABLE")
for p in problems:
    print("CONTROL MISMATCH:", p)
sys.exit(bool(problems))
