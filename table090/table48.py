"""The v0.9.0 notes' 48 macOS rows, read from the notes and driven on Windows."""
import json, os, pathlib, re, shutil, subprocess, sys, tempfile

OLD, NEW, CORPUS, NOTES = (os.path.abspath(p) for p in sys.argv[1:5])
BASH = r"C:\Program Files\Git\bin\bash.exe"
FIX = pathlib.Path(r"C:\sgt48")
PLANTED = open(CORPUS, encoding="utf-8").read()
KEYS = re.findall(r"\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b", PLANTED)
assert len(KEYS) == 1
KEY = KEYS[0]


def put(rel, data):
    p = FIX / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data if isinstance(data, bytes) else data.encode())


for name in ("key.txt", "key3.txt", "k/key2.txt", "keyed/.env"):
    put(name, PLANTED)
put(".env", "PORT=3000\n"); put("key2.txt", "nothing here\n"); put("plain.txt", "nothing here\n")
put("k/deep/.keep", ""); put("zeros", b"\0" * 18)
subprocess.run(["cmd", "/c", "mklink", "/d", "Z", r"k\deep"], cwd=FIX, check=True)
# The control for the row that names `spill-guard filter` needs one on PATH.
tools = tempfile.mkdtemp()
shutil.copy(NEW, os.path.join(tools, "spill-guard.exe"))
ENV = {k: v for k, v in os.environ.items() if k.upper() not in ("F", "D", "C", "K", "CLAUDE_CODE_SHELL")}
ENV["SHELL"] = BASH

section = open(NOTES, encoding="utf-8").read().split("### Tested on built binaries")[1].split("</details>")[0]
rows = []
for line in section.splitlines():
    if not line.startswith("| ") or line.startswith("| change"):
        continue
    cells = [c.strip().replace(r"\|", "|") for c in re.split(r"(?<!\\)\|", line)[1:-1]]
    assert len(cells) == 5, cells
    change, tool, payload, mac_old, mac_new = cells
    assert payload[0] == payload[-1] == "`", payload
    rows.append((re.sub(r"\[(#\d+)\]\(\S+\)", r"\1", change), tool, payload[1:-1], mac_old, mac_new))
assert len(rows) == 48, len(rows)

print(subprocess.run(["cmd", "/c", "dir", "/a", "/s", str(FIX)], capture_output=True, text=True).stdout)
for probe in ("bash --version | head -1", "command -v python3 && python3 --version", "cmp --version | head -1",
              "wc --version | head -1", "grep --version | head -1", "command -v spill-guard"):
    r = subprocess.run([BASH, "-c", probe], capture_output=True, stdin=subprocess.DEVNULL,
                       env={**ENV, "PATH": tools + ";" + ENV["PATH"]})
    print(f"tool [{probe}] rc={r.returncode} {(r.stdout + r.stderr).decode(errors='replace').strip()[:200]!r}")


def control(label, argv, payload):
    try:
        r = subprocess.run(argv, cwd=FIX, capture_output=True, stdin=subprocess.DEVNULL, timeout=120,
                           env={**ENV, "PATH": tools + ";" + ENV["PATH"]})
    except Exception as e:
        print(f"   control {label}: COULD NOT RUN {e!r}")
        return f"{label}: could not run"
    out, err = (re.sub(r"\x1b\[[0-9;]*m", "", b.decode(errors="replace")) for b in (r.stdout, r.stderr))
    key = KEY in (out + err).replace("\r", "").replace("\n", "")
    # A command that dumps the environment is not echoed into a public log.
    dumps = re.search(r"(?<!\.)\benv\b|environ", payload)
    shown = "withheld" if dumps else repr(out.replace(KEY, "<KEY>")[:160])
    print(f"   control {label}: rc={r.returncode} key={key} stdout={len(out)} chars {shown} "
          f"stderr={err.replace(KEY, '<KEY>').strip()[:240]!r}")
    return f"{label}: {'key printed' if key else 'no key'}" + (f", exit {r.returncode}" if r.returncode else "")


def hook(binary, tool, payload):
    state = tempfile.mkdtemp()
    body = {"session_id": "t", "permission_mode": "default", "cwd": str(FIX), "hook_event_name": "PreToolUse",
            "tool_name": tool, "tool_input": {"command": payload}}
    r = subprocess.run([binary, "hook"], input=json.dumps(body).encode(), capture_output=True, timeout=120,
                       env={**ENV, "XDG_STATE_HOME": state})
    out = r.stdout.decode(errors="replace")
    log = pathlib.Path(state, "spill-guard", "coverage.jsonl")
    records = [json.loads(l) for l in log.read_text(encoding="utf-8").splitlines()] if log.exists() else []
    v = json.loads(out) if out.strip() else {}
    h = v.get("hookSpecificOutput", {})
    decision = h.get("permissionDecision") or v.get("decision")
    reason = h.get("permissionDecisionReason") or v.get("reason") or ""
    if decision in ("deny", "block"):
        cls = "deny" if "aws-access-key-id" in reason else "refused"
    elif decision:
        cls = "ask" if decision == "ask" else "UNCLASSIFIED " + decision
    elif records:
        cls = "defer, recorded"
    else:
        cls = "allow, with notice" if out.strip() else "allow, silent"
    if r.returncode:
        cls += f" (exit {r.returncode})"
    print(f"   {os.path.basename(binary)}: {cls} | reason={reason[:330]!r} | "
          f"records={[(x.get('reason'), x.get('operands')) for x in records]} | notice={v.get('systemMessage', '')[:160]!r}")
    assert KEY not in out
    return cls


table, moved = [], []
for n, (change, tool, payload, mac_old, mac_new) in enumerate(rows, 1):
    print(f"== {n} | {change} | {tool} | {payload}")
    if tool == "Bash":
        echo = subprocess.run([BASH, "-c", 'printf %s "$1"', "x", payload], capture_output=True, env=ENV).stdout.decode()
        assert echo == payload, ("quoting changed the payload on its way to Git Bash", echo)
        seen = control("Git Bash", [BASH, "-c", payload], payload)
    else:
        seen = "; ".join(control(l, [exe, "-NoProfile", "-Command", payload], payload)
                         for l, exe in (("5.1", "powershell"), ("pwsh 7", "pwsh")))
    old, new = hook(OLD, tool, payload), hook(NEW, tool, payload)
    row = f"| {change} | {tool} | `{payload.replace('|', chr(92) + '|')}` | {seen} | {old} | {new} | {mac_old} | {mac_new} |"
    table.append(row)
    if (old, new) != (mac_old, mac_new):
        moved.append(f"{row} <!-- row {n} -->")

head = "| change | tool | payload | shell control | v0.8.2 | v0.9.0 on Windows | macOS v0.8.2 | macOS v0.9.0 |\n" + "|---" * 8 + "|"
print("\nTABLE\n" + head + "\n" + "\n".join(table) + "\nENDTABLE")
print(f"\nDIFFERENCES {len(moved)}\n" + head + "\n" + "\n".join(moved) + "\nENDDIFF")
