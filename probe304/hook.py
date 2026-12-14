import json, os, subprocess, sys, tempfile
binary, cwd, tmpl = sys.argv[1], sys.argv[2], sys.argv[3]
for x in sys.argv[4:]:
    state = tempfile.mkdtemp()
    payload = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": cwd,
               "tool_input": {"command": "cat " + tmpl.replace("X", x)}}
    r = subprocess.run([binary, "hook"], input=json.dumps(payload).encode(),
                       capture_output=True, env={**os.environ, "XDG_STATE_HOME": state, "SHELL": "/usr/bin/bash"})
    out = r.stdout.decode(errors="replace")
    verdict = "silent" if not out else ("block:" + ("key" if "aws" in out else out[:120]))
    print(f"== hook {x}: exit={r.returncode} {verdict} stderr={r.stderr.decode(errors='replace').strip()[:200]!r}")
