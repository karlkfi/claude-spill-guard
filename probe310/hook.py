import json, os, subprocess, sys, tempfile
binary, cwd, tool = sys.argv[1], sys.argv[2], sys.argv[3]
for command in sys.argv[4:]:
    state = tempfile.mkdtemp()
    payload = {"hook_event_name": "PreToolUse", "tool_name": tool, "cwd": cwd,
               "tool_input": {"command": command}}
    r = subprocess.run([binary, "hook"], input=json.dumps(payload).encode(),
                       capture_output=True, env={**os.environ, "XDG_STATE_HOME": state, "SHELL": os.environ.get("PROBE_SHELL", "/usr/bin/bash")})
    out = r.stdout.decode(errors="replace")
    verdict = "silent" if not out else ("block:key" if "aws-access-key-id" in out else "out:" + out[:300])
    print(f"== hook {tool} [{command}]: exit={r.returncode} {verdict} stderr={r.stderr.decode(errors='replace').strip()[:240]!r}")
