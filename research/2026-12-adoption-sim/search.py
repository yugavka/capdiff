"""GitHub code search for public repositories with agent configs (same queries as the 12-09 corpus).

Writes /tmp/adoption-sim/candidates.json ({repo: [paths]}). That file names repositories:
it stays in /tmp and is deleted after the run; nothing derived from it names a repository.
"""
import json, subprocess, time, sys
QUERIES = [
 ("filename:.mcp.json mcpServers", None),
 ("path:.cursor filename:mcp.json mcpServers", None),
 ("path:.vscode filename:mcp.json servers", None),
 ("path:.claude filename:settings.json permissions", None),
 ("path:.codex filename:config.toml mcp_servers", None),
 ("filename:claude_desktop_config.json mcpServers", None),
 ("path:.gemini filename:settings.json mcpServers", None),
 ("path:.claude filename:settings.json hooks", None),
]
out = {}
for q, _ in QUERIES:
    for page in range(1, 6):
        for attempt in range(4):
            r = subprocess.run(["gh","api","-X","GET","search/code","-f",f"q={q}","-f","per_page=100","-f",f"page={page}",
                                "--jq",'[.items[]|{repo:.repository.full_name,path:.path,fork:.repository.fork}]'],
                               capture_output=True, text=True)
            if r.returncode == 0: break
            sys.stderr.write(f"retry {q} p{page}: {r.stderr[:120]}\n"); time.sleep(30)
        else:
            break
        items = json.loads(r.stdout or "[]")
        for it in items:
            if it["fork"]: continue
            out.setdefault(it["repo"], set()).add(it["path"])
        sys.stderr.write(f"{q} p{page}: {len(items)} (repos {len(out)})\n")
        if len(items) < 100: break
        time.sleep(7)
import os; os.makedirs("/tmp/adoption-sim", exist_ok=True)
json.dump({k: sorted(v) for k, v in out.items()}, open("/tmp/adoption-sim/candidates.json","w"), indent=1)
print(len(out))
