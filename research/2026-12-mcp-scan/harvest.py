"""Fetch tools/list for several versions of each public MCP server."""
import json, os, re, subprocess, sys, time, urllib.request
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from packaging.version import Version, InvalidVersion

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "src"))
from capdiff.live import list_tools_stdio, LiveError
from servers import SERVERS

OUT = HERE / "snapshots"
LOG = HERE / "harvest.log"
LAST_N = int(os.environ.get("LAST_N", "7"))

def child_env(extra):
    env = {k: v for k, v in os.environ.items()
           if not re.search(r"TOKEN|SECRET|AWS_|CLOUDSDK_AUTH|GH_|GITHUB", k)}
    env["HOME"] = os.environ.get("SCAN_HOME", "/tmp/scanhome")  # throwaway HOME for the servers
    env["npm_config_ignore_scripts"] = "true"
    env["npm_config_update_notifier"] = "false"
    env.update(extra)
    return env

def versions(runner, pkg):
    pkg = pkg.partition(":")[0]
    if runner == "npx":
        out = subprocess.run(["npm", "view", pkg, "versions", "--json"], capture_output=True, text=True, timeout=60).stdout
        vs = json.loads(out) if out.strip() else []
        vs = [vs] if isinstance(vs, str) else vs
        vs = [v for v in vs if re.fullmatch(r"\d+(\.\d+)*", v)]
    else:
        data = json.load(urllib.request.urlopen(f"https://pypi.org/pypi/{pkg}/json", timeout=60))
        vs = [v for v, files in data["releases"].items() if files]
    good = []
    for v in vs:
        try:
            pv = Version(v)
        except InvalidVersion:
            continue
        if not pv.is_prerelease and not pv.is_devrelease:
            good.append(v)
    good.sort(key=Version)
    return good

def pick(vs):
    sel = vs[-LAST_N:]
    if vs and vs[0] not in sel:
        sel = [vs[0]] + sel
    return sel

def log(msg):
    with LOG.open("a") as f:
        f.write(time.strftime("%H:%M:%S ") + msg + "\n")

def harvest(name, runner, pkg, args, env, ver):
    pkg, _, entry = pkg.partition(":")
    entry = entry or pkg
    dest = OUT / name / f"{ver}.json"
    if dest.exists() or (OUT / name / f"{ver}.err").exists():
        return
    dest.parent.mkdir(parents=True, exist_ok=True)
    if runner == "npx":
        cmd, argv = "npx", ["-y", f"{pkg}@{ver}", *args]
    else:
        cmd, argv = "uvx", ["--from", f"{pkg}=={ver}", entry, *args]
    t = time.time()
    try:
        tools = list_tools_stdio(cmd, argv, {}, timeout=180, base_env=child_env(env))
        dest.write_text(json.dumps({"server": name, "package": f"{pkg}@{ver}", "tools": tools}, indent=1))
        log(f"OK   {name}@{ver}: {len(tools)} tools ({time.time()-t:.0f}s)")
    except Exception as e:
        (OUT / name / f"{ver}.err").write_text(str(e))
        log(f"FAIL {name}@{ver}: {e}")

def main():
    only = set(sys.argv[1:])
    jobs = []
    for name, (runner, pkg, args, env) in SERVERS.items():
        if only and name not in only:
            continue
        try:
            vs = pick(versions(runner, pkg))
        except Exception as e:
            log(f"NOVERSIONS {name}: {e}"); continue
        (OUT / name).mkdir(parents=True, exist_ok=True)
        (OUT / name / "_versions.json").write_text(json.dumps(vs))
        jobs += [(name, runner, pkg, args, env, v) for v in vs]
    log(f"{len(jobs)} jobs")
    # os.environ swapping is not thread safe: run sequentially per process, parallel via processes
    for j in jobs:
        harvest(*j)

if __name__ == "__main__":
    main()
