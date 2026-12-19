#!/usr/bin/env python3
"""MCP-E2E: initialize, tools/list, project_create, env_create, env_deploy, status poll, logs."""
import json
import subprocess
import sys
import time

proc = subprocess.Popen(
    ["/root/.local/bin/aiploy", "mcp"],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    env={"PATH": "/root/.local/bin:/usr/local/bin:/usr/bin:/bin", "HOME": "/root"},
)

_id = 0

def rpc(method, params=None):
    global _id
    _id += 1
    msg = {"jsonrpc": "2.0", "id": _id, "method": method}
    if params is not None:
        msg["params"] = params
    proc.stdin.write(json.dumps(msg) + "\n")
    proc.stdin.flush()
    line = proc.stdout.readline()
    if not line:
        raise RuntimeError("keine Antwort auf " + method)
    return json.loads(line)

def call(name, args):
    resp = rpc("tools/call", {"name": name, "arguments": args})
    result = resp.get("result") or {}
    text = ""
    for part in result.get("content") or []:
        text += part.get("text", "")
    if result.get("isError"):
        raise RuntimeError(f"{name} Fehler: {text}")
    try:
        return json.loads(text)
    except Exception:
        return {"raw": text}

print("== initialize")
r = rpc("initialize", {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "e2e-test", "version": "0"}})
print(" server:", (r.get("result") or {}).get("serverInfo"))
proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"); proc.stdin.flush()

print("== tools/list")
r = rpc("tools/list")
tools = [(t.get("name")) for t in (r.get("result") or {}).get("tools") or []]
print(" tools:", tools)
assert "aiploy_env_deploy" in tools, tools

print("== whoami"); print(" ", call("aiploy_whoami", {}))
print("== project_create mcp-shop")
try:
    print(" ", call("aiploy_project_create", {"name": "mcp-shop", "repo_url": "/srv/aiploy-test/shop"}))
except RuntimeError as e:
    print("  (Hinweis:", e, ")")
print("== project_verify")
print(" ", call("aiploy_project_verify", {"project": "mcp-shop"}).get("ok"))
print("== env_create dev")
try:
    print(" ", call("aiploy_env_create", {"project": "mcp-shop", "env": "dev"}).get("environment", {}).get("url"))
except RuntimeError as e:
    print("  (Hinweis:", e, ")")
print("== env_deploy ref=main")
dep = call("aiploy_env_deploy", {"project": "mcp-shop", "env": "dev", "ref": "main"})["deployment"]
depid = dep["id"]
print(" deployment:", depid)
for i in range(60):
    st = call("aiploy_deployment_status", {"deployment_id": depid})["deployment"]
    print(f"  [{i}] state={st['state']} phase={st.get('phase')}")
    if st["state"] in ("succeeded", "failed"):
        break
    time.sleep(3)
assert st["state"] == "succeeded", st

print("== env_status")
env = call("aiploy_env_status", {"project": "mcp-shop", "env": "dev"})["environment"]
print(" url:", env.get("url"), "state:", env.get("state"))
logs = call("aiploy_env_logs", {"project": "mcp-shop", "env": "dev", "stream": "build", "tail": 3})
print("== logs(build, tail=3):")
print(" ", (logs.get("logs") or "")[-200:])

print("== env_logs(run, tail=3):")
logs = call("aiploy_env_logs", {"project": "mcp-shop", "env": "dev", "stream": "run", "tail": 3})
print(" ", (logs.get("logs") or "")[-200:])

proc.stdin.close()
proc.terminate()
print("MCP-E2E OK")
