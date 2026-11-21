#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mcp_wire.py - put the supertool MCP server in front of every host you have.

One server, one entry, both engines: supertool's analyzers and REA's 263 tools
behind it.  This script builds the canonical config block, writes it next to
`mcp_server/`, and - with --write - registers it in the hosts that keep a
plain JSON config, backing the file up first.

    python scripts\\mcp_wire.py                # build and print the config
    python scripts\\mcp_wire.py --write        # register in every JSON host found
    python scripts\\mcp_wire.py --write --host claude
    python scripts\\mcp_wire.py --verify       # spawn the server and list tools

Hosts that are not plain JSON (Codex TOML, OpenCode JSONC) get a ready-to-paste
snippet instead of a rewrite: guessing at a commented file is how a working
editor config gets broken.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SERVER = os.path.join(ROOT, "mcp_server", "server.py")
CONFIG_OUT = os.path.join(ROOT, "mcp_server", "mcp.json")

PY_CANDIDATES = (
    r"C:\Users\Example\AppData\Local\Programs\Python\Python311\python.exe",
    r"C:\Python311\python.exe",
)

HOME = os.path.expanduser("~")
APPDATA = os.environ.get("APPDATA", os.path.join(HOME, "AppData", "Roaming"))

# host id -> (label, path, shape)  shape: "servers" is {"mcpServers": {...}}
JSON_HOSTS = {
    "claude": ("Claude Code (~/.claude.json)",
               os.path.join(HOME, ".claude.json")),
    "lmstudio": ("LM Studio (~/.lmstudio/mcp.json)",
                 os.path.join(HOME, ".lmstudio", "mcp.json")),
    "cursor": ("Cursor (~/.cursor/mcp.json)",
               os.path.join(HOME, ".cursor", "mcp.json")),
    "vscode": ("VS Code (%APPDATA%/Code/User/mcp.json)",
               os.path.join(APPDATA, "Code", "User", "mcp.json")),
    "windsurf": ("Windsurf (~/.codeium/windsurf/mcp_config.json)",
                 os.path.join(HOME, ".codeium", "windsurf", "mcp_config.json")),
    "claude_desktop": ("Claude Desktop (claude_desktop_config.json)",
                       os.path.join(APPDATA, "Claude", "claude_desktop_config.json")),
}

SNIPPETS = {
    "codex": os.path.join(HOME, ".codex", "config.toml"),
    "opencode": os.path.join(HOME, ".config", "opencode", "opencode.jsonc"),
}


def python_exe():
    override = os.environ.get("SUPERTOOL_PYTHON", "").strip()
    if override and os.path.isfile(override):
        return override
    for candidate in PY_CANDIDATES:
        if os.path.isfile(candidate):
            return candidate
    return sys.executable


def build():
    py = python_exe()
    node = os.path.join(ROOT, "runtime", "node", "node.exe")
    return {
        "mcpServers": {
            "supertool": {
                "command": py,
                "args": [SERVER],
                "env": {
                    # the bundled runtime, so REA does not depend on the host's
                    # PATH or on the user's installed Node version
                    "SUPERTOOL_REA_NODE": node,
                    "SUPERTOOL_REA_SCOPE": "cracking",
                    "PYTHONIOENCODING": "utf-8",
                },
            }
        }
    }


def merge(path, block):
    """add or replace the supertool entry, keep everything else, back up first"""
    data = {}
    if os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8-sig") as fh:
                data = json.load(fh)
        except Exception as exc:
            return "SKIPPED (not readable as JSON: %r)" % (exc,)
        if not isinstance(data, dict):
            return "SKIPPED (top level is not an object)"
        backup = path + ".supertool-backup"
        if not os.path.isfile(backup):
            shutil.copy2(path, backup)
    servers = data.get("mcpServers")
    if not isinstance(servers, dict):
        servers = {}
    before = "supertool" in servers
    servers.update(block["mcpServers"])
    data["mcpServers"] = servers
    parent = os.path.dirname(path)
    if parent and not os.path.isdir(parent):
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
        fh.write("\n")
    return "updated" if before else "added"


def toml_snippet(block):
    entry = block["mcpServers"]["supertool"]
    lines = [
        "[mcp_servers.supertool]",
        "command = %s" % json.dumps(entry["command"]),
        "args = [%s]" % ", ".join(json.dumps(a) for a in entry["args"]),
        "startup_timeout_sec = 120",
        "",
        "[mcp_servers.supertool.env]",
    ]
    for key, value in entry.get("env", {}).items():
        lines.append("%s = %s" % (key, json.dumps(value)))
    return "\n".join(lines)


def verify():
    """spawn the server the way a host would, and ask it what it has"""
    py = python_exe()
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    env["SUPERTOOL_REA_NODE"] = os.path.join(ROOT, "runtime", "node", "node.exe")
    proc = subprocess.Popen([py, SERVER], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            env=env, cwd=ROOT, text=True, encoding="utf-8",
                            errors="replace", bufsize=1)

    def send(method, params=None, notify=False, ident=1):
        msg = {"jsonrpc": "2.0", "method": method, "params": params or {}}
        if not notify:
            msg["id"] = ident
        proc.stdin.write(json.dumps(msg) + "\n")
        proc.stdin.flush()
        return ident

    def read(limit):
        t0 = time.time()
        while time.time() - t0 < limit:
            line = proc.stdout.readline()
            if not line:
                return None
            line = line.strip()
            if not line:
                continue
            try:
                return json.loads(line)
            except Exception:
                continue
        return None

    send("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                        "clientInfo": {"name": "mcp_wire", "version": "1"}})
    init = read(30)
    send("notifications/initialized", notify=True)
    send("tools/list", {}, ident=2)
    listing = read(30)
    proc.kill()
    if not init or "result" not in init:
        return {"ok": False, "error": "no reply to initialize"}
    tools = [t["name"] for t in (listing or {}).get("result", {}).get("tools", [])]
    return {"ok": True,
            "server": (init["result"].get("serverInfo") or {}).get("name"),
            "tools": tools}


def main():
    ap = argparse.ArgumentParser(description="wire supertool into MCP hosts")
    ap.add_argument("--write", action="store_true", help="register in every JSON host found")
    ap.add_argument("--host", action="append", default=[],
                    choices=sorted(JSON_HOSTS) + ["all"],
                    help="limit --write to one host (repeatable)")
    ap.add_argument("--verify", action="store_true", help="spawn the server and list tools")
    args = ap.parse_args()

    block = build()
    with open(CONFIG_OUT, "w", encoding="utf-8") as fh:
        json.dump(block, fh, indent=2)
        fh.write("\n")
    print("config written to %s" % CONFIG_OUT)
    print(json.dumps(block, indent=2))

    if args.verify:
        print("\n== verify ==")
        result = verify()
        if result.get("ok"):
            print("server: %s" % result["server"])
            print("tools (%d): %s" % (len(result["tools"]), ", ".join(result["tools"])))
        else:
            print("FAILED: %s" % result.get("error"))

    if not args.write:
        print("\n== paste-in snippets ==")
        print("\n# Codex (%s)" % SNIPPETS["codex"])
        print(toml_snippet(block))
        print('\n// OpenCode (%s) - add under the root object' % SNIPPETS["opencode"])
        print(json.dumps(block, indent=2))
        print("\nrun with --write to register automatically")
        return 0

    wanted = args.host or ["all"]
    if "all" in wanted:
        wanted = list(JSON_HOSTS)
    print("\n== register ==")
    for host in wanted:
        label, path = JSON_HOSTS[host]
        if not os.path.isfile(path) and host not in ("cursor", "vscode"):
            print("  %-16s absent  %s" % (host, path))
            continue
        status = merge(path, block)
        print("  %-16s %-8s %s" % (host, status, path))
    print("\nrestart the host - it re-reads its MCP config on start")
    return 0


if __name__ == "__main__":
    sys.exit(main())
