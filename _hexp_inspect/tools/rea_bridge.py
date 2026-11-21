#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
rea_bridge.py - shim that plugs REA (morluto/rea) into the retool front door.

    python tools/rea_bridge.py doctor                # is the install sane
    python tools/rea_bridge.py --version
    python tools/rea_bridge.py reverse-engineer FILE # any rea subcommand
    python tools/rea_bridge.py mcp                   # the MCP server over stdio

Dispatch order, first hit wins:

  1. the bundled runtime:  runtime\\node\\node.exe  +  rea\\scripts\\rea.mjs
  2. `rea` / `rea-agents` on PATH
  3. `node` on PATH + rea\\scripts\\rea.mjs

No npm, no npx, no network.  The kit carries its own Node because REA refuses
to start below 22.23.4 / 24.22.1 / 26.12.1 and a host's PATH is not something
this kit can rely on: `npx -y rea-agents@latest` also silently upgrades the
engine underneath a pinned install, which is exactly what a reproducible tool
must not do.

Provider paths (GHIDRA_INSTALL_DIR, JAVA_HOME) come from mcp_server/rea_env.json
when the environment does not already set them, so the CLI and the MCP bridge
agree about which Ghidra and which JDK they are using.
"""

import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SUPERTOOL = os.path.abspath(os.path.join(HERE, "..", ".."))
REA_PLUGIN = os.path.join(SUPERTOOL, "rea")
REA_LAUNCHER = os.path.join(REA_PLUGIN, "scripts", "rea.mjs")
ENV_FILE = os.path.join(SUPERTOOL, "mcp_server", "rea_env.json")
NODE_CANDIDATES = (
    os.path.join(SUPERTOOL, "runtime", "node", "node.exe"),
    os.path.join(SUPERTOOL, "runtime", "node", "node"),
)


def _which(name):
    exe = shutil.which(name)
    if not exe and os.name == "nt":
        exe = shutil.which(name + ".cmd") or shutil.which(name + ".exe")
    return exe


def _node():
    for candidate in NODE_CANDIDATES:
        if os.path.isfile(candidate):
            return candidate
    return _which("node")


def _pinned_env():
    """env additions the REA process needs and the shell may not have"""
    extra = {
        "REA_PLUGIN_ROOT": REA_PLUGIN,
        "CLAUDE_PLUGIN_ROOT": REA_PLUGIN,
    }
    java = os.environ.get("JAVA_HOME", "")
    if not os.path.isfile(os.path.join(java, "bin", "java.exe")):
        for base in (r"C:\Program Files\Eclipse Adoptium",
                     r"C:\Program Files\Java"):
            if os.path.isdir(base):
                for name in sorted(os.listdir(base), reverse=True):
                    candidate = os.path.join(base, name)
                    if os.path.isfile(os.path.join(candidate, "bin", "java.exe")):
                        extra["JAVA_HOME"] = candidate
                        break
            if "JAVA_HOME" in extra:
                break
    try:
        with open(ENV_FILE, "r", encoding="utf-8") as fh:
            pinned = json.load(fh)
        for key, value in pinned.items():
            if key.startswith("_") or not isinstance(value, str) or not value:
                continue
            # the kit's wiring file wins, so a stale machine-wide value cannot
            # send the CLI to a provider that is not installed
            extra[key] = os.path.expandvars(os.path.expanduser(value))
    except Exception:
        pass
    return extra


def _resolve():
    node = _node()
    if node and os.path.isfile(REA_LAUNCHER):
        return ("bundled", [node, REA_LAUNCHER], node)
    rea = _which("rea") or _which("rea-agents")
    if rea:
        return ("path", [rea], node)
    if node and os.path.isfile(REA_LAUNCHER):
        return ("path-node", [node, REA_LAUNCHER], node)
    return (None, None, node)


def main(argv):
    mode, base, node = _resolve()
    if mode is None:
        print("rea_bridge: no runner found.", file=sys.stderr)
        print("  expected %s" % REA_LAUNCHER, file=sys.stderr)
        print("  the kit ships its own node at runtime\\node\\node.exe", file=sys.stderr)
        print("  if rea/ is missing, re-run install.ps1", file=sys.stderr)
        return 2
    if not argv:
        argv = ["--help"]

    env = os.environ.copy()
    env.update(_pinned_env())
    env["NODE_NO_WARNINGS"] = env.get("NODE_NO_WARNINGS", "1")
    cmd = base + argv
    try:
        return subprocess.call(cmd, env=env, cwd=SUPERTOOL)
    except FileNotFoundError:
        print("rea_bridge: cannot exec %r" % cmd[0], file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
