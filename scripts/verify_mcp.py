#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify_mcp.py - the fast proof that the MCP surface is intact.

    python scripts\\verify_mcp.py               # stdlib only, ~10 s
    python scripts\\verify_mcp.py --deep        # also opens a file in REA (minutes)

`mcp_server/test_client.py` is the thorough proof - it drives the server with
the real SDK and runs the slow report job.  This one is the smoke test that
belongs in a pre-commit hook or a CI step: it speaks the same JSON-RPC over
the same pipes, asserts on what comes back, and exits non-zero when the
surface has drifted.

What it asserts:

  * the server answers `initialize` and `tools/list`
  * the tool count is what the docs claim (19)
  * `catalog()` reports every entry and names what it excludes
  * one analyzer actually runs on a real file
  * `rea_health()` either works or says why, and never hangs
  * `SUPERTOOL_REA=0` still leaves a usable analyzer half

Exit codes: 0 all good, 1 a check failed, 2 the server never started.
"""

import argparse
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SERVER = os.path.join(ROOT, "mcp_server", "server.py")
PY_PINNED = r"C:\Users\Example\AppData\Local\Programs\Python\Python311\python.exe"
PYTHON = PY_PINNED if os.path.isfile(PY_PINNED) else sys.executable

EXPECTED_TOOLS = 19


def default_target():
    for candidate in (os.path.join(ROOT, "tools", "x64dbg", "bin", "x64", "UD_64.exe"),
                      os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                                   "System32", "notepad.exe")):
        if os.path.isfile(candidate):
            return candidate
    return PYTHON


class Client:
    """just enough of MCP to prove a server answers"""

    def __init__(self, env_extra=None, timeout=120.0):
        env = dict(os.environ)
        env["PYTHONIOENCODING"] = "utf-8"
        env.update(env_extra or {})
        self.timeout = timeout
        self.proc = subprocess.Popen(
            [PYTHON, SERVER], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env=env, cwd=ROOT, text=True,
            encoding="utf-8", errors="replace", bufsize=1)
        self._id = 0
        self._send("initialize", {"protocolVersion": "2025-06-18",
                                  "capabilities": {},
                                  "clientInfo": {"name": "verify_mcp",
                                                 "version": "1"}})
        self.init = self._read()
        self._send("notifications/initialized", notify=True)

    def _send(self, method, params=None, notify=False):
        self._id += 1
        msg = {"jsonrpc": "2.0", "method": method, "params": params or {}}
        if not notify:
            msg["id"] = self._id
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()
        return self._id

    def _read(self):
        deadline = time.time() + self.timeout
        while time.time() < deadline:
            line = self.proc.stdout.readline()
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

    def tools(self):
        req = self._send("tools/list", {})
        while True:
            msg = self._read()
            if msg is None:
                return []
            if msg.get("id") == req:
                return [t["name"] for t in msg.get("result", {}).get("tools", [])]

    def call(self, name, args=None):
        req = self._send("tools/call", {"name": name, "arguments": args or {}})
        while True:
            msg = self._read()
            if msg is None:
                return {}
            if msg.get("id") == req:
                result = msg.get("result") or {}
                structured = result.get("structuredContent")
                if isinstance(structured, dict) and structured:
                    return structured
                for block in result.get("content") or []:
                    if block.get("type") == "text":
                        try:
                            return json.loads(block["text"])
                        except Exception:
                            return {"text": block["text"][:300]}
                return {}

    def close(self):
        try:
            self.proc.kill()
        except Exception:
            pass


def main():
    ap = argparse.ArgumentParser(description="verify the supertool MCP surface")
    ap.add_argument("--deep", action="store_true",
                    help="also open a file in REA (Ghidra import, minutes)")
    args = ap.parse_args()

    failures = []
    notes = []

    def check(label, ok, detail=""):
        print("  [%s] %-34s %s" % ("ok" if ok else "FAIL", label, detail))
        if not ok:
            failures.append(label)

    target = default_target()
    print("target: %s" % target)
    print()

    c = Client()
    if not c.init or "result" not in c.init:
        print("server did not answer initialize")
        return 2
    info = c.init["result"].get("serverInfo", {})
    print("server: %s %s" % (info.get("name"), info.get("version")))

    names = c.tools()
    check("tools/list", len(names) == EXPECTED_TOOLS,
          "%d tools" % len(names))
    for required in ("triage", "route", "analyze", "catalog", "run",
                     "rea", "rea_call", "rea_open", "rea_health"):
        check("tool %s present" % required, required in names)

    cat = c.call("catalog", {})
    check("catalog total", cat.get("total", 0) >= 90, "%s entries" % cat.get("total"))
    check("exclusions reported", "FiveM_Dumper" in (cat.get("excluded") or {}),
          str(cat.get("excluded")))
    kinds = {}
    for entry in cat.get("analyzers") or []:
        kinds[entry.get("kind")] = kinds.get(entry.get("kind"), 0) + 1
    check("catalog kinds", {"python", "vendor", "gui"} <= set(kinds), str(kinds))

    tagged = c.call("catalog", {"topic": "unpack"})
    check("tag filter", tagged.get("count", 0) > 0,
          "%s match 'unpack'" % tagged.get("count"))

    tri = c.call("triage", {"path": target})
    check("triage runs", bool(tri.get("ok")), tri.get("summary", ""))

    health = c.call("rea_health", {})
    rea = health.get("rea") or {}
    if health.get("ok"):
        check("REA up", True, "%s, %s tools, scope %s" % (
            rea.get("version"), rea.get("tools"), rea.get("scope")))
    else:
        # a missing engine is not a failure of this kit - say why and move on
        notes.append("REA not usable: %s" % (health.get("error") or rea.get("error")))
        print("  [note] REA not usable            %s" %
              (health.get("error") or rea.get("error") or ""))

    if args.deep and health.get("ok"):
        opened = c.call("rea_open", {"path": target})
        check("rea_open", bool(opened.get("ok")),
              str(opened.get("error") or "overview returned")[:80])

    c.close()

    # the degraded mode has to stay usable: no REA, analyzers still answer
    c2 = Client(env_extra={"SUPERTOOL_REA": "0"})
    off = c2.call("rea_health", {})
    check("SUPERTOOL_REA=0 honoured", off.get("ok") is False,
          str(off.get("note", ""))[:50])
    tri2 = c2.call("triage", {"path": target})
    check("analyzers without REA", bool(tri2.get("ok")), tri2.get("summary", ""))
    c2.close()

    print()
    for note in notes:
        print("note: %s" % note)
    if failures:
        print("\n%d check(s) failed: %s" % (len(failures), ", ".join(failures)))
        return 1
    print("all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
