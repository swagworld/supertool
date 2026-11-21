#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify_mcp_full.py - is every catalog entry actually usable over MCP?

The catalog is honest about what exists.  This asks the harder question: for
each entry, can the agent *use* it, or can it only look at it?

Four outcomes, and only the last one is a failure:

  ran        called through the MCP `run()` tool and returned a result
  documented a file or argument tool that needs specifics, and the catalog
             carries a ready-to-copy `usage` string for it
  mapped     a GUI bundle; `run()` refuses but returns the headless tool that
             answers the same question
  dead       none of the above - the agent has no way to use it

A "dead" entry is what this exists to prevent: a tool that appears in the
catalog, costs context, and cannot be reached from the protocol.

    python scripts\\verify_mcp_full.py
    python scripts\\verify_mcp_full.py --target X
    python scripts\\verify_mcp_full.py --json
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

# tools that take minutes; called only with --slow
SLOW_NAMES = {"string_decrypt", "report_gen", "auto_unpack", "hash_lookup"}


def default_target():
    for candidate in (os.path.join(ROOT, "tools", "x64dbg", "bin", "x64", "UD_64.exe"),
                      os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                                   "System32", "notepad.exe")):
        if os.path.isfile(candidate):
            return candidate
    return PYTHON


class Client:
    def __init__(self, timeout=240.0):
        env = dict(os.environ)
        env["PYTHONIOENCODING"] = "utf-8"
        self.timeout = timeout
        self.proc = subprocess.Popen(
            [PYTHON, SERVER], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, env=env, cwd=ROOT, text=True,
            encoding="utf-8", errors="replace", bufsize=1)
        self._id = 0
        self._send("initialize", {"protocolVersion": "2025-06-18",
                                  "capabilities": {},
                                  "clientInfo": {"name": "verify_full", "version": "1"}})
        self._read()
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

    def call(self, name, args=None):
        req = self._send("tools/call", {"name": name, "arguments": args or {}})
        while True:
            msg = self._read()
            if msg is None:
                return {}
            if msg.get("id") == req:
                result = msg.get("result") or {}
                if result.get("isError") and not result.get("structuredContent"):
                    for block in result.get("content") or []:
                        return {"ok": False, "error": (block.get("text") or "")[:200]}
                    return {"ok": False}
                structured = result.get("structuredContent")
                if isinstance(structured, dict) and structured:
                    return structured
                for block in result.get("content") or []:
                    if block.get("type") == "text":
                        try:
                            return json.loads(block["text"])
                        except Exception:
                            return {"ok": True, "text": block["text"][:200]}
                return {}

    def close(self):
        try:
            self.proc.kill()
        except Exception:
            pass


def main():
    ap = argparse.ArgumentParser(description="is every catalog entry usable over MCP")
    ap.add_argument("--target", default="")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--slow", action="store_true", help="also call the slow tools")
    args = ap.parse_args()

    target = args.target or default_target()
    client = Client()

    catalog = client.call("catalog", {})
    entries = catalog.get("analyzers") or []
    if not entries:
        print("no catalog returned - is the server running?")
        return 2

    rows = []
    dead = []

    for entry in entries:
        name = entry["name"]
        kind = entry.get("kind", "python")
        usage = entry.get("usage") or ""

        if kind == "gui":
            result = client.call("run", {"name": name, "path": target})
            mapped = bool(result.get("instead"))
            rows.append({"name": name, "outcome": "mapped" if mapped else "dead",
                         "detail": (result.get("instead") or "no alternative")[:90]})
            if not mapped:
                dead.append(name)
            continue

        if name in SLOW_NAMES and not args.slow:
            rows.append({"name": name, "outcome": "documented" if usage else "dead",
                         "detail": (usage or "slow, no usage")[:90]})
            if not usage:
                dead.append(name)
            continue

        if not entry.get("takes_path"):
            # not a file tool: it needs its own arguments
            rows.append({"name": name, "outcome": "documented" if usage else "dead",
                         "detail": (usage or "needs args, no usage string")[:90]})
            if not usage:
                dead.append(name)
            continue

        result = client.call("run", {"name": name, "path": target})
        ok = bool(result.get("ok"))
        if ok:
            detail = "%d key(s) of JSON" % len(result.get("data") or {}) \
                if result.get("data") else "output returned"
            rows.append({"name": name, "outcome": "ran", "detail": detail})
        elif usage:
            rows.append({"name": name, "outcome": "documented", "detail": usage[:90]})
        else:
            rows.append({"name": name, "outcome": "dead",
                         "detail": str(result.get("error") or result.get("stderr") or "")[:90]})
            dead.append(name)

    client.close()

    counts = {}
    for row in rows:
        counts[row["outcome"]] = counts.get(row["outcome"], 0) + 1

    if args.json:
        print(json.dumps({"target": target, "counts": counts, "rows": rows,
                          "dead": dead}, indent=1))
        return 1 if dead else 0

    print("target: %s" % target)
    print("catalog entries: %d" % len(rows))
    print()
    width = max(len(r["name"]) for r in rows) + 2
    for row in rows:
        print("  %-*s %-11s %s" % (width, row["name"], row["outcome"], row["detail"]))
    print()
    print(", ".join("%s %d" % (k, v) for k, v in sorted(counts.items())))
    if dead:
        print("\n%d entries the agent cannot use: %s" % (len(dead), ", ".join(dead)))
        return 1
    print("every catalog entry is usable over MCP")
    return 0


if __name__ == "__main__":
    sys.exit(main())
