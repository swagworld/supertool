#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_client.py - drive the supertool MCP server over stdio and print what
comes back.  This is the proof that the server works with a standard MCP
client, not just with the code that made it.

    python mcp_server\\test_client.py [target]

Talks to the server the same way Claude Code, Cursor, Codex CLI or any other
MCP host does: spawn the process, speak JSON-RPC over its stdin/stdout,
list the tools, call them.
"""

import asyncio
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PY_PINNED = r"C:\Users\Example\AppData\Local\Programs\Python\Python311\python.exe"
PYTHON = PY_PINNED if os.path.isfile(PY_PINNED) else sys.executable

from mcp import ClientSession, StdioServerParameters      # noqa: E402
from mcp.client.stdio import stdio_client                 # noqa: E402


def _default_target():
    """a real PE to point at - the vendored debugger if it is here, else the
    interpreter's own binary, else notepad.  The old hardcoded x64dbg path
    turned the whole proof into "no such file" on a kit without x64dbg."""
    for candidate in (os.path.join(ROOT, "tools", "x64dbg", "bin", "x64", "UD_64.exe"),
                      sys.executable,
                      os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                                   "System32", "notepad.exe")):
        if candidate and os.path.isfile(candidate):
            return candidate
    return sys.executable


async def main():
    target = sys.argv[1] if len(sys.argv) > 1 else _default_target()

    params = StdioServerParameters(
        command=PYTHON,
        args=[os.path.join(HERE, "server.py")],
        env=None,
        cwd=ROOT,
    )

    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            init = await session.initialize()
            print("server:", init.serverInfo.name, init.serverInfo.version)
            print("protocol:", init.protocolVersion)

            tools = await session.list_tools()
            print("tools:", len(tools.tools))
            for t in tools.tools:
                print("   %-14s %s" % (t.name, (t.description or "").splitlines()[0][:80]))

            print()
            print("--- about (who built it, where to ask) ---")
            r = await session.call_tool("about", {})
            data = _first(r)
            print("name:", data.get("name"), "version:", data.get("version"),
                  "licence:", data.get("licence"), "free:", data.get("free"))
            print("discord:", data.get("discord"))

            print()
            print("--- doctor ---")
            r = await session.call_tool("doctor", {})
            print(json.dumps(_first(r), indent=1)[:700])

            print()
            print("--- route ---")
            r = await session.call_tool("route", {"path": target})
            print(json.dumps(_first(r), indent=1)[:700])

            print()
            print("--- triage (summary) ---")
            r = await session.call_tool("triage", {"path": target})
            data = _first(r)
            t = (data or {}).get("triage", {})
            print("summary:", data.get("summary"))
            print("types:", t.get("types"), "entropy:", t.get("entropy"))

            print()
            print("--- analyze kind=pe ---")
            r = await session.call_tool("analyze", {"path": target, "kind": "pe"})
            data = _first(r)
            print("ok:", data.get("ok"), "kind:", data.get("kind"))
            a = (data or {}).get("analysis") or {}
            print("sections:", len(a.get("sections", [])) if isinstance(a, dict) else "?")

            print()
            print("--- report (job pattern) ---")
            r = await session.call_tool("report", {"path": target})
            data = _first(r)
            print("job:", data.get("job_id"), "state:", data.get("state"))
            job = data.get("job_id")
            for _ in range(90):
                await asyncio.sleep(2)
                r = await session.call_tool("report_status", {"job_id": job})
                st = (_first(r) or {}).get("job", {})
                if st.get("state") in ("done", "failed"):
                    print("final:", st.get("state"), "exit:", st.get("exit_code"))
                    print("report head:", (st.get("report") or "")[:300])
                    break
            else:
                r = await session.call_tool("report_status", {"job_id": job})
                print("still running after 180s:", (_first(r) or {}).get("job", {}))

            print()
            print("--- catalog (the whole surface) ---")
            r = await session.call_tool("catalog", {})
            data = _first(r)
            print("analyzers:", data.get("count"), "of", data.get("total"), "groups:", data.get("groups"))
            print("excluded:", data.get("excluded"))
            for a in (data.get("analyzers") or [])[:6]:
                print("   %-22s %-10s %-7s %s" % (a["name"], a["group"], a.get("kind", "?"),
                                                  a["doc"][:50]))

            print()
            print("--- catalog('unpack') : filter by job tag, not folder ---")
            r = await session.call_tool("catalog", {"topic": "unpack"})
            data = _first(r)
            print("matches:", data.get("count"),
                  "->", [a["name"] for a in (data.get("analyzers") or [])])

            print()
            print("--- run() escape hatch ---")
            r = await session.call_tool("run", {"name": "c2_extract", "path": target})
            data = _first(r)
            print("tool:", data.get("tool"), "ok:", data.get("ok"), "secs:", data.get("seconds"))

            print()
            print("--- a vendored console tool through run() ---")
            r = await session.call_tool("run", {"name": "DIE", "path": target})
            data = _first(r)
            print("tool:", data.get("tool"), "ok:", data.get("ok"),
                  "summary:", data.get("summary") or (data.get("output") or "")[:60])

            print()
            print("--- REA: the second engine behind the same entry ---")
            r = await session.call_tool("rea_health", {})
            health = _first(r)
            rea = (health or {}).get("rea", {})
            print("ok:", health.get("ok"), "version:", rea.get("version"),
                  "tools:", rea.get("tools"), "scope:", rea.get("scope"))
            print("node:", rea.get("node"))
            print("pinned:", rea.get("pinned"))
            if not health.get("ok"):
                print("error:", health.get("error"))

            if health.get("ok"):
                print()
                print("--- rea('decompile') : search REA's own surface ---")
                r = await session.call_tool("rea", {"topic": "decompile"})
                data = _first(r)
                print("matches:", data.get("count"), "of", data.get("total"))
                for t in (data.get("tools") or [])[:5]:
                    print("   %-28s %s" % (t["name"], t["description"][:56]))

            print()
            print("--- enable() : promote three analyzers to real tools ---")
            r = await session.call_tool("enable", {"names": "entropy_map,crypto_id,vtable_dump"})
            data = _first(r)
            print("added:", data.get("added"), "notification:", data.get("notification"))

            tools = await session.list_tools()
            print("tools now:", len(tools.tools))
            for t in tools.tools:
                if t.name in ("entropy_map", "crypto_id", "vtable_dump"):
                    print("   +", t.name, "->", json.dumps(t.inputSchema.get("properties", {}), indent=None)[:120])

            print()
            print("--- call a promoted tool directly ---")
            r = await session.call_tool("entropy_map", {"path": target})
            data = _first(r)
            print("tool:", data.get("tool"), "ok:", data.get("ok"), "secs:", data.get("seconds"))

            print()
            print("--- disable() : shrink the list again ---")
            r = await session.call_tool("disable", {"names": "entropy_map,crypto_id,vtable_dump"})
            data = _first(r)
            print("removed:", data.get("removed"))
            tools = await session.list_tools()
            print("tools after:", len(tools.tools))


def _first(result):
    """pull the structured payload out of a tool result.

    FastMCP puts the dict a tool returned straight into structuredContent,
    so it is the payload - not a wrapper around it."""
    structured = getattr(result, "structuredContent", None)
    if isinstance(structured, dict) and structured:
        return structured
    for block in getattr(result, "content", []) or []:
        text = getattr(block, "text", None)
        if text:
            try:
                return json.loads(text)
            except Exception:
                return {"text": text[:400]}
    return {}


if __name__ == "__main__":
    asyncio.run(main())
