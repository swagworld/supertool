#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""supertool MCP server - the toolkit as tools for any MCP host.

    python mcp_server\\server.py                # stdio (local clients)
    python mcp_server\\server.py --http 8737    # streamable http (remote)

Design rules, all of them from the MCP spec and from what actually breaks:

* **stdout belongs to the protocol.**  A stdio server that prints anything
  to stdout corrupts the JSON-RPC stream.  Every child process is captured
  and its output returned as tool content; logging goes to stderr.
* **small tool surface.**  The model sees every tool name, description and
  schema in its context.  Thirty-two analyzers would be thirty-two tool
  definitions - a blown context and a confused model.  This server exposes
  eight tools and dispatches to the analyzers underneath.
* **structured output.**  Every tool returns a dict, so the result lands in
  `structuredContent` and the model can use it without parsing prose.
* **bounded work.**  Each call has a timeout.  The one tool that is too
  slow to run inline (the HTML report, ~45 s) uses the job pattern: start
  it, get an id, poll it.
* **no client features required.**  No sampling, no roots, no elicitation.
  Hosts that do not implement them still work.

The server is a thin shell over the CLIs in tools/ and _hexp_inspect/tools.
The CLIs stay the contract; this is the convenience layer.
"""

import argparse
import json
import logging
import os
import subprocess
import sys
import threading
import time
from typing import Any
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TOOLS = os.path.join(ROOT, "tools")
HEXP = os.path.join(ROOT, "_hexp_inspect", "tools")
PY_PINNED = os.environ.get("SUPERTOOL_PYTHON", "")

def _kit_version():
    try:
        with open(os.path.join(ROOT, "VERSION"), "r", encoding="utf-8") as fh:
            return fh.read().strip() or "1.0.0"
    except Exception:
        return "1.0.0"


VERSION = _kit_version()
DISCORD = "https://discord.gg/ojailbreaks"
AUTHOR = "Olivia"

PYTHON = PY_PINNED if os.path.isfile(PY_PINNED) else sys.executable
DEFAULT_TIMEOUT = 120

logging.basicConfig(level=logging.INFO, stream=sys.stderr,
                    format="%(asctime)s supertool-mcp %(levelname)s %(message)s")
log = logging.getLogger("supertool.mcp")

from mcp.server.fastmcp import FastMCP   # noqa: E402  (after the stderr setup)

sys.path.insert(0, HERE)
from catalog import discover, run_analyzer   # noqa: E402
from catalog import EXCLUDE as _EXCLUDED     # noqa: E402
from craft_bridge import build_investigation, evidence_from_triage, evidence_from_route  # noqa: E402
from rea_bridge import BRIDGE as REA, ReaError, text_of, COLD_START_TIMEOUT   # noqa: E402
from ida_bridge import BRIDGE as IDA, IdaError, text_of as ida_text, idat_path  # noqa: E402

INSTRUCTIONS = """\
supertool - a reverse engineering workstation for AI agents.

Built by %(author)s. %(discord)s
Free to use, free to modify, free to share. If it helps you, come say so, and
if you find a hole in it, tell me how to fix it - that is the whole point of
this being open.

Start with `triage` (what is this file), `route` (what do I do with it) and
`doctor` (is this install usable). `catalog` lists all 90 entries in the tree -
python analyzers, vendored console tools and GUI bundles - and `catalog(topic)`
filters them by job tag (pe, unpack, dotnet, yara, frida, ...). `run` calls any
of them, `enable` promotes chosen ones to first-class tools.

`rea` and `rea_call` reach the second engine: REA 6.10.1, held as a child
process, 174 tools of disassembly, pcode, managed metadata, firmware and Frida
work (263 with `SUPERTOOL_REA_SCOPE=all`). `rea_open` is the usual way in - it
opens a file and returns the overview; the first call on a file runs Ghidra and
takes minutes. `rea_health` says whether that half is up.

The tools are read-only: they analyse, they never execute or modify the
sample. Everything runs offline except the hash lookups and the install-time
component fetch.

`investigate` is the Craft Anything bridge: it runs the full first-pass
pipeline and returns evidence records, hypotheses and findings shaped for
Craft Anything's investigation model. Feed the output into CA's
core_brief_write, core_finding_record and core_hypothesis_record.
""" % {"author": AUTHOR, "discord": DISCORD}

mcp = FastMCP("supertool", instructions=INSTRUCTIONS)

# every first-party analyzer in the tree, found once at start up
ANALYZERS = discover(ROOT, TOOLS, HEXP)
ENABLED = {}          # name -> entry, the analyzers promoted to real tools


# --------------------------------------------------------------------------
# process helpers
# --------------------------------------------------------------------------

def run_cmd(cmd, timeout=DEFAULT_TIMEOUT):
    """run a tool, return (rc, stdout, stderr).  Nothing is printed.

    stdin=DEVNULL is not optional on Windows.  A stdio MCP server owns its
    stdin: that pipe carries the JSON-RPC stream.  A child that inherits it
    blocks on startup waiting for input that never comes, and every tool
    times out.  Measured here: the same child with an inherited stdin hung
    for the full timeout with no output at all; with DEVNULL it returned in
    50 ms.
    """
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    env.pop("PYTHONWARNINGS", None)
    log.info("spawn %s", " ".join(str(c) for c in cmd[:3]))
    t0 = time.time()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                              timeout=timeout, env=env, stdin=subprocess.DEVNULL)
        log.info("done rc=%s in %.1fs", proc.returncode, time.time() - t0)
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except subprocess.TimeoutExpired:
        log.error("TIMEOUT after %ss: %s", timeout, cmd[:2])
        return -9, "", "timeout after %ss" % timeout
    except Exception as exc:
        log.error("spawn failed: %r", exc)
        return -1, "", repr(exc)


def run_json(cmd, timeout=DEFAULT_TIMEOUT):
    """run a tool that speaks --json; fall back to text when it does not"""
    rc, out, err = run_cmd(cmd, timeout)
    if out.strip().startswith("{"):
        try:
            return rc, json.loads(out), ""
        except Exception:
            pass
    return rc, None, (out or err)


def tool_path(*parts):
    return os.path.join(TOOLS, *parts)


def hexp_path(*parts):
    return os.path.join(HEXP, *parts)


def tail(text, lines=40, width=4000):
    """the last part of a text report, bounded"""
    if not text:
        return ""
    rows = [l for l in text.splitlines() if l.strip()]
    out = "\n".join(rows[-lines:])
    return out[:width]


def resolve(path):
    path = os.path.expanduser(str(path))
    if not os.path.isabs(path):
        path = os.path.join(os.getcwd(), path)
    return os.path.normpath(path)


def missing(path):
    return {
        "ok": False,
        "error": "no such file: %s" % path,
        "hint": "pass an absolute path to a file on this machine",
    }


# --------------------------------------------------------------------------
# tools
# --------------------------------------------------------------------------

@mcp.tool()
def triage(path: str) -> dict[str, Any]:
    """Static triage of any file: identity, hashes, format, layout, symbols,
    classified strings, packer/runtime fingerprints, embedded files.

    This is the first call for an unknown binary.  Read-only, no execution.
    """
    path = resolve(path)
    if not os.path.isfile(path):
        return missing(path)
    rc, data, err = run_json([PYTHON, hexp_path("retriage.py"), path, "--json"])
    if data is None:
        return {"ok": False, "path": path, "exit_code": rc, "report": tail(err)}
    ident = data.get("identity", {}) if isinstance(data, dict) else {}
    summary = "%s  %s bytes  entropy %s" % (
        data.get("name", os.path.basename(path)),
        data.get("size", "?"),
        data.get("entropy", "?"))
    return {"ok": rc == 0, "path": path, "summary": summary, "triage": data}


@mcp.tool()
def route(path: str) -> dict[str, Any]:
    """Classify a file and name the pipeline that should handle it: native PE,
    .NET, ELF, Mach-O, DEX, APK, pyc, PyInstaller, Nuitka, UPX, VMProtect or
    Themida.  Returns the exact backend and command line to use next.
    """
    path = resolve(path)
    if not os.path.isfile(path):
        return missing(path)
    rc, data, err = run_json([PYTHON, hexp_path("hex_route.py"), path, "--dry", "--json"])
    if data is None:
        return {"ok": False, "path": path, "exit_code": rc, "report": tail(err)}
    cls = data.get("classification", {})
    return {
        "ok": True,
        "path": path,
        "summary": "%s / %s -> %s" % (cls.get("fmt") or cls.get("kind"),
                                     cls.get("packer") or "no packer",
                                     data.get("backend")),
        "classification": cls,
        "backend": data.get("backend"),
        "command": data.get("argv"),
        "note": data.get("note", ""),
        "enrichment": data.get("enrichment", []),
    }


@mcp.tool()
def analyze(path: str, kind: str = "auto") -> dict[str, Any]:
    """Deep static analysis of one file.

    kind: auto | pe | dotnet | crypto | entropy | driver | vtable
    auto picks from the file's own classification.
    """
    path = resolve(path)
    if not os.path.isfile(path):
        return missing(path)

    if kind == "auto":
        rc, data, err = run_json([PYTHON, hexp_path("hex_route.py"), path, "--dry", "--json"])
        cls = (data or {}).get("classification", {})
        if cls.get("has_clr"):
            kind = "dotnet"
        elif cls.get("kind") == "pe":
            kind = "pe"
        else:
            kind = "pe"

    scripts = {
        "pe":       [PYTHON, tool_path("pe_analyze", "pe_analyze.py"), path, "--json"],
        "dotnet":   [PYTHON, tool_path("dotnet_analyze", "dotnet_analyze.py"), path, "--json"],
        "crypto":   [PYTHON, tool_path("crypto_id", "crypto_id.py"), path, "--json"],
        "entropy":  [PYTHON, tool_path("entropy_map", "entropy_map.py"), path],
        "driver":   [PYTHON, tool_path("driver_analyze", "driver_analyze.py"), path, "--json"],
        "vtable":   [PYTHON, tool_path("vtable_dump", "vtable_dump.py"), path],
    }
    if kind not in scripts:
        return {"ok": False, "error": "unknown kind %r" % kind,
                "kinds": sorted(scripts.keys())}
    rc, data, err = run_json(scripts[kind])
    if data is None:
        return {"ok": rc == 0, "path": path, "kind": kind, "exit_code": rc,
                "report": tail(err or "")}
    return {"ok": rc == 0, "path": path, "kind": kind, "analysis": data}


@mcp.tool()
def packers(path: str, unpack: bool = False) -> dict[str, Any]:
    """Protection check: score a binary for Themida / WinLicense and name the
    other protectors (UPX, VMProtect, ASPack, Enigma, .NET obfuscators).

    unpack=true also runs the unpacking orchestrator in dry-run mode.
    """
    path = resolve(path)
    if not os.path.isfile(path):
        return missing(path)
    rc, out, err = run_cmd([PYTHON, hexp_path("rethemida.py"), path])
    result = {"ok": rc in (0, 1), "path": path, "themida_report": tail(out or err, 60)}
    if unpack:
        rc2, out2, err2 = run_cmd([PYTHON, tool_path("auto_unpack", "auto_unpack.py"),
                               path, "--dry-run"], timeout=180)
        result["unpack_dry_run"] = tail(out2 or err2, 40)
    return result


def _quick_strings(path, min_len=6, limit=4000):
    """fallback string scan for files FLOSS refuses

    FLOSS caps at 16 MB ("cannot deobfuscate strings from files larger than
    0x1000000 bytes"), which is most installers and every protected binary
    worth looking at.  Returning only that error leaves the agent with nothing,
    so read the file in chunks and collect ASCII and UTF-16LE runs.  Bounded:
    `limit` strings, 1 MB chunks, so a 1 GB file does not become a memory
    problem.
    """
    import re
    ascii_re = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
    wide_re = re.compile((r"(?:[\x20-\x7e]\x00){%d,}" % min_len).encode())
    seen = []
    seen_set = set()
    try:
        with open(path, "rb") as fh:
            tail = b""
            while len(seen) < limit:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                buf = tail + chunk
                for match in ascii_re.finditer(buf):
                    text = match.group().decode("ascii", "replace")
                    if text not in seen_set:
                        seen_set.add(text)
                        seen.append(text)
                        if len(seen) >= limit:
                            break
                for match in wide_re.finditer(buf):
                    text = match.group().decode("utf-16-le", "replace")
                    if text not in seen_set:
                        seen_set.add(text)
                        seen.append(text)
                        if len(seen) >= limit:
                            break
                tail = buf[-64:]
    except Exception as exc:
        return [], repr(exc)
    return seen, ""


@mcp.tool()
def strings(path: str, decrypt: bool = False) -> dict[str, Any]:
    """String extraction: FLOSS for obfuscated and stack strings, plus the
    decoder pass when decrypt=true (slower, runs an XOR/RC4 sweep).

    FLOSS refuses files over 16 MB; for those this falls back to a bounded
    ASCII + UTF-16LE scan so a large installer still returns strings.
    """
    path = resolve(path)
    if not os.path.isfile(path):
        return missing(path)
    rc, out, err = run_cmd([PYTHON, hexp_path("ext_floss.py"), path], timeout=180)
    text = out or err or ""
    too_big = "cannot deobfuscate strings from files larger than" in text
    result = {"ok": rc == 0 and not too_big, "path": path}
    if too_big or rc != 0:
        found, why = _quick_strings(path)
        result["floss"] = tail(text, 6)
        result["fallback"] = "built-in ASCII + UTF-16LE scan"
        result["count"] = len(found)
        result["strings"] = found[:600]
        if why:
            result["error"] = why
        result["note"] = ("FLOSS caps at 16 MB; these are plain strings only, "
                          "not deobfuscated stack strings")
    else:
        result["floss"] = tail(text, 120, 12000)
    if decrypt:
        rc2, out2, err2 = run_cmd([PYTHON, tool_path("string_decrypt", "string_decrypt.py"),
                                   path], timeout=180)
        result["decrypt"] = tail(out2 or err2, 80, 8000)
    return result


@mcp.tool()
def ping() -> dict[str, Any]:
    """Self test: the server can spawn a child process and the tree is where
    it should be.  First call on a new install."""
    import subprocess as sp
    t0 = time.time()
    try:
        p = sp.run([PYTHON, "-c", "print('ok')"], capture_output=True, text=True,
                   timeout=8, stdin=sp.DEVNULL)
        child = {"rc": p.returncode, "secs": round(time.time() - t0, 2),
                 "stdout": (p.stdout or "").strip()}
    except Exception as exc:
        child = {"error": repr(exc)[:120]}
    return {
        "server": {"python": PYTHON, "root": ROOT, "tools_dir": TOOLS,
                   "core_dir": HEXP, "protocol": "stdio", "version": VERSION,
                   "author": AUTHOR, "discord": DISCORD},
        "child_spawn": child,
        "note": "stdin must be DEVNULL for children - the server owns the protocol stdin",
    }


@mcp.tool()
def about() -> dict[str, Any]:
    """Who made this, where to ask for help, how to get a newer version.

    supertool is free: free to use, free to modify, free to share. The
    Discord is where the fixes and the new tools come from.
    """
    return {
        "ok": True,
        "name": "supertool",
        "version": VERSION,
        "author": AUTHOR,
        "discord": DISCORD,
        "licence": "MIT",
        "free": True,
        "note": "free to use, modify and share. If it helps you, say so; if it "
                "is broken, tell me how to fix it.",
        "update": "python install.ps1 again, or pull the repository - the "
                  "version is in the VERSION file",
    }


@mcp.tool()
def doctor() -> dict[str, Any]:
    """Is this installation usable?  Checks the binaries, the hardcoded paths,
    the download-only folders, the launcher manifest, the console encoding and
    whether the front door still classifies a .pyc the running interpreter
    wrote.  Run this first on a fresh install or a moved tree."""
    rc, out, err = run_cmd([PYTHON, tool_path("doctor.py")])
    rows = []
    for line in (out or err).splitlines():
        if line.startswith("["):
            status = line[1:5].strip()
            rest = line[6:].split("  ", 1)
            rows.append({"status": status, "name": rest[0].strip(),
                         "detail": rest[1].strip() if len(rest) > 1 else ""})
    summary = next((l for l in (out or "").splitlines() if "ok," in l), "")
    return {"ok": rc == 0, "summary": summary, "checks": rows}


@mcp.tool()
def guide(topic: str = "") -> dict[str, Any]:
    """The written playbook: which tool for which job, the anti-debug
    cookbook, the unpacking walkthroughs, the .NET and shellcode patterns and
    the mobile workflow.  topic is matched against the section titles."""
    docs = []
    for name in ("SUPERTOOL.md", "PLAYBOOK.md", "lookat.md"):
        for candidate in (os.path.join(ROOT, name), os.path.join(ROOT, "docs", name)):
            if os.path.isfile(candidate):
                docs.append((name, open(candidate, "r", encoding="utf-8", errors="replace").read()))
                break
    topic = (topic or "").strip().lower()
    if not topic:
        return {"ok": True, "documents": [n for n, _ in docs],
                "hint": "call guide with a topic, e.g. 'unpack', 'anti-debug', 'apk'"}
    hits = []
    for name, text in docs:
        lines = text.splitlines()
        for i, line in enumerate(lines):
            if line.startswith("#") and topic in line.lower():
                body = []
                for l in lines[i + 1:]:
                    if l.startswith("#") and l.count("#") <= line.count("#"):
                        break
                    body.append(l)
                hits.append({"document": name, "heading": line.lstrip("# ").strip(),
                             "text": "\n".join(body).strip()[:6000]})
    return {"ok": True, "topic": topic, "sections": hits[:8]}


# --------------------------------------------------------------------------
# the whole surface: catalog, escape hatch, and dynamic promotion
# --------------------------------------------------------------------------

@mcp.tool()
def catalog(topic: str = "") -> dict[str, Any]:
    """Every analyzer in the kit, with what it does and how to call it.

    topic filters by name, description or job tag - `catalog("pe")`,
    `catalog("unpack")`, `catalog("dotnet")`, `catalog("yara")`.  Use run() to
    call one, or enable() to promote some to first-class tools.

    kind is python (first-party script), vendor (console binary from a
    third-party drop) or gui (listed, needs a hand to launch).
    """
    topic = (topic or "").strip().lower()
    items = []
    for entry in sorted(ANALYZERS.values(), key=lambda e: (e["group"], e["name"])):
        haystack = " ".join([entry["name"], entry["doc"]] + entry.get("tags", []))
        if topic and topic not in haystack.lower():
            continue
        items.append({
            "name": entry["name"],
            "group": entry["group"],
            "kind": entry["kind"],
            "tags": entry.get("tags", []),
            "usage": entry.get("usage", ""),
            "headless": entry.get("headless", ""),
            "doc": entry["doc"],
            "takes_path": entry["takes_path"],
            "slow": entry["slow"],
            "script": entry["relative"],
            "enabled_as_tool": entry["name"] in ENABLED,
        })
    groups = {}
    for entry in ANALYZERS.values():
        groups[entry["group"]] = groups.get(entry["group"], 0) + 1
    return {"ok": True, "count": len(items), "total": len(ANALYZERS), "groups": groups,
            "excluded": {k: v for k, v in _EXCLUDED.items()},
            "analyzers": items}


@mcp.tool()
def run(name: str, path: str = "", args: str = "") -> dict[str, Any]:
    """Run any analyzer from the catalog by name.

    name   the analyzer, e.g. pe_analyze, c2_extract, crypto_id, hex_identify
    path   the file to analyse (omit for the analyzers that do not take one)
    args   extra command line arguments, e.g. "--json --deep"
    """
    entry = ANALYZERS.get(name)
    if not entry:
        return {"ok": False, "error": "unknown analyzer %r" % name,
                "hint": "call catalog() for the list"}
    if entry["kind"] == "gui":
        # A GUI cannot be driven over this protocol.  Refusing with the path to
        # the binary is a dead end for the agent; hand it the headless tool
        # that answers the same question instead.
        return {"ok": False, "tool": name, "kind": "gui",
                "error": "GUI bundle - not drivable over MCP",
                "binary": entry["script"],
                "instead": entry.get("headless") or
                           "no headless equivalent; launch it by hand",
                "hint": "call catalog(topic=...) for a tool that can answer "
                        "headlessly"}
    if path:
        path = resolve(path)
        if not os.path.isfile(path):
            return missing(path)
    timeout = 300 if entry["slow"] else DEFAULT_TIMEOUT
    return run_analyzer(entry, PYTHON, path, args, timeout=timeout)


def _dynamic_tool(entry):
    """build the callable that becomes a first-class MCP tool"""
    def _tool(path: str = "", args: str = "") -> dict[str, Any]:
        p = resolve(path) if path else ""
        if p and not os.path.isfile(p):
            return missing(p)
        timeout = 300 if entry["slow"] else DEFAULT_TIMEOUT
        return run_analyzer(entry, PYTHON, p, args, timeout=timeout)

    _tool.__name__ = entry["name"]
    _tool.__doc__ = "%s\n\nusage: %s [path] [args]" % (
        entry["doc"], os.path.relpath(entry["script"], ROOT).replace("\\", "/"))
    return _tool


async def _notify_list_changed():
    """tell the client the tool list changed (spec: notifications/tools/list_changed)"""
    try:
        ctx = mcp.get_context()
        await ctx.request_context.session.send_tool_list_changed()
        return "notification sent"
    except Exception as exc:
        return "notification not sent (%r) - the client will still see the new tools on the next tools/list" % (exc,)


@mcp.tool()
async def enable(names: str) -> dict[str, Any]:
    """Promote analyzers from the catalog to first-class tools.

    names is a comma separated list, or "all".  Each promoted tool takes
    (path, args) and returns the analyzer's JSON or the tail of its output.
    The client is notified that the tool list changed.
    """
    wanted = [n.strip() for n in names.split(",") if n.strip()]
    if not wanted:
        return {"ok": False, "error": "names is empty", "hint": "catalog() lists them"}
    if wanted == ["all"]:
        wanted = sorted(ANALYZERS.keys())
    added, unknown = [], []
    for name in wanted:
        entry = ANALYZERS.get(name)
        if not entry:
            unknown.append(name)
            continue
        if name in ENABLED:
            continue
        try:
            mcp.add_tool(_dynamic_tool(entry), name=name, description=entry["doc"])
            ENABLED[name] = entry
            added.append(name)
        except Exception as exc:
            unknown.append("%s (%r)" % (name, exc))
    note = await _notify_list_changed()
    return {"ok": True, "added": added, "unknown": unknown,
            "enabled_total": len(ENABLED), "notification": note}


@mcp.tool()
async def disable(names: str) -> dict[str, Any]:
    """Remove promoted analyzers again, to keep the tool list small."""
    wanted = [n.strip() for n in names.split(",") if n.strip()]
    removed, unknown = [], []
    for name in wanted:
        if name in ENABLED:
            try:
                mcp.remove_tool(name)
            except Exception as exc:
                unknown.append("%s (%r)" % (name, exc))
                continue
            ENABLED.pop(name, None)
            removed.append(name)
        else:
            unknown.append(name)
    note = await _notify_list_changed()
    return {"ok": True, "removed": removed, "unknown": unknown,
            "enabled_total": len(ENABLED), "notification": note}


# --------------------------------------------------------------------------
# REA - the second engine, held as a child process and proxied
# --------------------------------------------------------------------------
#
# REA ships its own MCP server (263 tools: native disassembly, pcode, managed
# metadata, firmware, UEFI, Frida, APK).  A host cannot sensibly run two stdio
# servers for one job, so this server owns REA and forwards to it.  One entry
# in the host config, both kits.  See rea_bridge.py for the transport rules.

@mcp.tool()
def rea(topic: str = "") -> dict[str, Any]:
    """REA's own tool surface - the deep engine behind triage and analyze.

    Worth calling before a hard job: `rea("decompile")`, `rea("managed")`,
    `rea("frida")`, `rea("firmware")`.  Filter by name or description.
    Call a tool with rea_call(name, arguments).
    """
    if not REA.enabled:
        return {"ok": False, "error": "the REA bridge is off (SUPERTOOL_REA=0)"}
    try:
        rows = REA.search(topic)
        total = len(REA.tools())
    except ReaError as exc:
        return {"ok": False, "error": str(exc), "health": REA.health()}
    return {"ok": True, "count": len(rows), "total": total,
            "scope": os.environ.get("SUPERTOOL_REA_SCOPE", "cracking"),
            "tools": rows}


@mcp.tool()
def rea_call(tool: str, arguments: str = "") -> dict[str, Any]:
    """Call any REA tool by name.

    tool       an REA tool, e.g. open_binary, binary_overview, list_strings,
               procedure_pseudo_code, inspect_managed_members
    arguments  a JSON object as text, e.g. {"path": "C:/samples/a.exe"}

    Returns ok, the text REA answered with, and the structured payload when
    REA sent one.  REA keeps state between calls (an opened binary stays
    open), so open once and then query.
    """
    if not REA.enabled:
        return {"ok": False, "error": "the REA bridge is off (SUPERTOOL_REA=0)"}
    payload = {}
    if arguments.strip():
        try:
            payload = json.loads(arguments)
        except Exception as exc:
            return {"ok": False, "error": "arguments is not JSON: %r" % (exc,),
                    "hint": 'pass {"path": "C:/samples/a.exe"}'}
        if not isinstance(payload, dict):
            return {"ok": False, "error": "arguments must be a JSON object"}
    for key in ("path", "target", "output_directory"):
        if isinstance(payload.get(key), str) and payload[key]:
            payload[key] = resolve(payload[key])
    t0 = time.time()
    try:
        result = REA.call(tool, payload)
    except ReaError as exc:
        return {"ok": False, "tool": tool, "error": str(exc),
                "health": REA.health()}
    text, structured = text_of(result)
    out = {"ok": not result.get("isError", False), "tool": tool,
           "seconds": round(time.time() - t0, 2)}
    if structured is not None:
        out["data"] = structured
    if text:
        out["text"] = text[:20000]
        out["summary"] = text.strip().splitlines()[0][:220] if text.strip() else ""
    return out


@mcp.tool()
def rea_open(path: str, architecture: str = "", format: str = "") -> dict[str, Any]:
    """Open a file in REA and return its overview - the first step of any REA
    session.  architecture (x86_64, arm64, mips, 6502, ...) and format
    (dos-com, raw-binary, gamecube-dol, esp-flash-image) are only needed for
    formats REA cannot sniff on its own.

    The first call on a file makes Ghidra import and analyse it, which can
    take minutes; later calls on the same file are fast because the session is
    kept open.  Raise the host's own tool timeout above 900 s if it enforces
    one.
    """
    if not REA.enabled:
        return {"ok": False, "error": "the REA bridge is off (SUPERTOOL_REA=0)"}
    path = resolve(path)
    if not os.path.isfile(path):
        return missing(path)
    args = {"path": path}
    if architecture:
        args["architecture"] = architecture
    if format:
        args["format"] = format
    timeout = float(os.environ.get("SUPERTOOL_REA_COLD_TIMEOUT", COLD_START_TIMEOUT))
    try:
        opened = REA.call("open_binary", args, timeout=timeout)
        overview = REA.call("binary_overview", {}, timeout=timeout)
    except ReaError as exc:
        return {"ok": False, "path": path, "error": str(exc),
                "hint": "the first import of a file runs Ghidra; give it time "
                        "or call rea() to see what else is available"}
    open_text, open_data = text_of(opened)
    view_text, view_data = text_of(overview)
    return {"ok": not opened.get("isError", False), "path": path,
            "open": open_data if open_data is not None else open_text[:4000],
            "overview": view_data if view_data is not None else view_text[:8000]}


# --------------------------------------------------------------------------
# IDA Pro - the third engine, proxied the same way as REA
# --------------------------------------------------------------------------
#
# `ida-pro-mcp` is its own stdio server, but the work happens in the IDA
# plugin on 127.0.0.1:13337.  Holding it as a child means one host entry
# covers it, and ida_health can say "open IDA" instead of failing obscurely.

@mcp.tool()
def ida(topic: str = "") -> dict[str, Any]:
    """IDA Pro's tool surface, through the ida-pro-mcp plugin.

    Filter by name or description.  Call a tool with ida_call.  Common ones:
    decompile_function, list_functions, xrefs_to, rename_function,
    get_strings, patch_address_assembles.  Requires IDA running with the
    plugin loaded - ida_health says whether that is true.
    """
    if not IDA.enabled:
        return {"ok": False, "error": "the IDA bridge is off (SUPERTOOL_IDA=0)"}
    if not IDA.health().get("plugin_listening"):
        return {"ok": False,
                "error": "IDA is not answering on the plugin port",
                "fix": "open IDA, load a database, and make sure the "
                       "ida-pro-mcp plugin is enabled",
                "alternative": "ida_headless(path) drives idat.exe instead, "
                               "with no session",
                "health": IDA.health()}
    try:
        rows = IDA.search(topic)
        total = len(IDA.tools())
    except IdaError as exc:
        return {"ok": False, "error": str(exc), "health": IDA.health()}
    return {"ok": True, "count": len(rows), "total": total, "tools": rows}


@mcp.tool()
def ida_call(tool: str, arguments: str = "") -> dict[str, Any]:
    """Call any IDA Pro tool by name.

    tool       e.g. decompile_function, list_functions, get_strings
    arguments  a JSON object as text, e.g. {"name": "main"} or {"address": "0x401000"}

    IDA keeps the database open between calls, so analyse once and query.
    """
    if not IDA.enabled:
        return {"ok": False, "error": "the IDA bridge is off (SUPERTOOL_IDA=0)"}
    if not IDA.health().get("plugin_listening"):
        return {"ok": False,
                "error": "IDA is not answering on the plugin port",
                "fix": "open IDA with a database loaded; the plugin listens on "
                       "127.0.0.1:13337",
                "alternative": "ida_headless(path) for an unattended run"}
    payload = {}
    if arguments.strip():
        try:
            payload = json.loads(arguments)
        except Exception as exc:
            return {"ok": False, "error": "arguments is not JSON: %r" % (exc,),
                    "hint": 'pass {"name": "main"}'}
        if not isinstance(payload, dict):
            return {"ok": False, "error": "arguments must be a JSON object"}
    t0 = time.time()
    try:
        result = IDA.call(tool, payload)
    except IdaError as exc:
        return {"ok": False, "tool": tool, "error": str(exc), "health": IDA.health()}
    text, structured = ida_text(result)
    out = {"ok": not result.get("isError", False), "tool": tool,
           "seconds": round(time.time() - t0, 2)}
    if structured is not None:
        out["data"] = structured
    if text:
        out["text"] = text[:20000]
        out["summary"] = text.strip().splitlines()[0][:220] if text.strip() else ""
    return out


@mcp.tool()
def ida_headless(path: str, script: str = "") -> dict[str, Any]:
    """Run IDA without a session: idat.exe in batch mode over one file.

    Slow (a full auto-analysis) and it produces a database on disk rather than
    a live session, but it needs nothing open.  Use it when ida_health says the
    plugin is not listening, or on a machine with no desktop.

    script is an optional IDAPython file to run after analysis; without one it
    just analyses and reports what IDA says it found.
    """
    import tempfile
    path = resolve(path)
    if not os.path.isfile(path):
        return missing(path)
    exe = idat_path()
    if not exe:
        return {"ok": False, "error": "idat.exe not found",
                "hint": "set SUPERTOOL_IDA_CMD to your idat64.exe"}
    workdir = tempfile.mkdtemp(prefix="st_ida_")
    out_json = os.path.join(workdir, "ida_out.json")
    if script:
        script = resolve(script)
        if not os.path.isfile(script):
            return missing(script)
        runner = script
    else:
        runner = os.path.join(workdir, "export.py")
        with open(runner, "w", encoding="utf-8") as fh:
            fh.write(
                "import json, idautils, idaapi, idc\n"
                "out = {'functions': idaapi.get_func_qty(),\n"
                "       'names': sum(1 for _ in idautils.Names()),\n"
                "       'strings': sum(1 for _ in idautils.Strings()),\n"
                "       'segments': sum(1 for _ in idautils.Segments())}\n"
                "with open(r'%s', 'w') as fh:\n"
                "    json.dump(out, fh)\n"
                "idc.qexit(0)\n" % out_json.replace("\\", "\\\\"))
    cmd = [exe, "-A", "-S\"%s\"" % runner, path]
    t0 = time.time()
    rc, out, err = run_cmd(cmd, timeout=1800)
    data = None
    if os.path.isfile(out_json):
        try:
            with open(out_json, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except Exception:
            data = None
    result = {"ok": rc == 0, "path": path, "idat": exe,
              "seconds": round(time.time() - t0, 1),
              "database": os.path.join(
                  os.path.dirname(path),
                  os.path.splitext(os.path.basename(path))[0] + ".i64"),
              "output": tail(out or err, 30)}
    if data is not None:
        result["analysis"] = data
    return result


@mcp.tool()
def ida_health() -> dict[str, Any]:
    """Is IDA usable right now?  Reports the plugin port, the package, idat.exe
    and what to do about whichever is missing."""
    info = IDA.health()
    if not info.get("enabled"):
        return {"ok": False, "ida": info,
                "note": "SUPERTOOL_IDA=0 disables the bridge"}
    if info.get("plugin_listening"):
        try:
            info["tools"] = len(IDA.tools(refresh=True))
        except Exception as exc:
            info["tools_error"] = str(exc)
        return {"ok": True, "mode": "live session", "ida": info}
    return {"ok": False, "mode": "offline",
            "ida": info,
            "fix": "open IDA with a database, or use ida_headless(path)",
            "headless_available": bool(info.get("idat"))}


@mcp.tool()
def rea_health() -> dict[str, Any]:
    """Is the REA half of this server usable?  Reports the bundled node, the
    entry point, the family scope, whether the child is up, and - if it is not
    - the reason.  REA needs Node 22.23.4+ / 24.22.1+ / 26.12.1+; the kit
    ships its own runtime so that is normally not a problem.
    """
    info = REA.health()
    if not info.get("enabled"):
        return {"ok": False, "rea": info,
                "note": "SUPERTOOL_REA=0 disables the bridge"}
    if not info.get("installed") or not info.get("node"):
        return {"ok": False, "rea": info}
    try:
        tools = REA.tools(refresh=True)
        info = REA.health()          # re-read: ensure() has started the child
        info["tools"] = len(tools)
        return {"ok": True, "rea": info}
    except Exception as exc:
        return {"ok": False, "rea": REA.health(), "error": str(exc)}


# --------------------------------------------------------------------------
# the one tool that is too slow to run inline: the HTML report
# --------------------------------------------------------------------------

_JOBS = {}
_JOBS_LOCK = threading.Lock()


def _run_report(job_id, path):
    rc, out, err = run_cmd([PYTHON, tool_path("report_gen", "report_gen.py"), path, "--text"],
                       timeout=300)
    with _JOBS_LOCK:
        _JOBS[job_id] = {"job_id": job_id, "path": path, "state": "done" if rc == 0 else "failed",
                         "exit_code": rc, "report": tail(out or err, 200, 20000),
                         "finished_at": time.time()}


@mcp.tool()
def report(path: str) -> dict[str, Any]:
    """Start the full HTML/text report for a file (triage + PE + DIE + capa +
    FLOSS + yara + c2 + entropy + anti-debug + obfuscation).  It takes about
    45 seconds, so this returns a job id - call report_status with it."""
    path = resolve(path)
    if not os.path.isfile(path):
        return missing(path)
    job_id = uuid.uuid4().hex[:12]
    with _JOBS_LOCK:
        _JOBS[job_id] = {"job_id": job_id, "path": path, "state": "running",
                         "started_at": time.time()}
    thread = threading.Thread(target=_run_report, args=(job_id, path), daemon=True)
    thread.start()
    return {"ok": True, "job_id": job_id, "path": path, "state": "running",
            "next": "call report_status with job_id %s" % job_id}


@mcp.tool()
def report_status(job_id: str) -> dict[str, Any]:
    """Poll a report job started by report()."""
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
    if not job:
        return {"ok": False, "error": "unknown job id %r" % job_id}
    return {"ok": job.get("state") == "done", "job": job}


# --------------------------------------------------------------------------
# Craft Anything bridge — supertool analysis as CA investigation material
# --------------------------------------------------------------------------

@mcp.tool()
def investigate(path: str, deep: bool = False) -> dict[str, Any]:
    """Full first-pass investigation of a file, structured for Craft Anything.

    Runs triage + route + analyze + strings + packers in sequence and returns
    the results shaped as a Craft Anything investigation package: a brief,
    evidence records, auto-generated hypotheses, confirmed findings, and
    suggested next steps.

    The agent feeds these into Craft Anything's core_brief_write,
    core_finding_record, and core_hypothesis_record to build a tracked
    investigation with evidence chains.

    deep=true adds the string decryption pass and the unpack dry-run.
    """
    path = resolve(path)
    if not os.path.isfile(path):
        return missing(path)

    results = {}

    # 1. triage
    rc, data, err = run_json([PYTHON, hexp_path("retriage.py"), path, "--json"])
    if data is not None:
        results["triage"] = {"ok": rc == 0, "path": path,
                             "summary": "%s  %s bytes  entropy %s" % (
                                 data.get("name", os.path.basename(path)),
                                 data.get("size", "?"), data.get("entropy", "?")),
                             "triage": data}

    # 2. route
    rc, data, err = run_json([PYTHON, hexp_path("hex_route.py"), path, "--dry", "--json"])
    if data is not None:
        cls = data.get("classification", {})
        results["route"] = {"ok": True, "path": path,
                            "summary": "%s / %s -> %s" % (
                                cls.get("fmt") or cls.get("kind"),
                                cls.get("packer") or "no packer",
                                data.get("backend")),
                            "classification": cls,
                            "backend": data.get("backend"),
                            "command": data.get("argv"),
                            "enrichment": data.get("enrichment", [])}

    # 3. analyze (auto-detect kind)
    kind = "pe"
    cls = (results.get("route") or {}).get("classification", {})
    if cls.get("has_clr"):
        kind = "dotnet"
    scripts = {
        "pe":     [PYTHON, tool_path("pe_analyze", "pe_analyze.py"), path, "--json"],
        "dotnet": [PYTHON, tool_path("dotnet_analyze", "dotnet_analyze.py"), path, "--json"],
    }
    rc, data, err = run_json(scripts.get(kind, scripts["pe"]))
    results["analyze"] = {"ok": rc == 0, "path": path, "kind": kind,
                          "analysis": data or tail(err or "")}

    # 4. strings
    rc, out, err = run_cmd([PYTHON, hexp_path("ext_floss.py"), path], timeout=180)
    text = out or err or ""
    too_big = "cannot deobfuscate strings from files larger than" in text
    str_result = {"ok": rc == 0 and not too_big, "path": path}
    if too_big or rc != 0:
        found, why = _quick_strings(path)
        str_result["count"] = len(found)
        str_result["strings"] = found[:600]
    else:
        str_result["floss"] = tail(text, 120, 12000)
    if deep:
        rc2, out2, err2 = run_cmd([PYTHON, tool_path("string_decrypt", "string_decrypt.py"),
                                   path], timeout=180)
        str_result["decrypt"] = tail(out2 or err2, 80, 8000)
    results["strings"] = str_result

    # 5. packers
    rc, out, err = run_cmd([PYTHON, hexp_path("rethemida.py"), path])
    pack_result = {"ok": rc in (0, 1), "path": path,
                   "themida_report": tail(out or err, 60)}
    if deep:
        rc2, out2, err2 = run_cmd([PYTHON, tool_path("auto_unpack", "auto_unpack.py"),
                                   path, "--dry-run"], timeout=180)
        pack_result["unpack_dry_run"] = tail(out2 or err2, 40)
    results["packers"] = pack_result

    return build_investigation(path, results)


# --------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description="supertool MCP server")
    ap.add_argument("--http", type=int, nargs="?", const=8737, default=0,
                    help="serve streamable http on this port instead of stdio")
    ap.add_argument("--host", default="127.0.0.1",
                    help="interface for --http (default 127.0.0.1; use 0.0.0.0 "
                         "only behind something that authenticates)")
    args = ap.parse_args()
    if args.http:
        # The port has to be set on the server's own settings: passing it to
        # run() is not enough, and a server that logs 8737 while binding 8000
        # is worse than one that never had the flag.
        mcp.settings.host = args.host
        mcp.settings.port = args.http
        log.info("serving streamable http on %s:%s (free, no key needed)",
                 args.host, args.http)
        mcp.run(transport="streamable-http")
    else:
        log.info("serving stdio")
        mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
