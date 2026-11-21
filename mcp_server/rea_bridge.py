#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rea_bridge.py - supertool's handle on the REA MCP server.

REA (rea-agents, vendored in `rea/`) is a second MCP server that ships its own
263-tool surface: native disassembly, managed code, firmware, UEFI, pcode,
Frida instrumentation, APK work, browser and Electron internals.  Two stdio
servers cannot both be the host's one children; this module holds REA as a
*child* of the supertool server and speaks JSON-RPC to it over its stdin and
stdout.  The agent therefore sees one server and gets both kits.

Design notes that matter:

* **stdout belongs to the protocol, and so does stdin.**  REA is spawned with
  ordinary pipes (it needs them) and never inherits the host's stdin.  Its
  stderr is drained on its own thread; a full stderr pipe would otherwise
  wedge the child mid-call.
* **Calls are serialised.**  One lock around request/response keeps the
  id-correlation simple and stops two agents from interleaving frames on one
  pipe.  REA answers in order, but the reader still matches on id so a late
  notification cannot be mistaken for a reply.
* **A dead child is restarted once per call, not per request.**  REA is a
  long-lived process; if it dies mid-session the next call respawns it and the
  tool list is re-fetched, so the agent sees a working server rather than
  three failures in a row.
* **Scope is an env var, not a code path.**  REA itself reads
  `REA_MCP_TOOL_FAMILIES`; passing a scope down is the whole filtering story
  and it keeps the vendor's contract intact.

Environment:
    SUPERTOOL_REA          "0" disables the bridge entirely
    SUPERTOOL_REA_SCOPE    family preset: cracking (default) | all | full | <csv>
    SUPERTOOL_REA_TIMEOUT  per-call seconds, default 180
    SUPERTOOL_REA_NODE     path to a node.exe, overrides the bundled runtime

    mcp_server/rea_env.json  pinned paths for the tools REA delegates to
                             (GHIDRA_INSTALL_DIR, JAVA_HOME).  The real
                             environment always wins; this file only fills in
                             what the host did not pass, which matters because
                             several hosts strip or ignore the user's env.
"""

import atexit
import json
import logging
import os
import queue
import shutil
import subprocess
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
ENV_FILE = os.path.join(HERE, "rea_env.json")

log = logging.getLogger("supertool.rea")

NODE_CANDIDATES = (
    os.path.join(ROOT, "runtime", "node", "node.exe"),
    os.path.join(ROOT, "runtime", "node", "node"),
)
REA_ENTRY = os.path.join(ROOT, "rea", "scripts", "rea.mjs")

PROTOCOL_VERSION = "2025-06-18"
# Ghidra import makes the first call on a file slow - minutes, not seconds -
# so the default is generous.  Hosts that time out sooner should raise their
# own limit; rea_open asks for more than this on purpose.
DEFAULT_TIMEOUT = 300.0
COLD_START_TIMEOUT = 900.0
START_TIMEOUT = 90.0

# The families worth carrying for reverse engineering and cracking work.
# Every one of these is a static or live analysis family; the ones left out
# (adb, jeb, apktool, pcap, flutter, browser, electron, javascript-runtime,
# application) are device, capture or web-app workflows that this kit already
# covers with its own analyzers, and each one costs schemas in the tool list.
SCOPES = {
    "cracking": ["direct", "enhanced", "native", "artifact", "managed",
                 "session", "android", "frida", "firmware", "uefi"],
    "all": ["direct", "enhanced", "native", "artifact", "managed", "firmware",
            "uefi", "android", "pcap", "flutter", "frida", "apktool", "jeb",
            "adb", "browser", "electron", "javascript-runtime", "application",
            "session"],
    "full": [],  # empty means "advertise everything", REA's own default
}


class ReaError(RuntimeError):
    """the bridge could not reach REA, or REA answered with an error"""


def _node():
    override = os.environ.get("SUPERTOOL_REA_NODE", "").strip()
    if override and os.path.isfile(override):
        return override
    for candidate in NODE_CANDIDATES:
        if os.path.isfile(candidate):
            return candidate
    found = shutil.which("node")
    if found:
        return found
    raise ReaError("no node runtime found - expected %s or node on PATH"
                   % NODE_CANDIDATES[0])


def _families():
    """the family list passed to REA, or None for 'everything'"""
    scope = os.environ.get("SUPERTOOL_REA_SCOPE", "cracking").strip().lower()
    if not scope:
        scope = "cracking"
    if scope in SCOPES:
        families = SCOPES[scope]
        return list(families) if families else None
    # a raw csv is taken as written, so a caller can hand-pick families
    picked = [f.strip() for f in scope.split(",") if f.strip()]
    return picked or None


def _pinned():
    """paths from rea_env.json - the host env still wins"""
    try:
        with open(ENV_FILE, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception:
        return {}
    return {k: v for k, v in data.items()
            if isinstance(v, str) and v and not k.startswith("_")}


def _java_home():
    """a JAVA_HOME that actually contains bin/java.exe, or ''.

    A stale JAVA_HOME is the single most common reason Ghidra refuses to
    launch, and it fails as 'ENOENT ... cannot find the path specified' deep
    inside the provider rather than as a missing JDK.  Check the file, then
    look in the usual places before giving up.
    """
    def usable(path):
        return bool(path) and os.path.isfile(os.path.join(path, "bin", "java.exe"))

    current = os.environ.get("JAVA_HOME", "")
    if usable(current):
        return current
    candidates = []
    for base in (r"C:\Program Files\Eclipse Adoptium",
                 r"C:\Program Files\Java",
                 r"C:\Program Files\Microsoft",
                 r"C:\Program Files (x86)\Eclipse Adoptium"):
        if os.path.isdir(base):
            for name in sorted(os.listdir(base), reverse=True):
                candidates.append(os.path.join(base, name))
    for candidate in candidates:
        if usable(candidate):
            return candidate
    return current if current else ""


class ReaBridge:
    """a supervised stdio MCP client for one REA process"""

    def __init__(self):
        self._proc = None
        self._lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._pending = {}
        self._pending_lock = threading.Lock()
        self._next_id = 0
        self._reader = None
        self._stderr_thread = None
        self._tools = None
        self._tools_lock = threading.Lock()
        self._exchange = 0
        self._closed = False
        self._last_error = ""
        self._version = ""
        atexit.register(self.close)

    # -- process ----------------------------------------------------------

    @property
    def enabled(self):
        return os.environ.get("SUPERTOOL_REA", "1").strip() != "0"

    def _spawn(self):
        if not os.path.isfile(REA_ENTRY):
            raise ReaError("REA is not installed at %s" % REA_ENTRY)
        node = _node()
        env = dict(os.environ)
        env["PYTHONIOENCODING"] = "utf-8"
        env.pop("PYTHONWARNINGS", None)
        # REA refuses to start on an unsupported Node; the bundled runtime
        # under runtime/node wins over whatever is on PATH for that reason.
        env["NODE_NO_WARNINGS"] = "1"
        families = _families()
        if families is None:
            env.pop("REA_MCP_TOOL_FAMILIES", None)
        else:
            env["REA_MCP_TOOL_FAMILIES"] = ",".join(families)

        # REA delegates real disassembly to Ghidra, and Ghidra needs a JDK.
        # Both are pinned here so a host that hands the server an empty
        # environment still gets a working provider.
        # The kit's own wiring file is authoritative for the keys it lists:
        # a stale machine-wide GHIDRA_INSTALL_DIR or an REA_ANALYSIS_PROVIDER
        # left over from an earlier setup is exactly the failure this file
        # exists to prevent.  Anything not listed here still comes from the
        # real environment, and every override is logged so it is visible.
        pinned = _pinned()
        for key, value in pinned.items():
            resolved = os.path.expandvars(os.path.expanduser(value))
            current = env.get(key, "")
            if current and current != resolved:
                log.warning("%s=%r overridden by rea_env.json -> %r",
                            key, current, resolved)
            env[key] = resolved
        if not os.path.isfile(os.path.join(env.get("JAVA_HOME", ""), "bin", "java.exe")):
            java = _java_home()
            if java:
                log.warning("JAVA_HOME %r has no bin/java.exe, using %r",
                            env.get("JAVA_HOME", ""), java)
                env["JAVA_HOME"] = java

        log.info("spawning REA: %s %s mcp (families=%s)", node, REA_ENTRY,
                 ",".join(families) if families else "all")
        proc = subprocess.Popen(
            [node, REA_ENTRY, "mcp"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env=env, cwd=ROOT,
            text=True, encoding="utf-8", errors="replace", bufsize=1,
        )
        self._proc = proc
        self._exchange = 0
        self._reader = threading.Thread(target=self._read_loop, args=(proc,),
                                        name="rea-reader", daemon=True)
        self._reader.start()
        self._stderr_thread = threading.Thread(target=self._drain_stderr,
                                               args=(proc,), name="rea-stderr",
                                               daemon=True)
        self._stderr_thread.start()
        self._handshake()

    def _drain_stderr(self, proc):
        try:
            for line in proc.stderr:
                line = line.rstrip()
                if line:
                    log.info("rea: %s", line[:400])
        except Exception:
            pass

    def _read_loop(self, proc):
        """one reader per process; every frame is matched by id or dropped"""
        try:
            for raw in proc.stdout:
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    msg = json.loads(raw)
                except Exception:
                    log.warning("rea: non-JSON on stdout: %s", raw[:200])
                    continue
                msg_id = msg.get("id")
                if msg_id is None:
                    # a notification or a server request we do not implement
                    continue
                with self._pending_lock:
                    slot = self._pending.pop(msg_id, None)
                if slot is not None:
                    slot.put(msg)
        except Exception as exc:
            log.info("rea: reader stopped: %r", exc)
        finally:
            with self._pending_lock:
                waiting = list(self._pending.values())
                self._pending.clear()
            for slot in waiting:
                slot.put({"error": {"code": -32000,
                                    "message": "REA process exited"}})

    def _write(self, payload):
        proc = self._proc
        if proc is None or proc.poll() is not None:
            raise ReaError("REA is not running")
        with self._write_lock:
            proc.stdin.write(json.dumps(payload) + "\n")
            proc.stdin.flush()

    def _handshake(self):
        reply = self._request("initialize", {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "supertool", "version": "1.0.0"},
        }, timeout=START_TIMEOUT)
        self._write({"jsonrpc": "2.0", "method": "notifications/initialized",
                     "params": {}})
        info = reply.get("serverInfo", {}) if isinstance(reply, dict) else {}
        self._version = info.get("version") or ""
        log.info("rea ready: %s %s", info.get("name"), info.get("version"))
        return info

    def _request(self, method, params, timeout=DEFAULT_TIMEOUT):
        with self._pending_lock:
            self._next_id += 1
            req_id = self._next_id
            slot = queue.Queue(maxsize=1)
            self._pending[req_id] = slot
        try:
            self._write({"jsonrpc": "2.0", "id": req_id, "method": method,
                         "params": params})
        except Exception as exc:
            with self._pending_lock:
                self._pending.pop(req_id, None)
            raise ReaError("cannot write to REA: %r" % (exc,))
        try:
            msg = slot.get(timeout=timeout)
        except queue.Empty:
            with self._pending_lock:
                self._pending.pop(req_id, None)
            raise ReaError("REA timed out after %.0fs on %s" % (timeout, method))
        if "error" in msg:
            err = msg["error"] or {}
            raise ReaError("%s: %s" % (method, err.get("message") or err))
        return msg.get("result", {})

    # -- lifecycle --------------------------------------------------------

    def ensure(self):
        """start REA if it is not up, or bring it back after a crash"""
        if not self.enabled:
            raise ReaError("the REA bridge is disabled (SUPERTOOL_REA=0)")
        with self._lock:
            proc = self._proc
            if proc is not None and proc.poll() is None:
                return self
            if proc is not None:
                log.warning("REA died (rc=%s), respawning", proc.returncode)
            self._kill()
            self._spawn()
            return self

    def _kill(self):
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        try:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except Exception:
                    proc.kill()
        except Exception:
            pass

    def close(self):
        if self._closed:
            return
        self._closed = True
        self._kill()
        log.info("REA closed")

    # -- the surface ------------------------------------------------------

    def tools(self, refresh=False):
        """REA's advertised tool list, cached until refresh"""
        with self._tools_lock:
            if self._tools is not None and not refresh:
                return self._tools
        self.ensure()
        with self._lock:
            result = self._request("tools/list", {}, timeout=START_TIMEOUT)
        tools = result.get("tools", []) if isinstance(result, dict) else []
        with self._tools_lock:
            self._tools = tools
        log.info("rea advertised %d tools", len(tools))
        return tools

    def call(self, name, arguments=None, timeout=None):
        """call one REA tool; respawns REA once if the child has died"""
        arguments = arguments or {}
        timeout = float(timeout or os.environ.get("SUPERTOOL_REA_TIMEOUT",
                                                 DEFAULT_TIMEOUT))
        try:
            self.ensure()
            with self._lock:
                result = self._request("tools/call",
                                       {"name": name, "arguments": arguments},
                                       timeout=timeout)
            return result
        except ReaError:
            # one retry on a fresh process: a crash mid-call is recoverable,
            # a bad argument is not, and the second failure is reported as-is
            if self._proc is not None and self._proc.poll() is None:
                raise
            log.warning("REA call %s failed on a dead child, retrying once", name)
            self.ensure()
            with self._lock:
                return self._request("tools/call",
                                     {"name": name, "arguments": arguments},
                                     timeout=timeout)

    def search(self, topic=""):
        """name/description search over the cached tool list"""
        topic = (topic or "").strip().lower()
        rows = []
        for tool in self.tools():
            blob = "%s %s" % (tool.get("name", ""),
                              tool.get("description", ""))
            if topic and topic not in blob.lower():
                continue
            rows.append({
                "name": tool.get("name"),
                "description": (tool.get("description") or "").split("\n")[0][:220],
                "arguments": sorted((tool.get("inputSchema") or {}).get(
                    "properties", {}).keys()),
                "required": (tool.get("inputSchema") or {}).get("required", []),
            })
        return rows

    def health(self):
        """what the bridge is, whether REA is up, and what it advertises"""
        node = None
        node_error = ""
        try:
            node = _node()
        except Exception as exc:
            node_error = str(exc)
        out = {
            "enabled": self.enabled,
            "installed": os.path.isfile(REA_ENTRY),
            "entry": REA_ENTRY,
            "node": node,
            "version": self._version,
            "scope": os.environ.get("SUPERTOOL_REA_SCOPE", "cracking"),
            "families": _families(),
            "pinned": _pinned(),
            "java_home": _java_home(),
            "running": self._proc is not None and self._proc.poll() is None,
        }
        if node_error:
            out["error"] = node_error
        return out


def text_of(result):
    """flatten an MCP tools/call result into (text, structured)

    REA wraps every payload as {"result": ...}; unwrapping it here means the
    agent reads the answer instead of one level of envelope.
    """
    if not isinstance(result, dict):
        return "", result
    chunks = []
    for item in result.get("content") or []:
        if isinstance(item, dict) and item.get("type") == "text":
            chunks.append(item.get("text") or "")
    text = "\n".join(c for c in chunks if c)
    structured = result.get("structuredContent")
    if isinstance(structured, dict) and set(structured) == {"result"}:
        structured = structured["result"]
    return text, structured


BRIDGE = ReaBridge()
