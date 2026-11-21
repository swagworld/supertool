#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ida_bridge.py - IDA Pro behind the supertool MCP server.

IDA is already an MCP server of its own (`ida-pro-mcp`, installed at
site-packages/ida_pro_mcp).  A host can only reasonably run one stdio server
per job, so this holds IDA as a *child*, exactly the way rea_bridge holds REA:
the agent sees one server and gets IDA's tools through `ida` / `ida_call`.

The difference worth understanding: ida-pro-mcp is a thin RPC client.  The
real work happens inside IDA, in the plugin listening on 127.0.0.1:13337.  If
IDA is not running with that plugin loaded, every IDA tool fails - so the
bridge checks the port before it claims anything, and `ida_health` says what
to open rather than failing three calls later.

When IDA is closed, the answer is not "no": `ida_headless` drives IDAT from
the command line instead.  Slower, no session, but it works unattended.

Environment:
    SUPERTOOL_IDA        "0" disables the bridge
    SUPERTOOL_IDA_RPC    host:port of the IDA plugin (default 127.0.0.1:13337)
    SUPERTOOL_IDA_CMD    path to idat.exe, overrides the doctor's default
    SUPERTOOL_IDA_TIMEOUT per-call seconds, default 600
"""

import atexit
import json
import logging
import os
import queue
import shutil
import socket
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

log = logging.getLogger("supertool.ida")

PROTOCOL_VERSION = "2025-06-18"
DEFAULT_TIMEOUT = 600.0
START_TIMEOUT = 60.0
DEFAULT_RPC = "127.0.0.1:13337"

IDA_CANDIDATES = (
    r"C:\Program Files\IDA Professional 9.5\idat.exe",
    r"C:\Program Files\IDA Professional 9.0\idat.exe",
    r"C:\Program Files\IDA Professional 8.4\idat.exe",
    r"C:\Program Files\IDA Freeware 8.4\idat64.exe",
)


class IdaError(RuntimeError):
    """the bridge could not reach IDA, or IDA answered with an error"""


def python_exe():
    pinned = r"C:\Users\Example\AppData\Local\Programs\Python\Python311\python.exe"
    return pinned if os.path.isfile(pinned) else sys.executable


def rpc_endpoint():
    raw = os.environ.get("SUPERTOOL_IDA_RPC", DEFAULT_RPC).strip() or DEFAULT_RPC
    if ":" in raw:
        host, _, port = raw.rpartition(":")
        return host or "127.0.0.1", int(port)
    return raw, 13337


def plugin_listening(timeout=0.4):
    """is the IDA plugin RPC answering?  A TCP connect is enough: the plugin
    binds the port when it loads and closes it when IDA exits."""
    host, port = rpc_endpoint()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def idat_path():
    override = os.environ.get("SUPERTOOL_IDA_CMD", "").strip()
    if override and os.path.isfile(override):
        return override
    for candidate in IDA_CANDIDATES:
        if os.path.isfile(candidate):
            return candidate
    found = shutil.which("idat64") or shutil.which("idat")
    return found or ""


class IdaBridge:
    """a supervised stdio MCP client for ida-pro-mcp"""

    def __init__(self):
        self._proc = None
        self._lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._pending = {}
        self._pending_lock = threading.Lock()
        self._next_id = 0
        self._tools = None
        self._tools_lock = threading.Lock()
        self._version = ""
        self._closed = False
        atexit.register(self.close)

    @property
    def enabled(self):
        return os.environ.get("SUPERTOOL_IDA", "1").strip() != "0"

    # -- process ----------------------------------------------------------

    def _spawn(self):
        host, port = rpc_endpoint()
        cmd = [python_exe(), "-m", "ida_pro_mcp.server",
               "--transport", "stdio",
               "--ida-rpc", "http://%s:%d" % (host, port)]
        log.info("spawning IDA bridge: %s (rpc %s:%d)", " ".join(cmd[1:3]), host, port)
        env = dict(os.environ)
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONWARNINGS"] = "ignore"
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, env=env, cwd=ROOT,
                                text=True, encoding="utf-8", errors="replace",
                                bufsize=1)
        self._proc = proc
        threading.Thread(target=self._read_loop, args=(proc,),
                         name="ida-reader", daemon=True).start()
        self._handshake()

    def _read_loop(self, proc):
        try:
            for raw in proc.stdout:
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    msg = json.loads(raw)
                except Exception:
                    continue
                msg_id = msg.get("id")
                if msg_id is None:
                    continue
                with self._pending_lock:
                    slot = self._pending.pop(msg_id, None)
                if slot is not None:
                    slot.put(msg)
        except Exception as exc:
            log.info("ida: reader stopped: %r", exc)
        finally:
            with self._pending_lock:
                waiting = list(self._pending.values())
                self._pending.clear()
            for slot in waiting:
                slot.put({"error": {"code": -32000, "message": "IDA bridge exited"}})

    def _write(self, payload):
        proc = self._proc
        if proc is None or proc.poll() is not None:
            raise IdaError("the IDA bridge is not running")
        with self._write_lock:
            proc.stdin.write(json.dumps(payload) + "\n")
            proc.stdin.flush()

    def _handshake(self):
        reply = self._request("initialize", {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "supertool", "version": "1"},
        }, timeout=START_TIMEOUT)
        self._write({"jsonrpc": "2.0", "method": "notifications/initialized",
                     "params": {}})
        info = reply.get("serverInfo", {}) if isinstance(reply, dict) else {}
        self._version = info.get("version") or ""
        log.info("ida bridge ready: %s", info.get("name"))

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
            raise IdaError("cannot write to the IDA bridge: %r" % (exc,))
        try:
            msg = slot.get(timeout=timeout)
        except queue.Empty:
            with self._pending_lock:
                self._pending.pop(req_id, None)
            raise IdaError("IDA timed out after %.0fs on %s - is the analysis "
                           "still running in IDA?" % (timeout, method))
        if "error" in msg:
            err = msg["error"] or {}
            raise IdaError("%s: %s" % (method, err.get("message") or err))
        return msg.get("result", {})

    # -- lifecycle --------------------------------------------------------

    def ensure(self):
        if not self.enabled:
            raise IdaError("the IDA bridge is disabled (SUPERTOOL_IDA=0)")
        with self._lock:
            proc = self._proc
            if proc is not None and proc.poll() is None:
                return self
            if proc is not None:
                log.warning("IDA bridge died (rc=%s), respawning", proc.returncode)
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

    # -- surface ----------------------------------------------------------

    def tools(self, refresh=False):
        with self._tools_lock:
            if self._tools is not None and not refresh:
                return self._tools
        self.ensure()
        with self._lock:
            result = self._request("tools/list", {}, timeout=START_TIMEOUT)
        tools = result.get("tools", []) if isinstance(result, dict) else []
        with self._tools_lock:
            self._tools = tools
        return tools

    def call(self, name, arguments=None, timeout=None):
        arguments = arguments or {}
        timeout = float(timeout or os.environ.get("SUPERTOOL_IDA_TIMEOUT",
                                                 DEFAULT_TIMEOUT))
        try:
            self.ensure()
            with self._lock:
                return self._request("tools/call",
                                     {"name": name, "arguments": arguments},
                                     timeout=timeout)
        except IdaError:
            if self._proc is not None and self._proc.poll() is None:
                raise
            self.ensure()
            with self._lock:
                return self._request("tools/call",
                                     {"name": name, "arguments": arguments},
                                     timeout=timeout)

    def search(self, topic=""):
        topic = (topic or "").strip().lower()
        rows = []
        for tool in self.tools():
            blob = "%s %s" % (tool.get("name", ""), tool.get("description", ""))
            if topic and topic not in blob.lower():
                continue
            rows.append({
                "name": tool.get("name"),
                "description": (tool.get("description") or "").split("\n")[0][:200],
                "arguments": sorted((tool.get("inputSchema") or {}).get(
                    "properties", {}).keys()),
                "required": (tool.get("inputSchema") or {}).get("required", []),
            })
        return rows

    def health(self):
        host, port = rpc_endpoint()
        info = {
            "enabled": self.enabled,
            "bridge_running": self._proc is not None and self._proc.poll() is None,
            "rpc": "%s:%d" % (host, port),
            "plugin_listening": plugin_listening(),
            "idat": idat_path(),
            "python": python_exe(),
        }
        try:
            import ida_pro_mcp  # noqa: F401
            info["package"] = "ida-pro-mcp installed"
        except Exception:
            info["package"] = "ida-pro-mcp NOT installed (pip install ida-pro-mcp)"
        return info


def text_of(result):
    """flatten an MCP tools/call result into (text, structured)"""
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


BRIDGE = IdaBridge()
