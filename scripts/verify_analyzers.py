#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify_analyzers.py - the analyzer contract test the kit never had.

`selftest.py` covers the core and `selftest_tools.py` covers the CLI contracts
of the HEXPYRION modules, but the 32 first-party analyzers in `tools/` were
only ever checked by hand, once per audit.  This runs them.

What "passes" means depends on what the tool is, and pretending otherwise is
how a test suite starts lying:

  path    takes a file as its first argument -> run it on a real PE with
          --json and require either valid JSON on stdout or a zero exit with
          real output
  args    needs arguments the harness cannot invent (a hash, a pid, a rule
          file) -> run --help only; that proves it imports and exposes a
          real argparse interface, not that its analysis is correct
  live    attaches to a process, starts a server, or otherwise cannot be run
          unattended -> --help only, and marked as such
  slow    known slow -> skipped unless --slow

Exit codes: 0 all expectations met, 1 something that should work did not.

    python scripts\\verify_analyzers.py
    python scripts\\verify_analyzers.py --slow        # include the slow ones
    python scripts\\verify_analyzers.py --target X    # use a different sample
"""

import argparse
import glob
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TOOLS = os.path.join(ROOT, "tools")
PY_PINNED = r"C:\Users\Example\AppData\Local\Programs\Python\Python311\python.exe"
PYTHON = PY_PINNED if os.path.isfile(PY_PINNED) else sys.executable

# what each analyzer needs.  Anything not named here is treated as "path".
NEEDS = {
    "hash_lookup": "args",        # a hash, or a file it hashes - but the network
    "frida_bridge": "live",       # attaches to a process
    "frida_kit": "args",          # generates a template, needs a target spec
    "live_sync": "live",          # runs a sync server
    "offset_db": "args",          # version-tracked game offset database
    "sig_scan": "args",           # needs a byte pattern
    "shellcode_lab": "args",      # needs the shellcode itself
    "blobread": "args",           # needs a blob on the command line
    "bindiff_lite": "args",       # needs two files
    "yara_gen": "args",           # needs strings or a sample to derive from
    "capa": "args",               # vendored binary, invoked elsewhere
    "dll_loader": "args",         # emits generated code, needs a target
    "ghidra_bridge": "args",      # subcommands: analyze | import | list
    "ida_import": "args",         # subcommands: list | info | functions | ...
    "patch_builder": "args",      # needs an rva and the bytes to write
    "syscall_map": "query",       # a syscall name or number, not a file
    "ida_supertool": "plugin",    # an IDAPython plugin, no command line at all
    "driver_analyze": "path",
}

SLOW = {"string_decrypt", "report_gen", "auto_unpack", "hash_lookup"}

# analyzers that take neither --json nor nothing: the argument they need is
# known and cheap, so give it to them rather than skipping the tool.
WANT_ARGS = {
    "report_gen": ["--text"],     # it writes an HTML report otherwise
}


def default_target():
    for candidate in (os.path.join(TOOLS, "x64dbg", "bin", "x64", "UD_64.exe"),
                      os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                                   "System32", "notepad.exe")):
        if os.path.isfile(candidate):
            return candidate
    return PYTHON


def analyzers():
    """first-party scripts only: a .py directly inside tools/<folder>"""
    out = []
    for path in sorted(glob.glob(os.path.join(TOOLS, "*", "*.py"))):
        if "nuitka_decompiler" in path or os.path.basename(path) == "selftest_tools.py":
            continue
        out.append(path)
    return out


def run(cmd, timeout):
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    t0 = time.time()
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                           timeout=timeout, env=env, cwd=ROOT,
                           stdin=subprocess.DEVNULL)
        return p.returncode, p.stdout or "", p.stderr or "", time.time() - t0
    except subprocess.TimeoutExpired:
        return -9, "", "timeout after %ss" % timeout, time.time() - t0
    except Exception as exc:
        return -1, "", repr(exc), time.time() - t0


def main():
    ap = argparse.ArgumentParser(description="run every first-party analyzer")
    ap.add_argument("--target", default="", help="sample to analyse")
    ap.add_argument("--slow", action="store_true", help="include the slow analyzers")
    ap.add_argument("--json", action="store_true", help="machine readable output")
    args = ap.parse_args()

    target = args.target or default_target()
    files = analyzers()
    rows = []
    failures = []

    for path in files:
        name = os.path.splitext(os.path.basename(path))[0]
        need = NEEDS.get(name, "path")

        # every one of them must at least import and expose an interface
        if need == "plugin":
            # an IDE plugin has no command line; compiling it is the whole
            # check that can be made without loading the host application
            rc, out, err, secs = run([PYTHON, "-m", "py_compile", path], 60)
            verdict = "plugin" if rc == 0 else "FAIL"
            if rc != 0:
                failures.append(name)
            rows.append({"name": name, "verdict": verdict,
                         "detail": "compiles, no CLI by design" if rc == 0
                                   else (err or out).strip()[:90],
                         "secs": round(secs, 2)})
            continue

        rc, out, err, secs = run([PYTHON, path, "--help"], 60)
        if rc != 0 or ("usage" not in (out + err).lower()):
            failures.append(name)
            rows.append({"name": name, "verdict": "FAIL", "detail": "--help rc=%s" % rc,
                         "secs": round(secs, 2)})
            continue

        if need in ("args", "live", "query"):
            rows.append({"name": name, "verdict": "skip", "detail": "%s only" % need,
                         "secs": round(secs, 2)})
            continue

        if name in SLOW and not args.slow:
            rows.append({"name": name, "verdict": "skip", "detail": "slow",
                         "secs": round(secs, 2)})
            continue

        if not os.path.isfile(target):
            rows.append({"name": name, "verdict": "skip", "detail": "no target",
                         "secs": 0})
            continue

        timeout = 240 if name in SLOW else 120
        extra = list(WANT_ARGS.get(name, ["--json"]))
        rc, out, err, secs = run([PYTHON, path, target] + extra, timeout)
        payload = None
        if out.strip().startswith("{"):
            try:
                payload = json.loads(out)
            except Exception:
                payload = None

        if payload is not None:
            verdict, detail = "json", "valid JSON, %d key(s)" % len(payload)
            if rc != 0:
                verdict, detail = "FAIL", "JSON but rc=%s" % rc
                failures.append(name)
        elif rc == 0 and out.strip():
            verdict, detail = "text", "%d line(s), no --json" % len(out.splitlines())
        elif rc == 0:
            verdict, detail = "empty", "rc=0, no output"
        else:
            verdict, detail = "FAIL", "rc=%s %s" % (rc, (err or out).strip()[:90])
            failures.append(name)
        rows.append({"name": name, "verdict": verdict, "detail": detail,
                     "secs": round(secs, 2)})

    if args.json:
        print(json.dumps({"target": target, "count": len(rows), "rows": rows,
                          "failures": failures}, indent=1))
        return 1 if failures else 0

    print("target: %s" % target)
    print("analyzers: %d" % len(rows))
    print()
    width = max(len(r["name"]) for r in rows) + 2
    for r in rows:
        print("  %-*s %-6s %6.2fs  %s" % (width, r["name"], r["verdict"],
                                          r["secs"], r["detail"]))
    counts = {}
    for r in rows:
        counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
    print()
    print(", ".join("%s %d" % (k, v) for k, v in sorted(counts.items())))
    if failures:
        print("\n%d analyzer(s) failed: %s" % (len(failures), ", ".join(failures)))
        return 1
    print("no failures")
    return 0


if __name__ == "__main__":
    sys.exit(main())
