#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""selftest_tools.py - contract tests for the supertool analyzers.

    python selftest_tools.py            # fast group
    python selftest_tools.py --all      # fast + slow group
    python selftest_tools.py --json     # machine readable

selftest.py covers the rules of the core (entropy, gap regions, ast gate,
topo order, budget, themida shapes).  Nothing covered the 32 analyzers in
tools/, so a broken analyzer looked identical to a working one until a
sample hit it.

The contract for every analyzer is:

    * it starts
    * it does not raise (no Traceback in the output)
    * it does not die on its own unicode (no UnicodeEncodeError)
    * it says something the caller can match on
    * it exits with the code its contract says

Fixtures are generated at run time (a managed dll via csc, a pyc via
py_compile, a zip via zipfile) or taken from the kit (a native PE, a
driver).  Nothing is written into the source tree.
"""

import argparse
import json
import os
import py_compile
import shutil
import subprocess
import sys
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))     # supertool/
TOOLS = os.path.join(ROOT, "tools")

NATIVE_PE = os.path.join(TOOLS, "x64dbg", "bin", "x64", "UD_64.exe")
SYS_DRIVER = os.path.join(TOOLS, "VMProtect", "Lib", "Windows", "VMProtectDDK64.sys")
CSC = r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
PY_PINNED = r"C:\Users\Example\AppData\Local\Programs\Python\Python311\python.exe"

# The children run on the pinned 3.11 by default.  Python 3.15 turns UTF-8
# mode on by default (PEP 686) and hides the cp1252 crash that the 3.11 the
# kit pins still has.  Testing on 3.15 would pass a broken tree.
CHILD_PY = PY_PINNED if os.path.isfile(PY_PINNED) else sys.executable

# name -> (script, args, must contain, allowed exit codes, group)
#   group "fast" runs always, "slow" runs with --all, "env" needs a host
CONTRACTS = [
    ("pe_analyze",        "pe_analyze/pe_analyze.py",        ["NATIVE"], "PE ANALYSIS", (0,), "fast"),
    ("crypto_id",         "crypto_id/crypto_id.py",          ["NATIVE"], "CRYPTO ALGORITHM IDENTIFICATION", (0,), "fast"),
    ("sig_scan",          "sig_scan/sig_scan.py",            ["NATIVE", "48 8B"], "SIGNATURE SCAN", (0,), "fast"),
    ("entropy_map",       "entropy_map/entropy_map.py",      ["NATIVE"], "ENTROPY MAP", (0,), "fast"),
    ("c2_extract",        "c2_extract/c2_extract.py",        ["NATIVE"], "C2 CONFIG EXTRACTION", (0,), "fast"),
    ("anti_debug_lab",    "anti_debug_lab/anti_debug_lab.py", ["NATIVE"], "ANTI-DEBUG ANALYSIS", (0,), "fast"),
    ("obfuscation_detect", "obfuscation_detect/obfuscation_detect.py", ["NATIVE"], "OBFUSCATION ANALYSIS", (0,), "fast"),
    ("yara_gen",          "yara_gen/yara_gen.py",            ["NATIVE"], "YARA RULE", (0,), "fast"),
    ("vtable_dump",       "vtable_dump/vtable_dump.py",      ["NATIVE"], "VTABLE DUMP", (0,), "fast"),
    ("elf_analyze",       "elf_analyze/elf_analyze.py",      ["NATIVE"], "ELF ANALYSIS", (0,), "fast"),
    ("macho_analyze",     "macho_analyze/macho_analyze.py",  ["NATIVE"], "MACH-O ANALYSIS", (0,), "fast"),
    ("apk_analyze",       "apk_analyze/apk_analyze.py",      ["ZIP"], "APK ANALYSIS", (0,), "fast"),
    ("driver_analyze",    "driver_analyze/driver_analyze.py", ["SYS"], "DRIVER ANALYSIS", (0,), "fast"),
    ("dotnet_analyze",    "dotnet_analyze/dotnet_analyze.py", ["MANAGED"], ".NET ANALYSIS", (0,), "fast"),
    ("bindiff_lite",      "bindiff/bindiff_lite.py",        ["NATIVE", "MANAGED"], "BINARY DIFF", (0,), "fast"),
    ("string_decrypt",    "string_decrypt/string_decrypt.py", ["NATIVE"], "STRING DECRYPTION", (0,), "fast"),
    ("blobread",          "blobread/blobread.py",            ["NATIVE"], "BLOBREAD", (0,), "slow"),
    ("report_gen",        "report_gen/report_gen.py",        ["NATIVE"], "REPORT", (0,), "slow"),
    ("auto_unpack",       "auto_unpack/auto_unpack.py",      ["NATIVE", "--dry-run"], "packer", (0,), "slow"),
    ("retriage",          "_hexp_inspect/tools/retriage.py", ["NATIVE"], "FILE", (0,), "fast"),
    ("rethemida",         "_hexp_inspect/tools/rethemida.py", ["NATIVE"], "no evidence of Themida", (0, 1), "fast"),
    ("hex_route",         "_hexp_inspect/tools/hex_route.py", ["NATIVE", "--dry"], "backend", (0,), "fast"),
    ("syscall_map",       "syscall_map/syscall_map.py",      ["--list"], "NtAccessCheck", (0,), "fast"),
    ("frida_kit",         "frida_kit/frida_kit.py",          ["--list"], "FRIDA KIT", (0,), "fast"),
    ("offset_db",         "offset_db/offset_db.py",          ["games"], "games", (0,), "fast"),
    ("shellcode_lab",     "shellcode_lab/shellcode_lab.py",  ["--hex", "90 90 48 31 c0"], "SHELLCODE ANALYSIS", (0,), "fast"),
    ("protocol_decode",   "protocol_decode/protocol_decode.py", ["--hex", "474554202f20485454502f312e31"], "PROTOCOL DECODE", (0,), "fast"),
]


def build_managed(tmp):
    """a tiny managed assembly via csc; None when there is no compiler"""
    if not os.path.isfile(CSC):
        return None
    src = os.path.join(tmp, "TinyManaged.cs")
    dll = os.path.join(tmp, "TinyManaged.dll")
    with open(src, "w", encoding="ascii") as fh:
        fh.write("public class Tiny { public static int Answer() { return 42; } }\n")
    try:
        p = subprocess.run([CSC, "/nologo", "/target:library", "/out:" + dll, src],
                           capture_output=True, text=True, timeout=120)
    except Exception:
        return None
    return dll if os.path.isfile(dll) else None


def build_pyc(tmp):
    src = os.path.join(tmp, "tiny_mod.py")
    pyc = os.path.join(tmp, "tiny_mod.pyc")
    with open(src, "w", encoding="ascii") as fh:
        fh.write("VALUE = 42\n")
    try:
        py_compile.compile(src, cfile=pyc)
    except Exception:
        return None
    return pyc


def build_zip(tmp):
    path = os.path.join(tmp, "not_an_apk.zip")
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("AndroidManifest.xml", "<manifest/>")
        zf.writestr("lib/arm64-v8a/native.so", b"\x7fELF")
    return path


def resolve(token, fixtures):
    if token in ("NATIVE", "SYS", "MANAGED", "ZIP", "PYC"):
        return fixtures.get(token)
    return token


def script_path(script):
    """scripts are named relative to tools/, or from the root for the core."""
    if script.startswith("_hexp_inspect/"):
        return os.path.join(ROOT, script.replace("/", os.sep))
    return os.path.join(TOOLS, script.replace("/", os.sep))


def run_case(script, argv, expect, allowed, timeout, python_exe):
    path = script_path(script)
    if not os.path.isfile(path):
        return False, "script missing: %s" % script
    cmd = [python_exe, path] + argv
    env = dict(os.environ)
    env.pop("PYTHONIOENCODING", None)          # the piped case is the point
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                              errors="replace", env=env)
    except subprocess.TimeoutExpired:
        return False, "timeout after %ss" % timeout
    out = (proc.stdout or "") + (proc.stderr or "")
    if "Traceback (most recent call last)" in out:
        tail = [l for l in out.splitlines() if l.strip()][-1:]
        return False, "raised: %s" % (tail[0][:120] if tail else "traceback")
    if "UnicodeEncodeError" in out:
        return False, "died on its own unicode (cp1252 stdout)"
    if proc.returncode not in allowed:
        return False, "exit code %d (expected %s)" % (proc.returncode, "/".join(map(str, allowed)))
    if expect and expect.lower() not in out.lower():
        return False, "output does not contain %r" % expect
    return True, "ok"


def main():
    ap = argparse.ArgumentParser(description="contract tests for the supertool analyzers")
    ap.add_argument("--all", action="store_true", help="include the slow group")
    ap.add_argument("--json", action="store_true", help="machine readable output")
    ap.add_argument("--timeout", type=int, default=120, help="per tool timeout in seconds")
    ap.add_argument("--child-python", default=None,
                    help="interpreter the analyzers are run with (default: the pinned 3.11)")
    args = ap.parse_args()

    python_exe = args.child_python or CHILD_PY

    tmp = tempfile.mkdtemp(prefix="st_selftest_")
    results = []
    try:
        fixtures = {
            "NATIVE": NATIVE_PE if os.path.isfile(NATIVE_PE) else None,
            "SYS": SYS_DRIVER if os.path.isfile(SYS_DRIVER) else None,
            "MANAGED": build_managed(tmp),
            "ZIP": build_zip(tmp),
            "PYC": build_pyc(tmp),
        }
        for name, script, argv, expect, allowed, group in CONTRACTS:
            if group == "slow" and not args.all:
                results.append({"tool": name, "status": "skip", "detail": "slow group (--all)"})
                continue
            resolved = [resolve(a, fixtures) for a in argv]
            if any(a is None for a in resolved):
                results.append({"tool": name, "status": "skip", "detail": "fixture missing"})
                continue
            ok, detail = run_case(script, resolved, expect, allowed, args.timeout, python_exe)
            results.append({"tool": name, "status": "ok" if ok else "FAIL", "detail": detail})
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    passed = [r for r in results if r["status"] == "ok"]
    failed = [r for r in results if r["status"] == "FAIL"]
    skipped = [r for r in results if r["status"] == "skip"]

    if args.json:
        print(json.dumps({"results": results,
                          "summary": {"ok": len(passed), "fail": len(failed),
                                      "skip": len(skipped)}}, indent=1))
    else:
        for r in results:
            print("%-6s %-20s %s" % (r["status"], r["tool"], r["detail"]))
        print()
        print("children ran on: %s" % python_exe)
        print("%d ok, %d fail, %d skip" % (len(passed), len(failed), len(skipped)))

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
