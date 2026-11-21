#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""check_all.py - one command that decides whether the kit is shippable.

Everything the kit can verify about itself, in dependency order, with one exit
code.  This is the entry point a pre-commit hook, a CI step or a buyer's
"is my install sane" run should call; the individual scripts stay available
when one of them needs debugging.

    1. doctor              the install itself: binaries, paths, encoding, pyc
    2. verify_analyzers    all 32 analyzers run and return something real
    3. verify_correctness  fixtures with known answers (PE, crypto, entropy)
    4. verify_mcp          the MCP surface answers and the tool list matches
    5. verify_mcp_full     every catalog entry is reachable through MCP
    6. pack --verify       the package builds and contains what it claims

    python scripts\\check_all.py
    python scripts\\check_all.py --fast     # skip the slow analyzers
    python scripts\\check_all.py --json
"""

import argparse
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PY_PINNED = r"C:\Users\Example\AppData\Local\Programs\Python\Python311\python.exe"
PYTHON = PY_PINNED if os.path.isfile(PY_PINNED) else sys.executable


def steps(fast):
    """(label, argv, why it matters)"""
    out = [
        ("doctor", [os.path.join(ROOT, "tools", "doctor.py")],
         "the install: binaries, hardcoded paths, console encoding, the pyc route"),
        ("analyzers", [os.path.join(HERE, "verify_analyzers.py")],
         "every first-party analyzer imports, exposes a CLI and returns output"),
        ("correctness", [os.path.join(HERE, "verify_correctness.py")],
         "fixtures with known answers: PE fields, crypto constants, entropy"),
        ("mcp surface", [os.path.join(HERE, "verify_mcp.py")],
         "the server answers, the tool count matches, degraded mode works"),
        ("mcp full", [os.path.join(HERE, "verify_mcp_full.py")],
         "every catalog entry is reachable through the protocol"),
        ("package", [os.path.join(ROOT, "pack.py"), "--verify"],
         "the shipped zip builds and holds every required file"),
    ]
    if not fast:
        out[1][1].append("--slow")
        out[4][1].append("--slow")
    return out


def run_step(label, argv, timeout):
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    t0 = time.time()
    try:
        proc = subprocess.run([PYTHON] + argv, capture_output=True, text=True,
                              errors="replace", encoding="utf-8", timeout=timeout,
                              cwd=ROOT, env=env, stdin=subprocess.DEVNULL)
        return proc.returncode, proc.stdout or "", proc.stderr or "", time.time() - t0
    except subprocess.TimeoutExpired:
        return -9, "", "timeout after %ss" % timeout, time.time() - t0
    except Exception as exc:
        return -1, "", repr(exc), time.time() - t0


def main():
    ap = argparse.ArgumentParser(description="run every check the kit has")
    ap.add_argument("--fast", action="store_true", help="skip the slow analyzers")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    rows = []
    for label, argv, why in steps(args.fast):
        rc, out, err, secs = run_step(label, argv, 1800)
        # doctor exits 0 even with warns; the others return non-zero on failure
        ok = rc == 0
        tail = [l for l in (out or err).splitlines() if l.strip()][-1:] or [""]
        rows.append({"step": label, "ok": ok, "rc": rc, "seconds": round(secs, 1),
                     "detail": tail[0].strip()[:120], "why": why})
        if not args.json:
            print("  [%s] %-12s %6.1fs  %s" % ("ok" if ok else "FAIL", label,
                                               secs, tail[0].strip()[:90]))

    failed = [r for r in rows if not r["ok"]]
    if args.json:
        print(json.dumps({"steps": rows, "failed": [r["step"] for r in failed]}, indent=1))
    else:
        print()
        print("%d/%d checks passed" % (len(rows) - len(failed), len(rows)))
        for row in failed:
            print("  failed: %s - %s" % (row["step"], row["why"]))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
