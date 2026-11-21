#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ext_novmp.py - NoVmp wrapper.
Built by Olivia — https://discord.gg/ojailbreaks

Devirtualizes VMProtect-protected binaries. Requires the target PE
and optionally a VTL (virtual trace log) from a debugger.

  python ext_novmp.py TARGET.exe                    # devirtualize
  python ext_novmp.py TARGET.exe --vtl trace.vtl    # with trace log
"""

import argparse
import os
import subprocess
import sys

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.join(os.path.dirname(os.path.dirname(HERE)), "tools")

NOVMP = os.path.join(TOOLS, "NoVmp", "NoVmp.exe")


def run(target, vtl=None):
    if not os.path.isfile(NOVMP):
        print("NoVmp.exe not found at %s" % NOVMP, file=sys.stderr)
        return 3

    cmd = [NOVMP, target]
    if vtl:
        cmd.append(vtl)

    result = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    print(result.stdout)
    if result.stderr:
        print(result.stderr, file=sys.stderr)
    return result.returncode


def main():
    ap = argparse.ArgumentParser(prog="ext_novmp", description="NoVmp VMProtect devirtualizer")
    ap.add_argument("target", help="VMProtect-protected PE")
    ap.add_argument("--vtl", metavar="FILE", help="virtual trace log from debugger")
    args = ap.parse_args()

    target = os.path.abspath(args.target)
    if not os.path.isfile(target):
        print("not a file: %s" % target, file=sys.stderr)
        return 2

    return run(target, vtl=args.vtl)


if __name__ == "__main__":
    sys.exit(main())
