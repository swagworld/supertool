#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ext_die.py - Detect It Easy (DIE) wrapper.
Built by Olivia — https://discord.gg/ojailbreaks

DIE identifies packers, compilers, linkers, and cryptors by signature database.
GUI mode (default) or console-mode JSON output for pipeline use.

  python ext_die.py TARGET              # open in GUI
  python ext_die.py TARGET --console    # JSON to stdout
  python ext_die.py TARGET --console --deep  # deep scan, slower but more hits
"""

import argparse
import json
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

DIE_GUI = os.path.join(TOOLS, "DIE", "die.exe")
DIE_CON = os.path.join(TOOLS, "DIE", "diec.exe")


def find_die():
    for p in (DIE_CON, DIE_GUI):
        if os.path.isfile(p):
            return p
    return None


def run_console(target, deep=False):
    exe = DIE_CON if os.path.isfile(DIE_CON) else DIE_GUI
    cmd = [exe, "-j", target]
    if deep:
        cmd.insert(1, "-d")
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if result.returncode != 0 and result.stderr:
        print(result.stderr, file=sys.stderr)
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError:
        return {"raw": result.stdout.strip()}


def run_gui(target):
    exe = DIE_GUI if os.path.isfile(DIE_GUI) else find_die()
    if not exe:
        print("DIE not found at %s" % DIE_GUI, file=sys.stderr)
        return 2
    subprocess.Popen([exe, target])
    return 0


def main():
    ap = argparse.ArgumentParser(prog="ext_die", description="Detect It Easy wrapper")
    ap.add_argument("target", help="file to scan")
    ap.add_argument("--console", action="store_true", help="console mode, JSON output")
    ap.add_argument("--deep", action="store_true", help="deep scan (slower)")
    args = ap.parse_args()

    target = os.path.abspath(args.target)
    if not os.path.isfile(target):
        print("not a file: %s" % target, file=sys.stderr)
        return 2

    if not find_die():
        print("DIE not installed — expected at %s" % TOOLS, file=sys.stderr)
        return 3

    if args.console:
        out = run_console(target, deep=args.deep)
        print(json.dumps(out, indent=2))
        return 0
    return run_gui(target)


if __name__ == "__main__":
    sys.exit(main())
