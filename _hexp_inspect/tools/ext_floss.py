#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ext_floss.py - FLOSS (FLARE Obfuscated String Solver) wrapper.
Built by Olivia — https://discord.gg/ojailbreaks

Extracts obfuscated, stack, and tight strings that normal string
extraction misses. Uses emulation to decode runtime-built strings.

  python ext_floss.py TARGET.exe               # default output
  python ext_floss.py TARGET.exe --json        # JSON for pipeline
  python ext_floss.py TARGET.exe --no-static   # skip static strings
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

FLOSS = os.path.join(TOOLS, "FLOSS", "floss.exe")


def run(target, json_mode=False, no_static=False):
    if not os.path.isfile(FLOSS):
        print("floss.exe not found at %s" % FLOSS, file=sys.stderr)
        return 3, None

    cmd = [FLOSS, target]
    if json_mode:
        cmd += ["-j"]
    if no_static:
        cmd += ["--no", "static"]

    result = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    output = result.stdout

    if json_mode:
        try:
            return result.returncode, json.loads(output)
        except json.JSONDecodeError:
            pass
    if result.stderr:
        output += "\n" + result.stderr
    return result.returncode, output


def main():
    ap = argparse.ArgumentParser(prog="ext_floss", description="FLOSS obfuscated string solver")
    ap.add_argument("target", help="PE/ELF to scan")
    ap.add_argument("--json", action="store_true", help="JSON output")
    ap.add_argument("--no-static", action="store_true", help="skip static strings")
    args = ap.parse_args()

    target = os.path.abspath(args.target)
    if not os.path.isfile(target):
        print("not a file: %s" % target, file=sys.stderr)
        return 2

    code, output = run(target, json_mode=args.json, no_static=args.no_static)
    if isinstance(output, dict):
        print(json.dumps(output, indent=2))
    elif output:
        print(output)
    return code


if __name__ == "__main__":
    sys.exit(main())
