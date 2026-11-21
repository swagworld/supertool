#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ext_hollows.py - HollowsHunter wrapper.
Built by Olivia — https://discord.gg/ojailbreaks

System-wide scan for hollowed/injected processes. Runs PE-sieve against
every running process. Needs admin for full coverage.

  python ext_hollows.py                       # scan all processes
  python ext_hollows.py --json                # JSON output
  python ext_hollows.py --dir out\\hunt_dumps  # dump dir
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

HOLLOWS = os.path.join(TOOLS, "hollows_hunter", "hollows_hunter64.exe")


def run(out_dir=None, json_mode=False):
    if not os.path.isfile(HOLLOWS):
        print("hollows_hunter64.exe not found at %s" % HOLLOWS, file=sys.stderr)
        return 3, None

    cmd = [HOLLOWS]
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
        cmd += ["/dir", out_dir]
    if json_mode:
        cmd += ["/jlvl", "2"]

    result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    output = result.stdout + result.stderr

    if json_mode:
        try:
            return result.returncode, json.loads(result.stdout)
        except json.JSONDecodeError:
            pass
    return result.returncode, output


def main():
    ap = argparse.ArgumentParser(prog="ext_hollows", description="HollowsHunter wrapper")
    ap.add_argument("--json", action="store_true", help="JSON output")
    ap.add_argument("--dir", metavar="DIR", help="dump directory")
    args = ap.parse_args()

    code, output = run(out_dir=args.dir, json_mode=args.json)
    if isinstance(output, dict):
        print(json.dumps(output, indent=2))
    elif output:
        print(output)
    return code


if __name__ == "__main__":
    sys.exit(main())
