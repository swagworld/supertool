#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ext_pesieve.py - PE-sieve wrapper.
Built by Olivia — https://discord.gg/ojailbreaks

Scans a running process for hollowed/injected/patched modules.
Needs a PID. Writes dumps to the current directory by default.

  python ext_pesieve.py 1234                  # scan PID 1234
  python ext_pesieve.py 1234 --json           # JSON output
  python ext_pesieve.py 1234 --dir out\\dumps  # dump to specific dir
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

PESIEVE = os.path.join(TOOLS, "pe-sieve", "pe-sieve64.exe")


def run(pid, out_dir=None, json_mode=False):
    if not os.path.isfile(PESIEVE):
        print("pe-sieve64.exe not found at %s" % PESIEVE, file=sys.stderr)
        return 3, None

    cmd = [PESIEVE, "/pid", str(pid)]
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
        cmd += ["/dir", out_dir]
    if json_mode:
        cmd += ["/jlvl", "2"]

    result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    output = result.stdout + result.stderr

    if json_mode:
        try:
            return result.returncode, json.loads(result.stdout)
        except json.JSONDecodeError:
            pass
    return result.returncode, output


def main():
    ap = argparse.ArgumentParser(prog="ext_pesieve", description="PE-sieve wrapper")
    ap.add_argument("pid", type=int, help="target process ID")
    ap.add_argument("--json", action="store_true", help="JSON output")
    ap.add_argument("--dir", metavar="DIR", help="dump directory")
    args = ap.parse_args()

    code, output = run(args.pid, out_dir=args.dir, json_mode=args.json)
    if isinstance(output, dict):
        print(json.dumps(output, indent=2))
    elif output:
        print(output)
    return code


if __name__ == "__main__":
    sys.exit(main())
