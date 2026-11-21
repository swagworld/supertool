#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ext_capa.py - capa wrapper.
Built by Olivia — https://discord.gg/ojailbreaks

Identifies capabilities in a PE/ELF/shellcode by matching against
Mandiant's rule database. Finds behaviours: crypto, C2, persistence,
anti-analysis, file manipulation, network, etc.

  python ext_capa.py TARGET.exe               # default output
  python ext_capa.py TARGET.exe --json        # JSON for pipeline
  python ext_capa.py TARGET.exe --verbose     # show matched addresses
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

CAPA = os.path.join(TOOLS, "capa", "capa.exe")


def run(target, json_mode=False, verbose=False):
    if not os.path.isfile(CAPA):
        print("capa.exe not found at %s" % CAPA, file=sys.stderr)
        return 3, None

    cmd = [CAPA, target]
    if json_mode:
        cmd += ["-j"]
    if verbose:
        cmd += ["-v"]

    result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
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
    ap = argparse.ArgumentParser(prog="ext_capa", description="capa binary capability detector")
    ap.add_argument("target", help="PE/ELF/shellcode to scan")
    ap.add_argument("--json", action="store_true", help="JSON output")
    ap.add_argument("--verbose", "-v", action="store_true", help="show matched addresses")
    args = ap.parse_args()

    target = os.path.abspath(args.target)
    if not os.path.isfile(target):
        print("not a file: %s" % target, file=sys.stderr)
        return 2

    code, output = run(target, json_mode=args.json, verbose=args.verbose)
    if isinstance(output, dict):
        print(json.dumps(output, indent=2))
    elif output:
        print(output)
    return code


if __name__ == "__main__":
    sys.exit(main())
