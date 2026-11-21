#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
retool.py - one front door for the whole RE toolkit.

    python tools/retool.py                       # list commands
    python tools/retool.py identify app_dir      # what toolchain built this, how to recover it
    python tools/retool.py triage app.exe        # static facts
    python tools/retool.py themida app.exe       # Themida/WinLicense seal check
    python tools/retool.py nuitka app.exe ...    # HEXPYRION Nuitka engine
    python tools/retool.py selftest              # deterministic checks, no model

Every command is the underlying script run unchanged with the remaining
arguments, so `retool.py triage X --json` is exactly `retriage.py X --json`.
The name is retool, not re, because a file called re.py shadows the stdlib.
"""

import os
import runpy
import sys

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

HERE = os.path.dirname(os.path.abspath(__file__))
HEX = os.path.join(HERE, "hexpyrion")
TOOLS = os.path.join(os.path.dirname(os.path.dirname(HERE)), "tools")   # supertool/tools

# command -> (script, one-line purpose)
COMMANDS = {
    "identify": (os.path.join(HEX, "hex_identify.py"), "name the toolchain + the recovery path (Themida-aware)"),
    "triage":   (os.path.join(HERE, "retriage.py"), "static triage of any file"),
    "themida":  (os.path.join(HERE, "rethemida.py"), "Themida/WinLicense protection check"),
    "ai":       (os.path.join(HERE, "reai.py"), "model-assisted analysis of one file"),
    "project":  (os.path.join(HERE, "reproject.py"), "whole-package analysis"),
    "nuitka":   (os.path.join(HEX, "nuitka_decompiler.py"), "HEXPYRION Nuitka source recovery"),
    "pyrecover": (os.path.join(HEX, "hex_pyrecover.py"), ".pyc / marshal blob recovery + gap isolation"),
    "pyinst":   (os.path.join(HEX, "pyi_extract.py"), "PyInstaller archive extraction"),
    "delift":   (os.path.join(HEX, "hex_delift.py"), "clean lifter idioms in recovered source"),
    "submap":   (os.path.join(HEX, "hex_submap.py"), "apply identified native helpers tree-wide"),
    "helperid": (os.path.join(HEX, "hex_helperid.py"), "infer what unnamed helpers are"),
    "brief":    (os.path.join(HEX, "hex_brief.py"), "compact brief of what is left to reconstruct"),
    "rank":     (os.path.join(HEX, "hex_rank.py"), "which recovered modules matter"),
    "cleanup":  (os.path.join(HEX, "hex_cleanup.py"), "bucket modules CLEAN/COSMETIC/PARTIAL/BROKEN"),
    "rea":      (os.path.join(HERE, "rea_bridge.py"), "REA (morluto/rea) MCP + CLI reverse-engineering engine"),
    "rea-setup":(os.path.join(HERE, "rea_bridge.py"), "one-time REA setup wizard (shells `rea setup`)"),
    "selftest": (os.path.join(HERE, "selftest.py"), "deterministic checks, no model"),
    "selftest-tools": (os.path.join(HERE, "selftest_tools.py"), "contract tests for the analyzers in tools/"),
    "doctor":  (os.path.join(TOOLS, "doctor.py"), "readiness check: binaries, paths, stubs, encoding, syntax"),
    "die":      (os.path.join(HERE, "ext_die.py"), "Detect It Easy — packer/compiler/linker ID"),
    "pesieve":  (os.path.join(HERE, "ext_pesieve.py"), "PE-sieve — scan a process for injected/hollowed modules"),
    "hollows":  (os.path.join(HERE, "ext_hollows.py"), "HollowsHunter — system-wide hollowed process sweep"),
    "novmp":    (os.path.join(HERE, "ext_novmp.py"), "NoVmp — VMProtect devirtualizer"),
    "capa":     (os.path.join(HERE, "ext_capa.py"), "capa — binary capability fingerprinting (Mandiant rules)"),
    "floss":    (os.path.join(HERE, "ext_floss.py"), "FLOSS — obfuscated/stack/tight string extraction"),
}


def usage():
    print(__doc__.split("\n\n")[0])
    print("commands:")
    for name, (script, why) in COMMANDS.items():
        print("  %-10s %s%s" % (name, why, "" if os.path.exists(script) else "   [MISSING]"))


def main(argv):
    if not argv or argv[0] in ("-h", "--help", "help"):
        usage()
        return 0
    cmd, rest = argv[0], argv[1:]
    if cmd == "rea-setup":
        rest = ["setup"] + rest
    if cmd not in COMMANDS:
        print("unknown command %r\n" % cmd, file=sys.stderr)
        usage()
        return 2
    script = COMMANDS[cmd][0]
    if not os.path.exists(script):
        print("%s is missing: %s" % (cmd, script), file=sys.stderr)
        return 2
    sys.argv = [script] + rest
    sys.path.insert(0, os.path.dirname(script))
    try:
        runpy.run_path(script, run_name="__main__")
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
