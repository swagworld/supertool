#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""dump_app_src.py - collect the readable source of an installed app.

Compiled-extension apps ship a thin layer of Python over a pile of .pyd
modules.  "Give me the source" therefore means three different things and a
useful dump has to say which is which:

  source     .py that exists as text and can be copied
  bytecode   .pyc with no .py beside it - decompiled where pycdc can, and the
             .pyc kept regardless so nothing is lost
  compiled   .pyd / .dll - no source exists; listed with its size, its exports
             where they are readable, and the imports it pulls

The output is a directory plus INDEX.md, so the reader can see what is real
source and what is a binary standing in for one.

    python tools\\appsrc\\dump_app_src.py --app IRONICS --out C:\\dump
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
KIT = os.path.dirname(os.path.dirname(HERE))
PYCDCD = os.path.join(KIT, "_hexp_inspect", "_pycdc_modern", "pycdc-modern-main",
                      "target", "release", "pycdc.exe")

# directories that are a bundled interpreter, not the application
VENDORED = ("python/.henv", "python\\.henv", "site-packages", "node_modules",
            "__pycache__/importlib", "Lib/")


def is_vendored(rel):
    """a bundled interpreter is not the application's source"""
    low = rel.replace("\\", "/").lower()
    return ("python/.henv" in low or "site-packages" in low
            or "node_modules" in low)


def walk(app_root):
    out = {"source": [], "bytecode": [], "compiled": []}
    for dirpath, dirnames, filenames in os.walk(app_root):
        rel_dir = os.path.relpath(dirpath, app_root)
        if rel_dir != "." and is_vendored(rel_dir):
            dirnames[:] = []
            continue
        # prune vendored subtrees before descending into them: walking
        # 10,000 files under site-packages to skip them afterwards is slow
        # and gets the classification wrong in the other direction
        dirnames[:] = [d for d in dirnames if not is_vendored(
            os.path.join(rel_dir, d) if rel_dir != "." else d)]
        for name in filenames:
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, app_root).replace("\\", "/")
            low = name.lower()
            try:
                size = os.path.getsize(full)
            except OSError:
                continue
            if low.endswith(".py"):
                out["source"].append((rel, full, size))
            elif low.endswith(".pyc"):
                out["bytecode"].append((rel, full, size))
            elif low.endswith((".pyd", ".dll", ".exe")):
                out["compiled"].append((rel, full, size))
    return out


def decompile(pyc_path):
    """pycdc, if it is built here.  Returns (text, note)."""
    if not os.path.isfile(PYCDCD):
        return None, "pycdc not built in this kit"
    try:
        proc = subprocess.run([PYCDCD, pyc_path], capture_output=True, text=True,
                              errors="replace", encoding="utf-8", timeout=120,
                              stdin=subprocess.DEVNULL)
    except Exception as exc:
        return None, repr(exc)
    text = proc.stdout or ""
    if proc.returncode != 0 and not text.strip():
        return None, (proc.stderr or "pycdc refused").strip()[:80]
    if "Unsupported Python version" in text or "bad magic" in text.lower():
        return None, "pycdc: unsupported bytecode version"
    return text, ""


def pyd_summary(path):
    """size, machine, and the imports a .pyd pulls - useful even without source"""
    try:
        import pefile
    except ImportError:
        return {"error": "pefile not installed"}
    try:
        pe = pefile.PE(path, fast_load=True)
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
    except Exception as exc:
        return {"error": repr(exc)[:80]}
    dlls = []
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
        if entry.dll:
            dlls.append(entry.dll.decode("utf-8", "replace"))
    exports = []
    for sym in getattr(pe, "DIRECTORY_ENTRY_EXPORT", None) and \
            pe.DIRECTORY_ENTRY_EXPORT.symbols or []:
        if sym.name:
            exports.append(sym.name.decode("utf-8", "replace"))
    return {"imports": dlls, "exports": exports[:40],
            "export_count": len(exports)}


def main():
    ap = argparse.ArgumentParser(description="collect an installed app's source")
    ap.add_argument("--app", required=True,
                    help="app directory, or a name under %LOCALAPPDATA%\\Programs")
    ap.add_argument("--out", default="", help="output directory")
    ap.add_argument("--decompile", action="store_true", default=True)
    ap.add_argument("--no-decompile", dest="decompile", action="store_false")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    root = args.app
    if not os.path.isdir(root):
        guess = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs", args.app)
        if os.path.isdir(guess):
            root = guess
        else:
            raise SystemExit("not a directory: %s" % args.app)
    out = args.out or os.path.join(os.path.expanduser("~"), "Desktop",
                                   os.path.basename(root) + "-src")

    found = walk(root)
    if os.path.isdir(out):
        shutil.rmtree(out)
    os.makedirs(out)

    copied = {"source": 0, "bytecode": 0, "decompiled": 0}
    failed = []

    for rel, full, size in found["source"]:
        dest = os.path.join(out, "source", rel)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        shutil.copy2(full, dest)
        copied["source"] += 1

    if args.decompile:
        for rel, full, size in found["bytecode"]:
            dest_pyc = os.path.join(out, "bytecode", rel)
            os.makedirs(os.path.dirname(dest_pyc), exist_ok=True)
            shutil.copy2(full, dest_pyc)
            copied["bytecode"] += 1
            text, note = decompile(full)
            if text:
                dest_py = os.path.join(out, "decompiled",
                                       rel[:-1] if rel.endswith(".pyc") else rel)
                os.makedirs(os.path.dirname(dest_py), exist_ok=True)
                with open(dest_py, "w", encoding="utf-8") as fh:
                    fh.write(text)
                copied["decompiled"] += 1
            else:
                failed.append((rel, note))

    bins = []
    for rel, full, size in found["compiled"]:
        entry = {"path": rel, "bytes": size}
        if rel.lower().endswith(".pyd"):
            entry.update(pyd_summary(full))
        bins.append(entry)

    index = []
    index.append("# %s - source dump" % os.path.basename(root))
    index.append("")
    index.append("Built by supertool `tools/appsrc/dump_app_src.py` from `%s`." % root)
    index.append("")
    index.append("Three kinds of thing are in here, and they are not equivalent:")
    index.append("")
    index.append("| dir | what it is |")
    index.append("|---|---|")
    index.append("| `source/` | Python that shipped as text. Read it directly. |")
    index.append("| `bytecode/` | `.pyc` with no `.py` beside it. Kept as-is. |")
    index.append("| `decompiled/` | pycdc output for those `.pyc`. **Best effort** - "
                 "loops and closures do not always come back clean. |")
    index.append("| `COMPILED.md` | `.pyd`/`.dll` modules. No source exists for these. |")
    index.append("")
    index.append("## Counts")
    index.append("")
    index.append("| kind | files |")
    index.append("|---|---|")
    index.append("| source (.py) | %d |" % copied["source"])
    index.append("| bytecode (.pyc) | %d |" % copied["bytecode"])
    index.append("| decompiled | %d |" % copied["decompiled"])
    index.append("| compiled modules | %d |" % len(bins))
    index.append("")
    if failed:
        index.append("## Bytecode pycdc could not decompile")
        index.append("")
        for rel, note in failed[:40]:
            index.append("- `%s` - %s" % (rel, note))
        if len(failed) > 40:
            index.append("- ... and %d more" % (len(failed) - 40))
        index.append("")
    index.append("## Source tree")
    index.append("")
    tops = {}
    for rel, _full, _size in found["source"]:
        top = rel.split("/")[0]
        tops[top] = tops.get(top, 0) + 1
    for top, count in sorted(tops.items(), key=lambda kv: -kv[1]):
        index.append("- `%s/` - %d file(s)" % (top, count))
    index.append("")
    with open(os.path.join(out, "INDEX.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(index))

    comp = ["# Compiled modules - no source exists", "",
            "These are native extensions. The app's behaviour lives here and it",
            "cannot be read as text; `exports` is what the module offers.", ""]
    for entry in sorted(bins, key=lambda e: -e["bytes"]):
        comp.append("## `%s` (%.1f MB)" % (entry["path"], entry["bytes"] / 1048576))
        if entry.get("error"):
            comp.append("- unreadable: %s" % entry["error"])
        else:
            if entry.get("export_count"):
                comp.append("- %d exports: %s" % (
                    entry["export_count"],
                    ", ".join(entry["exports"][:12]) or "-"))
            if entry.get("imports"):
                comp.append("- imports: %s" % ", ".join(entry["imports"][:12]))
        comp.append("")
    with open(os.path.join(out, "COMPILED.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(comp))

    summary = {"app": root, "out": out,
               "source": copied["source"], "bytecode": copied["bytecode"],
               "decompiled": copied["decompiled"],
               "compiled": len(bins), "decompile_failed": len(failed)}
    if args.json:
        print(json.dumps(summary, indent=1))
    else:
        print("source     %d file(s)" % copied["source"])
        print("bytecode   %d file(s)" % copied["bytecode"])
        print("decompiled %d file(s)" % copied["decompiled"])
        print("compiled   %d module(s) -> COMPILED.md" % len(bins))
        if failed:
            print("pycdc failed on %d file(s) - listed in INDEX.md" % len(failed))
        print("written to %s" % out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
