#!/usr/bin/env python3
"""supertool known-defect patcher.

Dry-run by default.  `--apply` writes the changes in place.

Defect classes:

  A  console encoding  - the first-party python tools print box-drawing
     characters and arrows; on a cp1252 console every one of them dies with
     UnicodeEncodeError the moment stdout is a pipe (that is: in any agent,
     CI job or redirect).  Fix: reconfigure stdout/stderr to utf-8.

  B  hex_route .pyc route - two independent breaks on the .pyc path:
       1. retriage.PYC_MAGIC has no 3.15 entry and _looks_like_pyc() only
          accepts magics that are in that table, so a CPython 3.7+ pyc of an
          unlisted version classifies as "unknown" and lands on retriage.
       2. hex_route.PYCDC_EXE points at _hexp_inspect/_pycdc_modern/build/
          pycdc.exe, which does not exist; the built binary is at
          _pycdc_modern/pycdc-modern-main/target/release/pycdc.exe.
     Fix: accept the CPython 3.7+ magic family, repoint the path, add the
     missing magic to the table.

  C  report_gen._run_tool - `r.stdout` is None when the child tool writes
     nothing to stdout, and `None + str` raises TypeError in the reader
     thread, which takes the whole report down.  Fix: coerce both to ''.

  D  .bat / .cmd launchers - 43 launchers run python with the console code
     page; add `set PYTHONIOENCODING=utf-8` so the interactive path matches
     the piped path.

Usage:
    python _fix_known_defects.py            # dry run, prints the plan
    python _fix_known_defects.py --apply    # write the fixes
    python _fix_known_defects.py --apply --only A
"""

import argparse
import io
import os
import re
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.join(ROOT, "tools")
HEXP = os.path.join(ROOT, "_hexp_inspect", "tools")

ENCODING_BLOCK = '''try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass
'''

OLD_LOOKS_LIKE_PYC = '''def _looks_like_pyc(head):
    if len(head) < 4:
        return False
    magic = int.from_bytes(head[:2], "little")
    return magic in retriage.PYC_MAGIC and head[2:4] == b"\\r\\n"
'''

NEW_LOOKS_LIKE_PYC = '''def _looks_like_pyc(head):
    if len(head) < 4:
        return False
    magic = int.from_bytes(head[:2], "little")
    if head[2:4] == b"\\r\\n" and magic in retriage.PYC_MAGIC:
        return True
    # CPython 3.7+ family: the 4 byte magic is x 0D 0D 0A.  A version that
    # is not in PYC_MAGIC is still a pyc, so do not fall through to retriage.
    return head[1:4] == b"\\x0d\\x0d\\x0a"
'''

OLD_PYCDC = '"_pycdc_modern", "build", "pycdc.exe"'
NEW_PYCDC = '"_pycdc_modern", "pycdc-modern-main", "target", "release", "pycdc.exe"'

OLD_RUN_TOOL = "        return r.stdout + (r.stderr if r.returncode != 0 else ''), r.returncode"
NEW_RUN_TOOL = ("        out = r.stdout or ''\n"
                "        err = r.stderr or ''\n"
                "        return out + (err if r.returncode != 0 else ''), r.returncode")

MAX_PATCH_BYTES = 512 * 1024   # leave vendored blobs alone


def read(path):
    with io.open(path, "r", encoding="utf-8", errors="surrogateescape") as fh:
        return fh.read()


def write(path, text):
    with io.open(path, "w", encoding="utf-8", errors="surrogateescape", newline="") as fh:
        fh.write(text)


def has_nonascii(text):
    return any(ord(ch) > 127 for ch in text)


def patch_encoding(text):
    """Insert the stdout/stderr reconfigure block after the import block.

    The block goes *after* the last import, never before: a `from __future__`
    import has to stay the first statement, and the shebang and the module
    docstring have to stay at the top.
    """
    if "reconfigure(encoding=" in text:
        return text
    lines = text.splitlines(keepends=True)
    last_import = -1
    for i, line in enumerate(lines[:120]):
        if re.match(r"^(import\s+\w|from\s+[\w.]+\s+import\s)", line):
            last_import = i
    if last_import < 0:
        return text
    chunk = []
    if not re.search(r"^import\s+sys\b", "".join(lines), re.M):
        chunk.append("import sys\n")
    chunk.append("\n" + ENCODING_BLOCK)
    for offset, part in enumerate(chunk):
        lines.insert(last_import + 1 + offset, part)
    return "".join(lines)


def patch_launcher(text):
    if "PYTHONIOENCODING" in text or "chcp 65001" in text:
        return text
    lines = text.splitlines(keepends=True)
    for i, line in enumerate(lines):
        if line.strip().lower() == "@echo off":
            lines.insert(i + 1, "set PYTHONIOENCODING=utf-8\n")
            break
    else:
        lines.insert(0, "@echo off\nset PYTHONIOENCODING=utf-8\n")
    return "".join(lines)


def first_party_python():
    out = []
    for base in (TOOLS, HEXP):
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [d for d in dirnames if d != "__pycache__"]
            for name in filenames:
                if name.endswith(".py"):
                    path = os.path.join(dirpath, name)
                    if os.path.getsize(path) <= MAX_PATCH_BYTES:
                        out.append(path)
    return sorted(out)


def authored_launchers():
    """supertool's own launchers only: a .bat next to a first-party .py,
    plus the launch_*.cmd at the tools root."""
    out = set()
    for dirpath, dirnames, filenames in os.walk(TOOLS):
        dirnames[:] = [d for d in dirnames if d != "__pycache__"]
        pys = {f[:-3] for f in filenames if f.endswith(".py")}
        for name in filenames:
            stem, ext = os.path.splitext(name)
            if ext.lower() == ".bat" and stem in pys:
                out.add(os.path.join(dirpath, name))
    for name in os.listdir(TOOLS):
        if name.startswith("launch_") and name.lower().endswith(".cmd"):
            out.add(os.path.join(TOOLS, name))
    return sorted(out)


def main():
    ap = argparse.ArgumentParser(description="patch the known supertool defects")
    ap.add_argument("--apply", action="store_true", help="write the changes (default: dry run)")
    ap.add_argument("--only", choices=["A", "B", "C", "D"], help="patch one class only")
    args = ap.parse_args()
    classes = {args.only} if args.only else {"A", "B", "C", "D"}

    edits = {}   # path -> [(description, transform)]

    def add(path, desc, fn):
        edits.setdefault(path, []).append((desc, fn))

    # ---- class A: console encoding -------------------------------------
    if "A" in classes:
        for path in first_party_python():
            text = read(path)
            if not has_nonascii(text):
                continue
            add(path, "A  utf-8 stdout/stderr reconfigure", patch_encoding)

    # ---- class B: hex_route .pyc route ---------------------------------
    if "B" in classes:
        hr = os.path.join(HEXP, "hex_route.py")
        if OLD_LOOKS_LIKE_PYC in read(hr):
            add(hr, "B  _looks_like_pyc(): CPython 3.7+ magic family",
                lambda t: t.replace(OLD_LOOKS_LIKE_PYC, NEW_LOOKS_LIKE_PYC))
        if OLD_PYCDC in read(hr):
            add(hr, "B  PYCDC_EXE -> pycdc-modern-main/target/release/pycdc.exe",
                lambda t: t.replace(OLD_PYCDC, NEW_PYCDC))
        rt = os.path.join(HEXP, "retriage.py")
        # The magic number for a release that is not in the table is not
        # something to guess at: a wrong number mislabels a .pyc as a version
        # it is not.  B1 already makes the router accept the whole CPython
        # 3.7+ magic family, so an unknown version still classifies and still
        # reaches pycdc - only its printed name says "unknown".  Add the real
        # number here once the interpreter has been released.
        _ = rt

    # ---- class C: report_gen None stdout -------------------------------
    if "C" in classes:
        rg = os.path.join(TOOLS, "report_gen", "report_gen.py")
        if OLD_RUN_TOOL in read(rg):
            add(rg, "C  _run_tool(): coerce None stdout/stderr to ''",
                lambda t: t.replace(OLD_RUN_TOOL, NEW_RUN_TOOL))

    # ---- class D: launchers --------------------------------------------
    if "D" in classes:
        for path in authored_launchers():
            add(path, "D  set PYTHONIOENCODING=utf-8", patch_launcher)

    # compose: every transform works on the result of the one before it, so
    # two fixes in one file both survive.
    plan = []
    for path, items in edits.items():
        text = read(path)
        descs = []
        for desc, fn in items:
            descs.append(desc)
            text = fn(text)
        plan.append((path, " + ".join(descs), text))

    for path, desc, _ in plan:
        print("%-68s %s" % (os.path.relpath(path, ROOT), desc))
    print()
    print("%d file(s) would change." % len(plan))

    if not args.apply:
        print("dry run.  re-run with --apply to write.")
        return 0

    for path, _, text in plan:
        write(path, text)
    print("applied %d file(s)." % len(plan))
    return 0


if __name__ == "__main__":
    sys.exit(main())
