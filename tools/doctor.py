#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""doctor.py - is this supertool installation actually usable?

    python tools\\doctor.py            # human report
    python tools\\doctor.py --json     # machine report (for agents)
    python tools\\doctor.py --strict   # WARN counts as FAIL

Checks the things that break silently: missing binaries, download-only
folders, hardcoded paths that point at a machine that is not this one,
python files that die when their output is piped, python sources that do
not compile, third-party modules that are not installed, and drift between
the launcher manifest and the files on disk.

Exit code is 1 when a check fails, 0 when only warnings remain.
"""

import argparse
import ast
import importlib.util
import io
import json
import os
import platform
import py_compile
import re
import shutil
import subprocess
import sys
import tempfile
import warnings

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)                 # supertool/
HEXP = os.path.join(ROOT, "_hexp_inspect", "tools")
TOOLS = os.path.join(ROOT, "tools")
PY_PINNED = r"C:\Users\Example\AppData\Local\Programs\Python\Python311\python.exe"
NEWEST_KNOWN_CPYTHON = (3, 15)

# vendored binary trees - their python helpers are not ours to check
VENDOR_TOOL_DIRS = {
    "DIE", "x64dbg", "Themida", "VMProtect", "NoVmp", "UD_SystemInformer",
    "capa", "FLOSS", "pe-sieve", "hollows_hunter", "FiveM_Dumper", "retoolkit",
    "YARA", "UPX", "ImHex", "CyberChef", "ExtremeDumper", "dnspy",
}

OK, WARN, FAIL = "OK", "WARN", "FAIL"

# binaries the kit routes into.  core = the decision tree sends work here.
BINARIES = [
    ("capa", "tools/capa/capa.exe", True),
    ("FLOSS", "tools/FLOSS/floss.exe", True),
    ("DIE", "tools/DIE/die.exe", True),
    ("DIE console", "tools/DIE/diec.exe", False),
    ("x64dbg", "tools/x64dbg/bin/Release/x96dbg.exe", True),
    ("x64dbg headless", "tools/x64dbg/bin/x64/headless.exe", True),
    ("x32dbg", "tools/x64dbg/bin/x32/x32gui.dll", False),
    ("pe-sieve", "tools/pe-sieve/pe-sieve64.exe", False),
    ("hollows_hunter", "tools/hollows_hunter/hollows_hunter64.exe", False),
    ("NoVmp", "tools/NoVmp/NoVmp.exe", False),
    ("System Informer", "tools/UD_SystemInformer/UD_SYSFO.exe", False),
    ("Themida", "tools/Themida/Themida.exe", False),
    ("VMProtect", "tools/VMProtect/VMProtect.exe", False),
    ("VMProtect console", "tools/VMProtect/VMProtect_Con.exe", False),
    ("FiveM dumper", "tools/FiveM_Dumper/fivem_offset_dumper.exe", False),
    ("dnSpy", "_hexp_inspect/tools/dnspy/dnSpy.exe", False),
    ("pycdc", "_hexp_inspect/_pycdc_modern/pycdc-modern-main/target/release/pycdc.exe", False),
    ("IDA headless", r"C:\Program Files\IDA Professional 9.5\idat.exe", True),
    ("IDA gui", r"C:\Program Files\IDA Professional 9.5\ida.exe", False),
]

# modules that only exist inside their host application
HOST_MODULES = {"ida", "idc", "idautils", "idaapi", "ida_auto", "ida_bytes", "ida_funcs",
                "ida_hexrays", "ida_ida", "ida_idaapi", "ida_loader", "ida_name", "ida_nalt",
                "ida_segment", "ida_struct", "ida_xref", "ghidra"}



def read(path):
    with io.open(path, "r", encoding="utf-8", errors="surrogateescape") as fh:
        return fh.read()


def first_party_python():
    """our own sources - not the python helpers inside a vendored tree"""
    out = []
    for base in (TOOLS, HEXP):
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [d for d in dirnames
                           if d != "__pycache__" and d not in VENDOR_TOOL_DIRS]
            rel = os.path.relpath(dirpath, base).replace("\\", "/")
            if rel.split("/")[0] in VENDOR_TOOL_DIRS:
                dirnames[:] = []
                continue
            for name in filenames:
                if name.endswith(".py"):
                    path = os.path.join(dirpath, name)
                    if os.path.getsize(path) <= 512 * 1024:
                        out.append(path)
    return sorted(out)


def rel(path):
    return os.path.relpath(path, ROOT).replace("\\", "/")


def check_python():
    rows = []
    rows.append(("python", OK, "%s  (%s %s)" % (
        sys.executable, platform.python_version(),
        "pinned" if os.path.normcase(sys.executable) == os.path.normcase(PY_PINNED) else "not the pinned 3.11")))
    if not os.path.isfile(PY_PINNED):
        rows.append(("python 3.11 (pinned)", WARN, "missing: %s" % PY_PINNED))
    else:
        rows.append(("python 3.11 (pinned)", OK, PY_PINNED))
    return rows


def check_syntax(files):
    broken = []
    escape_warnings = []
    for path in files:
        text = read(path)
        try:
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                compile(text, path, "exec")
            for w in caught:
                if "escape sequence" in str(w.message):
                    escape_warnings.append("%s:%d" % (rel(path), w.lineno))
        except SyntaxError as exc:
            broken.append("%s: %s" % (rel(path), exc.msg))
        except Exception as exc:
            broken.append("%s: %r" % (rel(path), exc))
    rows = []
    if broken:
        rows.append(("python syntax", FAIL, "; ".join(broken[:5]) +
                     (" (+%d more)" % (len(broken) - 5) if len(broken) > 5 else "")))
    else:
        rows.append(("python syntax", OK, "%d file(s) compile" % len(files)))
    if escape_warnings:
        rows.append(("escape sequences", WARN, "%d invalid \\x escape(s), an error in a future python: %s" % (
            len(escape_warnings), ", ".join(escape_warnings[:4]))))
    return rows


def check_encoding(files):
    """A file that prints non-ascii and cannot encode it dies the moment its
    output is a pipe.  That is every agent, every CI job, every redirect."""
    offenders = []
    for path in files:
        text = read(path)
        if "reconfigure(encoding=" in text:
            continue
        if any(ord(ch) > 127 for ch in text):
            offenders.append(rel(path))
    if offenders:
        return [("console encoding", FAIL,
                 "%d file(s) print non-ascii without the utf-8 reconfigure: %s%s" % (
                     len(offenders), ", ".join(offenders[:4]),
                     " (+%d more)" % (len(offenders) - 4) if len(offenders) > 4 else ""))]
    return [("console encoding", OK, "every non-ascii tool keeps utf-8 output alive")]


def check_hardcoded():
    """hex_route.py carries absolute paths.  They are right for one machine."""
    rows = []
    manifest = fetch_manifest()
    path = os.path.join(HEXP, "hex_route.py")
    if not os.path.isfile(path):
        return [("hardcoded paths", WARN, "hex_route.py not found")]
    text = read(path)
    for name in ("IDA_EXE", "IDAT_EXE", "PYCDC_EXE", "DNSPY_EXE"):
        line = None
        for candidate in text.splitlines():
            if candidate.strip().startswith(name) and "=" in candidate:
                line = candidate
                break
        if not line:
            continue
        value = None
        if name in ("IDA_EXE", "IDAT_EXE"):
            rhs = line.split("=", 1)[1]
            rhs = rhs.split("#")[0].strip()
            value = rhs.strip('r').strip('"').strip("'").strip()
        if value:
            rows.append((name, OK if os.path.isfile(value) else FAIL,
                         value if os.path.isfile(value) else "missing: %s" % value))
            continue
        if name == "PYCDC_EXE":
            target = os.path.join(ROOT, "_hexp_inspect", "_pycdc_modern",
                                  "pycdc-modern-main", "target", "release", "pycdc.exe")
            folder = "pycdc"
        else:
            target = os.path.join(HEXP, "dnspy", "dnSpy.exe")
            folder = "dnspy"
        if os.path.isfile(target):
            rows.append((name, OK, rel(target)))
        elif folder in manifest:
            rows.append((name, WARN, "not built/installed - the installer fetches %s"
                         % manifest[folder].get("name", folder)))
        else:
            rows.append((name, WARN, "missing: %s" % rel(target)))
    return rows


def fetch_manifest():
    """the components the installer pulls at run time"""
    path = os.path.join(ROOT, "third_party", "manifest.json")
    if not os.path.isfile(path):
        return {}
    try:
        with io.open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception:
        return {}
    out = {}
    for item in data.get("components", []):
        name = item.get("name", "")
        dest = item.get("dest", "")
        if dest:
            out[os.path.basename(dest.rstrip("\\/"))] = item
    return out


def check_binaries():
    """a binary that the installer fetches is not a failure - it is pending"""
    rows = []
    manifest = fetch_manifest()
    for name, relpath, core in BINARIES:
        path = relpath if os.path.isabs(relpath) else os.path.join(ROOT, relpath.replace("/", os.sep))
        if os.path.isfile(path):
            rows.append(("binary " + name, OK, relpath))
            continue
        norm = relpath.replace("\\", "/")
        folder = norm.split("/")[1] if norm.startswith("tools/") and "/" in norm[6:] \
            else os.path.basename(norm)
        item = manifest.get(folder)
        if item:
            rows.append(("binary " + name, WARN,
                         "not installed - the installer fetches it (%s)" % item.get("name", folder)))
        else:
            rows.append(("binary " + name, FAIL if core else WARN, "missing: %s" % relpath))
    return rows


def _has_installed_files(full, depth=2):
    """a source tree keeps its files one level down; look before crying pending.

    The file scan happens before the prune: pruning first means the deepest
    allowed directory is emptied before its own files are looked at, which is
    how a fully installed x64dbg (tools/x64dbg/bin/Release/x96dbg.exe) was
    still reported as missing.
    """
    if not os.path.isdir(full):
        return False
    base = full.rstrip("\\/").count(os.sep)
    for dirpath, dirs, files in os.walk(full):
        for name in files:
            if name.lower().endswith((".exe", ".py", ".dll", ".jar", ".html", ".so", ".dylib")):
                return True
        if dirpath.count(os.sep) - base >= depth:
            dirs[:] = []
    return False


def check_third_party():
    """what the installer has not pulled yet"""
    manifest = fetch_manifest()
    if not manifest:
        return []
    rows = []
    pending = []
    for folder, item in sorted(manifest.items()):
        dest = item.get("dest", "")
        full = os.path.join(ROOT, dest) if dest else ""
        # a vendored component is not something the installer has to do:
        # "fetch": false means it either ships in the tree or is the user's own
        if item.get("fetch") is False:
            state = "installed" if _has_installed_files(full) else "not bundled"
            rows.append(("third-party " + item.get("name", folder), OK, state))
            continue
        if full and _has_installed_files(full, depth=2):
            rows.append(("third-party " + item.get("name", folder), OK, "installed"))
            continue
        pending.append(item.get("name", folder))
    if pending:
        rows.append(("third-party pending", WARN,
                     "%d component(s) not installed yet: %s" % (len(pending), ", ".join(pending))))
    return rows


def check_stubs():
    rows = []
    for dirpath, dirnames, filenames in os.walk(TOOLS):
        if "GET.txt" in filenames:
            # GET.txt is the installer's note, not the state: once the
            # component has been fetched the note stays behind, so a folder
            # that now holds a runnable binary is not a stub any more.
            if _has_installed_files(dirpath, depth=1):
                continue
            note = ""
            try:
                with io.open(os.path.join(dirpath, "GET.txt"), "r", encoding="utf-8", errors="replace") as fh:
                    first = fh.readline().strip()
                if first:
                    note = first
            except Exception:
                pass
            rows.append(("stub " + os.path.basename(dirpath), WARN, note or "download only"))
    return rows


def check_launcher():
    items = os.path.join(ROOT, "launcher", "src", "config", "items.json")
    if not os.path.isfile(items):
        return [("launcher manifest", WARN, "items.json not found")]
    try:
        data = json.loads(read(items))
    except Exception as exc:
        return [("launcher manifest", FAIL, "items.json does not parse: %r" % exc)]
    missing = []
    for item in data.get("items", []):
        path = item.get("path", "")
        if path.startswith("/../"):
            target = os.path.normpath(os.path.join(ROOT, path[4:]))
        elif path.startswith("/"):
            target = os.path.join(TOOLS, path[1:].replace("/", os.sep))
        else:
            target = path
        if not os.path.exists(target):
            missing.append("%s -> %s" % (item.get("name"), path))
    if missing:
        return [("launcher manifest", FAIL, "%d item(s) do not resolve: %s" % (len(missing), "; ".join(missing)))]
    return [("launcher manifest", OK, "%d item(s) resolve" % len(data.get("items", [])))]


def _installed_python_versions():
    """the CPython versions that actually exist on this machine"""
    found = {(sys.version_info[0], sys.version_info[1])}
    roots = (os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs", "Python"),
             r"C:\Program Files\Python",
             r"C:\Python")
    for base in roots:
        if not base or not os.path.isdir(base):
            continue
        for name in os.listdir(base):
            match = re.match(r"Python(\d)(\d+)$", name)
            if match:
                found.add((int(match.group(1)), int(match.group(2))))
    return found


def check_pyc_route():
    """Behaviour, not bookkeeping: does the front door still classify a .pyc
    that the running interpreter wrote?  The magic table is a list of
    numbers that has to be updated every time CPython ships; the router is
    what actually has to work."""
    rows = []
    retriage = os.path.join(HEXP, "retriage.py")
    if os.path.isfile(retriage):
        text = read(retriage)
        versions = []
        for match in re.finditer(r'\d+:\s*"(\d+)\.(\d+)"', text):
            versions.append((int(match.group(1)), int(match.group(2))))
        if versions:
            newest = max(versions)
            installed = _installed_python_versions()
            newest_installed = max(installed)
            # A FAIL is for something broken here: an interpreter on this
            # machine whose .pyc the router cannot name.  A table that lags a
            # release nobody has installed is a note, not a defect - and the
            # router accepts the whole CPython 3.7+ magic family regardless.
            if newest_installed > newest:
                rows.append(("pyc magic table", FAIL,
                             "the table stops at %d.%d but this machine runs %d.%d - "
                             "a .pyc of it will be labelled 'unknown'"
                             % (newest[0], newest[1], newest_installed[0], newest_installed[1])))
            elif newest < NEWEST_KNOWN_CPYTHON:
                rows.append(("pyc magic table", OK,
                             "knows up to %d.%d; %d.%d ships without a table entry yet "
                             "and is still routed by the magic family"
                             % (newest[0], newest[1], NEWEST_KNOWN_CPYTHON[0],
                                NEWEST_KNOWN_CPYTHON[1])))
            else:
                rows.append(("pyc magic table", OK, "knows up to %d.%d" % newest))

    router = os.path.join(HEXP, "hex_route.py")
    if not os.path.isfile(router):
        return rows + [("pyc route", WARN, "hex_route.py not found")]
    tmp = tempfile.mkdtemp(prefix="st_doctor_")
    try:
        src = os.path.join(tmp, "probe_mod.py")
        pyc = os.path.join(tmp, "probe_mod.pyc")
        with io.open(src, "w", encoding="ascii") as fh:
            fh.write("VALUE = 1\n")
        try:
            py_compile.compile(src, cfile=pyc)
        except Exception as exc:
            return rows + [("pyc route", WARN, "could not build a .pyc fixture: %r" % exc)]
        proc = subprocess.run([sys.executable, router, pyc, "--dry", "--json"],
                              capture_output=True, text=True, timeout=120, errors="replace")
        try:
            data = json.loads(proc.stdout)
        except Exception:
            return rows + [("pyc route", FAIL, "hex_route produced no json: %s" % (proc.stdout[:120] or proc.stderr[:120]))]
        kind = data.get("classification", {}).get("kind")
        backend = data.get("backend")
        if kind == "pyc":
            rows.append(("pyc route", OK, "a .pyc of the running interpreter classifies and routes to %s" % backend))
        else:
            rows.append(("pyc route", FAIL,
                         "a .pyc of the running interpreter classifies as %r (backend %s) - the magic table is stale" % (kind, backend)))
        return rows
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def check_imports(files):
    """third-party modules the tools import must actually be installed."""
    stdlib = set(sys.stdlib_module_names)
    siblings = {os.path.splitext(os.path.basename(f))[0] for f in files}
    wanted = {}
    for path in files:
        try:
            tree = ast.parse(read(path))
        except Exception:
            continue
        for node in tree.body:
            names = []
            if isinstance(node, ast.Import):
                names = [a.name.split(".")[0] for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and node.module:
                    names = [node.module.split(".")[0]]
            for name in names:
                if name in stdlib or name in HOST_MODULES or name in siblings:
                    continue
                wanted.setdefault(name, rel(path))
    missing = []
    for name, where in sorted(wanted.items()):
        try:
            spec = importlib.util.find_spec(name)
        except Exception:
            spec = None
        if spec is None:
            missing.append("%s (%s)" % (name, where))
    if missing:
        return [("python modules", FAIL, "not installed: %s" % ", ".join(missing))]
    return [("python modules", OK, "%d third-party import(s) resolve" % len(wanted))]


def check_docs():
    doc = os.path.join(ROOT, "SUPERTOOL.md")
    if not os.path.isfile(doc):
        doc = os.path.join(ROOT, "docs", "SUPERTOOL.md")
    if not os.path.isfile(doc):
        return [("SUPERTOOL.md", WARN, "not found")]
    text = read(doc)
    missing = []
    for name in sorted(os.listdir(TOOLS)):
        full = os.path.join(TOOLS, name)
        if not os.path.isdir(full):
            continue
        if name in ("retoolkit",):
            continue
        if name not in text:
            missing.append(name)
    if missing:
        return [("doc coverage", WARN, "not mentioned in SUPERTOOL.md: %s" % ", ".join(missing))]
    return [("doc coverage", OK, "every tool folder is in SUPERTOOL.md")]


def safe(label, fn, *args):
    """a doctor that dies on the first error is useless - every check is
    isolated and a broken check reports itself."""
    try:
        return fn(*args)
    except Exception as exc:
        return [(label, FAIL, "check raised: %r" % (exc,))]


def main():
    ap = argparse.ArgumentParser(description="check that this supertool install works")
    ap.add_argument("--json", action="store_true", help="machine readable output")
    ap.add_argument("--strict", action="store_true", help="treat warnings as failures")
    args = ap.parse_args()

    files = first_party_python()
    rows = []
    rows += safe("python", check_python)
    rows += safe("python syntax", check_syntax, files)
    rows += safe("console encoding", check_encoding, files)
    rows += safe("python modules", check_imports, files)
    rows += safe("hardcoded paths", check_hardcoded)
    rows += safe("binaries", check_binaries)
    rows += safe("stubs", check_stubs)
    rows += safe("third-party", check_third_party)
    rows += safe("launcher manifest", check_launcher)
    rows += safe("pyc route", check_pyc_route)
    rows += safe("doc coverage", check_docs)

    fails = [r for r in rows if r[1] == FAIL]
    warns = [r for r in rows if r[1] == WARN]
    oks = [r for r in rows if r[1] == OK]

    if args.json:
        print(json.dumps({
            "root": ROOT,
            "python": sys.executable,
            "checks": [{"name": n, "status": s, "detail": d} for n, s, d in rows],
            "summary": {"ok": len(oks), "warn": len(warns), "fail": len(fails)},
        }, indent=1))
    else:
        width = max(len(n) for n, _, _ in rows)
        for name, status, detail in rows:
            print("[%-4s] %-*s  %s" % (status, width, name, detail))
        print()
        print("%d ok, %d warn, %d fail" % (len(oks), len(warns), len(fails)))
        print("supertool - free, built by Olivia: https://discord.gg/ojailbreaks")

    if fails:
        return 1
    if warns and args.strict:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
