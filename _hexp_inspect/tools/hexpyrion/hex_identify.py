#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""HEXPYRION universal identifier + recovery router.

HEXPYRION's native engine only recovers *Nuitka*.  But in the wild a "compiled
Python" app is just as likely to be mypyc, Cython, PyInstaller, cx_Freeze,
PyOxidizer, a frozen-CPython launcher, or not Python at all (native C++/Rust/Go,
.NET).  Pointing the Nuitka engine at those wastes time and silently produces
nothing.

This module does the one thing that genuinely IS universal: it looks at any
binary and says *what it is* and *how to recover it* — routing Nuitka to the NDX
engine, marshalled/frozen/PyInstaller Python to a bytecode decompiler, and
native/managed code to the appropriate external RE path.  Recovery stays
per-toolchain; identification and routing are the shared front door.

    python hex_identify.py <file-or-dir> [--json out.json]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import struct
import sys

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

# ---------------------------------------------------------------------------
# format layer
# ---------------------------------------------------------------------------

_MACHO = (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe",
          b"\xbe\xba\xfe\xca")


def _detect_format(head, data):
    if head[:2] == b"MZ":
        return "PE"
    if head[:4] == b"\x7fELF":
        return "ELF"
    if head[:4] in _MACHO:
        return "Mach-O"
    return None


def _pe_imports(data):
    """DLL names a PE imports (lowercased). Empty on any parse failure."""
    try:
        import pefile
    except ImportError:
        return set(), None
    try:
        pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        dlls = {d.dll.decode("latin1").lower()
                for d in getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])}
        return dlls, pe
    except Exception:
        return set(), None


def _pe_has_dotnet(data):
    try:
        import pefile
        pe = pefile.PE(data=data, fast_load=True)
        dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        return len(dd) > 14 and dd[14].VirtualAddress != 0
    except Exception:
        return False


def _pe_exports(data):
    try:
        import pefile
        pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
        return {e.name.decode("latin1")
                for e in getattr(pe, "DIRECTORY_ENTRY_EXPORT",
                                 type("x", (), {"symbols": []})).symbols
                if e.name}
    except Exception:
        return set()


# ---------------------------------------------------------------------------
# signal helpers
# ---------------------------------------------------------------------------

def _py_dll(data):
    m = re.search(rb"python(\d)(\d\d?)\.dll", data)
    if m:
        return f"{m.group(1).decode()}.{m.group(2).decode()}"
    m = re.search(rb"libpython(\d)\.(\d\d?)", data)
    if m:
        return f"{m.group(1).decode()}.{m.group(2).decode()}"
    return None


def _count(data, needle):
    return data.count(needle)


# ---------------------------------------------------------------------------
# classifier — returns (kind, confidence, recovery, evidence)
# ---------------------------------------------------------------------------

def classify(path, deep=True):
    data = open(path, "rb").read()
    head = data[:64]
    fmt = _detect_format(head, data)
    ev = []
    exports = _pe_exports(data) if fmt == "PE" else set()

    # ---- Python bytecode container files (not executables) -----------------
    if head[:2] == b"PYZ\x00" or path.lower().endswith(".pyz"):
        return _res("PyInstaller PYZ archive", 0.99,
                    "pyz-unpacker / pyinstxtractor -> pycdc", ["PYZ\\0 magic"], fmt)
    if path.lower().endswith((".pyc", ".pyo")):
        return _res("CPython bytecode (.pyc)", 0.99,
                    "pycdc / decompyle3 (version-matched)", [".pyc file"], fmt)

    if fmt is None:
        return _res("unknown / not a native binary", 0.2,
                    "manual triage", ["no PE/ELF/Mach-O magic"], fmt)

    # ---- Themida / WinLicense: the protector hides every signature below ----
    if fmt == "PE":
        try:
            sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
            import rethemida
            t = rethemida.analyse(path)
            if t["score"] >= rethemida.LIKELY:
                return _res("Themida/WinLicense-protected", min(0.95, t["score"] / 100),
                            "toolchain hidden behind the protector - analyse the "
                            "unprotected build if you own it (tools/rethemida.py for evidence)",
                            [e["what"] for e in t["evidence"][:4]], fmt)
        except Exception:                              # noqa: BLE001 - optional layer
            pass

    # ---- Nuitka ------------------------------------------------------------
    nuitka = _count(data, b"Nuitka") + _count(data, b"__nuitka")
    ka = _count(data, b"KAX") + _count(data, b"KAY")
    if nuitka >= 3:
        if ka or _looks_onefile(data):
            return _res("Nuitka onefile", 0.9,
                        "tocorator/hex --onefile-unpack, then hex --ndx",
                        [f"'Nuitka' x{nuitka}", "KA payload / onefile bootstrap"],
                        fmt)
        # a compiled module exports PyInit_<name>
        pyinit = sorted(n for n in exports if n.startswith("PyInit_"))
        if pyinit:
            return _res("Nuitka compiled module", 0.92,
                        "hex --ndx --dev-only <file>",
                        [f"'Nuitka' x{nuitka}", f"exports {pyinit[0]}"], fmt)
        return _res("Nuitka standalone / launcher", 0.85,
                    "hex --ndx --scan <app dir>",
                    [f"'Nuitka' x{nuitka}"], fmt)

    # ---- mypyc -------------------------------------------------------------
    mypyc = _count(data, b"__mypyc") + _count(data, b"CPyStatics") \
        + _count(data, b"CPyModule") + _count(data, b"CPyDef_") \
        + _count(data, b"CPyStatic_")
    if mypyc >= 2 or any("__mypyc" in n for n in exports):
        return _res("mypyc-compiled module", 0.9,
                    "no source decompiler exists; extract name/class/signature "
                    "skeleton, then native RE (Ghidra/Cutter) for bodies",
                    [f"mypyc markers x{mypyc}"], fmt)

    # ---- Cython ------------------------------------------------------------
    cython = _count(data, b"__pyx_") + _count(data, b"__Pyx_") \
        + _count(data, b"cython_")
    if cython >= 3:
        return _res("Cython-compiled module", 0.88,
                    "no .pyx decompiler; extract skeleton + native RE",
                    [f"Cython markers x{cython}"], fmt)

    # ---- PyInstaller -------------------------------------------------------
    if b"MEI\x0c\x0b\x0a\x0b\x0e" in data or _count(data, b"pyi-") >= 2 \
            or b"_MEIPASS" in data:
        return _res("PyInstaller onefile/onedir", 0.9,
                    "pyinstxtractor -> pycdc (version-matched)",
                    ["MEI cookie / pyi- / _MEIPASS"], fmt)

    # ---- py2exe ------------------------------------------------------------
    if b"PYTHONSCRIPT" in data or _count(data, b"py2exe") >= 1:
        return _res("py2exe", 0.8, "unpy2exe -> pycdc",
                    ["PYTHONSCRIPT / py2exe"], fmt)

    # ---- PyOxidizer / PyApp -----------------------------------------------
    if _count(data, b"pyoxidizer") or _count(data, b"PYOXIDIZER") \
            or _count(data, b"oxidized_importer"):
        return _res("PyOxidizer", 0.8,
                    "extract embedded resources (python-packed blob) -> pycdc",
                    ["pyoxidizer markers"], fmt)

    # ---- frozen CPython launcher (marshalled modules baked in) -------------
    py = _py_dll(data)
    frozen = _count(data, b"\xe3\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")
    if deep and frozen >= 20 and py:
        return _res("frozen-CPython launcher", 0.82,
                    "carve marshalled code objects -> pycdc "
                    "(hex frozen-carver)",
                    [f"~{frozen} frozen <module> objects", f"python {py}"], fmt)

    # ---- cx_Freeze ---------------------------------------------------------
    if _count(data, b"cx_Freeze") or b"library.zip" in data:
        return _res("cx_Freeze", 0.7, "unzip library.zip -> pycdc",
                    ["cx_Freeze / library.zip"], fmt)

    # ---- generic CPython embedding ----------------------------------------
    if py and (b"Py_Initialize" in data or b"Py_RunMain" in data
               or b"PyImport_" in data):
        return _res(f"CPython-embedding app (python {py})", 0.6,
                    "locate embedded code (resources/zip/frozen), then pycdc; "
                    "app logic may be in sibling .pyd (identify those too)",
                    [f"python {py}", "Py_Initialize/embedding"], fmt)

    # ---- managed / other native toolchains --------------------------------
    if fmt == "PE" and _pe_has_dotnet(data):
        return _res(".NET / CLR assembly", 0.9, "ILSpy / dnSpy / dotPeek",
                    [".NET data directory present"], fmt)
    if _count(data, b"Go build ID:") or _count(data, b"runtime.main") >= 1 \
            and _count(data, b"go.buildid"):
        return _res("Go binary", 0.8, "Ghidra + golang analyzer / redress",
                    ["Go build ID"], fmt)
    if _count(data, b"rustc") or _count(data, b"cargo") \
            or re.search(rb"/rust(c)?/", data):
        return _res("Rust native binary", 0.7, "Ghidra/IDA (no source recovery)",
                    ["rustc/cargo strings"], fmt)

    dlls, _ = _pe_imports(data) if fmt == "PE" else (set(), None)
    if any("qt6" in d or "qt5" in d for d in dlls):
        mingw = any(d.startswith(("libstdc", "libgcc", "libwinpthread"))
                    for d in dlls)
        return _res("native C++/Qt application", 0.6,
                    "Ghidra/Cutter (pseudo-C) + ReGenny for structs",
                    ["Qt imports", "MinGW" if mingw else "MSVC"], fmt)
    if any(d.startswith(("libstdc", "libgcc", "msvcp", "vcruntime")) for d in dlls):
        return _res("native C/C++ application", 0.5,
                    "Ghidra/Cutter (pseudo-C, no source recovery)",
                    ["C++ runtime imports"], fmt)

    return _res("native binary (toolchain unknown)", 0.3,
                "Ghidra/Cutter triage", ["no known packer signature"], fmt)


def _looks_onefile(data):
    if len(data) < 16:
        return False
    try:
        size = struct.unpack_from("<Q", data, len(data) - 8)[0]
        start = len(data) - 8 - size
        return 0 < start < len(data) - 8 and data[start:start + 2] == b"KA"
    except Exception:
        return False


def _res(kind, conf, recovery, evidence, fmt):
    return {"kind": kind, "confidence": round(conf, 2), "format": fmt,
            "recovery": recovery, "evidence": evidence}


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

_EXET = (".exe", ".dll", ".pyd", ".so", ".dylib", ".bin", ".pyz", ".pyc")


def _walk_targets(root):
    if os.path.isfile(root):
        return [root]
    out = []
    for dp, _d, files in os.walk(root):
        for f in files:
            if os.path.splitext(f)[1].lower() in _EXET:
                out.append(os.path.join(dp, f))
    return out


def main():
    ap = argparse.ArgumentParser(
        description="HEXPYRION universal identifier + recovery router")
    ap.add_argument("target", help="file or app directory")
    ap.add_argument("--json", help="write full results here")
    ap.add_argument("--all", action="store_true",
                    help="list every file (default: skip obvious stdlib/libs)")
    args = ap.parse_args()

    targets = _walk_targets(args.target)
    results = []
    for path in targets:
        try:
            r = classify(path)
        except Exception as exc:                       # noqa: BLE001
            r = _res(f"error: {exc}", 0.0, "-", [], None)
        r["file"] = os.path.relpath(path, args.target if os.path.isdir(
            args.target) else os.path.dirname(path) or ".")
        results.append(r)

    # summarise by kind
    by_kind = {}
    for r in results:
        by_kind.setdefault(r["kind"], []).append(r["file"])

    print(f"scanned {len(results)} file(s)\n")
    for kind in sorted(by_kind, key=lambda k: -len(by_kind[k])):
        files = by_kind[kind]
        sample = next(r for r in results if r["kind"] == kind)
        print(f"[{len(files):>3}] {kind}")
        print(f"      recover: {sample['recovery']}")
        for f in files[:6]:
            print(f"        - {f}")
        if len(files) > 6:
            print(f"        … +{len(files) - 6} more")
        print()

    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump({"target": args.target, "results": results}, fh, indent=1)
        print(f"wrote {args.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
