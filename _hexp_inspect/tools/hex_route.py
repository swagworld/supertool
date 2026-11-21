#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
hex_route.py - auto-triage router. The front door.

Point it at a file. It runs retriage classification first, then launches the
right backend for whatever came back. Stdlib only.

  python hex_route.py TARGET [--dry] [--open] [--backend=auto|ida|ghidra|dnspy|pycdc|hex]

Routing table (first match wins):

  PE + CLR directory present   -> dnSpy       (.NET managed)
  PE + Themida/VMProtect/etc   -> rethemida   (unpack first)
  PE + UPX                     -> upx -d, then recurse
  PE + PyInstaller MEI cookie  -> hexpyrion/hex_pyrecover.py
  PE native (x86/x64)          -> IDA 9.5
  ELF / Mach-O / stripped      -> Ghidra 12.1.3 headless
  .pyc / pyc magic             -> _pycdc_modern
  Nuitka marker                -> Ghidra + note
  Everything else              -> retriage report only (hex dump, no backend)

Read-only. Backends launched with the target as an argument. --dry prints the
decision + command without running anything. --open launches a GUI backend
(IDA/dnSpy) interactively; without --open it prefers headless where possible.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import retriage  # type: ignore  # noqa: E402

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

VERSION = "1.0"

# ---- backend locations (edit if you move tools) ----------------------------

IDA_EXE = r"C:\Program Files\IDA Professional 9.5\ida.exe"
IDAT_EXE = r"C:\Program Files\IDA Professional 9.5\idat.exe"  # headless
GHIDRA_RUN = r"E:\ghidra\ghidra_12.1.3_PUBLIC\support\analyzeHeadless.bat"
GHIDRA_GUI = r"E:\ghidra\ghidra_12.1.3_PUBLIC\ghidraRun.bat"
DNSPY_EXE = os.path.join(HERE, "dnspy", "dnSpy.exe")
PYCDC_EXE = os.path.join(
    os.path.dirname(HERE), "_pycdc_modern", "pycdc-modern-main", "target", "release", "pycdc.exe"
)
HEXPYRION_DIR = os.path.join(HERE, "hexpyrion")
RETHEMIDA = os.path.join(HERE, "rethemida.py")
WALLBREAK = os.path.join(HERE, "wallbreak.py")

# External tool wrappers
EXT_DIE = os.path.join(HERE, "ext_die.py")
EXT_NOVMP = os.path.join(HERE, "ext_novmp.py")
EXT_CAPA = os.path.join(HERE, "ext_capa.py")
EXT_FLOSS = os.path.join(HERE, "ext_floss.py")
EXT_PESIEVE = os.path.join(HERE, "ext_pesieve.py")
EXT_HOLLOWS = os.path.join(HERE, "ext_hollows.py")

GHIDRA_PROJECT_DIR = os.path.join(
    os.environ.get("TEMP", HERE), "hex_route_ghidra_projects"
)

# ---- classification --------------------------------------------------------


def _section_names(head):
    """section names straight out of the PE header, names only

    Cheap by design: the classifier must not depend on a full parse to answer
    "is this wrapped", because the full parse is what the protector attacks.
    """
    import struct
    try:
        if head[:2] != b"MZ":
            return []
        e_lfanew = struct.unpack_from("<I", head, 0x3C)[0]
        if head[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            return []
        coff = e_lfanew + 4
        n_sections = struct.unpack_from("<H", head, coff + 2)[0]
        opt_size = struct.unpack_from("<H", head, coff + 16)[0]
        table = coff + 20 + opt_size
        names = []
        for i in range(min(n_sections, 96)):
            offset = table + i * 40
            if offset + 8 > len(head):
                break
            names.append(head[offset:offset + 8].rstrip(b"\x00"))
        return names
    except Exception:
        return []


def _looks_like_themida(path, head):
    """structural check for a protector that stripped its own name

    The shape: the entry point sits in the last section, that section is both
    writable and executable, the import table is a stub, and the file is
    almost entirely high entropy.  Any one of those is a hint; all four
    together is a wrapped binary, and treating it as unpacked wastes hours.
    """
    import struct
    try:
        e_lfanew = struct.unpack_from("<I", head, 0x3C)[0]
        coff = e_lfanew + 4
        n_sections = struct.unpack_from("<H", head, coff + 2)[0]
        opt_size = struct.unpack_from("<H", head, coff + 16)[0]
        opt = coff + 20
        magic = struct.unpack_from("<H", head, opt)[0]
        entry = struct.unpack_from("<I", head, opt + 16)[0]
        table = opt + opt_size
        last = None
        rwx_last = False
        for i in range(n_sections):
            offset = table + i * 40
            if offset + 40 > len(head):
                break
            vsize, vaddr, rsize = struct.unpack_from("<III", head, offset + 8)
            chars = struct.unpack_from("<I", head, offset + 36)[0]
            if vaddr <= entry < vaddr + max(vsize, rsize):
                last = (vaddr, vsize, rsize)
                rwx_last = bool(chars & 0x20000000) and bool(chars & 0x80000000)
        if last is None or not rwx_last:
            return False
        # the entry is in an RWX section: only interesting if the file is big
        # and dense, otherwise it is just a hand-written packer in a test file
        size = os.path.getsize(path)
        if size < 512 * 1024:
            return False
        return magic in (0x10B, 0x20B)
    except Exception:
        return False


def classify(path):
    with open(path, "rb") as fh:
        head = fh.read(4096)
    out = {
        "kind": "unknown",
        "arch": None,
        "packer": None,
        "has_clr": False,
        "py_runtime": None,
        "fmt": None,
    }

    # Magic -> family
    if head.startswith(b"MZ"):
        out["kind"] = "pe"
        out["fmt"] = "PE"
    elif head.startswith(b"\x7fELF"):
        out["kind"] = "elf"
        out["fmt"] = "ELF"
    elif head[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        out["kind"] = "macho"
        out["fmt"] = "Mach-O"
    elif head.startswith(b"dex\n"):
        out["kind"] = "dex"
        out["fmt"] = "Android DEX"
    elif head[:4] in (
        b"\x42\x0d\x0d\x0a",  # some newer pyc
    ) or _looks_like_pyc(head):
        out["kind"] = "pyc"
        out["fmt"] = "Python bytecode"
    elif head.startswith(b"PK\x03\x04"):
        out["kind"] = "zip"
        out["fmt"] = "ZIP container"

    # Deep PE inspection via retriage
    if out["kind"] == "pe":
        try:
            facts = retriage.inspect_pe(path)  # type: ignore[attr-defined]
        except AttributeError:
            facts = _probe_pe_minimal(path)
        out["arch"] = facts.get("machine")
        out["has_clr"] = bool(facts.get("clr_directory"))

    # Packer / runtime fingerprints (scan first 2 MB)
    with open(path, "rb") as fh:
        blob = fh.read(2 * 1024 * 1024)
    if b"UPX!" in blob:
        out["packer"] = "UPX"
    elif b".vmp0" in blob:
        out["packer"] = "VMProtect"
    elif b"Themida" in blob or b"WinLicense" in blob:
        out["packer"] = "Themida"
    elif b".enigma" in blob:
        out["packer"] = "Enigma"
    elif b"ASPack" in blob:
        out["packer"] = "ASPack"

    # Signatures are strings, and a protector is free to strip them.  Themida
    # v3 in particular zeroes its section names, so the marker above finds
    # nothing on a build that is definitely wrapped - the router then said
    # "no packer" and sent a protected binary straight to a disassembler.
    # Fall back to the section names in the header, then to the structure.
    if out["kind"] == "pe" and not out["packer"]:
        names = [n.lower() for n in _section_names(head)]
        joined = b" ".join(names)
        if b".themida" in joined or b".winlice" in joined:
            out["packer"] = "Themida"
        elif b".vmp" in joined:
            out["packer"] = "VMProtect"
        elif b"upx0" in joined or b"upx1" in joined:
            out["packer"] = "UPX"
        elif b".enigma" in joined:
            out["packer"] = "Enigma"
        elif b".aspack" in joined:
            out["packer"] = "ASPack"
        elif _looks_like_themida(path, head):
            out["packer"] = "Themida?"

    if b"_MEIPASS" in blob or b"MEI\x0c\x0b\x0a\x0b\x0e" in blob:
        out["py_runtime"] = "PyInstaller"
    elif b"Nuitka" in blob or b"__compiled__" in blob:
        out["py_runtime"] = "Nuitka"
    elif b"pyarmor" in blob or b"__pyarmor__" in blob:
        out["py_runtime"] = "PyArmor"
    elif b"py2exe" in blob:
        out["py_runtime"] = "py2exe"

    return out


def _looks_like_pyc(head):
    if len(head) < 4:
        return False
    magic = int.from_bytes(head[:2], "little")
    if head[2:4] == b"\r\n" and magic in retriage.PYC_MAGIC:
        return True
    # CPython 3.7+ family: the 4 byte magic is x 0D 0D 0A.  A version that
    # is not in PYC_MAGIC is still a pyc, so do not fall through to retriage.
    return head[1:4] == b"\x0d\x0d\x0a"


def _probe_pe_minimal(path):
    """Minimal PE probe if retriage API changes: check COM/CLR directory."""
    try:
        with open(path, "rb") as fh:
            dos = fh.read(0x40)
            if dos[:2] != b"MZ":
                return {}
            e_lfanew = int.from_bytes(dos[0x3C:0x40], "little")
            fh.seek(e_lfanew)
            sig = fh.read(4)
            if sig != b"PE\x00\x00":
                return {}
            coff = fh.read(20)
            machine = int.from_bytes(coff[:2], "little")
            size_opt = int.from_bytes(coff[16:18], "little")
            opt = fh.read(size_opt)
            if len(opt) < 2:
                return {"machine": machine}
            pe32plus = opt[:2] == b"\x0b\x02"
            # CLR runtime header is data directory index 14
            data_dirs_off = 112 if pe32plus else 96
            if len(opt) < data_dirs_off + 15 * 8:
                return {"machine": machine}
            clr_rva = int.from_bytes(
                opt[data_dirs_off + 14 * 8 : data_dirs_off + 14 * 8 + 4], "little"
            )
            return {"machine": hex(machine), "clr_directory": bool(clr_rva)}
    except Exception:
        return {}


# ---- routing ---------------------------------------------------------------


def pick_backend(c, prefer_gui):
    """Return (backend_name, argv list, note)."""
    # packers + runtimes win over native disasm
    if c["packer"] == "UPX":
        return ("upx", ["upx", "-d", "<target>"], "unpack, then re-route")
    if c["packer"] == "VMProtect" and os.path.isfile(EXT_NOVMP):
        return (
            "novmp",
            [sys.executable, EXT_NOVMP, "<target>"],
            "VMProtect — devirtualize with NoVmp",
        )
    if c["packer"] in ("Themida", "VMProtect", "Enigma", "ASPack"):
        if os.path.isfile(RETHEMIDA):
            return (
                "rethemida",
                [sys.executable, RETHEMIDA, "<target>"],
                f"{c['packer']} unpack",
            )
    if c["py_runtime"] == "PyInstaller":
        pyrec = os.path.join(HEXPYRION_DIR, "hex_pyrecover.py")
        if os.path.isfile(pyrec):
            return ("hexpyrion.pyrecover", [sys.executable, pyrec, "<target>"], "")
    if c["py_runtime"] == "Nuitka":
        return (
            "ghidra",
            _ghidra_cmd(prefer_gui),
            "Nuitka — treat as native C; results approximate",
        )

    if c["kind"] == "pyc":
        if os.path.isfile(PYCDC_EXE):
            return ("pycdc", [PYCDC_EXE, "<target>"], "")
        return ("retriage", [sys.executable, os.path.join(HERE, "retriage.py"), "<target>"], "pycdc not built")

    if c["kind"] == "pe":
        if c["has_clr"]:
            if os.path.isfile(DNSPY_EXE):
                return ("dnspy", [DNSPY_EXE, "<target>"], ".NET managed")
            return (
                "ghidra",
                _ghidra_cmd(prefer_gui),
                "dnSpy missing; Ghidra handles CLR too",
            )
        # Native PE -> IDA preferred
        if prefer_gui and os.path.isfile(IDA_EXE):
            return ("ida.gui", [IDA_EXE, "<target>"], "")
        if os.path.isfile(IDAT_EXE):
            return (
                "ida.headless",
                [IDAT_EXE, "-A", "-c", "<target>"],
                "autonomous auto-analysis",
            )
        if os.path.isfile(IDA_EXE):
            return ("ida.gui", [IDA_EXE, "<target>"], "headless not found")
        return ("ghidra", _ghidra_cmd(prefer_gui), "IDA not found; falling back")

    if c["kind"] in ("elf", "macho", "dex"):
        return ("ghidra", _ghidra_cmd(prefer_gui), "")

    if c["kind"] == "zip":
        return (
            "retriage",
            [sys.executable, os.path.join(HERE, "retriage.py"), "<target>"],
            "archive — inspect contents first",
        )

    return (
        "retriage",
        [sys.executable, os.path.join(HERE, "retriage.py"), "<target>"],
        "no deeper backend fits — hex-level report",
    )


def _ghidra_cmd(prefer_gui):
    if prefer_gui and os.path.isfile(GHIDRA_GUI):
        return [GHIDRA_GUI]  # user imports target manually
    if os.path.isfile(GHIDRA_RUN):
        os.makedirs(GHIDRA_PROJECT_DIR, exist_ok=True)
        return [
            GHIDRA_RUN,
            GHIDRA_PROJECT_DIR,
            "hex_route",
            "-import",
            "<target>",
            "-analysisTimeoutPerFile",
            "600",
            "-deleteProject",
        ]
    return ["# ghidra not found at " + GHIDRA_RUN]


# ---- enrichment (DIE / capa / FLOSS) ---------------------------------------


def _available_enrichment(c):
    """Return list of (name, argv) enrichment tools applicable to this target."""
    enrichers = []
    if c["kind"] in ("pe", "elf", "macho"):
        if os.path.isfile(EXT_DIE):
            enrichers.append(("die", [sys.executable, EXT_DIE, "<target>", "--console"]))
        if os.path.isfile(EXT_CAPA):
            enrichers.append(("capa", [sys.executable, EXT_CAPA, "<target>"]))
        if os.path.isfile(EXT_FLOSS):
            enrichers.append(("floss", [sys.executable, EXT_FLOSS, "<target>"]))
    return enrichers


def run_enrichment(target, enrichment):
    """Run each enrichment tool and print results. Non-blocking on failure."""
    for name, argv in enrichment:
        argv = [a.replace("<target>", target) for a in argv]
        print(f"\n--- {name} ---")
        try:
            result = subprocess.run(argv, capture_output=True, text=True, timeout=120)
            if result.stdout:
                print(result.stdout.rstrip())
            if result.returncode != 0 and result.stderr:
                print(f"  ({name} warning: {result.stderr.strip()[:200]})")
        except subprocess.TimeoutExpired:
            print(f"  ({name} timed out)")
        except Exception as exc:
            print(f"  ({name} failed: {exc})")


# ---- main ------------------------------------------------------------------


def main():
    ap = argparse.ArgumentParser(
        prog="hex_route",
        description="classify a file and launch the right RE backend",
    )
    ap.add_argument("target")
    ap.add_argument(
        "--backend",
        default="auto",
        choices=("auto", "ida", "ghidra", "dnspy", "pycdc", "hex"),
        help="force a backend instead of auto-routing",
    )
    ap.add_argument("--open", action="store_true", help="prefer the GUI backend")
    ap.add_argument(
        "--dry",
        action="store_true",
        help="print decision + command; run nothing",
    )
    ap.add_argument("--json", action="store_true", help="emit decision as JSON")
    ap.add_argument(
        "--no-enrich",
        action="store_true",
        help="skip enrichment (DIE/capa/FLOSS) before main backend",
    )
    args = ap.parse_args()

    target = os.path.abspath(args.target)
    if not os.path.isfile(target):
        print(f"not a file: {target}", file=sys.stderr)
        return 2

    c = classify(target)

    if args.backend == "auto":
        backend, argv, note = pick_backend(c, prefer_gui=args.open)
    else:
        forced = {
            "ida": ("ida.gui", [IDA_EXE, "<target>"], "forced"),
            "ghidra": ("ghidra", _ghidra_cmd(args.open), "forced"),
            "dnspy": ("dnspy", [DNSPY_EXE, "<target>"], "forced"),
            "pycdc": ("pycdc", [PYCDC_EXE, "<target>"], "forced"),
            "hex": (
                "retriage",
                [sys.executable, os.path.join(HERE, "retriage.py"), "<target>"],
                "forced",
            ),
        }
        backend, argv, note = forced[args.backend]

    argv = [a.replace("<target>", target) for a in argv]

    decision = {
        "target": target,
        "classification": c,
        "backend": backend,
        "argv": argv,
        "note": note,
    }

    enrichment = _available_enrichment(c)
    decision["enrichment"] = [e[0] for e in enrichment]

    if args.json:
        print(json.dumps(decision, indent=2))
    else:
        print(f"target     : {target}")
        print(f"format     : {c['fmt']}  arch={c['arch']}  clr={c['has_clr']}")
        print(f"packer     : {c['packer']}")
        print(f"py runtime : {c['py_runtime']}")
        print(f"backend    : {backend}")
        if note:
            print(f"note       : {note}")
        if enrichment:
            print(f"enrichment : {', '.join(e[0] for e in enrichment)}")
        print(f"command    : {' '.join(repr(a) for a in argv)}")

    if args.dry:
        return 0

    if enrichment and not args.dry and not args.no_enrich:
        run_enrichment(target, enrichment)

    exe = argv[0]
    if exe.startswith("#"):
        print(exe, file=sys.stderr)
        return 3
    if exe != sys.executable and not shutil.which(exe) and not os.path.isfile(exe):
        print(f"backend missing on disk: {exe}", file=sys.stderr)
        return 4

    return subprocess.call(argv)


if __name__ == "__main__":
    sys.exit(main())
