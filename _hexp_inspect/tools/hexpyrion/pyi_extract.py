#!/usr/bin/env python3
"""Static PyInstaller CArchive extractor (PyInstaller 4/5/6).

Carves the embedded Python archive out of a PyInstaller onefile/onedir
executable without running it: locates the MEI cookie, parses the CArchive
TOC, decompresses every entry, rebuilds valid .pyc files for the compiled
modules, and unpacks the inner PYZ (which holds the bulk of the modules).

Usage:  python pyi_extract.py <app.exe> <out_dir>
"""
import marshal
import os
import struct
import sys
import zlib

# PyInstaller cookie: magic + 4 uint32 fields + 64-byte python-dll name.
_MAGIC = b"MEI\014\013\012\013\016"
_COOKIE = struct.Struct("!8sIIII64s")   # magic, pkglen, toc, toclen, pyver, pylib
_TOC_ENTRY = struct.Struct("!IIIIBc")   # elen, epos, csize, usize, cflag, ctype


def _find_cookie(data):
    pos = data.rfind(_MAGIC)
    if pos < 0:
        raise ValueError("no PyInstaller MEI cookie found")
    return pos


def _pyc_header(pyver):
    """Build the .pyc header for the archive's Python version.

    3.7+ adds a 4-byte bit-field after the magic (PEP 552); the two extra
    words we zero out are the flags and either timestamp or source hash.

    The magic MUST match the archive's Python version (pycdc picks the
    bytecode version from it), which is NOT necessarily the interpreter
    running this script.  Map the cookie's version to the right magic.
    """
    # CPython release magic numbers (low 2 bytes little-endian + b"\r\n").
    _MAGIC = {
        38: 3413, 39: 3425, 310: 3439, 311: 3495, 312: 3531, 313: 3571,
    }
    key = pyver if pyver in _MAGIC else None
    if key is None:                       # some builds encode as 3xy or 3.x*10
        for k in _MAGIC:
            if pyver == k:
                key = k
                break
    if key is None:
        try:
            import importlib.util
            return importlib.util.MAGIC_NUMBER + b"\x00" * 12
        except Exception:
            key = 311
    import struct as _s
    magic = _s.pack("<H", _MAGIC[key]) + b"\r\n"
    return magic + b"\x00" * 12


def extract(path, out_dir):
    data = open(path, "rb").read()
    cpos = _find_cookie(data)
    magic, pkglen, toc_off, toc_len, pyver, pylib = \
        _COOKIE.unpack_from(data, cpos)
    # Archive begins pkglen bytes before the end of the cookie.
    arch_start = cpos + _COOKIE.size - pkglen
    toc_start = arch_start + toc_off
    print(f"  cookie@{cpos:#x}  pyver={pyver}  pkglen={pkglen}  "
          f"pylib={pylib.rstrip(chr(0).encode()).decode('latin1')}")

    entries = []
    off = toc_start
    end = toc_start + toc_len
    while off < end:
        elen, epos, csize, usize, cflag, ctype = _TOC_ENTRY.unpack_from(data, off)
        name = data[off + _TOC_ENTRY.size:off + elen].rstrip(b"\x00")
        name = name.decode("utf-8", "replace") or f"unnamed_{epos}"
        entries.append((name, arch_start + epos, csize, usize, cflag, ctype))
        off += elen
    print(f"  TOC entries: {len(entries)}")

    os.makedirs(out_dir, exist_ok=True)
    pyc_hdr = _pyc_header(pyver)
    counts = {}
    pyz_paths = []
    for name, epos, csize, usize, cflag, ctype in entries:
        blob = data[epos:epos + csize]
        if cflag:
            try:
                blob = zlib.decompress(blob)
            except zlib.error:
                pass
        ct = ctype.decode("latin1")
        counts[ct] = counts.get(ct, 0) + 1
        safe = name.replace("\\", "/").lstrip("/").replace("..", "__")
        # s=script  m/M=module (pyc, header stripped)  z/Z=PYZ  others=data/binary
        if ct in ("s", "m", "M"):
            dest = os.path.join(out_dir, safe + ".pyc")
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "wb") as fh:
                fh.write(pyc_hdr + blob)
        elif ct in ("z", "Z"):
            dest = os.path.join(out_dir, safe + ".pyz")
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "wb") as fh:
                fh.write(blob)
            pyz_paths.append(dest)
        else:
            dest = os.path.join(out_dir, "_data", safe)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "wb") as fh:
                fh.write(blob)
    print(f"  entry types: {counts}")
    return pyver, pyz_paths


def extract_pyz(pyz_path, out_dir, pyver):
    """Unpack an inner PYZ archive into per-module .pyc files."""
    data = open(pyz_path, "rb").read()
    if data[:4] != b"PYZ\x00":
        print(f"    [!] {os.path.basename(pyz_path)}: not a PYZ")
        return 0
    toc_pos = struct.unpack_from("!i", data, 8)[0]
    toc = marshal.loads(data[toc_pos:])
    items = toc.items() if isinstance(toc, dict) else toc
    hdr = _pyc_header(pyver)
    base = os.path.join(out_dir, os.path.basename(pyz_path) + "_modules")
    n = 0
    for entry in items:
        try:
            if isinstance(toc, dict):
                name, (ispkg, pos, length) = entry[0], (0,) + tuple(entry[1])[-2:] \
                    if False else (entry[0], entry[1])
            # normalise: name, (ispkg, pos, length)
            name, meta = entry
            ispkg, pos, length = meta
            blob = zlib.decompress(data[pos:pos + length])
            parts = name.split(".")
            if ispkg:
                dest = os.path.join(base, *parts, "__init__.pyc")
            else:
                dest = os.path.join(base, *parts) + ".pyc"
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "wb") as fh:
                fh.write(hdr + blob)
            n += 1
        except Exception as exc:
            print(f"    [!] {entry[0] if entry else '?'}: {exc}")
    print(f"    PYZ modules extracted: {n} -> {base}")
    return n


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("usage: pyi_extract.py <app.exe> <out_dir>")
        sys.exit(1)
    exe, out = sys.argv[1], sys.argv[2]
    print(f"[*] {os.path.basename(exe)}")
    pyver, pyzs = extract(exe, out)
    for pyz in pyzs:
        extract_pyz(pyz, out, pyver)
