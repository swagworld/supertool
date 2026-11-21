#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pyi_repack.py - replace members inside a PyInstaller onefile executable.

    python tools\\pyi_repack.py list      APP.exe
    python tools\\pyi_repack.py extract   APP.exe OUTDIR
    python tools\\pyi_repack.py pack      APP.exe OUTDIR [--replace NAME=LOCALFILE]
                                              [--remove NAME] [--add NAME=LOCALFILE:TYPE]

The PyInstaller CArchive is a flat blob list with a table of contents at the
end and a cookie after it.  Members are addressed by their path inside the
bundle ("_data/licensing.pyd", "PYZ.pyz.pyz", "struct").  This rewrites the
archive with members replaced, removed or added, which is how a patched
module gets back into a signed-looking binary.

Nothing is executed and nothing is signed: the result is a binary that still
runs but whose bytes are your bytes.
"""

import argparse
import os
import struct
import zlib

_MAGIC = b"MEI\014\013\012\013\016"
_COOKIE = struct.Struct("!8sIIII64s")     # magic, pkglen, toc, toclen, pyver, pylib
_TOC_ENTRY = struct.Struct("!IIIIBc")     # elen, epos, csize, usize, cflag, ctype

TYPE_SCRIPT = b"s"
TYPE_MODULE = b"m"
TYPE_PYZ = b"z"
TYPE_BINARY = b"b"
TYPE_OPTION = b"o"


class Member:
    def __init__(self, name, blob, usize, cflag, ctype):
        self.name = name
        self.blob = blob          # the bytes as stored (compressed when cflag)
        self.usize = usize        # uncompressed size
        self.cflag = cflag        # 1 = zlib compressed
        self.ctype = ctype

    @property
    def csize(self):
        return len(self.blob)


def read_archive(path):
    data = open(path, "rb").read()
    cpos = data.rfind(_MAGIC)
    if cpos < 0:
        raise SystemExit("no PyInstaller cookie in %s - not a onefile build?" % path)
    magic, pkglen, toc_off, toc_len, pyver, pylib = _COOKIE.unpack_from(data, cpos)
    arch_start = cpos + _COOKIE.size - pkglen
    toc_start = arch_start + toc_off

    members = []
    off = toc_start
    end = toc_start + toc_len
    while off < end:
        if off + _TOC_ENTRY.size > len(data):
            raise SystemExit("truncated table of contents at 0x%x" % off)
        elen, epos, csize, usize, cflag, ctype = _TOC_ENTRY.unpack_from(data, off)
        if elen <= 0:
            raise SystemExit("bad TOC entry (elen=%d) at 0x%x - wrong package or corrupt archive"
                             % (elen, off))
        if arch_start + epos + csize > len(data):
            raise SystemExit("member at 0x%x runs past the end of the file - refusing to expand it"
                             % epos)
        name = data[off + _TOC_ENTRY.size:off + elen].rstrip(b"\x00").decode("utf-8", "replace")
        blob = data[arch_start + epos:arch_start + epos + csize]
        members.append(Member(name, blob, usize, cflag, ctype))
        off += elen

    stub = data[:arch_start]
    return stub, members, pyver, pylib


def write_archive(stub, members, pyver, pylib, out_path):
    """lay the members out, write the table of contents, write the cookie"""
    out = bytearray(stub)
    arch_start = len(out)

    toc = bytearray()
    for m in members:
        epos = len(out) - arch_start
        out += m.blob
        name_b = m.name.encode("utf-8")
        # elen is the ENTRY stride, not the name length: header (21 bytes)
        # plus the null terminated name, padded so entries stay aligned.
        name_field = name_b + b"\x00"
        pad = (-(_TOC_ENTRY.size + len(name_field))) % 16
        name_field += b"\x00" * pad
        elen = _TOC_ENTRY.size + len(name_field)
        toc += _TOC_ENTRY.pack(elen, epos, m.csize, m.usize, m.cflag, m.ctype)
        toc += name_field

    toc_off = len(out) - arch_start
    out += toc

    pkglen = len(out) + _COOKIE.size - arch_start
    cookie = _COOKIE.pack(_MAGIC, pkglen, toc_off, len(toc), pyver, pylib)
    out += cookie

    with open(out_path, "wb") as fh:
        fh.write(out)
    return len(out)


def compress(blob):
    return zlib.compress(blob, 9)


def cmd_list(args):
    stub, members, pyver, pylib = read_archive(args.app)
    print("%s" % args.app)
    print("  python %d  pylib %s" % (pyver, pylib.rstrip(b"\x00").decode("latin1")))
    print("  members: %d" % len(members))
    for m in members:
        print("    %-46s type=%s csize=%-9d usize=%-9d%s" % (
            m.name, m.ctype.decode("latin1"), m.csize, m.usize,
            " (zlib)" if m.cflag else ""))


def cmd_extract(args):
    stub, members, pyver, pylib = read_archive(args.app)
    os.makedirs(args.out, exist_ok=True)
    for m in members:
        blob = m.blob
        if m.cflag:
            try:
                blob = zlib.decompress(blob)
            except zlib.error:
                pass
        safe = m.name.replace("\\", "/").lstrip("/").replace("..", "__")
        path = os.path.join(args.out, safe)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(blob)
    print("extracted %d members to %s" % (len(members), args.out))


def cmd_pack(args):
    stub, members, pyver, pylib = read_archive(args.app)
    by_name = {m.name: m for m in members}

    for spec in args.remove or []:
        if spec in by_name:
            members.remove(by_name.pop(spec))
            print("removed  %s" % spec)
        else:
            print("WARNING  %s is not in the archive" % spec)

    for spec in args.replace or []:
        name, _, local = spec.partition("=")
        if name not in by_name:
            print("WARNING  %s is not in the archive" % name)
            continue
        blob = open(local, "rb").read()
        m = by_name[name]
        if m.cflag:
            m.blob = compress(blob)
            print("replaced %s  (%d -> %d bytes, zlib)" % (name, m.usize, m.csize))
        else:
            m.blob = blob
            print("replaced %s  (%d bytes, stored)" % (name, m.usize))
        m.usize = len(blob)

    for spec in args.add or []:
        name, _, rest = spec.partition("=")
        local, _, ctype = rest.rpartition(":")
        if not local:
            local, ctype = rest, TYPE_BINARY.decode()
        blob = open(local, "rb").read()
        members.append(Member(name, compress(blob), len(blob), 1, ctype.encode()))
        print("added     %s  (%d bytes)" % (name, len(blob)))

    size = write_archive(stub, members, pyver, pylib, args.out)
    print("wrote %s  (%.1f MB, %d members)" % (args.out, size / 1e6, len(members)))


def main():
    ap = argparse.ArgumentParser(description="replace members in a PyInstaller onefile executable")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("list", help="show the archive members")
    p.add_argument("app")
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("extract", help="extract every member")
    p.add_argument("app")
    p.add_argument("out")
    p.set_defaults(func=cmd_extract)

    p = sub.add_parser("pack", help="write a new executable")
    p.add_argument("app")
    p.add_argument("out")
    p.add_argument("--replace", action="append", help="NAME=LOCALFILE")
    p.add_argument("--remove", action="append", help="NAME")
    p.add_argument("--add", action="append", help="NAME=LOCALFILE:TYPE")
    p.set_defaults(func=cmd_pack)

    args = ap.parse_args()
    args.func(args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
