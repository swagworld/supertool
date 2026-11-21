#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
cython_map.py - recover function names from a Cython .pyd and rename the
Hex-Rays decompilation.

Cython registers methods through method-def tables in .rdata:
    { pad, ml_name*, ml_meth*, flags=0x82, pad, ml_doc* }   (48-byte stride)
Scanning for entries where ml_name points at a valid identifier and ml_meth
points into .text gives name -> address. That map rewrites
`sub_180001570` into `Meter_update` in the decompiled C.

    python cython_map.py PYD DECOMP.c OUT.c [--json out.json]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import struct
import sys

MAX_STR = 128
MIN_IDENT = 3


def parse_pe(data: bytes):
    e = struct.unpack_from("<I", data, 0x3C)[0]
    opt = e + 24
    ib = struct.unpack_from("<Q", data, opt + 24)[0]
    sec = opt + struct.unpack_from("<H", data, e + 20)[0]
    nsec = struct.unpack_from("<H", data, e + 6)[0]
    secs = []
    for i in range(nsec):
        so = sec + i * 40
        nm = data[so:so + 8].rstrip(b"\x00").decode("latin-1")
        vsz, va, rsz, rp = struct.unpack_from("<IIII", data, so + 8)
        secs.append((nm, va, vsz, rp, rsz))
    return ib, secs


def make_maps(ib, secs):
    def va2off(v):
        rva = v - ib
        for nm, va, vsz, rp, rsz in secs:
            if va <= rva < va + max(vsz, rsz):
                return rp + (rva - va)
        return None

    def off2va(o):
        for nm, va, vsz, rp, rsz in secs:
            if rp <= o < rp + rsz:
                return ib + va + (o - rp)
        return None

    def in_text(v):
        for nm, va, vsz, rp, rsz in secs:
            if nm == ".text":
                return ib + va <= v < ib + va + max(vsz, rsz)
        return False

    return va2off, off2va, in_text


def cstr(data: bytes, off: int) -> str | None:
    if off < 0 or off >= len(data):
        return None
    end = data.find(b"\x00", off, off + MAX_STR)
    if end < 0:
        return None
    raw = data[off:end]
    if not raw:
        return None
    try:
        s = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    return s


def scan_methods(data: bytes, ib, secs):
    va2off, off2va, in_text = make_maps(ib, secs)
    out = {}          # meth_va -> name
    for nm, va, vsz, rp, rsz in secs:
        # Cython keeps the method-def fields in .data (relocated pointers),
        # but some builds park tables in .rdata - scan both.
        if not (nm.startswith(".rdata") or nm.startswith(".data")):
            continue
        for off in range(rp, rp + rsz - 48, 8):
            name_va = struct.unpack_from("<Q", data, off + 8)[0]
            meth_va = struct.unpack_from("<Q", data, off + 16)[0]
            flags = struct.unpack_from("<I", data, off + 24)[0]
            # METH_* flags live in the low bits; Cython uses 0x82
            # (METH_FASTCALL|METH_KEYWORDS). Reject anything implausible.
            if flags & ~0xFF:
                continue
            if not in_text(meth_va):
                continue
            no = va2off(name_va)
            if no is None:
                continue
            name = cstr(data, no)
            if not name or len(name) < MIN_IDENT:
                continue
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
                continue
            out.setdefault(meth_va, name)
    return out


def rename_decomp(decomp_path: str, names: dict[int, str], out_path: str) -> dict:
    src = open(decomp_path, encoding="utf-8", errors="replace").read()
    hits = 0
    for addr, name in names.items():
        pat = "sub_%X" % addr
        # Hex-Rays prints sub_180001570 (uppercase hex, no leading zeros)
        cnt = src.count(pat)
        if cnt:
            src = src.replace(pat, "%s /*%X*/" % (name, addr))
            hits += cnt
    open(out_path, "w", encoding="utf-8").write(src)
    return {"renamed_refs": hits, "names": len(names)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("pyd")
    ap.add_argument("decomp")
    ap.add_argument("out")
    ap.add_argument("--json")
    a = ap.parse_args(argv)

    data = open(a.pyd, "rb").read()
    ib, secs = parse_pe(data)
    names = scan_methods(data, ib, secs)
    if not names:
        print("no method table found", file=sys.stderr)
        return 1

    rec = rename_decomp(a.decomp, names, a.out)
    print("methods: %d  renamed refs: %d -> %s"
          % (rec["names"], rec["renamed_refs"], a.out))

    if a.json:
        payload = [{"addr": hex(k), "name": v} for k, v in sorted(names.items())]
        json.dump(payload, open(a.json, "w", encoding="utf-8"), indent=2)
        print("map -> %s" % a.json)
    return 0


if __name__ == "__main__":
    sys.exit(main())
