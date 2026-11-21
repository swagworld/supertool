#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
memdump.py - dump a running process's unpacked image and rebuild the PE.

    python memdump.py PID                     # dump main module -> PID.dump.exe
    python memdump.py PID --out unpacked.exe
    python memdump.py PID --module name.dll   # dump a specific module
    python memdump.py PID --all               # every module, one dir

For a sealed target (Themida/WinLicense, VMProtect, ASPack...), the on-disk
file is encrypted; the unpacked code only exists in memory after the stub has
run. This reads the live image, stitches the committed regions back into a
file image, and rewrites the section table so the result loads in a debugger.

Read-only against the target. Writes only to --out.
"""
from __future__ import annotations

import argparse
import ctypes
import ctypes.wintypes as wt
import os
import struct
import sys

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
psapi = ctypes.WinDLL("psapi", use_last_error=True)

PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
LIST_MODULES_ALL = 0x03
MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000
MEM_IMAGE = 0x1000000
PAGE_NOACCESS = 0x01
PAGE_GUARD = 0x100

MAX_MODULE_NAME32 = 255


class MODULEINFO(ctypes.Structure):
    _fields_ = [
        ("lpBaseOfDll", ctypes.c_void_p),
        ("SizeOfImage", wt.DWORD),
        ("EntryPoint", ctypes.c_void_p),
    ]


k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.OpenProcess.restype = wt.HANDLE
k32.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                  ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k32.ReadProcessMemory.restype = wt.BOOL
k32.CloseHandle.argtypes = [wt.HANDLE]
k32.VirtualQueryEx.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                               ctypes.c_size_t]
k32.VirtualQueryEx.restype = ctypes.c_size_t
psapi.EnumProcessModulesEx.argtypes = [wt.HANDLE, ctypes.POINTER(wt.HMODULE),
                                       wt.DWORD, ctypes.POINTER(wt.DWORD),
                                       wt.DWORD]
psapi.EnumProcessModulesEx.restype = wt.BOOL
psapi.GetModuleInformation.argtypes = [wt.HANDLE, wt.HMODULE,
                                       ctypes.POINTER(MODULEINFO), wt.DWORD]
psapi.GetModuleInformation.restype = wt.BOOL
psapi.GetModuleFileNameExW.argtypes = [wt.HANDLE, wt.HMODULE,
                                       ctypes.c_wchar_p, wt.DWORD]
psapi.GetModuleFileNameExW.restype = wt.DWORD

MAX_PATH = 260


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wt.DWORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wt.DWORD),
        ("Protect", wt.DWORD),
        ("Type", wt.DWORD),
    ]


def read_mem(proc, addr: int, size: int) -> bytes | None:
    """Bounded read. Returns None on failure - never partial garbage.

    A single ReadProcessMemory over a whole region fails outright if any page
    inside it is unreadable, which used to drop the entire region and leave
    zeros in the dump.  Fall back to page-at-a-time: pages that read are kept,
    pages that do not stay zeroed.  Still all-or-nothing per page.
    """
    if size <= 0 or size > 1 << 31:
        return None
    buf = ctypes.create_string_buffer(size)
    got = ctypes.c_size_t(0)
    ok = k32.ReadProcessMemory(proc, ctypes.c_void_p(addr), buf, size,
                               ctypes.byref(got))
    if ok and got.value == size:
        return buf.raw

    PAGE = 0x1000
    out = bytearray(size)
    any_page = False
    for off in range(0, size, PAGE):
        chunk = min(PAGE, size - off)
        page = ctypes.create_string_buffer(chunk)
        pgot = ctypes.c_size_t(0)
        if k32.ReadProcessMemory(proc, ctypes.c_void_p(addr + off), page,
                                 chunk, ctypes.byref(pgot)):
            if pgot.value == chunk:
                out[off:off + chunk] = page.raw
                any_page = True
    return bytes(out) if any_page else None


def enum_modules(proc) -> list[dict]:
    needed = wt.DWORD(0)
    arr = (wt.HMODULE * 1024)()
    if not psapi.EnumProcessModulesEx(proc, arr, ctypes.sizeof(arr),
                                      ctypes.byref(needed), LIST_MODULES_ALL):
        raise OSError("EnumProcessModulesEx failed: %d" % ctypes.get_last_error())
    count = min(needed.value // ctypes.sizeof(wt.HMODULE), 1024)
    out = []
    for i in range(count):
        mi = MODULEINFO()
        if not psapi.GetModuleInformation(proc, arr[i], ctypes.byref(mi),
                                          ctypes.sizeof(mi)):
            continue
        namebuf = ctypes.create_unicode_buffer(MAX_PATH)
        psapi.GetModuleFileNameExW(proc, arr[i], namebuf, MAX_PATH)
        out.append({
            "base": mi.lpBaseOfDll or 0,
            "size": mi.SizeOfImage,
            "path": namebuf.value,
            "name": os.path.basename(namebuf.value),
        })
    return out


def map_regions(proc, base: int, size: int) -> list[tuple[int, int]]:
    """Committed, readable regions inside [base, base+size)."""
    regions = []
    addr = base
    end = base + size
    guard = 0
    while addr < end and guard < 65536:
        guard += 1
        mbi = MEMORY_BASIC_INFORMATION()
        if k32.VirtualQueryEx(proc, ctypes.c_void_p(addr),
                              ctypes.byref(mbi), ctypes.sizeof(mbi)) == 0:
            break
        rbase = mbi.BaseAddress or 0
        rsize = mbi.RegionSize
        if rsize == 0:
            break
        if (mbi.State == MEM_COMMIT
                and not (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD))):
            lo = max(rbase, base)
            hi = min(rbase + rsize, end)
            if hi > lo:
                regions.append((lo, hi - lo))
        addr = rbase + rsize
    return regions


def rebuild_pe(dump: bytearray, module: dict, entry: int) -> bytes:
    """Fix the section table so the dumped image parses as a PE.

    Themida keeps the original headers but the raw pointers/sizes describe the
    encrypted on-disk layout. After unpacking, section content lives at its
    virtual addresses - so rewrite raw = virtual and clear the certificate
    directory (Authenticode can never match a dump).

    Constraints that used to be missed here and made the output a malformed PE:

    * SizeOfHeaders must be a multiple of FileAlignment.  It was being set to
      the end of the section table (`0x488`), which the loader rejects with
      ERROR_NOACCESS.
    * SizeOfRawData must be a multiple of FileAlignment.  Using the virtual
      size as-is produces e.g. `0x8D8B1`, also malformed.
    * A section's raw range must not run into the next section's.

    Execution caveat, not a bug: a dump of a protected module is for static
    analysis, not for LoadLibrary.  The dumped DllMain is the protector's own
    init, and it re-runs against image state that still references the address
    space of the process it was taken from, so the loader faults.  Tools that
    only map sections (IDA, Ghidra, capstone) are unaffected.
    """
    if len(dump) < 0x200 or dump[0:2] != b"MZ":
        return bytes(dump)

    e_lfanew = struct.unpack_from("<I", dump, 0x3C)[0]
    if e_lfanew + 0x18 > len(dump) or dump[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        return bytes(dump)

    coff = e_lfanew + 4
    nsec = struct.unpack_from("<H", dump, coff + 2)[0]
    optsz = struct.unpack_from("<H", dump, coff + 16)[0]
    opt = coff + 20
    if opt + optsz > len(dump) or nsec > 96:
        return bytes(dump)

    magic = struct.unpack_from("<H", dump, opt)[0]
    if magic == 0x20B:
        dd_off = opt + 112
    elif magic == 0x10B:
        dd_off = opt + 96
    else:
        return bytes(dump)

    # entry point -> OEP
    struct.pack_into("<I", dump, opt + 16, entry - module["base"])

    # zero the certificate directory (index 4)
    if dd_off + 5 * 8 <= len(dump):
        struct.pack_into("<II", dump, dd_off + 4 * 8, 0, 0)

    # FileAlignment sits at the same optional-header offset in PE32 and PE32+.
    file_align = struct.unpack_from("<I", dump, opt + 36)[0]
    if file_align < 0x200 or file_align & (file_align - 1):
        file_align = 0x200

    def align_up(value: int, align: int) -> int:
        return (value + align - 1) // align * align

    sec = opt + optsz
    layout = []
    for i in range(nsec):
        so = sec + i * 40
        if so + 40 > len(dump):
            break
        vsize, va, rsize, rptr = struct.unpack_from("<IIII", dump, so + 8)
        # raw layout == virtual layout in a memory image; both SizeOfRawData
        # and PointerToRawData have to respect FileAlignment or the loader
        # rejects the image with ERROR_NOACCESS.
        rptr_new = va & ~(file_align - 1)
        rsize_new = align_up(max(vsize, rsize), file_align)
        layout.append([so, va, vsize, rptr_new, rsize_new])

    for i, row in enumerate(layout):
        so, va, vsize, rptr_new, rsize_new = row
        # never let one section's raw range run into the next section's
        limit = layout[i + 1][3] if i + 1 < len(layout) else 0x7FFFFFFF
        if rptr_new + rsize_new > limit:
            rsize_new = max(0, limit - rptr_new)
        row[4] = rsize_new
        struct.pack_into("<II", dump, so + 16, rsize_new, rptr_new)

    # SizeOfHeaders must cover the section table and be FileAlignment-aligned.
    if opt + 60 <= len(dump):
        headers = align_up(max(file_align, sec + len(layout) * 40), file_align)
        struct.pack_into("<I", dump, opt + 60, headers)

    # The file has to physically reach the end of the last section.
    end = max([row[3] + row[4] for row in layout] + [len(dump)])
    if end > len(dump):
        dump.extend(b"\x00" * (end - len(dump)))

    return bytes(dump)


def dump_module(proc, module: dict, out_path: str) -> dict:
    base, size = module["base"], module["size"]
    rec = {"module": module["name"], "base": base, "size": size,
           "out": out_path, "regions": 0, "bytes": 0, "oep": 0, "error": None}

    head = read_mem(proc, base, 0x1000)
    if head is None:
        rec["error"] = "cannot read image header"
        return rec

    dump = bytearray(size)
    filled = 0
    for rbase, rsize in map_regions(proc, base, size):
        data = read_mem(proc, rbase, rsize)
        if data is None:
            continue
        off = rbase - base
        dump[off:off + rsize] = data
        filled += rsize
        rec["regions"] += 1

    # header page may be NOACCESS on hardened targets; keep what we got
    dump[0:min(0x1000, size)] = head[0:min(0x1000, size)]
    rec["bytes"] = filled

    # OEP: original entry from the header (the stub rewrites AddressOfEntryPoint)
    e_lfanew = struct.unpack_from("<I", dump, 0x3C)[0] if len(dump) >= 0x40 else 0
    oep = 0
    if 0 < e_lfanew < len(dump) - 0x30:
        oep = struct.unpack_from("<I", dump, e_lfanew + 0x28)[0]
    if not oep:
        oep = module.get("ep", 0)
    rec["oep"] = base + oep if oep < size else oep

    fixed = rebuild_pe(dump, module, rec["oep"])
    with open(out_path, "wb") as f:
        f.write(fixed)
    return rec


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="dump a running process image")
    ap.add_argument("pid", type=int)
    ap.add_argument("--out")
    ap.add_argument("--module")
    ap.add_argument("--all", action="store_true",
                    help="dump every module into a directory")
    ap.add_argument("--out-dir", default="memdump_out")
    args = ap.parse_args(argv)

    proc = k32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION
                           | PROCESS_QUERY_LIMITED_INFORMATION,
                           False, args.pid)
    if not proc:
        print("OpenProcess failed: %d" % ctypes.get_last_error(), file=sys.stderr)
        return 1

    try:
        mods = enum_modules(proc)
        if not mods:
            print("no modules", file=sys.stderr)
            return 1

        if args.all:
            os.makedirs(args.out_dir, exist_ok=True)
            recs = []
            for m in mods:
                out = os.path.join(args.out_dir, m["name"] + ".dump")
                recs.append(dump_module(proc, m, out))
        else:
            if args.module:
                pick = [m for m in mods
                        if m["name"].lower() == args.module.lower()]
                if not pick:
                    print("module %r not loaded; loaded:" % args.module,
                          file=sys.stderr)
                    for m in mods:
                        print("  %s @ 0x%x" % (m["name"], m["base"]),
                              file=sys.stderr)
                    return 2
                m = pick[0]
            else:
                m = mods[0]  # main executable is always index 0
            out = args.out or (m["name"] + ".dump.exe")
            recs = [dump_module(proc, m, out)]

        for r in recs:
            if r["error"]:
                print("ERR  %s: %s" % (r["module"], r["error"]))
                continue
            print("dumped %s  base=0x%x  size=0x%x  regions=%d  filled=0x%x  oep=0x%x"
                  % (r["module"], r["base"], r["size"], r["regions"],
                     r["bytes"], r["oep"]))
            print("       -> %s" % r["out"])
        return 0
    finally:
        k32.CloseHandle(proc)


if __name__ == "__main__":
    sys.exit(main())
