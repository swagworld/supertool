#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify_correctness.py - fixtures with known answers, not smoke tests.

`verify_analyzers.py` answers "does it run and return something real".  This
answers "is the answer right", which needs ground truth the analyzer did not
produce.  The only trustworthy source of ground truth here is a file built
byte by byte by this script: every field is known because it was written,
not because some other parser agreed with the tool under test.

Two fixtures:

  pe        a PE32+ executable with a fixed machine type, two sections, one
            import descriptor naming KERNEL32.dll, a known entry point and a
            known timestamp.  `pe_analyze` must report those exact values.
  crypto    a blob containing published algorithm constants - the AES S-box
            opening bytes, the SHA-256 round constants and IV, the ChaCha20
            sigma, the MD5 IV, the CRC32 table - each written once as bytes.
            `crypto_id` must name the algorithm.

A check that fails here is a real defect: either the analyzer is wrong or the
fixture is.  Both are worth knowing, and the fixture is readable struct
packing rather than a captured binary nobody can audit.

    python scripts\\verify_correctness.py
    python scripts\\verify_correctness.py --json
    python scripts\\verify_correctness.py --keep     # leave the fixtures on disk
"""

import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TOOLS = os.path.join(ROOT, "tools")
PY_PINNED = r"C:\Users\Example\AppData\Local\Programs\Python\Python311\python.exe"
PYTHON = PY_PINNED if os.path.isfile(PY_PINNED) else sys.executable

# ---- the values the PE fixture is built around ---------------------------
FIX_MACHINE = 0x8664          # AMD64
FIX_SECTIONS = 2
FIX_TIMESTAMP = 0x11223344
FIX_ENTRY = 0x1000
FIX_IMAGE_BASE = 0x140000000
FIX_SUBSYSTEM = 3             # CONSOLE
FIX_IMPORT_DLL = b"KERNEL32.dll"
FIX_IMPORT_FUNC = b"IsDebuggerPresent"

FILE_ALIGN = 0x200
SECT_ALIGN = 0x1000


def _align(value, alignment):
    return (value + alignment - 1) // alignment * alignment


def build_pe():
    """a minimal but structurally valid PE32+ where every field is known"""
    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)            # e_lfanew -> PE header

    coff = struct.pack(
        "<HHIIIHH",
        FIX_MACHINE, FIX_SECTIONS, FIX_TIMESTAMP, 0, 0,
        0xF0,                                          # SizeOfOptionalHeader
        0x0022,                                        # EXECUTABLE | LARGE_ADDRESS_AWARE
    )

    opt_size = 0xF0
    sect_table_rva = 0x40 + 4 + 20 + opt_size
    size_of_headers = _align(sect_table_rva + 40 * FIX_SECTIONS, FILE_ALIGN)

    text_raw = size_of_headers
    text_raw_size = FILE_ALIGN
    rdata_raw = text_raw + text_raw_size
    rdata_raw_size = FILE_ALIGN

    text_rva, rdata_rva = 0x1000, 0x2000

    opt = bytearray(opt_size)
    # PE32+ optional header: no BaseOfData, so everything from ImageBase on is
    # four bytes earlier than the PE32 layout.  Getting this wrong produces a
    # file that still says "MZ...PE" and still parses - it just reports
    # nonsense, which is exactly what this fixture exists to catch.
    struct.pack_into("<H", opt, 0x00, 0x20B)           # Magic = PE32+
    opt[0x02] = 1                                      # linker major
    struct.pack_into("<I", opt, 0x04, text_raw_size)            # SizeOfCode
    struct.pack_into("<I", opt, 0x08, rdata_raw_size)           # SizeOfInitializedData
    struct.pack_into("<I", opt, 0x10, FIX_ENTRY)                # AddressOfEntryPoint
    struct.pack_into("<I", opt, 0x14, text_rva)                 # BaseOfCode
    struct.pack_into("<Q", opt, 0x18, FIX_IMAGE_BASE)           # ImageBase
    struct.pack_into("<I", opt, 0x20, SECT_ALIGN)               # SectionAlignment
    struct.pack_into("<I", opt, 0x24, FILE_ALIGN)               # FileAlignment
    struct.pack_into("<H", opt, 0x28, 6)                        # OS version major
    struct.pack_into("<H", opt, 0x2C, 1)                        # image version major
    struct.pack_into("<H", opt, 0x30, 5)                        # subsystem version
    struct.pack_into("<I", opt, 0x38, 0x4000)                   # SizeOfImage
    struct.pack_into("<I", opt, 0x3C, size_of_headers)          # SizeOfHeaders
    struct.pack_into("<H", opt, 0x44, FIX_SUBSYSTEM)            # Subsystem
    struct.pack_into("<H", opt, 0x46, 0x8160)                   # DllCharacteristics
    struct.pack_into("<Q", opt, 0x48, 0x100000)                 # stack reserve
    struct.pack_into("<Q", opt, 0x50, 0x1000)                   # stack commit
    struct.pack_into("<Q", opt, 0x58, 0x100000)                 # heap reserve
    struct.pack_into("<Q", opt, 0x60, 0x1000)                   # heap commit
    struct.pack_into("<I", opt, 0x6C, 16)                       # NumberOfRvaAndSizes
    struct.pack_into("<II", opt, 0x70 + 8, rdata_rva, 40)       # dir[1] = import

    def section(name, vsize, vaddr, rawsize, rawptr, characteristics):
        return struct.pack("<8sIIIIIIHHI", name, vsize, vaddr, rawsize, rawptr,
                           0, 0, 0, 0, characteristics)

    head = bytearray()
    head += dos
    head += b"PE\x00\x00"
    head += coff
    head += opt
    head += section(b".text", 0x100, text_rva, text_raw_size, text_raw, 0x60000020)
    head += section(b".rdata", 0x300, rdata_rva, rdata_raw_size, rdata_raw, 0x40000040)
    head += b"\x00" * (size_of_headers - len(head))

    text = bytearray(text_raw_size)
    text[0:6] = b"\xE8\x00\x00\x00\x00\xC3"             # call +0 ; ret

    rdata = bytearray(rdata_raw_size)
    name_rva = rdata_rva + 0x100
    ilt_rva = rdata_rva + 0x80
    iat_rva = rdata_rva + 0xA0
    hint_name_rva = rdata_rva + 0x180
    struct.pack_into("<IIIII", rdata, 0x00, ilt_rva, 0, 0, name_rva, iat_rva)
    # one named import, so the anti-debug and C2 passes have something real to
    # read: a hint/name entry is a 2-byte hint followed by the ASCII name.
    struct.pack_into("<Q", rdata, 0x80, hint_name_rva)
    struct.pack_into("<Q", rdata, 0x88, 0)
    struct.pack_into("<Q", rdata, 0xA0, hint_name_rva)
    struct.pack_into("<Q", rdata, 0xA8, 0)
    rdata[0x180:0x180 + 2] = struct.pack("<H", 0)
    rdata[0x182:0x182 + len(FIX_IMPORT_FUNC) + 1] = FIX_IMPORT_FUNC + b"\x00"
    rdata[0x100:0x100 + len(FIX_IMPORT_DLL) + 1] = FIX_IMPORT_DLL + b"\x00"

    return bytes(head + text + rdata)


# ---- published constants, written as bytes so the fixture owns them ------
AES_SBOX = bytes([
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5,
    0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0,
    0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
])
SHA256_K = struct.pack("<8I", 0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5,
                       0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5)
SHA256_IV = struct.pack(">8I", 0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
                        0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
CHACHA_SIGMA = b"expand 32-byte k"
MD5_IV = struct.pack("<4I", 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476)
CRC32_TABLE = struct.pack("<8I", 0x77073096, 0xEE0E612C, 0x990951BA, 0x076DC419,
                          0x706AF48F, 0xE963A535, 0x9E6495A3, 0x0EDB8832)


def build_crypto_blob():
    """each constant once, separated by filler so nothing lines up by luck"""
    return b"".join([
        b"\x00" * 64, AES_SBOX, b"\x90" * 48, SHA256_K, b"\x00" * 32,
        SHA256_IV, b"\xCC" * 40, CHACHA_SIGMA, b"\x11" * 24, MD5_IV,
        b"\x00" * 56, CRC32_TABLE, b"\x00" * 64,
    ])


def build_entropy_blob():
    """a byte histogram whose Shannon entropy is known exactly.

    60% of the bytes are 0x00, 30% are 0xAA, 10% are spread over 16 distinct
    values.  H = -(0.6 log2 0.6 + 0.3 log2 0.3 + 16 * 0.00625 log2 0.00625),
    which this module computes rather than trusting a constant.
    """
    counts = {0x00: 6000, 0xAA: 3000}
    for i in range(16):
        counts[0x10 + i] = 62          # 16 * 62 = 992
    counts[0xFF] = 8                   # pad to 10000
    blob = bytearray()
    for byte, count in sorted(counts.items()):
        blob += bytes([byte]) * count
    return bytes(blob)


def shannon(data):
    """the definition, computed here so the fixture owns its own truth"""
    import math
    if not data:
        return 0.0
    counts = {}
    for byte in data:
        counts[byte] = counts.get(byte, 0) + 1
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def run_tool(script, target, extra=("--json",), timeout=180):
    cmd = [PYTHON, script, target] + list(extra)
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                           timeout=timeout, cwd=ROOT, stdin=subprocess.DEVNULL,
                           encoding="utf-8")
    except subprocess.TimeoutExpired:
        return None, "timeout"
    out = p.stdout or ""
    if out.strip().startswith("{"):
        try:
            return json.loads(out), ""
        except Exception as exc:
            return None, "bad json: %r" % (exc,)
    return None, (out or p.stderr or "").strip()[:200]


def check_pe(path):
    """every assertion comes from a value this script packed"""
    data, err = run_tool(os.path.join(TOOLS, "pe_analyze", "pe_analyze.py"), path)
    if data is None:
        return [{"check": "pe_analyze ran", "ok": False, "detail": err}]

    blob = open(path, "rb").read()
    checks = [
        ("machine", data.get("machine"), "AMD64"),
        ("is_64", data.get("is_64"), True),
        ("num_sections", data.get("num_sections"), FIX_SECTIONS),
        ("timestamp", data.get("timestamp"), FIX_TIMESTAMP),
        ("entry_point", data.get("entry_point"), FIX_ENTRY),
        ("image_base", data.get("image_base"), FIX_IMAGE_BASE),
        ("size", data.get("size"), len(blob)),
        ("sha256", (data.get("hashes") or {}).get("sha256"),
         hashlib.sha256(blob).hexdigest()),
        ("md5", (data.get("hashes") or {}).get("md5"),
         hashlib.md5(blob).hexdigest()),
    ]

    out = []
    for name, got, want in checks:
        out.append({"check": "pe." + name, "ok": got == want,
                    "detail": "got %r, want %r" % (got, want)})

    # subsystem comes back as a name, not the raw number
    sub = data.get("subsystem")
    ok_sub = sub in (FIX_SUBSYSTEM, "CONSOLE", "Windows CUI", "windows_cui")
    out.append({"check": "pe.subsystem", "ok": ok_sub,
                "detail": "got %r, want CONSOLE/%d" % (sub, FIX_SUBSYSTEM)})

    # section names and their RVAs, in order
    sections = data.get("sections") or []
    names = [str(s.get("name", "")).strip("\x00") for s in sections]
    out.append({"check": "pe.sections", "ok": names == [".text", ".rdata"],
                "detail": "got %r" % (names,)})
    if len(sections) == 2:
        out.append({"check": "pe.section_rvas",
                    "ok": sections[0].get("vaddr") == 0x1000 and
                          sections[1].get("vaddr") == 0x2000,
                    "detail": "got %r" % ([s.get("vaddr") for s in sections],)})

    # the import table the fixture wrote by hand
    imports = data.get("imports") or []
    dlls = []
    for item in imports:
        if isinstance(item, dict):
            dlls.append(str(item.get("dll") or item.get("name") or ""))
        else:
            dlls.append(str(item))
    joined = " ".join(dlls).upper()
    out.append({"check": "pe.imports", "ok": "KERNEL32" in joined,
                "detail": "got %r" % (dlls,)})

    # the fixture is not packed, so entropy must be modest and it must not be
    # reported as .NET
    ent = data.get("file_entropy")
    out.append({"check": "pe.entropy_sane",
                "ok": isinstance(ent, (int, float)) and ent < 7.0,
                "detail": "got %r" % (ent,)})
    out.append({"check": "pe.not_dotnet", "ok": data.get("is_dotnet") is False,
                "detail": "got %r" % (data.get("is_dotnet"),)})
    return out


def check_crypto(path):
    data, err = run_tool(os.path.join(TOOLS, "crypto_id", "crypto_id.py"), path)
    if data is None:
        return [{"check": "crypto_id ran", "ok": False, "detail": err}]

    blob = open(path, "rb").read()
    out = [
        {"check": "crypto.sha256", "ok": data.get("sha256") == hashlib.sha256(blob).hexdigest(),
         "detail": "got %r" % (data.get("sha256"),)},
        {"check": "crypto.size", "ok": data.get("size") == len(blob),
         "detail": "got %r want %r" % (data.get("size"), len(blob))},
    ]

    # everything the fixture planted, in whatever shape the tool reports it
    findings = data.get("findings") or []
    algorithms = data.get("algorithms") or {}
    blob_text = (json.dumps(findings) + json.dumps(algorithms)).upper()

    planted = {
        "AES": ("AES",),
        "SHA-256": ("SHA-256", "SHA256", "SHA-2"),
        "ChaCha20": ("CHACHA",),
        "MD5": ("MD5",),
        "CRC32": ("CRC32", "CRC-32"),
    }
    for label, needles in planted.items():
        out.append({"check": "crypto.%s found" % label,
                    "ok": any(n in blob_text for n in needles),
                    "detail": "planted %s, tool said %r" % (
                        label,
                        [f.get("algorithm") or f.get("name") for f in findings][:6])})
    return out


def check_patch_builder(workdir):
    """two files differing by known bytes; the patcher must name those bytes"""
    original = bytearray(b"\x90" * 4096)
    patched = bytearray(original)
    # NOP out at 0x100 (0x90 -> 0xCC x2 won't be a real patch, so use a change)
    original[0x100:0x104] = b"\xE8\x01\x02\x03\x04"
    patched[0x100:0x104] = b"\x90\x90\x90\x90"
    orig_path = os.path.join(workdir, "patch_original.bin")
    pat_path = os.path.join(workdir, "patch_patched.bin")
    out_path = os.path.join(workdir, "patcher")
    with open(orig_path, "wb") as fh:
        fh.write(original)
    with open(pat_path, "wb") as fh:
        fh.write(patched)

    script = os.path.join(TOOLS, "patch_builder", "patch_builder.py")
    cmd = [PYTHON, script, orig_path, pat_path, "--output", out_path, "--json"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                              encoding="utf-8", timeout=180, cwd=ROOT,
                              stdin=subprocess.DEVNULL)
    except Exception as exc:
        return [{"check": "patch_builder ran", "ok": False, "detail": repr(exc)}]

    blobs = [proc.stdout or "", proc.stderr or ""]
    for candidate in (out_path + ".py", out_path + ".bat", out_path):
        if os.path.isfile(candidate):
            blobs.append(open(candidate, "rb").read().decode("utf-8", "replace"))
    text = "\n".join(blobs).upper()

    out = [{"check": "patch_builder ran", "ok": proc.returncode == 0,
            "detail": "rc=%s" % proc.returncode}]
    if proc.returncode != 0:
        return out

    # the changed bytes and the offset both have to appear somewhere in the
    # generated patcher - that is the whole contract of the tool
    out.append({"check": "patch_builder.finds_change",
                "ok": "90909090" in text.replace(" ", ""),
                "detail": "patch bytes 90 90 90 90 %s in the output" % (
                    "found" if "90909090" in text.replace(" ", "") else "MISSING")})
    out.append({"check": "patch_builder.finds_offset",
                "ok": any(tok in text for tok in ("100", "0X100", "256")),
                "detail": "offset 0x100 referenced by the patcher"})
    # identical files must produce no patch at all
    same_out = os.path.join(workdir, "patcher_same")
    proc2 = subprocess.run([PYTHON, script, orig_path, orig_path,
                            "--output", same_out, "--json"],
                           capture_output=True, text=True, errors="replace",
                           encoding="utf-8", timeout=180, cwd=ROOT,
                           stdin=subprocess.DEVNULL)
    produced = [p for p in (same_out, same_out + ".py", same_out + ".bat")
                if os.path.isfile(p)]
    same_text = ((proc2.stdout or "") + (proc2.stderr or "")).lower()
    out.append({"check": "patch_builder.identical_is_empty",
                "ok": not produced,
                "detail": "identical inputs produced %r" % (
                    [os.path.basename(p) for p in produced] or "nothing",)})
    return out


def check_entropy(path, blob):
    """the tool's entropy against the entropy this script computed"""
    want = shannon(blob)
    out = []
    data, err = run_tool(os.path.join(TOOLS, "entropy_map", "entropy_map.py"), path)
    if data is None:
        return [{"check": "entropy_map ran", "ok": False, "detail": err}]
    got = data.get("overall_entropy")
    out.append({"check": "entropy.value",
                "ok": isinstance(got, (int, float)) and abs(got - want) <= 0.01,
                "detail": "got %r, computed %r" % (got, round(want, 4))})
    # a perfectly uniform byte histogram has entropy exactly 8.0, which is the
    # strongest check there is for this tool: every bucket equally populated.
    uniform = bytes(range(256)) * 39
    uniform_path = path + ".uniform"
    with open(uniform_path, "wb") as handle:
        handle.write(uniform)
    udata, uerr = run_tool(os.path.join(TOOLS, "entropy_map", "entropy_map.py"),
                           uniform_path)
    if udata is not None:
        out.append({"check": "entropy.uniform_is_8",
                    "ok": abs((udata.get("overall_entropy") or 0) - 8.0) <= 0.01,
                    "detail": "got %r, want 8.0" % (udata.get("overall_entropy"),)})
    else:
        out.append({"check": "entropy.uniform_is_8", "ok": False, "detail": uerr})
    try:
        os.remove(uniform_path)
    except OSError:
        pass
    # a 10000-byte blob has exactly 10000 bytes of coverage
    size = data.get("size")
    out.append({"check": "entropy.size", "ok": size == len(blob),
                "detail": "got %r want %r" % (size, len(blob))})
    return out


def _sig_offsets(data):
    """pull every matched offset out of sig_scan's JSON, whatever the shape"""
    if not isinstance(data, dict):
        return []
    found = []
    results = data.get("results") or data.get("matches") or []
    for item in results:
        if not isinstance(item, dict):
            if isinstance(item, int):
                found.append(item)
            continue
        if "offsets" in item:
            for hit in item.get("offsets") or []:
                if isinstance(hit, dict) and "offset" in hit:
                    found.append(hit["offset"])
        elif "offset" in item:
            found.append(item["offset"])
    return found


def check_sig_scan(workdir):
    """a byte pattern planted at a known offset, plus a wildcard variant"""
    blob = bytearray(b"\x00" * 4096)
    marker = b"\xDE\xAD\xBE\xEF\x11\x22\x33\x44"
    offset = 0x500
    blob[offset:offset + len(marker)] = marker
    path = os.path.join(workdir, "scan_target.bin")
    with open(path, "wb") as fh:
        fh.write(blob)

    script = os.path.join(TOOLS, "sig_scan", "sig_scan.py")
    out = []

    data, err = run_tool(script, path, ("DE AD BE EF 11 22 33 44", "--json"))
    if data is None:
        return [{"check": "sig_scan ran", "ok": False, "detail": err}]
    found = _sig_offsets(data)
    out.append({"check": "sig_scan.exact_offset", "ok": found == [offset],
                "detail": "planted at 0x%X, tool found %r" % (offset, found[:5])})

    data, err = run_tool(script, path, ("DE AD ?? ?? 11 22 33 44", "--json"))
    if data is None:
        out.append({"check": "sig_scan.wildcard", "ok": False, "detail": err})
        return out
    found = _sig_offsets(data)
    out.append({"check": "sig_scan.wildcard", "ok": found == [offset],
                "detail": "wildcard pattern, found %r" % (found[:5],)})

    # a pattern that is not there must find nothing, not everything
    data, _ = run_tool(script, path, ("CA FE BA BE DE AD F0 0D", "--json"))
    if data is not None:
        found = _sig_offsets(data)
        out.append({"check": "sig_scan.no_false_positive", "ok": found == [],
                    "detail": "absent pattern returned %r" % (found[:5],)})
    return out
    pattern = bytes.fromhex("deadbeef9090")
    blob[0x20:0x20 + len(pattern)] = pattern
    target = path + ".sigscan"
    with open(target, "wb") as fh:
        fh.write(bytes(blob))
    data, err = run_tool(os.path.join(TOOLS, "sig_scan", "sig_scan.py"),
                         target, ("DE AD BE EF ?? ??", "--json"))
    os.remove(target)
    if data is None:
        return [{"check": "sig_scan ran", "ok": False, "detail": err}]
    results = data.get("results") or []
    offsets = []
    for result in results:
        for hit in result.get("offsets") or []:
            offsets.append(hit.get("offset"))
    return [
        {"check": "sig_scan.match_count", "ok": len(offsets) == 1,
         "detail": "planted 1 wildcard pattern, tool found %d" % len(offsets)},
        {"check": "sig_scan.offset", "ok": offsets[:1] == [0x20],
         "detail": "got %r, planted at 0x20" % (offsets[:1],)},
    ]


def check_bindiff(path):
    """two files one byte apart must report exactly that one byte"""
    original = bytearray(b"\x00" * 128)
    original[0x40] = 0xDE
    patched = bytearray(original)
    patched[0x40] = 0x41
    a, b = path + ".orig", path + ".patch"
    with open(a, "wb") as fh:
        fh.write(bytes(original))
    with open(b, "wb") as fh:
        fh.write(bytes(patched))
    data, err = run_tool(os.path.join(TOOLS, "bindiff", "bindiff_lite.py"),
                         a, (b, "--json"))
    for leftover in (a, b):
        try:
            os.remove(leftover)
        except OSError:
            pass
    if data is None:
        return [{"check": "bindiff ran", "ok": False, "detail": err}]
    return [
        {"check": "bindiff.changed_bytes", "ok": data.get("total_bytes_changed") == 1,
         "detail": "got %r, changed exactly 1 byte" % (data.get("total_bytes_changed"),)},
        {"check": "bindiff.diff_count", "ok": (data.get("diff_count") or 0) >= 1,
         "detail": "got %r" % (data.get("diff_count"),)},
    ]


def check_shellcode(_path):
    """90 c3 is nop then ret on x86-64 - nothing to interpret"""
    data, err = run_tool(os.path.join(TOOLS, "shellcode_lab", "shellcode_lab.py"),
                         "", ("--hex", "90c3", "--arch", "x64", "--json"))
    if data is None:
        return [{"check": "shellcode_lab ran", "ok": False, "detail": err}]
    mnemonics = [i.get("mnemonic") for i in (data.get("instructions") or [])]
    return [{"check": "shellcode_lab.decode", "ok": mnemonics == ["nop", "ret"],
             "detail": "got %r, want ['nop', 'ret']" % (mnemonics,)}]


def check_blobread(_path):
    """base64 of 'supertool' must decode to 'supertool'"""
    import base64
    wanted = "supertool"
    encoded = base64.b64encode(wanted.encode()).decode()
    env_python = PYTHON
    try:
        proc = subprocess.run([env_python, os.path.join(TOOLS, "blobread", "blobread.py"),
                               encoded, "-t", "base64"],
                              capture_output=True, text=True, errors="replace",
                              encoding="utf-8", timeout=120, cwd=ROOT,
                              stdin=subprocess.DEVNULL)
    except Exception as exc:
        return [{"check": "blobread ran", "ok": False, "detail": repr(exc)}]
    blob = (proc.stdout or "") + (proc.stderr or "")
    return [{"check": "blobread.decode", "ok": wanted in blob,
             "detail": "decoded %r, want %r in the output" % (wanted, wanted)}]


def check_anti_debug(path):
    """the fixture imports IsDebuggerPresent, so the profiler must name it"""
    data, err = run_tool(os.path.join(TOOLS, "anti_debug_lab", "anti_debug_lab.py"),
                         path)
    if data is None:
        return [{"check": "anti_debug_lab ran", "ok": False, "detail": err}]
    blob = json.dumps(data.get("findings") or data).upper()
    return [
        {"check": "anti_debug.detects_import", "ok": "ISDEBUGGERPRESENT" in blob,
         "detail": "imported IsDebuggerPresent, tool said: %s" % (
             [f.get("technique") or f.get("name") for f in
              (data.get("findings") or [])][:4],)},
        {"check": "anti_debug.category", "ok": bool(data.get("by_category")),
         "detail": "categories: %r" % (list(data.get("by_category") or {})[:4],)},
    ]


def main():
    ap = argparse.ArgumentParser(description="fixture-based correctness checks")
    ap.add_argument("--json", action="store_true", help="machine readable output")
    ap.add_argument("--keep", action="store_true", help="keep the fixtures on disk")
    args = ap.parse_args()

    workdir = tempfile.mkdtemp(prefix="st_correct_")
    pe_path = os.path.join(workdir, "fixture.exe")
    crypto_path = os.path.join(workdir, "crypto_blob.bin")
    entropy_path = os.path.join(workdir, "entropy_blob.bin")
    with open(pe_path, "wb") as fh:
        fh.write(build_pe())
    with open(crypto_path, "wb") as fh:
        fh.write(build_crypto_blob())
    entropy_blob = build_entropy_blob()
    with open(entropy_path, "wb") as fh:
        fh.write(entropy_blob)

    rows = (check_pe(pe_path) + check_crypto(crypto_path) +
            check_entropy(entropy_path, entropy_blob) +
            check_sig_scan(workdir) + check_patch_builder(workdir) +
            check_bindiff(entropy_path) +
            check_shellcode(entropy_path) + check_blobread(entropy_path) +
            check_anti_debug(pe_path))
    failed = [r for r in rows if not r["ok"]]

    if args.json:
        print(json.dumps({"fixtures": {"pe": pe_path, "crypto": crypto_path,
                                       "entropy": entropy_path},
                          "rows": rows, "failed": len(failed)}, indent=1))
    else:
        print("fixtures: %s" % workdir)
        print()
        for r in rows:
            print("  [%s] %-26s %s" % ("ok" if r["ok"] else "FAIL",
                                       r["check"], r["detail"]))
        print()
        print("%d checks, %d failed" % (len(rows), len(failed)))

    if not args.keep:
        for path in (pe_path, crypto_path, entropy_path):
            try:
                os.remove(path)
            except OSError:
                pass
        try:
            os.rmdir(workdir)
        except OSError:
            pass
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
