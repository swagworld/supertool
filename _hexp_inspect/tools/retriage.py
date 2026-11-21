#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
retriage.py - reverse-engineering triage for arbitrary files.

Point it at a file (or a directory) and it breaks the thing down:

  identity   size, hashes, magic-byte format ID, overall entropy
  layout     entropy map, section/segment tables, archive listings
  headers    PE / ELF / Mach-O / ZIP / pyc / SQLite / PDF structure
  symbols    PE imports + exports (suspicious APIs flagged), ELF DT_NEEDED,
             PDB path out of the debug directory, VS_VERSIONINFO strings
  content    classified strings - URLs, hosts, IPs, paths, registry keys,
             GUIDs, JWTs, PEM blocks, base64/hex blobs, secret-looking keys
  signals    packer / runtime fingerprints (UPX, PyInstaller, Nuitka, PyArmor,
             .NET, VMProtect...), anti-debug + capability keyword hits
  embedded   carve scan for files hidden at non-zero offsets

Stdlib only. Strictly read-only toward the target: it never writes to,
executes, or unpacks the file it is analysing (--carve writes copies of
carved regions into a separate output directory).

  python retriage.py TARGET [TARGET ...] [options]
"""

import argparse
import hashlib
import json
import math
import mmap
import os
import re
import struct
import sys
import zipfile
from collections import Counter

VERSION = "1.0"
MMAP_THRESHOLD = 96 * 1024 * 1024

# --------------------------------------------------------------------------
# signatures
# --------------------------------------------------------------------------

SIGS = [
    (0, b"MZ", "PE/DOS executable"),
    (0, b"\x7fELF", "ELF"),
    (0, b"\xcf\xfa\xed\xfe", "Mach-O 64-bit"),
    (0, b"\xce\xfa\xed\xfe", "Mach-O 32-bit"),
    (0, b"\xca\xfe\xba\xbe", "Java class / Mach-O universal"),
    (0, b"dex\n", "Android DEX"),
    (0, b"PK\x03\x04", "ZIP container"),
    (0, b"PK\x05\x06", "ZIP (empty)"),
    (0, b"PK\x07\x08", "ZIP (spanned)"),
    (0, b"Rar!\x1a\x07", "RAR"),
    (0, b"7z\xbc\xaf\x27\x1c", "7-Zip"),
    (0, b"\x1f\x8b", "gzip"),
    (0, b"BZh", "bzip2"),
    (0, b"\xfd7zXZ\x00", "xz"),
    (0, b"\x28\xb5\x2f\xfd", "zstd"),
    (0, b"\x04\x22\x4d\x18", "lz4"),
    (0, b"MSCF", "MS Cabinet"),
    (0, b"ITSF", "MS CHM help"),
    (0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE2 (doc/xls/msi)"),
    (0, b"!<arch>\n", "ar archive (.deb/.lib/.a)"),
    (257, b"ustar", "tar archive"),
    (0, b"\xed\xab\xee\xdb", "RPM package"),
    (0, b"regf", "Windows registry hive"),
    (0, b"SQLite format 3\x00", "SQLite database"),
    (0, b"%PDF-", "PDF"),
    (0, b"\x89PNG\r\n\x1a\n", "PNG"),
    (0, b"\xff\xd8\xff", "JPEG"),
    (0, b"GIF8", "GIF"),
    (0, b"RIFF", "RIFF (wav/avi/webp)"),
    (0, b"OggS", "Ogg"),
    (0, b"fLaC", "FLAC"),
    (0, b"ID3", "MP3 (ID3)"),
    (4, b"ftyp", "ISO media (mp4/mov/heic)"),
    (0, b"\x1aE\xdf\xa3", "Matroska/WebM"),
    (0, b"\x00\x00\x01\x00", "Windows icon"),
    (0, b"-----BEGIN", "PEM text block"),
    (0, b"\x30\x82", "DER / ASN.1 SEQUENCE"),
    (0, b"HEXPYRION", "HEXPYRION NBC record"),
    (0, b"\xef\xbb\xbf", "UTF-8 text (BOM)"),
    (0, b"\xff\xfe", "UTF-16LE text (BOM)"),
    (0, b"\xfe\xff", "UTF-16BE text (BOM)"),
]

# signatures worth hunting for at non-zero offsets: (magic, label, min_bytes)
CARVE_SIGS = [
    (b"\x89PNG\r\n\x1a\n", "png", 100),
    (b"PK\x03\x04", "zip", 100),
    (b"%PDF-", "pdf", 400),
    (b"\x1f\x8b\x08", "gz", 40),
    (b"7z\xbc\xaf\x27\x1c", "7z", 64),
    (b"Rar!\x1a\x07", "rar", 64),
    (b"\xfd7zXZ\x00", "xz", 64),
    (b"BZh9", "bz2", 64),
    (b"\x7fELF", "elf", 128),
    (b"SQLite format 3\x00", "sqlite", 512),
    (b"MSCF", "cab", 64),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole2", 512),
    (b"MZ", "pe", 128),
]

PYC_MAGIC = {
    62211: "2.7", 3000: "3.0", 3131: "3.0", 3151: "3.1", 3160: "3.2",
    3190: "3.3", 3230: "3.3", 3250: "3.4", 3310: "3.4", 3320: "3.5",
    3350: "3.5", 3351: "3.5", 3360: "3.6", 3361: "3.6", 3379: "3.6",
    3390: "3.7", 3394: "3.7", 3400: "3.8", 3413: "3.8", 3420: "3.9",
    3425: "3.9", 3430: "3.10", 3439: "3.10", 3450: "3.11", 3495: "3.11",
    3500: "3.12", 3531: "3.12", 3550: "3.13", 3571: "3.13", 3600: "3.14",
}

PE_MACHINE = {
    0x014c: "x86", 0x0200: "IA64", 0x8664: "x86-64", 0x01c0: "ARM",
    0x01c4: "ARMv7 (Thumb-2)", 0xaa64: "ARM64", 0x0166: "MIPS",
    0x5032: "RISC-V32", 0x5064: "RISC-V64", 0x0ebc: "EFI byte code",
}

PE_SUBSYSTEM = {
    0: "unknown", 1: "native", 2: "GUI", 3: "console", 5: "OS/2", 7: "POSIX",
    9: "Windows CE", 10: "EFI application", 11: "EFI boot driver",
    12: "EFI runtime driver", 13: "EFI ROM", 14: "Xbox", 16: "boot application",
}

PE_DIRS = [
    "export", "import", "resource", "exception", "certificate", "basereloc",
    "debug", "architecture", "globalptr", "tls", "load_config", "bound_import",
    "iat", "delay_import", "clr_runtime", "reserved",
]

ELF_MACHINE = {
    0x03: "x86", 0x28: "ARM", 0x3e: "x86-64", 0xb7: "AArch64", 0x08: "MIPS",
    0x14: "PowerPC", 0x15: "PowerPC64", 0xf3: "RISC-V", 0x02: "SPARC",
}

ELF_TYPE = {1: "REL (object)", 2: "EXEC (executable)", 3: "DYN (shared/PIE)", 4: "CORE"}

# --------------------------------------------------------------------------
# fingerprints
# --------------------------------------------------------------------------

BYTE_FINGERPRINTS = [
    (b"UPX!", "UPX packed"),
    (b"MEI\x0c\x0b\x0a\x0b\x0e", "PyInstaller archive (MEI cookie)"),
    (b"pyi-windows-manifest-filename", "PyInstaller bootloader"),
    (b"_MEIPASS", "PyInstaller runtime"),
    (b"Nuitka", "Nuitka-compiled"),
    (b"__compiled__", "Nuitka-compiled (module marker)"),
    (b"pyarmor", "PyArmor obfuscation"),
    (b"__pyarmor__", "PyArmor obfuscation"),
    (b"py2exe", "py2exe"),
    (b"cx_Freeze", "cx_Freeze"),
    (b".vmp0", "VMProtect"),
    (b"Themida", "Themida/WinLicense"),
    (b".enigma", "Enigma Protector"),
    (b"ASPack", "ASPack"),
    (b"Electron", "Electron app"),
    (b"go.buildid", "Go binary"),
    (b"rustc/", "Rust binary"),
    (b"BorlandDelphi", "Delphi"),
    (b"AutoIt", "AutoIt script"),
    (b"NBC/3", "HEXPYRION NBC record v3"),
]

SUSPECT_APIS = {
    "VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "WriteProcessMemory",
    "ReadProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection",
    "QueueUserAPC", "SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState",
    "GetKeyboardState", "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
    "NtQueryInformationProcess", "OutputDebugStringA", "GetTickCount",
    "OpenProcess", "EnumProcesses", "Process32First", "Process32Next",
    "CreateToolhelp32Snapshot", "AdjustTokenPrivileges", "OpenProcessToken",
    "LoadLibraryA", "LoadLibraryW", "GetProcAddress", "WinExec",
    "ShellExecuteA", "ShellExecuteW", "CreateProcessA", "CreateProcessW",
    "URLDownloadToFileA", "URLDownloadToFileW", "InternetOpenA", "InternetOpenUrlA",
    "WinHttpOpen", "WinHttpConnect", "HttpSendRequestA", "socket", "connect",
    "RegSetValueExA", "RegSetValueExW", "RegCreateKeyExA", "CryptEncrypt",
    "CryptDecrypt", "CryptGenKey", "BCryptEncrypt", "CryptAcquireContextA",
    "GetForegroundWindow", "BitBlt", "keybd_event", "mouse_event", "SendInput",
    "FindWindowA", "FindWindowW", "SetThreadContext", "DeviceIoControl",
    "GetVolumeInformationA", "GetVolumeInformationW", "GetSystemFirmwareTable",
}

KEYWORD_GROUPS = [
    ("crypto", [
        "aes", "rsa", "ed25519", "curve25519", "sha256", "sha512", "hmac",
        "chacha", "poly1305", "scrypt", "pbkdf2", "bcrypt", "argon2", "cipher",
        "encrypt", "decrypt", "x509", "pkcs", "nonce", "salt", "signature",
        "privatekey", "private_key", "publickey", "public_key",
    ]),
    ("auth/licensing", [
        "license", "licence", "activation", "serial", "hwid", "machine_id",
        "machineid", "entitlement", "subscription", "trial", "expire",
        "oauth", "bearer", "refresh_token", "access_token", "client_secret",
        "client_id", "api_key", "apikey", "password", "passwd", "credential",
        "session_token", "jwt", "lease",
    ]),
    ("anti-analysis", [
        "isdebuggerpresent", "checkremotedebugger", "ntqueryinformationprocess",
        "outputdebugstring", "vmware", "virtualbox", "vbox", "qemu", "sandbox",
        "x64dbg", "ollydbg", "ida64", "wireshark", "procmon", "processhacker",
        "hypervisor", "rdtsc", "anti_debug", "antidebug",
    ]),
    ("network", [
        "http://", "https://", "websocket", "ws://", "wss://", "socket",
        "winhttp", "wininet", "curl", "requests", "urllib", "grpc", "dns",
        "proxy", "user-agent", "api/v1", "api/v2", "/v1/", "/v2/",
    ]),
    ("persistence/system", [
        "currentversion\\run", "schtasks", "createservice", "regsetvalue",
        "startup", "appdata", "programdata", "\\temp\\", "%userprofile%",
        "cmd.exe", "powershell", "rundll32", "wscript", "taskkill", "sc.exe",
    ]),
    ("automation/input", [
        "sendinput", "keybd_event", "mouse_event", "getasynckeystate",
        "screenshot", "bitblt", "pyautogui", "opencv", "ocr", "template_match",
        "vgamepad", "xinput", "dualsense", "remote play", "vigem",
    ]),
]

# --------------------------------------------------------------------------
# string classifiers
# --------------------------------------------------------------------------

TLDS = ("com|net|org|io|dev|app|xyz|ru|cn|co|me|gg|sh|to|cc|info|biz|online|"
        "site|link|fun|club|top|live|store|tech|cloud|ai|so|is|it|de|uk|fr|jp|"
        "kr|in|us|tv|pw|vip|win|lol|edu|gov|local")

CLASSIFIERS = [
    ("urls",       re.compile(r"\b(?:https?|ftp|ws|wss)://[^\s\"'<>\\)\]]{4,}")),
    ("hosts",      re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:" + TLDS + r")\b")),
    ("ips",        re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b")),
    ("emails",     re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("win_paths",  re.compile(r"[A-Za-z]:\\\\?[^\s\"'<>|*?\r\n]{3,}")),
    ("unix_paths", re.compile(r"(?:/(?:usr|etc|var|opt|home|tmp|bin|lib|proc|dev)/)[^\s\"'<>|*?\r\n]{2,}")),
    ("registry",   re.compile(r"(?:HKEY_[A-Z_]+|HKLM|HKCU|SOFTWARE\\\\?[A-Za-z])[^\s\"'\r\n]{0,120}")),
    ("guids",      re.compile(r"\{?[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\}?")),
    ("jwts",       re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}")),
    ("pem",        re.compile(r"-----BEGIN [A-Z0-9 ]+-----")),
    ("secrets",    re.compile(r"\b(?:sk|pk|rk|api|key|tok|ghp|xox[abps])[-_][A-Za-z0-9_-]{16,}\b")),
    ("sql",        re.compile(r"\b(?:SELECT\s+[\w*,\s]+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|CREATE\s+TABLE)\b", re.I)),
    ("fmt_strings", re.compile(r"%(?:\d+\$)?[-+ #0]?[\d*]*(?:\.[\d*]+)?(?:hh|h|ll|l|L|z|j|t)?[diouxXeEfgGaAcspn%]")),
    ("b64_blobs",  re.compile(r"\b[A-Za-z0-9+/]{48,}={0,2}")),
    ("hex_blobs",  re.compile(r"\b[0-9a-fA-F]{40,}\b")),
]

NOISY = {"fmt_strings", "b64_blobs", "hex_blobs", "hosts", "unix_paths"}

RAMP = " .:-=+*#%@"


# --------------------------------------------------------------------------
# small helpers
# --------------------------------------------------------------------------

def human(n):
    n = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if unit == "B" and n < 1024:
            return "%d B" % n
        if n < 1024 or unit == "TiB":
            return "%.1f %s" % (n, unit)
        n /= 1024.0


def entropy_counts(counts, total):
    if not total:
        return 0.0
    h = 0.0
    for c in counts:
        if c:
            p = c / total
            h -= p * math.log2(p)
    return h


def buf_entropy(buf):
    if not buf:
        return 0.0
    c = Counter(buf)
    return entropy_counts(c.values(), len(buf))


def entropy_verdict(h):
    if h >= 7.8:
        return "encrypted / compressed / packed"
    if h >= 7.0:
        return "compressed or packed regions likely"
    if h >= 6.0:
        return "mixed binary"
    if h >= 4.5:
        return "code or structured binary"
    if h >= 3.0:
        return "text-like"
    return "very repetitive / sparse"


def hexdump(buf, base=0, width=16):
    out = []
    for i in range(0, len(buf), width):
        chunk = bytes(buf[i:i + width])
        hx = " ".join("%02x" % b for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        out.append("  %08x  %-*s  |%s|" % (base + i, width * 3 - 1, hx, asc))
    return "\n".join(out)


def read_cstr(data, off, limit=512):
    if off is None or off < 0 or off >= len(data):
        return ""
    end = data.find(b"\x00", off, min(off + limit, len(data)))
    if end < 0:
        return ""
    try:
        return bytes(data[off:end]).decode("utf-8", "replace")
    except Exception:
        return ""


def u8(d, o):
    return d[o]


def u16(d, o):
    return struct.unpack_from("<H", d, o)[0]


def u32(d, o):
    return struct.unpack_from("<I", d, o)[0]


def u64(d, o):
    return struct.unpack_from("<Q", d, o)[0]


def truncate(seq, limit, full):
    seq = list(seq)
    if full or len(seq) <= limit:
        return seq, 0
    return seq[:limit], len(seq) - limit


def _fmt_time(ts):
    import datetime
    try:
        return datetime.datetime.utcfromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        return "invalid (%s)" % ts


# --------------------------------------------------------------------------
# identity / layout
# --------------------------------------------------------------------------

def identify(data, path):
    hits = []
    for off, magic, label in SIGS:
        if len(data) >= off + len(magic) and bytes(data[off:off + len(magic)]) == magic:
            hits.append(label)
    ext = os.path.splitext(path)[1].lower()
    if ext in (".pyc", ".pyo"):
        hits.insert(0, "Python bytecode (.pyc)")
    if not hits:
        kind = text_kind(bytes(data[:8192]))
        if kind:
            hits.append(kind)
        elif len(data) > 4 and bytes(data[2:4]) == b"\r\n":
            hits.append("Python bytecode (.pyc)")
        else:
            hits.append("unknown / raw data")
    return hits


def text_kind(head):
    """Classify a byte sample as text, tolerating non-ASCII UTF-8. None if binary."""
    if not head:
        return None
    if b"\x00" in head:
        return None
    try:
        decoded = head.decode("utf-8")
    except UnicodeDecodeError:
        # a multi-byte sequence may straddle the sample boundary; retry trimmed
        try:
            decoded = head[:-4].decode("utf-8")
        except UnicodeDecodeError:
            return None
    if not decoded:
        return None
    printable = sum(1 for c in decoded if c.isprintable() or c in "\t\r\n")
    if printable / len(decoded) < 0.95:
        return None
    return "plain text / source" if head.isascii() else "UTF-8 text"


def hashes(fh):
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    fh.seek(0)
    while True:
        block = fh.read(1 << 20)
        if not block:
            break
        md5.update(block)
        sha1.update(block)
        sha256.update(block)
    return {"md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest()}


def entropy_profile(data, cells=64):
    size = len(data)
    if size == 0:
        return 0.0, "", 0, []
    step = max(1, size // cells)
    total = Counter()
    per_cell = []
    for start in range(0, size, step):
        chunk = bytes(data[start:start + step])
        if not chunk:
            break
        c = Counter(chunk)
        total.update(c)
        per_cell.append(entropy_counts(c.values(), len(chunk)))
    overall = entropy_counts(total.values(), size)
    bar = "".join(RAMP[min(len(RAMP) - 1, int(h / 8.0 * len(RAMP)))] for h in per_cell)
    return overall, bar, step, per_cell


# --------------------------------------------------------------------------
# PE
# --------------------------------------------------------------------------

def parse_pe(data):
    if len(data) < 0x40 or bytes(data[:2]) != b"MZ":
        return None
    pe = {"warnings": []}
    try:
        e_lfanew = u32(data, 0x3C)
        if e_lfanew <= 0 or e_lfanew + 24 > len(data) or bytes(data[e_lfanew:e_lfanew + 4]) != b"PE\x00\x00":
            pe["warnings"].append("DOS stub present but no PE header (DOS-only or corrupt)")
            return pe
        coff = e_lfanew + 4
        machine = u16(data, coff)
        nsec = u16(data, coff + 2)
        timestamp = u32(data, coff + 4)
        opt_size = u16(data, coff + 16)
        chars = u16(data, coff + 18)
        opt = coff + 20
        magic = u16(data, opt)
        plus = magic == 0x20B

        pe["format"] = "PE32+" if plus else ("PE32" if magic == 0x10B else "PE/0x%04x" % magic)
        pe["machine"] = PE_MACHINE.get(machine, "0x%04x" % machine)
        pe["timestamp"] = timestamp
        pe["timestamp_utc"] = _fmt_time(timestamp)
        pe["is_dll"] = bool(chars & 0x2000)
        pe["characteristics"] = "0x%04x%s" % (chars, " (DLL)" if chars & 0x2000 else "")
        pe["entry_rva"] = u32(data, opt + 16)
        pe["image_base"] = u64(data, opt + 24) if plus else u32(data, opt + 28)
        pe["size_of_image"] = u32(data, opt + 56)
        subsys = u16(data, opt + 68)
        pe["subsystem"] = PE_SUBSYSTEM.get(subsys, "0x%04x" % subsys)
        dllchar = u16(data, opt + 70)
        pe["mitigations"] = [n for bit, n in (
            (0x0020, "HIGH_ENTROPY_VA"), (0x0040, "ASLR"), (0x0100, "DEP/NX"),
            (0x0400, "NO_SEH"), (0x4000, "CFG"),
        ) if dllchar & bit]

        ndirs_off = opt + (108 if plus else 92)
        ndirs = min(16, u32(data, ndirs_off))
        base = ndirs_off + 4
        dirs = [(u32(data, base + i * 8), u32(data, base + i * 8 + 4)) for i in range(ndirs)]
        pe["directories"] = {PE_DIRS[i]: {"rva": r, "size": s}
                             for i, (r, s) in enumerate(dirs) if r or s}

        sec_off = opt + opt_size
        sections = []
        for i in range(min(nsec, 96)):
            o = sec_off + i * 40
            if o + 40 > len(data):
                pe["warnings"].append("section table truncated at entry %d" % i)
                break
            name = bytes(data[o:o + 8]).rstrip(b"\x00").decode("latin-1", "replace")
            vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", data, o + 8)
            scharx = u32(data, o + 36)
            body = bytes(data[rawptr:rawptr + min(rawsize, 8 << 20)]) if rawptr < len(data) else b""
            flags = "".join(c for bit, c in ((0x20000000, "x"), (0x40000000, "r"),
                                             (0x80000000, "w"), (0x00000020, "C"),
                                             (0x00000040, "I"), (0x00000080, "U"))
                            if scharx & bit)
            sections.append({
                "name": name, "vaddr": vaddr, "vsize": vsize,
                "raw_ptr": rawptr, "raw_size": rawsize, "flags": flags,
                "entropy": round(buf_entropy(body), 2) if body else 0.0,
            })
        pe["sections"] = sections

        pe["imports"] = _pe_imports(data, sections, dirs, plus, pe)
        pe["exports"] = _pe_exports(data, sections, dirs)
        pe["pdb"] = _pe_pdb(data, sections, dirs)
        pe["version_info"] = _pe_version_info(data)

        end_of_sections = max([s["raw_ptr"] + s["raw_size"] for s in sections if s["raw_size"]] or [0])
        # The certificate directory's "RVA" is a raw file offset. The Authenticode
        # blob lives after the sections, so it is not an appended payload.
        cert_off, cert_size = dirs[4] if len(dirs) > 4 else (0, 0)
        ov_start, ov_end = end_of_sections, len(data)
        if cert_off and cert_size and ov_start <= cert_off < ov_end:
            pe["authenticode"] = {"offset": cert_off, "size": cert_size}
            if cert_off == ov_start:
                ov_start = min(ov_end, cert_off + cert_size)
        if end_of_sections and ov_end > ov_start:
            ov = bytes(data[ov_start:ov_start + (4 << 20)])
            pe["overlay"] = {
                "offset": ov_start,
                "size": ov_end - ov_start,
                "entropy": round(buf_entropy(ov), 2),
            }
    except Exception as exc:  # malformed headers are normal in RE work
        pe["warnings"].append("parse aborted: %s: %s" % (type(exc).__name__, exc))
    return pe


def _rva2off(sections, rva):
    for s in sections:
        span = max(s["vsize"], s["raw_size"])
        if s["vaddr"] <= rva < s["vaddr"] + span:
            return s["raw_ptr"] + (rva - s["vaddr"])
    return None


def _pe_imports(data, sections, dirs, plus, pe):
    out = []
    if len(dirs) < 2 or not dirs[1][0]:
        return out
    off = _rva2off(sections, dirs[1][0])
    if off is None:
        pe["warnings"].append("import directory RVA not mapped to any section")
        return out
    for i in range(512):
        o = off + i * 20
        if o + 20 > len(data):
            break
        oft, _ts, _fwd, name_rva, ft = struct.unpack_from("<IIIII", data, o)
        if not (oft or name_rva or ft):
            break
        noff = _rva2off(sections, name_rva)
        dll = read_cstr(data, noff, 128) if noff is not None else "<rva 0x%x>" % name_rva
        funcs = []
        thunk_rva = oft or ft
        toff = _rva2off(sections, thunk_rva) if thunk_rva else None
        if toff is not None:
            width = 8 if plus else 4
            flag = (1 << 63) if plus else (1 << 31)
            for j in range(4096):
                to = toff + j * width
                if to + width > len(data):
                    break
                val = u64(data, to) if plus else u32(data, to)
                if not val:
                    break
                if val & flag:
                    funcs.append("#%d" % (val & 0xFFFF))
                else:
                    fo = _rva2off(sections, val)
                    funcs.append(read_cstr(data, fo + 2, 128) if fo is not None else "<0x%x>" % val)
        out.append({"dll": dll, "functions": funcs})
    return out


def _pe_exports(data, sections, dirs):
    out = {"name": None, "symbols": []}
    if len(dirs) < 1 or not dirs[0][0]:
        return out
    off = _rva2off(sections, dirs[0][0])
    if off is None or off + 40 > len(data):
        return out
    name_rva = u32(data, off + 12)
    nnames = u32(data, off + 24)
    names_rva = u32(data, off + 32)
    out["name"] = read_cstr(data, _rva2off(sections, name_rva), 128)
    ao = _rva2off(sections, names_rva) if names_rva else None
    if ao is not None:
        for i in range(min(nnames, 4096)):
            if ao + i * 4 + 4 > len(data):
                break
            sym = read_cstr(data, _rva2off(sections, u32(data, ao + i * 4)), 128)
            if sym:
                out["symbols"].append(sym)
    return out


def _pe_pdb(data, sections, dirs):
    if len(dirs) < 7 or not dirs[6][0]:
        return None
    off = _rva2off(sections, dirs[6][0])
    if off is None:
        return None
    count = max(1, dirs[6][1] // 28)
    for i in range(min(count, 32)):
        o = off + i * 28
        if o + 28 > len(data):
            break
        dtype = u32(data, o + 12)
        raw_ptr = u32(data, o + 24)
        if dtype == 2 and raw_ptr and raw_ptr + 24 < len(data):
            if bytes(data[raw_ptr:raw_ptr + 4]) == b"RSDS":
                return read_cstr(data, raw_ptr + 24, 512)
    return None


VERSION_KEYS = ("CompanyName", "FileDescription", "FileVersion", "InternalName",
                "LegalCopyright", "OriginalFilename", "ProductName", "ProductVersion")


def _pe_version_info(data):
    info = {}
    window = bytes(data[:min(len(data), 64 << 20)])
    for key in VERSION_KEYS:
        needle = key.encode("utf-16-le")
        pos = window.find(needle)
        if pos < 0:
            continue
        p = pos + len(needle)
        while p + 1 < len(window) and window[p:p + 2] == b"\x00\x00":
            p += 2
        end = p
        while end + 1 < len(window) and window[end:end + 2] != b"\x00\x00":
            end += 2
        val = window[p:end].decode("utf-16-le", "replace").strip()
        if val and len(val) < 200:
            info[key] = val
    return info


# --------------------------------------------------------------------------
# ELF
# --------------------------------------------------------------------------

def parse_elf(data):
    if len(data) < 64 or bytes(data[:4]) != b"\x7fELF":
        return None
    e = {"warnings": []}
    try:
        cls = u8(data, 4)
        little = u8(data, 5) == 1
        fmt = "<" if little else ">"
        e["class"] = "64-bit" if cls == 2 else "32-bit"
        e["endian"] = "little" if little else "big"
        e["type"] = ELF_TYPE.get(struct.unpack_from(fmt + "H", data, 16)[0], "?")
        e["machine"] = ELF_MACHINE.get(struct.unpack_from(fmt + "H", data, 18)[0], "?")
        if cls == 2:
            entry, _phoff, shoff = struct.unpack_from(fmt + "QQQ", data, 24)
            _phent, _phnum, shentsize, shnum, shstrndx = struct.unpack_from(fmt + "HHHHH", data, 54)
        else:
            entry, _phoff, shoff = struct.unpack_from(fmt + "III", data, 24)
            _phent, _phnum, shentsize, shnum, shstrndx = struct.unpack_from(fmt + "HHHHH", data, 42)
        e["entry"] = entry

        shdrs = []
        if shoff and shnum and shoff + shnum * shentsize <= len(data):
            for i in range(min(shnum, 128)):
                o = shoff + i * shentsize
                if cls == 2:
                    nameoff, stype, flags, addr, offset, size = struct.unpack_from(fmt + "IIQQQQ", data, o)
                else:
                    nameoff, stype, flags, addr, offset, size = struct.unpack_from(fmt + "IIIIII", data, o)
                shdrs.append({"nameoff": nameoff, "type": stype, "addr": addr,
                              "offset": offset, "size": size, "flags": flags})
            if shstrndx < len(shdrs):
                strtab = shdrs[shstrndx]["offset"]
                for s in shdrs:
                    s["name"] = read_cstr(data, strtab + s["nameoff"], 128)
            for s in shdrs:
                body = b"" if s["type"] == 8 else bytes(data[s["offset"]:s["offset"] + min(s["size"], 4 << 20)])
                s["entropy"] = round(buf_entropy(body), 2) if body else 0.0
        e["sections"] = [{"name": s.get("name", "?"), "addr": s["addr"], "offset": s["offset"],
                          "size": s["size"], "entropy": s.get("entropy", 0.0)} for s in shdrs]

        dyn = next((s for s in shdrs if s.get("name") == ".dynamic"), None)
        dstr = next((s for s in shdrs if s.get("name") == ".dynstr"), None)
        needed = []
        if dyn and dstr:
            width = 16 if cls == 2 else 8
            pack = fmt + ("qQ" if cls == 2 else "iI")
            for i in range(dyn["size"] // width):
                tag, val = struct.unpack_from(pack, data, dyn["offset"] + i * width)
                if tag == 0:
                    break
                if tag == 1:
                    needed.append(read_cstr(data, dstr["offset"] + val, 256))
        e["needed"] = needed
    except Exception as exc:
        e["warnings"].append("parse aborted: %s: %s" % (type(exc).__name__, exc))
    return e


# --------------------------------------------------------------------------
# containers / bytecode / misc formats
# --------------------------------------------------------------------------

def parse_zip(path, data):
    if len(data) < 4 or bytes(data[:2]) != b"PK":
        return None
    z = {"entries": [], "flavour": None, "warnings": [], "nested": []}
    try:
        with zipfile.ZipFile(path) as zf:
            infos = zf.infolist()
            z["count"] = len(infos)
            for info in infos[:5000]:
                z["entries"].append({
                    "name": info.filename, "size": info.file_size,
                    "packed": info.compress_size, "crc": "%08x" % (info.CRC & 0xFFFFFFFF),
                    "date": "%04d-%02d-%02d" % info.date_time[:3],
                })
            joined = "\n".join(i.filename for i in infos[:5000])
            for marker, flavour in (
                ("AndroidManifest.xml", "Android APK"),
                ("classes.dex", "Android APK"),
                ("resources.arsc", "Android APK"),
                ("META-INF/MANIFEST.MF", "Java JAR"),
                (".dist-info/", "Python wheel"),
                ("[Content_Types].xml", "OOXML (docx/xlsx/pptx)"),
                ("PYZ-00.pyz", "PyInstaller PYZ"),
                ("app.asar", "Electron"),
            ):
                if marker in joined:
                    z["flavour"] = flavour
                    break
            for info in infos[:400]:
                if info.file_size == 0 or info.file_size > 64 << 20:
                    continue
                try:
                    with zf.open(info) as fh:
                        head = fh.read(16)
                except Exception:
                    continue
                for off, magic, label in SIGS:
                    if off == 0 and head.startswith(magic) and label not in (
                            "UTF-8 text (BOM)", "DER / ASN.1 SEQUENCE", "UTF-16LE text (BOM)"):
                        z["nested"].append({"name": info.filename, "type": label})
                        break
    except zipfile.BadZipFile as exc:
        z["warnings"].append("not a readable zip: %s" % exc)
    except Exception as exc:
        z["warnings"].append("%s: %s" % (type(exc).__name__, exc))
    return z


def parse_pyc(data, path):
    ext = os.path.splitext(path)[1].lower()
    if len(data) < 16:
        return None
    if ext not in (".pyc", ".pyo") and bytes(data[2:4]) != b"\r\n":
        return None
    magic = u16(data, 0)
    p = {"magic": magic, "python": PYC_MAGIC.get(magic, "unknown"), "warnings": []}
    flags = u32(data, 4)
    p["flags"] = flags
    p["mode"] = "hash-based" if flags & 0x1 else "timestamp"
    if not flags & 0x1:
        p["source_mtime"] = _fmt_time(u32(data, 8))
        p["source_size"] = u32(data, 12)
    try:
        import importlib.util
        host = u16(importlib.util.MAGIC_NUMBER, 0)
    except Exception:
        host = -1
    if magic != host:
        p["warnings"].append(
            "magic %d != this interpreter's %d - marshal/dis skipped "
            "(run under Python %s to disassemble)" % (magic, host, p["python"]))
        return p
    try:
        import dis
        import marshal
        code = marshal.loads(bytes(data[16:]))
        p["module_consts"] = [c for c in code.co_consts if isinstance(c, str)][:40]
        p["names"] = list(code.co_names)[:80]
        p["code_objects"] = [c.co_name for c in code.co_consts if hasattr(c, "co_name")][:80]
        p["disasm_head"] = ["  %-24s %s" % (ins.opname, ins.argrepr)
                            for ins in list(dis.get_instructions(code))[:200]]
    except Exception as exc:
        p["warnings"].append("marshal/dis failed: %s: %s" % (type(exc).__name__, exc))
    return p


def parse_py_source(data, path):
    if os.path.splitext(path)[1].lower() != ".py":
        return None
    import ast
    try:
        tree = ast.parse(bytes(data).decode("utf-8", "replace"))
    except SyntaxError as exc:
        return {"warnings": ["does not parse: line %s: %s" % (exc.lineno, exc.msg)]}
    except Exception as exc:
        return {"warnings": ["%s: %s" % (type(exc).__name__, exc)]}
    out = {"imports": [], "classes": [], "functions": [], "warnings": []}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out["imports"] += [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            out["imports"].append("%s (from)" % (node.module or "."))
        elif isinstance(node, ast.ClassDef):
            out["classes"].append("%s:%d" % (node.name, node.lineno))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            out["functions"].append("%s:%d" % (node.name, node.lineno))
    out["imports"] = sorted(set(out["imports"]))
    return out


def parse_sqlite(data):
    if len(data) < 100 or bytes(data[:16]) != b"SQLite format 3\x00":
        return None
    s = {"page_size": struct.unpack_from(">H", data, 16)[0],
         "encoding": {1: "UTF-8", 2: "UTF-16le", 3: "UTF-16be"}.get(
             struct.unpack_from(">I", data, 56)[0], "?"),
         "tables": []}
    window = bytes(data[:min(len(data), 32 << 20)])
    for m in re.finditer(rb"CREATE\s+(?:TABLE|VIEW|INDEX)\s+[\"'\[]?([A-Za-z_][A-Za-z0-9_]*)", window, re.I):
        name = m.group(1).decode("latin-1")
        if name not in s["tables"]:
            s["tables"].append(name)
    return s


def parse_pdf(data):
    if bytes(data[:5]) != b"%PDF-":
        return None
    head = bytes(data[:min(len(data), 32 << 20)])
    return {
        "version": bytes(data[5:8]).decode("latin-1", "replace"),
        "objects": head.count(b" obj"),
        "streams": head.count(b"stream"),
        "javascript": head.count(b"/JavaScript") + head.count(b"/JS"),
        "openaction": head.count(b"/OpenAction"),
        "embedded_files": head.count(b"/EmbeddedFile"),
        "launch": head.count(b"/Launch"),
        "encrypted": b"/Encrypt" in head,
    }


# --------------------------------------------------------------------------
# strings / signals / carving
# --------------------------------------------------------------------------

def extract_strings(data, minlen):
    asc = re.compile(rb"[\x20-\x7e\t]{%d,}" % minlen)
    wide = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % minlen)
    out, seen = [], set()
    for m in asc.finditer(data):
        s = m.group().decode("latin-1")
        if s not in seen:
            seen.add(s)
            out.append((m.start(), "a", s))
    for m in wide.finditer(data):
        s = m.group().decode("utf-16-le", "replace")
        if s not in seen:
            seen.add(s)
            out.append((m.start(), "w", s))
    out.sort(key=lambda t: t[0])
    return out


def classify_strings(strings):
    buckets = {name: [] for name, _ in CLASSIFIERS}
    seen = {name: set() for name, _ in CLASSIFIERS}
    for _off, _kind, s in strings:
        for name, rx in CLASSIFIERS:
            for m in rx.finditer(s):
                val = m.group().strip()
                if name == "ips":
                    octets = val.split(":")[0].split(".")
                    if any(int(p) > 255 for p in octets if p.isdigit()):
                        continue
                if name == "b64_blobs" and len(set(val)) < 16:
                    continue
                if len(val) > 400:
                    val = val[:400] + "..."
                if val not in seen[name]:
                    seen[name].add(val)
                    buckets[name].append(val)
    return {k: v for k, v in buckets.items() if v}


def keyword_hits(strings):
    lowered = [s.lower() for _o, _k, s in strings]
    out = {}
    for group, words in KEYWORD_GROUPS:
        found = {}
        for word in words:
            n = sum(1 for low in lowered if word in low)
            if n:
                found[word] = n
        if found:
            out[group] = dict(sorted(found.items(), key=lambda kv: -kv[1]))
    return out


def find_signals(data, report):
    signals = []
    blob = bytes(data) if len(data) <= (64 << 20) else bytes(data[:32 << 20]) + bytes(data[-(32 << 20):])
    for needle, label in BYTE_FINGERPRINTS:
        if needle in blob:
            signals.append(label)

    pe = report.get("pe")
    if pe and pe.get("sections"):
        names = [s["name"] for s in pe["sections"]]
        if any(n.startswith("UPX") for n in names):
            signals.append("UPX section names (UPX0/UPX1)")
        if any(n in (".vmp0", ".vmp1", ".vmp2") for n in names):
            signals.append("VMProtect sections")
        if any(n in (".themida", ".winlice", ".boot") for n in names):
            signals.append("Themida/WinLicense sections")
        for s in pe["sections"]:
            if s["entropy"] >= 7.4 and s["raw_size"] > 4096:
                signals.append("section %s entropy %.2f (packed/encrypted)" % (s["name"], s["entropy"]))
        dirs = pe.get("directories", {})
        if dirs.get("clr_runtime"):
            signals.append(".NET assembly (CLR runtime directory present)")
        if dirs.get("tls"):
            signals.append("TLS callbacks present (common anti-debug hook point)")
        signals.append(
            "embedded Authenticode certificate table present" if dirs.get("certificate")
            else "no embedded Authenticode signature (may still be catalog-signed)")
        imported = sum(len(d["functions"]) for d in pe.get("imports", []))
        if imported and imported < 12:
            signals.append("only %d imported functions - resolves APIs at runtime (packed/obfuscated)" % imported)
        ov = pe.get("overlay")
        if ov and ov["size"] > 4096:
            signals.append("overlay of %s at 0x%x (entropy %.2f)%s" % (
                human(ov["size"]), ov["offset"], ov["entropy"],
                " - appended archive/installer payload" if ov["entropy"] > 6.5 else ""))
        api_hits = sorted({f for d in pe.get("imports", []) for f in d["functions"] if f in SUSPECT_APIS})
        if api_hits:
            report["suspect_apis"] = api_hits
    return sorted(set(signals))


def carve_scan(data, skip_zero=True):
    finds = []
    size = len(data)
    for magic, label, minsize in CARVE_SIGS:
        start, count = 0, 0
        while count < 200:
            pos = data.find(magic, start)
            if pos < 0:
                break
            start = pos + 1
            if skip_zero and pos == 0:
                continue
            if size - pos < minsize:
                continue
            if label == "pe":
                if pos + 0x40 > size:
                    continue
                try:
                    lfa = u32(data, pos + 0x3C)
                except Exception:
                    continue
                if lfa <= 0 or pos + lfa + 4 > size or bytes(data[pos + lfa:pos + lfa + 4]) != b"PE\x00\x00":
                    continue
            if label == "zip":
                if pos + 30 > size or u16(data, pos + 26) > 512:
                    continue
            finds.append({"offset": pos, "type": label})
            count += 1
    finds.sort(key=lambda f: f["offset"])
    return finds


def carve_extract(data, finds, outdir, limit=40):
    os.makedirs(outdir, exist_ok=True)
    written = []
    bounds = [f["offset"] for f in finds] + [len(data)]
    for i, f in enumerate(finds[:limit]):
        end = bounds[i + 1] if bounds[i + 1] > f["offset"] else len(data)
        end = min(end, f["offset"] + (64 << 20))
        dest = os.path.join(outdir, "%08x.%s" % (f["offset"], f["type"]))
        with open(dest, "wb") as fh:
            fh.write(bytes(data[f["offset"]:end]))
        written.append(dest)
    return written


# --------------------------------------------------------------------------
# driver
# --------------------------------------------------------------------------

def analyse(path, args):
    st = os.stat(path)
    report = {
        "path": os.path.abspath(path),
        "name": os.path.basename(path),
        "size": st.st_size,
        "mtime": _fmt_time(st.st_mtime),
        "tool": "retriage %s" % VERSION,
    }
    if st.st_size == 0:
        report["types"] = ["empty file"]
        return report

    fh = open(path, "rb")
    data = None
    mapped = False
    try:
        report["hashes"] = hashes(fh)
        fh.seek(0)
        if st.st_size > MMAP_THRESHOLD:
            data = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
            mapped = True
        else:
            data = fh.read()

        report["types"] = identify(data, path)
        overall, bar, step, _cells = entropy_profile(data)
        report["entropy"] = round(overall, 3)
        report["entropy_verdict"] = entropy_verdict(overall)
        report["entropy_map"] = bar
        report["entropy_cell_bytes"] = step

        for key, fn in (("pe", lambda: parse_pe(data)),
                        ("elf", lambda: parse_elf(data)),
                        ("zip", lambda: parse_zip(path, data)),
                        ("pyc", lambda: parse_pyc(data, path)),
                        ("py", lambda: parse_py_source(data, path)),
                        ("sqlite", lambda: parse_sqlite(data)),
                        ("pdf", lambda: parse_pdf(data))):
            try:
                res = fn()
            except Exception as exc:
                res = {"warnings": ["%s handler crashed: %s: %s" % (key, type(exc).__name__, exc)]}
            if res:
                report[key] = res

        strings = extract_strings(data, args.strings_min)
        report["string_count"] = len(strings)
        report["classified"] = classify_strings(strings)
        report["keywords"] = keyword_hits(strings)
        report["signals"] = find_signals(data, report)
        report["embedded"] = carve_scan(data)

        if args.hexdump:
            report["hexdump"] = hexdump(bytes(data[:args.hexdump]))
        elif "unknown / raw data" in report["types"]:
            report["hexdump"] = hexdump(bytes(data[:128]))

        if args.carve and report["embedded"]:
            outdir = os.path.join(args.out or "retriage_out", report["name"] + ".carved")
            report["carved_to"] = carve_extract(data, report["embedded"], outdir)

        if args.out:
            os.makedirs(args.out, exist_ok=True)
            spath = os.path.join(args.out, report["name"] + ".strings.txt")
            with open(spath, "w", encoding="utf-8", errors="replace") as sfh:
                for off, kind, s in strings:
                    sfh.write("%08x %s %s\n" % (off, kind, s))
            report["strings_file"] = spath
    finally:
        if mapped and data is not None:
            data.close()
        fh.close()
    return report


# --------------------------------------------------------------------------
# rendering
# --------------------------------------------------------------------------

def render(r, args):
    L = []
    add = L.append
    full = args.full

    add("=" * 78)
    add("FILE  " + r["path"])
    add("=" * 78)
    add("")
    add("[identity]")
    add("  size        %s (%s bytes)" % (human(r["size"]), format(r["size"], ",")))
    add("  type        %s" % ", ".join(r.get("types", [])))
    add("  modified    %s" % r["mtime"])
    if "hashes" in r:
        add("  md5         %s" % r["hashes"]["md5"])
        add("  sha1        %s" % r["hashes"]["sha1"])
        add("  sha256      %s" % r["hashes"]["sha256"])
    if "entropy" in r:
        add("  entropy     %.3f / 8.000  (%s)" % (r["entropy"], r["entropy_verdict"]))

    if r.get("entropy_map"):
        add("")
        add("[entropy map]  one cell = %s, ramp \"%s\" = low..high" % (human(r["entropy_cell_bytes"]), RAMP))
        add("  0%%  %s  100%%" % r["entropy_map"])

    if r.get("signals"):
        add("")
        add("[signals]")
        for s in r["signals"]:
            add("  * " + s)

    pe = r.get("pe")
    if pe:
        add("")
        add("[pe]")
        for k in ("format", "machine", "subsystem", "characteristics"):
            if k in pe:
                add("  %-11s %s" % (k, pe[k]))
        if "timestamp_utc" in pe:
            add("  %-11s %s" % ("built", pe["timestamp_utc"]))
        if "entry_rva" in pe:
            add("  %-11s 0x%x  (image base 0x%x)" % ("entry", pe["entry_rva"], pe.get("image_base", 0)))
        if pe.get("mitigations"):
            add("  %-11s %s" % ("mitigations", ", ".join(pe["mitigations"])))
        if pe.get("pdb"):
            add("  %-11s %s" % ("pdb path", pe["pdb"]))
        if pe.get("version_info"):
            add("  version info")
            for k, v in pe["version_info"].items():
                add("    %-18s %s" % (k, v))
        if pe.get("sections"):
            add("")
            add("  sections")
            add("    %-10s %-11s %-11s %-11s %-11s %-6s %s" %
                ("name", "vaddr", "vsize", "raw_ptr", "raw_size", "flags", "entropy"))
            for s in pe["sections"]:
                add("    %-10s 0x%-9x 0x%-9x 0x%-9x 0x%-9x %-6s %.2f" %
                    (s["name"][:10], s["vaddr"], s["vsize"], s["raw_ptr"],
                     s["raw_size"], s["flags"], s["entropy"]))
        if pe.get("overlay"):
            o = pe["overlay"]
            add("  overlay     %s at 0x%x, entropy %.2f" % (human(o["size"]), o["offset"], o["entropy"]))
        if pe.get("directories"):
            add("  directories %s" % ", ".join(sorted(pe["directories"])))
        imps = pe.get("imports") or []
        if imps:
            shown, more = truncate(imps, 25, full)
            add("")
            add("  imports (%d DLLs)" % len(imps))
            for d in shown:
                funcs, fmore = truncate(d["functions"], 12, full)
                add("    %s  (%d)" % (d["dll"], len(d["functions"])))
                if funcs:
                    add("      " + ", ".join(funcs) + (" ... +%d more" % fmore if fmore else ""))
            if more:
                add("    ... +%d more DLLs (--full to show)" % more)
        exp = pe.get("exports") or {}
        if exp.get("symbols"):
            shown, more = truncate(exp["symbols"], 30, full)
            add("")
            add("  exports (%s, %d symbols)" % (exp.get("name") or "?", len(exp["symbols"])))
            add("    " + ", ".join(shown) + (" ... +%d more" % more if more else ""))
        for w in pe.get("warnings", []):
            add("  ! " + w)

    if r.get("suspect_apis"):
        add("")
        add("[notable imported APIs]")
        add("  " + ", ".join(r["suspect_apis"]))

    elf = r.get("elf")
    if elf:
        add("")
        add("[elf]")
        for k in ("class", "endian", "type", "machine"):
            if k in elf:
                add("  %-11s %s" % (k, elf[k]))
        if "entry" in elf:
            add("  %-11s 0x%x" % ("entry", elf["entry"]))
        if elf.get("needed"):
            add("  %-11s %s" % ("needs", ", ".join(elf["needed"])))
        if elf.get("sections"):
            shown, more = truncate([s for s in elf["sections"] if s["name"]], 30, full)
            add("  sections")
            add("    %-20s %-12s %-12s %-10s %s" % ("name", "addr", "offset", "size", "entropy"))
            for s in shown:
                add("    %-20s 0x%-10x 0x%-10x %-10d %.2f" %
                    (s["name"][:20], s["addr"], s["offset"], s["size"], s["entropy"]))
            if more:
                add("    ... +%d more" % more)
        for w in elf.get("warnings", []):
            add("  ! " + w)

    z = r.get("zip")
    if z:
        add("")
        add("[zip]  %d entries%s" % (z.get("count", 0),
                                     ("  flavour: " + z["flavour"]) if z.get("flavour") else ""))
        shown, more = truncate(z.get("entries", []), 30, full)
        for e in shown:
            add("  %-52s %10s %10s  %s" % (e["name"][:52], format(e["size"], ","),
                                           format(e["packed"], ","), e["date"]))
        if more:
            add("  ... +%d more entries (--full to show)" % more)
        if z.get("nested"):
            add("  nested binaries:")
            for n in z["nested"][:20]:
                add("    %-52s %s" % (n["name"][:52], n["type"]))
        for w in z.get("warnings", []):
            add("  ! " + w)

    p = r.get("pyc")
    if p:
        add("")
        add("[pyc]  python %s (magic %d), %s" % (p["python"], p["magic"], p["mode"]))
        if p.get("source_mtime"):
            add("  source mtime %s, size %s" % (p["source_mtime"], format(p["source_size"], ",")))
        if p.get("code_objects"):
            add("  code objects: " + ", ".join(p["code_objects"]))
        if p.get("names"):
            add("  names: " + ", ".join(p["names"]))
        if p.get("disasm_head"):
            add("  module-level disassembly (first 200 ops):")
            L.extend(p["disasm_head"])
        for w in p.get("warnings", []):
            add("  ! " + w)

    py = r.get("py")
    if py:
        add("")
        add("[python source]")
        if py.get("imports"):
            add("  imports   " + ", ".join(py["imports"]))
        if py.get("classes"):
            shown, more = truncate(py["classes"], 40, full)
            add("  classes   " + ", ".join(shown) + (" +%d" % more if more else ""))
        if py.get("functions"):
            shown, more = truncate(py["functions"], 40, full)
            add("  functions " + ", ".join(shown) + (" +%d" % more if more else ""))
        for w in py.get("warnings", []):
            add("  ! " + w)

    sq = r.get("sqlite")
    if sq:
        add("")
        add("[sqlite]  page size %d, %s" % (sq["page_size"], sq["encoding"]))
        if sq["tables"]:
            add("  objects: " + ", ".join(sq["tables"][:60]))

    pdf = r.get("pdf")
    if pdf:
        add("")
        add("[pdf]  v%s  objects=%d streams=%d js=%d openaction=%d embedded=%d launch=%d%s" % (
            pdf["version"], pdf["objects"], pdf["streams"], pdf["javascript"],
            pdf["openaction"], pdf["embedded_files"], pdf["launch"],
            "  ENCRYPTED" if pdf["encrypted"] else ""))

    cl = r.get("classified") or {}
    if cl:
        add("")
        add("[strings]  %s total (min length %d)" % (format(r.get("string_count", 0), ","), args.strings_min))
        order = [n for n, _ in CLASSIFIERS if n in cl and n not in NOISY]
        order += [n for n, _ in CLASSIFIERS if n in cl and n in NOISY]
        for name in order:
            vals = cl[name]
            shown, more = truncate(vals, 6 if name in NOISY else 20, full)
            add("  %s (%d)" % (name, len(vals)))
            for v in shown:
                add("      " + v)
            if more:
                add("      ... +%d more (--full to show)" % more)

    kw = r.get("keywords") or {}
    if kw:
        add("")
        add("[keyword hits]")
        for group, words in kw.items():
            pairs = ["%s x%d" % (w, c) for w, c in list(words.items())[:14]]
            add("  %-18s %s" % (group, ", ".join(pairs)))

    emb = r.get("embedded") or []
    if emb:
        add("")
        add("[embedded]  %d signature%s at non-zero offsets" % (len(emb), "" if len(emb) == 1 else "s"))
        shown, more = truncate(emb, 25, full)
        for e in shown:
            add("  0x%08x  %s" % (e["offset"], e["type"]))
        if more:
            add("  ... +%d more" % more)
        if r.get("carved_to"):
            add("  carved %d region(s) to %s" % (len(r["carved_to"]), os.path.dirname(r["carved_to"][0])))
        elif not args.carve:
            add("  (re-run with --carve to extract these)")

    if r.get("hexdump"):
        add("")
        add("[head]")
        L.extend(r["hexdump"].splitlines())

    if r.get("strings_file"):
        add("")
        add("  all strings written to %s" % r["strings_file"])

    add("")
    return "\n".join(L)


def one_line(r):
    kinds = ", ".join(r.get("types", ["?"]))[:38]
    sig = r.get("signals") or []
    return "%-46s %10s  %-38s %5.2f  %s" % (
        r["name"][:46], human(r["size"]), kinds, r.get("entropy", 0.0),
        (sig[0] if sig else "")[:40])


# --------------------------------------------------------------------------
# cli
# --------------------------------------------------------------------------

def collect(targets, args):
    files = []
    for t in targets:
        if os.path.isdir(t):
            if args.recurse:
                for root, _dirs, names in os.walk(t):
                    files += [os.path.join(root, n) for n in sorted(names)]
            else:
                files += [os.path.join(t, n) for n in sorted(os.listdir(t))
                          if os.path.isfile(os.path.join(t, n))]
        elif os.path.isfile(t):
            files.append(t)
        else:
            print("skip (not found): %s" % t, file=sys.stderr)
    if args.ext:
        wanted = {e if e.startswith(".") else "." + e for e in args.ext.lower().split(",")}
        files = [f for f in files if os.path.splitext(f)[1].lower() in wanted]
    return files[:args.max_files]


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="retriage",
        description="Reverse-engineering triage: break a file down into format, "
                    "structure, symbols, strings and signals.")
    ap.add_argument("targets", nargs="+", help="files and/or directories")
    ap.add_argument("--json", action="store_true", help="emit JSON instead of a text report")
    ap.add_argument("--out", metavar="DIR", help="write report.txt / report.json / strings into DIR")
    ap.add_argument("--carve", action="store_true", help="extract embedded files found at non-zero offsets")
    ap.add_argument("--full", action="store_true", help="do not truncate tables and string lists")
    ap.add_argument("--strings-min", type=int, default=5, metavar="N", help="minimum string length (default 5)")
    ap.add_argument("--hexdump", type=int, default=0, metavar="N", help="hexdump the first N bytes")
    ap.add_argument("--recurse", action="store_true", help="walk directories recursively")
    ap.add_argument("--ext", metavar="LIST", help="comma-separated extension filter, e.g. .exe,.dll")
    ap.add_argument("--max-files", type=int, default=500, metavar="N", help="cap on files analysed")
    ap.add_argument("--quiet", action="store_true", help="one summary line per file")
    args = ap.parse_args(argv)

    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    files = collect(args.targets, args)
    if not files:
        print("nothing to analyse", file=sys.stderr)
        return 2

    reports, chunks = [], []
    if args.quiet:
        print("%-46s %10s  %-38s %5s  %s" % ("name", "size", "type", "H", "signal"))
    for f in files:
        try:
            r = analyse(f, args)
        except (PermissionError, OSError) as exc:
            print("skip %s: %s" % (f, exc), file=sys.stderr)
            continue
        reports.append(r)
        if args.json:
            continue
        if args.quiet:
            print(one_line(r))
        else:
            text = render(r, args)
            chunks.append(text)
            print(text)

    payload = reports[0] if len(reports) == 1 else reports
    if args.json:
        print(json.dumps(payload, indent=2, default=str))

    if args.out:
        os.makedirs(args.out, exist_ok=True)
        with open(os.path.join(args.out, "report.json"), "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, default=str)
        if not chunks:
            chunks = [render(r, args) for r in reports]
        with open(os.path.join(args.out, "report.txt"), "w", encoding="utf-8", errors="replace") as fh:
            fh.write("\n".join(chunks))
        print("wrote %s" % os.path.join(args.out, "report.txt"), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
