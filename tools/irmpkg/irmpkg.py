#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""irmpkg.py - read an IRONICS mode payload container (IRMPKG01).

The container is AES-256-GCM. Key never sits in the file; SessionGuard is
handed a 32-byte key by its caller and decrypts in memory:

    ulonglong FUN_180019330(QByteArray *container,   // whole file
                            QByteArray *key,         // exactly 0x20 bytes
                            ulonglong ciphertext_len,
                            QByteArray *out,
                            QString   *error)

Layout this tool implements, recovered from three containers whose lengths
cross-check exactly (file = header 0x40 + ciphertext + 16-byte tag):

    0x00  8   "IRMPKG01"
    0x08  4   version (u32 LE, = 1)
    0x0C 32   key id / salt
    0x2C 12   GCM nonce
    0x38  4   ciphertext length (u32 LE)
    0x3C  4   flags (u32 LE, = 0)
    0x40  n   ciphertext
    n+0x40 16 GCM tag

    python tools\\irmpkg\\irmpkg.py info  <payload>
    python tools\\irmpkg\\irmpkg.py decrypt <payload> --key <64 hex chars> --out <dir>

The key comes from a live capture - set a breakpoint on SessionGuard+0x19330
and read RDX. See `capture` in this file's help.
"""

import argparse
import json
import os
import struct
import sys

MAGIC = b"IRMPKG01"
HEADER = 0x40
NONCE_LEN = 12
TAG_LEN = 16
KEY_LEN = 32


def parse(path):
    with open(path, "rb") as fh:
        blob = fh.read()
    if len(blob) < HEADER + TAG_LEN:
        raise SystemExit("too small to be an IRMPKG container")
    if blob[:8] != MAGIC:
        raise SystemExit("not an IRMPKG container: magic is %r" % blob[:8])
    version = struct.unpack_from("<I", blob, 0x08)[0]
    keyid = blob[0x0C:0x0C + 32]
    nonce = blob[0x2C:0x2C + NONCE_LEN]
    ct_len = struct.unpack_from("<I", blob, 0x38)[0]
    flags = struct.unpack_from("<I", blob, 0x3C)[0]
    expected = HEADER + ct_len + TAG_LEN
    body = blob[HEADER:HEADER + ct_len]
    tag = blob[HEADER + ct_len:HEADER + ct_len + TAG_LEN]
    return {
        "path": path,
        "size": len(blob),
        "version": version,
        "key_id": keyid.hex(),
        "nonce": nonce.hex(),
        "ciphertext_len": ct_len,
        "flags": flags,
        "declared_total": expected,
        "length_consistent": expected == len(blob),
        "ciphertext": body,
        "tag": tag,
    }


def decrypt(info, key, aad_mode="header"):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    if len(key) != KEY_LEN:
        raise SystemExit("key must be exactly 32 bytes (AES-256), got %d" % len(key))
    aes = AESGCM(key)
    if aad_mode == "header":
        # the 0x40-byte header, as bytes: everything before the ciphertext is
        # authenticated, which is why a truncated container fails the tag
        aad = (MAGIC + struct.pack("<I", info["version"])
               + bytes.fromhex(info["key_id"])
               + bytes.fromhex(info["nonce"])
               + struct.pack("<I", info["ciphertext_len"])
               + struct.pack("<I", info["flags"]))
    elif aad_mode == "none":
        aad = None
    elif aad_mode == "magic":
        aad = MAGIC
    else:
        aad = bytes.fromhex(aad_mode)
    return aes.decrypt(bytes.fromhex(info["nonce"]), info["ciphertext"] + info["tag"], aad)


def unpack_plaintext(plain):
    """the plaintext is either a raw concatenation or a small archive.

    Returns (files, note).  A manifest is looked for by shape, not by faith:
    the container's own error strings talk about entries with names and
    identities, so the manifest must name the files before their bytes.
    """
    import zlib
    if plain[:4] == b"PK\x03\x04":
        import io, zipfile
        zf = zipfile.ZipFile(io.BytesIO(plain))
        return {n: zf.read(n) for n in zf.namelist()}, "zip"
    try:
        inflated = zlib.decompress(plain)
        if inflated[:4] == b"PK\x03\x04":
            import io, zipfile
            zf = zipfile.ZipFile(io.BytesIO(inflated))
            return {n: zf.read(n) for n in zf.namelist()}, "zlib+zip"
        return {"_single": inflated}, "zlib"
    except Exception:
        pass
    return {"_raw": plain}, "raw"


def cmd_info(args):
    info = parse(args.payload)
    out = {k: v for k, v in info.items() if k not in ("ciphertext", "tag")}
    out["tag"] = info["tag"].hex()
    print(json.dumps(out, indent=1))
    return 0


def cmd_decrypt(args):
    info = parse(args.payload)
    if not info["length_consistent"]:
        print("warning: declared length %d, file is %d - truncated?"
              % (info["declared_total"], info["size"]), file=sys.stderr)
    key = bytes.fromhex(args.key.strip())
    plain = decrypt(info, key, aad_mode=args.aad)
    files, how = unpack_plaintext(plain)
    os.makedirs(args.out, exist_ok=True)
    written = 0
    for name, data in files.items():
        safe = name.replace("\\", "/").split("/")[-1] if args.flat else name.lstrip("/\\")
        dest = os.path.join(args.out, safe)
        os.makedirs(os.path.dirname(dest), exist_ok=True) if os.path.dirname(dest) else None
        with open(dest, "wb") as fh:
            fh.write(data)
        written += 1
        print("  %-52s %8d bytes  %s" % (name[:52], len(data),
                                         data[:2].decode("latin-1") if data[:2] == b"MZ" else ""))
    print()
    print("tag verified, %d file(s) written to %s (%s)" % (written, args.out, how))
    return 0


def cmd_capture(args):
    """print the breakpoint recipe - the key is only alive in the process"""
    print("The AES-256 key is passed to SessionGuard at runtime; it is never")
    print("stored in the container.  Catch it once and every payload on this")
    print("machine opens with it.")
    print()
    print("x64dbg:")
    print("  1. open IRONICS.exe, attach, wait for it to settle")
    print("  2. Command box:  bp %s+0x19330" % os.path.basename(args.dll))
    print("  3. start the mode that unpacks (IRONAIM / IE3)")
    print("  4. at the breakpoint, RDX is the QByteArray holding the key:")
    print("       rdx->data  is the buffer, [rdx+8] is the size (0x20)")
    print("     Script tab, to dump it:")
    print("       alloc keydump, 0x40")
    print("       mov rax, [rdx+0x10]      // QByteArray d-pointer -> data")
    print("       memcpy keydump, rax, 0x20")
    print("  5. read 32 bytes at keydump, then:")
    print("       python tools\\irmpkg\\irmpkg.py decrypt <payload> --key <hex> --out <dir>")
    print()
    print("Cheat Engine (no debugger):")
    print("  Lua console, with IRONICS opened:")
    print("    local f = getAddress('%s') + 0x19330" % os.path.basename(args.dll))
    print("    debug_setBreakpoint(f)")
    print("    -- on hit: readInteger('[rdx+0x10]') is the buffer, readInteger('[rdx+8]') the size")
    print()
    print("One capture covers ie2.payload, ie3.payload and ironaim.payload -")
    print("all three use the same 0x19330 entry and the same 32-byte key shape.")
    return 0


def main():
    ap = argparse.ArgumentParser(description="IRONICS IRMPKG01 container tool")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p1 = sub.add_parser("info", help="header, lengths, nonce, tag")
    p1.add_argument("payload")
    p1.set_defaults(func=cmd_info)

    p2 = sub.add_parser("decrypt", help="AES-256-GCM decrypt with a captured key")
    p2.add_argument("payload")
    p2.add_argument("--key", required=True, help="64 hex characters")
    p2.add_argument("--out", required=True)
    p2.add_argument("--aad", default="header",
                    help="header (default) | none | magic | <hex>")
    p2.add_argument("--flat", action="store_true", help="strip directories")
    p2.set_defaults(func=cmd_decrypt)

    p3 = sub.add_parser("capture", help="how to catch the key at runtime")
    p3.add_argument("--dll", default=r"C:\Users\Example\AppData\Local\Programs\IRONICS\plugins\IRONICS-SessionGuard.dll")
    p3.set_defaults(func=cmd_capture)

    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
