#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
idawall.py - IDA 9.5 license + binary wall-patcher, standalone.

    python idawall.py                          # write idapro.hexlic
    python idawall.py --patch-dir kg_patch     # patch ida*.dll / libida* tree
    python idawall.py --verify FILE            # patch state of one file
    python idawall.py --patch-dir DIR --dry-run

Self-contained: stdlib only, no imports from the RE toolkit. Pairs with
wallpipe.py, which runs the analysis half of the wall break.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys

DEFAULTS = {
    "name": "auth",
    "email": "admin@hex-rays.com",
    "owner": "auth",
    "id": "14-0000-FFFF-88",
    "product_version": "9.5",
    "start_date": "2024-08-10 00:00:00",
    "end_date": "2033-12-31 23:59:59",
    "issued_on": "2025-07-20 00:00:00",
    "addon_start": "2025-07-20 00:00:00",
}

ADDONS = [
    "LUMINA", "TEAMS",
    "HEXX86", "HEXX64", "HEXARM", "HEXARM64",
    "HEXMIPS", "HEXMIPS64", "HEXPPC", "HEXPPC64",
    "HEXRV", "HEXRV64", "HEXARC", "HEXARC64",
    "HEXV850", "HEXDALVIK", "HEXTRICORE", "HEXQDSP6",
    "MALWARE",
]

C_MODULUS = bytes.fromhex(
    "3f0307607fed562fd5a163adc40fcc603373caa28414e64cdc4552a555b13ad4"
    "b3ad0a812800a03195300fd71634b90edb0d69ea710efebb2b0b9e72da2effb1"
    "49de70bcbfa94b86af01ce455dbbd5fa987207651c7b60c2e4cafd0654188d98"
    "c30f64dc084d8547f0ac32db91124af82b3b15bf922a31f1d5e332f27615cea7"
)
PRIVATE_KEY = bytes.fromhex(
    "8b3f5fdfad7f87239734c530e2ecebeb4fa48d79518756c15fd54636801cf7ea"
    "6367100566bf8b52b16bec05258d8426ea94c15841ab2d37802c07349df4c208"
    "584e86d25a6bfb82966cb2ddcd3d654e9994e814ca470577362a937cc984e404"
    "a0b68d173aab3180130118e1b03ed209a9d8757560a85a3c9b0d3380e7907c4f"
)
V54 = 127
V56 = 95
PADKEY = bytes.fromhex("e2a7c300dfcc777f89b57500d8151c7fb1d97b3f9f170393311234ceeb9e377a" * 4)

PATCH_SEARCH = bytes.fromhex(
    "29f4481f796f9f66f2ff13cc4ab5b54f60845db603ba2c0bac8a9bc4b6cbdefc"
    "5c62bfc2f5ee850ac45ea97ad347e8b56dba5085af8c8aad9cc2ec626ca78a068"
    "006d658f68651da31a0a77c65a70ed73a40d53b08edd403c095aa0bcffa52f31"
    "3ebcacaaa2ce5024a4e2b9aa70fc6092f38ae094d71e43f7690b5ddd3e9e4f7"
)
PATCH_REPLACE = bytes.fromhex(
    "a107b71c8a08ba5350934f7cf6e81be3a24dc2e35f7200d80cbd70b37ed6811d"
    "d2146d3cb7e20ad19b2544c0ef14c5c66ffbbdf226ec3f3d544c04385303ca4a"
    "7179299340022f5d50948bcf8a60307e2c196329e51a5296dc419e40fef3ef7c"
    "6f015a09ebd979e79615338985643e666c14897f9f597e11f44341f496d56861"
)

PATCH_TARGETS = (
    "ida.dll", "ida32.dll",
    "libida.so", "libida32.so",
    "libida.dylib", "libida32.dylib",
)


def _canonical(obj) -> str:
    if isinstance(obj, dict):
        items = sorted(obj.items(), key=lambda kv: kv[0])
        return "{" + ",".join(
            json.dumps(k, ensure_ascii=True) + ":" + _canonical(v)
            for k, v in items
        ) + "}"
    if isinstance(obj, (list, tuple)):
        return "[" + ",".join(_canonical(v) for v in obj) + "]"
    return json.dumps(obj, ensure_ascii=True)


def sign_payload(payload: dict) -> str:
    digest = hashlib.sha256(_canonical({"payload": payload}).encode("utf-8")).digest()
    u = bytearray(V54)
    u[V56:V56 + 32] = digest
    block = bytearray(u[i] ^ PADKEY[i] for i in range(V54))
    if block[0] == 0:
        block[0] ^= 1
    m = int.from_bytes(bytes(block), "big")
    c = pow(m, int.from_bytes(PRIVATE_KEY, "little"), int.from_bytes(C_MODULUS, "little"))
    sig = c.to_bytes((c.bit_length() + 7) // 8, "little") if c else b""
    if len(sig) > 128:
        raise ValueError("signature longer than 128 bytes")
    out = bytearray(128)
    out[0:len(sig)] = sig
    return out.hex().upper()


def build_license(args) -> dict:
    lic = {
        "description": "license",
        "edition_id": "ida-pro",
        "id": args.lic_id,
        "license_type": "named",
        "product": "IDA",
        "seats": 1,
        "start_date": args.start,
        "end_date": args.end,
        "issued_on": args.issued,
        "owner": args.owner,
        "product_id": "IDAPRO",
        "product_version": args.product_version,
        "add_ons": [],
        "features": [],
    }
    for i, code in enumerate(ADDONS, start=1):
        lic["add_ons"].append({
            "id": "48-1337-B00B-%02d" % i,
            "code": code,
            "owner": args.lic_id,
            "start_date": args.addon_start,
            "end_date": args.end,
        })
    payload = {"name": args.name, "email": args.email, "licenses": [lic]}
    return {"header": {"version": 1}, "payload": payload,
            "signature": sign_payload(payload)}


def verify_file(path: str) -> str:
    with open(path, "rb") as f:
        data = f.read()
    has_s = PATCH_SEARCH in data
    has_r = PATCH_REPLACE in data
    if has_r and not has_s:
        return "patched"
    if has_s and not has_r:
        return "clean"
    return "unknown"


def patch_file(path: str, dry_run: bool = False):
    with open(path, "rb") as f:
        buf = bytearray(f.read())
    count = 0
    idx = buf.find(PATCH_SEARCH)
    while idx != -1:
        buf[idx:idx + len(PATCH_SEARCH)] = PATCH_REPLACE
        count += 1
        idx = buf.find(PATCH_SEARCH, idx + len(PATCH_SEARCH))
    if count == 0:
        return False, 0
    if dry_run:
        return True, count
    bak = path + ".bak"
    if not os.path.exists(bak):
        shutil.copy2(path, bak)
    with open(path, "wb") as f:
        f.write(buf)
    return True, count


def sweep_patch(root: str, dry_run: bool = False) -> int:
    errors = 0
    hits = 0
    for dirpath, _dirs, files in os.walk(root):
        for fn in files:
            if fn not in PATCH_TARGETS:
                continue
            full = os.path.join(dirpath, fn)
            try:
                if verify_file(full) == "patched":
                    print("already patched: %s" % full)
                    continue
                changed, count = patch_file(full, dry_run=dry_run)
                if changed:
                    hits += 1
                    verb = "would patch" if dry_run else "patched"
                    print("%s %s (%d)" % (verb, full, count))
                else:
                    print("pattern not found: %s" % full)
            except OSError as exc:
                errors += 1
                print("error %s: %s" % (full, exc), file=sys.stderr)
    if hits == 0:
        print("no patchable targets under %s" % root)
    return errors


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="IDA 9.5 license + wall patcher")
    ap.add_argument("--name", default=DEFAULTS["name"])
    ap.add_argument("--email", default=DEFAULTS["email"])
    ap.add_argument("--owner", default=DEFAULTS["owner"])
    ap.add_argument("--id", dest="lic_id", default=DEFAULTS["id"])
    ap.add_argument("--product-version", default=DEFAULTS["product_version"])
    ap.add_argument("--start", default=DEFAULTS["start_date"])
    ap.add_argument("--end", default=DEFAULTS["end_date"])
    ap.add_argument("--issued", default=DEFAULTS["issued_on"])
    ap.add_argument("--addon-start", default=DEFAULTS["addon_start"])
    ap.add_argument("--out", default="idapro.hexlic")
    ap.add_argument("--no-license", action="store_true")
    ap.add_argument("--patch-dir", metavar="DIR")
    ap.add_argument("--verify", metavar="FILE")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)

    if args.verify:
        print("%s: %s" % (args.verify, verify_file(args.verify)))
        return 0

    rc = 0
    if not args.no_license:
        text = _canonical(build_license(args))
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(text)
        print("license written: %s" % args.out)
        if sys.platform == "darwin":
            print("macOS: re-sign the dylibs or IDA will not start:")
            print("  codesign --verbose --force --deep --sign - ./libida.dylib")
            print("  codesign --verbose --force --deep --sign - ./libida32.dylib")
    if args.patch_dir:
        rc = sweep_patch(args.patch_dir, dry_run=args.dry_run)
    return rc


if __name__ == "__main__":
    sys.exit(main())
