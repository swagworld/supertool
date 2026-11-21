#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""make_licence.py - issue the keys for the paid tiers.

    python tools\\make_licence.py --init                 # create the key pair
    python tools\\make_licence.py --issue supporter --months 1 --name "ACME"
    python tools\\make_licence.py --issue team --seats 5 --months 12
    python tools\\make_licence.py --ledger               # what has been issued

The keys are Ed25519 signatures over a small JSON payload.  The verifier
(mcp_server/licence.py) only carries the public key, so a customer can check
a key offline and cannot mint one.  The private key stays in keys/ and never
goes into a package.

    python tools\\make_licence.py --issue supporter --months 1 --name "ACME"
    SUPERTOOL_LICENCE=<key> python mcp_server\\server.py
"""

import argparse
import base64
import io
import json
import os
import secrets
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
KEYDIR = os.path.join(ROOT, "keys")
PRIVATE = os.path.join(KEYDIR, "licence_private.pem")
PUBLIC = os.path.join(KEYDIR, "licence_public.pem")
LEDGER = os.path.join(KEYDIR, "licence_ledger.jsonl")

TIERS = ("supporter", "team", "lifetime")


def b64(data):
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def load_keys(create=False):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    if os.path.isfile(PRIVATE):
        with open(PRIVATE, "rb") as fh:
            private = serialization.load_pem_private_key(fh.read(), password=None)
        with open(PUBLIC, "rb") as fh:
            public = serialization.load_pem_public_key(fh.read())
        return private, public

    if not create:
        print("no key pair yet - run with --init", file=sys.stderr)
        raise SystemExit(2)

    os.makedirs(KEYDIR, exist_ok=True)
    private = Ed25519PrivateKey.generate()
    public = private.public_key()
    with open(PRIVATE, "wb") as fh:
        fh.write(private.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()))
    with open(PUBLIC, "wb") as fh:
        fh.write(public.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo))
    os.chmod(PRIVATE, 0o600)
    print("key pair written to %s" % KEYDIR)
    return private, public


def issue(private, tier, months=0, seats=1, name="", days=0, lifetime=False):
    claims = {
        "t": tier,
        "jti": secrets.token_hex(8),
        "s": seats,
        "i": int(time.time()),
    }
    if name:
        claims["n"] = name
    if lifetime:
        claims["exp"] = 4102444800          # 2100-01-01
    elif days:
        claims["exp"] = int(time.time()) + days * 86400
    elif months:
        claims["exp"] = int(time.time()) + months * 30 * 86400
    payload = json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig = private.sign(payload)
    key = "ST1.%s.%s" % (b64(payload), b64(sig))
    with io.open(LEDGER, "a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps({"key": key, "claims": claims, "issued": time.time()}) + "\n")
    return key, claims


def ledger():
    if not os.path.isfile(LEDGER):
        print("nothing issued yet")
        return
    with io.open(LEDGER, "r", encoding="utf-8") as fh:
        for line in fh:
            try:
                row = json.loads(line)
            except Exception:
                continue
            c = row["claims"]
            exp = c.get("exp")
            when = "never" if not exp else time.strftime("%Y-%m-%d", time.localtime(exp))
            print("%-10s seats=%-3s expires=%-12s %s" % (
                c.get("t", "?"), c.get("s", 1), when, c.get("n", "")))


def main():
    ap = argparse.ArgumentParser(description="issue licence keys for supertool")
    ap.add_argument("--init", action="store_true", help="create the key pair")
    ap.add_argument("--issue", choices=TIERS, help="issue a key for this tier")
    ap.add_argument("--months", type=int, default=1, help="validity in months")
    ap.add_argument("--days", type=int, default=0, help="validity in days (wins over months)")
    ap.add_argument("--seats", type=int, default=1, help="seats")
    ap.add_argument("--name", default="", help="customer name on the key")
    ap.add_argument("--lifetime", action="store_true", help="never expires")
    ap.add_argument("--ledger", action="store_true", help="show what has been issued")
    ap.add_argument("--public", action="store_true", help="print the public key")
    args = ap.parse_args()

    private, public = load_keys(create=args.init)

    if args.ledger:
        ledger()
        return 0
    if args.public:
        from cryptography.hazmat.primitives import serialization
        print(public.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo).decode())
        return 0
    if not args.issue:
        ap.print_help()
        return 0

    key, claims = issue(private, args.issue, months=args.months, seats=args.seats,
                        name=args.name, days=args.days, lifetime=args.lifetime)
    print(key)
    print()
    print("tier     : %s" % claims["t"])
    print("seats    : %d" % claims["s"])
    print("expires  : %s" % (time.strftime("%Y-%m-%d", time.localtime(claims["exp"]))
                             if claims.get("exp") else "never"))
    print()
    print("the customer runs:  set SUPERTOOL_LICENCE=<key above>")
    print("the public key for the verifier:")
    from cryptography.hazmat.primitives import serialization
    print(public.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo).decode())
    return 0


if __name__ == "__main__":
    sys.exit(main())
