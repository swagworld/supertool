#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""licence.py - the offline licence check.

The key is an Ed25519 signature over a small JSON payload:

    ST1.<base64url(payload)>.<base64url(signature)>

    payload = {"t": tier, "jti": id, "s": seats, "i": issued, "exp": expiry}

Only the public key is needed to check it, so the check runs offline, in
the customer's machine, with no call home.  The private key never leaves
the issuer's tree.

Environment:
    SUPERTOOL_LICENCE      the key itself
    SUPERTOOL_LICENCE_FILE a file that holds the key

Files that are also read, in this order, because several hosts hand the
server a filtered environment and drop anything they do not recognise:

    ~/.supertool/licence
    <the supertool directory>/licence.txt
"""

import base64
import json
import os
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

PUBLIC_KEY_PEM = """-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAq6byUGtyRqLmmEybCKU5Kn8VzYwG24iRR78jrWJbxqI=
-----END PUBLIC KEY-----
"""

TIER_RANK = {"free": 0, "supporter": 1, "team": 2, "lifetime": 3}

TIER_LABEL = {
    "free": "free — the local kit, no hosted service",
    "supporter": "supporter — hosted triage service, the Discord, the monthly drop",
    "team": "team — the installer, office hours, private channel",
    "lifetime": "lifetime — everything, forever",
}


def b64(data):
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def public_key():
    from cryptography.hazmat.primitives import serialization
    return serialization.load_pem_public_key(PUBLIC_KEY_PEM.encode())


def read_key():
    key = os.environ.get("SUPERTOOL_LICENCE", "").strip()
    if key:
        return key
    path = os.environ.get("SUPERTOOL_LICENCE_FILE", "").strip()
    if path and os.path.isfile(path):
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read().strip()
    for candidate in (os.path.expanduser("~/.supertool/licence"),
                      os.path.join(ROOT, "licence.txt")):
        if os.path.isfile(candidate):
            try:
                with open(candidate, "r", encoding="utf-8") as fh:
                    text = fh.read().strip()
                if text:
                    return text
            except Exception:
                pass
    return ""


def verify(key):
    """-> (ok, info)"""
    info = {
        "key_present": bool(key),
        "valid": False,
        "tier": "free",
        "tier_label": TIER_LABEL["free"],
        "seats": 1,
        "expires": None,
        "expired": False,
        "error": None,
    }
    if not key:
        info["error"] = "no licence key set (SUPERTOOL_LICENCE)"
        return False, info
    try:
        prefix, payload_b64, sig_b64 = key.split(".")
        if prefix != "ST1":
            raise ValueError("unknown key format %r" % prefix)
        payload = unb64(payload_b64)
        sig = unb64(sig_b64)
        public_key().verify(sig, payload)
        claims = json.loads(payload.decode("utf-8"))
    except Exception as exc:
        info["error"] = "licence check failed: %r" % (exc,)
        return False, info

    exp = claims.get("exp")
    now = int(time.time())
    expired = bool(exp) and now > int(exp)
    info.update({
        "valid": not expired,
        "tier": claims.get("t", "free") if not expired else "free",
        "seats": claims.get("s", 1),
        "expires": time.strftime("%Y-%m-%d", time.localtime(exp)) if exp else None,
        "expired": expired,
        "issued": time.strftime("%Y-%m-%d", time.localtime(claims["i"])) if claims.get("i") else None,
        "customer": claims.get("n", ""),
        "jti": claims.get("jti", ""),
    })
    info["tier_label"] = TIER_LABEL.get(info["tier"], info["tier"])
    return (not expired), info


def state():
    ok, info = verify(read_key())
    info["hosted_allowed"] = ok and TIER_RANK.get(info["tier"], 0) >= TIER_RANK["supporter"]
    return info


def require_hosted():
    """the hosted mode needs a supporter key.  this is the switch."""
    info = state()
    return bool(info.get("hosted_allowed")), info
