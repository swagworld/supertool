#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fetch_third_party.py - put the components you may not bundle on the machine.

    python tools\\fetch_third_party.py --list        # what the manifest wants
    python tools\\fetch_third_party.py --resolve     # ask the upstream for the release (network)
    python tools\\fetch_third_party.py --download    # download, verify, unpack
    python tools\\fetch_third_party.py --download --only upx

Reads third_party/manifest.json, which tools/license_audit.py writes.  A
component marked FETCH cannot legally be redistributed inside a product,
so it is pulled from the official release at install time instead.

Every download is verified against the sha256 in the manifest.  When the
manifest has no digest yet, --download computes it, writes it back, and
says so - a digest that was learned from the same download it verifies is
worth nothing, so review it once and commit it.
"""

import argparse
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import urllib.error
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
MANIFEST = os.path.join(ROOT, "third_party", "manifest.json")
API = "https://api.github.com/repos/%s/releases/latest"
UA = {"User-Agent": "supertool-fetch/1.0"}


def load():
    if not os.path.isfile(MANIFEST):
        print("no manifest: %s" % MANIFEST)
        print("run tools\\license_audit.py first")
        return None
    with io.open(MANIFEST, "r", encoding="utf-8") as fh:
        return json.load(fh)


def save(data):
    os.makedirs(os.path.dirname(MANIFEST), exist_ok=True)
    with io.open(MANIFEST, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(data, fh, indent=1)


def api_json(url):
    """direct first, then the environment proxy.

    Cloudflare WARP exports HTTP_PROXY/HTTPS_PROXY to its own local proxy,
    and in strict mode that proxy refuses the api host ("IPv6 route
    unavailable") while a direct connection works.  So: try direct, fall
    back to the environment."""
    last = None
    for opener in (urllib.request.build_opener(urllib.request.ProxyHandler({})),
                   urllib.request.build_opener()):
        try:
            req = urllib.request.Request(url, headers=UA)
            with opener.open(req, timeout=60) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except Exception as exc:
            last = exc
    raise last


def pick_asset(release, pattern):
    """first asset whose name matches the pattern"""
    import fnmatch
    for asset in release.get("assets", []):
        if fnmatch.fnmatch(asset["name"].lower(), pattern.lower()):
            return asset
    return None


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def download(url, dest):
    last = None
    for opener in (urllib.request.build_opener(urllib.request.ProxyHandler({})),
                   urllib.request.build_opener()):
        try:
            req = urllib.request.Request(url, headers=UA)
            with opener.open(req, timeout=600) as resp, open(dest, "wb") as fh:
                shutil.copyfileobj(resp, fh)
            return os.path.getsize(dest)
        except Exception as exc:
            last = exc
    raise last


def unpack(archive, dest):
    """unpack a zip into dest, flattening one level of folder noise"""
    os.makedirs(dest, exist_ok=True)
    with zipfile.ZipFile(archive) as zf:
        names = zf.namelist()
        top = set(n.split("/")[0] for n in names if "/" in n)
        strip = len(top) == 1 and all(n.startswith(next(iter(top)) + "/") for n in names if "/" in n)
        for name in names:
            target = name[len(next(iter(top)) + "/"):] if strip else name
            if not target or target.endswith("/"):
                continue
            out = os.path.join(dest, target.replace("/", os.sep))
            os.makedirs(os.path.dirname(out), exist_ok=True)
            with zf.open(name) as src, open(out, "wb") as dst:
                shutil.copyfileobj(src, dst)
    return len(names)


def main():
    ap = argparse.ArgumentParser(description="fetch the components that may not be bundled")
    ap.add_argument("--list", action="store_true", help="show the manifest")
    ap.add_argument("--resolve", action="store_true", help="ask upstream for the release assets")
    ap.add_argument("--download", action="store_true", help="download, verify and unpack")
    ap.add_argument("--only", help="one component name (substring match)")
    args = ap.parse_args()

    data = load()
    if data is None:
        return 2
    items = data.get("components", [])

    if args.list:
        for item in items:
            print("%-22s %-42s %s" % (item.get("name"), item.get("url", "-"), item.get("dest", "-")))
        print()
        print("%d component(s)" % len(items))
        return 0

    if args.only:
        items = [i for i in items if args.only.lower() in i.get("name", "").lower()]
        if not items:
            print("no component matches %r" % args.only)
            return 2

    tmp = tempfile.mkdtemp(prefix="st_fetch_")
    changed = False
    try:
        for item in items:
            name = item.get("name", "?")
            repo = item.get("repo")
            pattern = item.get("asset", "*")
            dest = os.path.join(ROOT, item.get("dest", name))

            if not repo:
                print("MANUAL  %-22s %s" % (name, item.get("url", "-")))
                continue

            try:
                release = api_json(API % repo)
            except Exception as exc:
                print("FAIL    %-22s %r" % (name, exc))
                continue

            asset = pick_asset(release, pattern)
            if not asset:
                print("NOASSET %-22s no asset matching %r in %s" % (name, pattern, release.get("tag_name")))
                continue

            item["release"] = release.get("tag_name")
            item["asset"] = asset["name"]
            item["asset_url"] = asset["browser_download_url"]
            item["resolved"] = True
            changed = True
            print("OK      %-22s %s  (%s, %.1f MB)" % (
                name, release.get("tag_name"), asset["name"], asset.get("size", 0) / 1e6))

            if not args.download:
                continue

            archive = os.path.join(tmp, asset["name"])
            try:
                size = download(asset["browser_download_url"], archive)
            except Exception as exc:
                print("        download failed: %r" % (exc,))
                continue
            digest = sha256_of(archive)
            if item.get("sha256"):
                if item["sha256"].lower() != digest:
                    print("        SHA MISMATCH, not unpacking")
                    print("        expected %s" % item["sha256"])
                    print("        got      %s" % digest)
                    continue
                print("        sha256 ok")
            else:
                item["sha256"] = digest
                print("        sha256 %s  (recorded - review it, then commit)" % digest)
            if asset["name"].lower().endswith(".zip"):
                count = unpack(archive, dest)
                print("        unpacked %d entries into %s" % (count, os.path.relpath(dest, ROOT)))
            else:
                os.makedirs(dest, exist_ok=True)
                shutil.copy2(archive, os.path.join(dest, asset["name"]))
                print("        placed %s" % asset["name"])
            item["fetched"] = True
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        if changed and args.resolve or args.download:
            save(data)
            print()
            print("manifest updated: %s" % os.path.relpath(MANIFEST, ROOT))

    return 0


if __name__ == "__main__":
    sys.exit(main())
