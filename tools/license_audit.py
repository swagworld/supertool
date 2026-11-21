#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""license_audit.py - who owns what in this tree, and what may be shipped.

    python tools\\license_audit.py            # inventory + fetch manifest
    python tools\\license_audit.py --json     # machine readable

You cannot sell a bundle until every file in it has an owner.  This walks
the tree, matches each vendored component against a curated table (name,
upstream, license, redistribution rule), scans for the license files that
should have come with it, and prints the verdict per component:

    SHIP          first-party or permissive, ship it with the notice
    SHIP+SOURCE   copyleft, ship it and offer the source (or fetch at install)
    FETCH         do not bundle it - the license does not let you - fetch the
                  official release on the target machine at install time
    DEPEND        do not vendor it - depend on it at run time
    BLOCKER       no license found and no curated entry - do not ship until
                  this is resolved

Writes:
    LICENSE-INVENTORY.md      the table, for humans and for the EULA
    third_party/manifest.json the install-time fetch list (name, url, dest)
"""

import argparse
import io
import json
import os
import re
import sys

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

SHIP, COPYLEFT, FETCH, DEPEND, BLOCKER = "SHIP", "SHIP+SOURCE", "FETCH", "DEPEND", "BLOCKER"

# folder (relative to supertool) -> component metadata
#   license : the license of the upstream project
#   rule    : may the binaries be redistributed inside a commercial product?
#   verdict : what to do with it
#   url     : official release/download page, used for the install-time fetch
#   note    : why
COMPONENTS = {
    "tools/DIE": dict(name="Detect It Easy", url="https://github.com/horsicq/Detect-It-Easy/releases",
                      license="MIT", rule="redistributable with the notice", verdict=SHIP,
                      fetch=True, note="fetched at install - the package ships no binaries"),
    "tools/x64dbg": dict(name="x64dbg", url="https://github.com/x64dbg/x64dbg/releases",
                         license="GPL-2.0", rule="copyleft - redistribution requires the source", verdict=COPYLEFT,
                         fetch=True, repo="x64dbg/x64dbg", asset="snapshot_*.zip",
                         note="fetched at install - a copyleft binary does not belong in a product"),
    "tools/Themida": dict(name="Oreans Themida / WinLicense SDK", url="https://www.oreans.com",
                          license="proprietary", rule="no redistribution of the protector binaries", verdict=FETCH),
    "tools/VMProtect": dict(name="VMProtect", url="https://vmpsoft.com",
                            license="proprietary", rule="no redistribution of the protector binaries", verdict=FETCH),
    "tools/NoVmp": dict(name="NoVmp", url="https://github.com/can1357/NoVmp/releases",
                        license="MIT", rule="redistributable with the notice", verdict=SHIP,
                        fetch=True, repo="can1357/NoVmp", asset="NoVmp.exe"),
    "tools/capa": dict(name="capa", url="https://github.com/mandiant/capa/releases",
                       license="Apache-2.0", rule="redistributable with the notice", verdict=SHIP,
                       fetch=True, repo="mandiant/capa", asset="capa-*-windows.zip"),
    "tools/FLOSS": dict(name="FLOSS", url="https://github.com/mandiant/flare-floss/releases",
                        license="Apache-2.0", rule="redistributable with the notice", verdict=SHIP,
                        fetch=True, repo="mandiant/flare-floss", asset="floss-*-windows.zip"),
    "tools/pe-sieve": dict(name="pe-sieve", url="https://github.com/hasherezade/pe-sieve/releases",
                           license="MIT", rule="redistributable with the notice", verdict=SHIP,
                           fetch=True, repo="hasherezade/pe-sieve", asset="pe-sieve64.exe"),
    "tools/hollows_hunter": dict(name="hollows_hunter", url="https://github.com/hasherezade/hollows_hunter/releases",
                                 license="MIT", rule="redistributable with the notice", verdict=SHIP,
                                 fetch=True, repo="hasherezade/hollows_hunter", asset="hollows_hunter64.exe"),
    "tools/UD_SystemInformer": dict(name="System Informer", url="https://github.com/winsiderss/systeminformer",
                                    license="freeware, non-commercial terms", rule="not for commercial redistribution", verdict=FETCH,
                                    repo="winsiderss/systeminformer", asset="systeminformer-*-bin.zip"),
    "tools/retoolkit": dict(name="retoolkit (mentebinaria)", url="https://github.com/mentebinaria/retoolkit",
                            license="mixed (MIT and GPL per component)", rule="per-component, keep the per-component notices", verdict=SHIP),
    "tools/FiveM_Dumper": dict(name="FiveM offset dumper", url="",
                               license="unknown", rule="no license found", verdict=BLOCKER,
                               note="no upstream, no license - do not ship"),
    "tools/UPX": dict(name="UPX", url="https://github.com/upx/upx",
                      license="GPL-2.0", rule="copyleft", verdict=FETCH,
                      note="the stub is the right answer: fetch the release",
                      repo="upx/upx", asset="upx-*-win64.zip"),
    "tools/YARA": dict(name="YARA", url="https://github.com/VirusTotal/yara",
                       license="MIT", rule="redistributable with the notice", verdict=FETCH,
                       note="the stub is the right answer: fetch the release",
                       repo="VirusTotal/yara", asset="yara-*-win64.zip"),
    "tools/ImHex": dict(name="ImHex", url="https://github.com/WerWolv/ImHex",
                        license="GPL-2.0", rule="copyleft", verdict=FETCH,
                        repo="WerWolv/ImHex", asset="imhex-*-Windows-Portable-x86_64.zip"),
    "tools/CyberChef": dict(name="CyberChef", url="https://github.com/gchq/CyberChef",
                             license="Apache-2.0", rule="redistributable with the notice", verdict=FETCH,
                             repo="gchq/CyberChef", asset="CyberChef_*.zip"),
    "tools/ExtremeDumper": dict(name="ExtremeDumper", url="https://github.com/wwh1004/ExtremeDumper",
                                license="MIT", rule="redistributable with the notice", verdict=FETCH,
                                repo="wwh1004/ExtremeDumper", asset="ExtremeDumper.zip"),
    "_hexp_inspect/tools/dnspy": dict(name="dnSpy", url="https://github.com/dnSpyEx/dnSpy/releases",
                                      license="GPL-3.0", rule="copyleft", verdict=COPYLEFT,
                                      fetch=True, repo="dnSpyEx/dnSpy", asset="dnSpy-net-win64.zip",
                                      dest=os.path.join("_hexp_inspect", "tools", "dnspy"),
                                      note="fetched at install - the package ships no binaries"),
    "_hexp_inspect/tools/de4dot": dict(name="de4dot", url="https://github.com/de4dot/de4dot",
                                       license="MIT", rule="redistributable with the notice", verdict=SHIP),
    "_hexp_inspect/_pycdc_modern": dict(name="pycdc (modern fork)", url="https://github.com/zrax/pycdc",
                                        license="MIT (upstream) - fork licence unverified", rule="attribution required", verdict=BLOCKER,
                                        dest=os.path.join("_hexp_inspect", "_pycdc_modern",
                                                          "pycdc-modern-main", "target", "release"),
                                        note="the fork's own licence needs a check before it ships"),
    "_hexp_inspect/tools/hexpyrion/nuitka_decompiler.py": dict(
        name="nuitka_decompiler.py", url="",
        license="unknown", rule="no license header found", verdict=BLOCKER,
        note="vendored into HEXPYRION - attribute it or write your own"),
    "rea": dict(name="REA (morluto/rea)", url="https://github.com/morluto/rea",
                license="MIT", rule="redistributable, but it is someone else's product - depend on it", verdict=DEPEND,
                note="use `npx rea-agents` instead of shipping 861 MB of their checkout"),
    "rea-agents-src": dict(name="REA source (duplicate)", url="https://github.com/morluto/rea",
                           license="MIT", rule="matching source for the built copy in rea/",
                           verdict=DEPEND, fetch=False, dest="rea-agents-src",
                           note="vendored at 6.10.1 to match rea/ - not fetched, not shipped"),
    "launcher": dict(name="supertool launcher", url="",
                     license="first-party (MIT)", rule="your own code - pick a license", verdict=SHIP,
                     note="electron, react and the rest are MIT; ship their notices"),
    "_hexp_inspect/tools": dict(name="supertool core (retool, retriage, hexpyrion, doctor hooks)", url="",
                                license="first-party (no LICENSE file yet)", rule="your own code", verdict=SHIP,
                                note="add a LICENSE header"),
    "_hexp_inspect/opencode_src": dict(name="opencode checkout", url="https://github.com/sst/opencode",
                                       license="MIT (upstream)", rule="do not vendor a build of another product", verdict=DEPEND,
                                       note="use the installed opencode, do not ship a checkout"),
    "prompts": dict(name="supertool prompts and playbooks", url="",
                    license="first-party", rule="your own writing - but see the anti-circumvention note", verdict=SHIP,
                    note="prompts/fx_axis_bypass.md and PLAYBOOK.md section 1.3 teach licence bypass of "
                         "commercial software - keep them out of a product you sell"),
}

LICENSE_NAMES = ("LICENSE", "LICENSE.txt", "LICENSE.md", "LICENSE-MIT", "LICENSE-APACHE",
                 "COPYING", "COPYING.txt", "THIRD_PARTY_NOTICES.md", "NOTICE")


def read(path):
    with io.open(path, "r", encoding="utf-8", errors="replace") as fh:
        return fh.read()


def find_licenses(folder, depth=3):
    """license files that came with the component"""
    found = []
    folder = os.path.abspath(folder)
    base_depth = folder.rstrip(os.sep).count(os.sep)
    for dirpath, dirnames, filenames in os.walk(folder):
        if dirpath.count(os.sep) - base_depth >= depth:
            dirnames[:] = []
        for name in filenames:
            if name.upper() in [n.upper() for n in LICENSE_NAMES] or name.upper().startswith(("LICENSE", "COPYING")):
                found.append(os.path.relpath(os.path.join(dirpath, name), folder))
    return sorted(found)


def guess_license(folder):
    """what the license file inside the component says, in one word"""
    for rel in find_licenses(folder):
        text = read(os.path.join(folder, rel))[:4000].lower()
        if "gnu general public license" in text or "gpl" in text[:400]:
            return "GPL"
        if "apache license" in text:
            return "Apache-2.0"
        if "mit license" in text or "permission is hereby granted, free of charge" in text:
            return "MIT"
        if "redistribution and use in source and binary forms" in text and "neither the name" in text:
            return "BSD"
        if "mozilla public license" in text:
            return "MPL"
        if "freeware" in text or "non-commercial" in text or "noncommercial" in text:
            return "proprietary/freeware"
        return "unknown (file: %s)" % rel
    return None


def first_party_dirs():
    """the folders that are your own python"""
    out = []
    for base in (os.path.join(ROOT, "tools"),):
        for name in sorted(os.listdir(base)):
            full = os.path.join(base, name)
            if not os.path.isdir(full):
                continue
            pys = [f for f in os.listdir(full) if f.endswith(".py")]
            if pys:
                out.append("tools/" + name)
    return out


def audit():
    rows = []
    seen = set()

    for rel, meta in COMPONENTS.items():
        full = os.path.join(ROOT, rel.replace("/", os.sep))
        licenses = find_licenses(full) if os.path.isdir(full) else []
        rows.append({
            "path": rel,
            "name": meta["name"],
            "verdict": meta["verdict"],
            "license": meta["license"],
            "url": meta.get("url", ""),
            "rule": meta["rule"],
            "note": meta.get("note", ""),
            "license_files": licenses,
            "detected": guess_license(full) if os.path.isdir(full) else None,
            "present": os.path.isdir(full),
        })
        seen.add(rel)

    for rel in first_party_dirs():
        if rel in seen:
            continue
        full = os.path.join(ROOT, rel.replace("/", os.sep))
        rows.append({
            "path": rel,
            "name": "supertool: " + os.path.basename(rel),
            "verdict": SHIP,
            "license": "first-party (no LICENSE file yet)",
            "url": "",
            "rule": "your own code",
            "note": "add a LICENSE header to the folder",
            "license_files": find_licenses(full),
            "detected": guess_license(full),
            "present": True,
        })
        seen.add(rel)

    # anything at the top of a base that is not covered by a row yet
    covered_prefixes = tuple(p + "/" for p in list(COMPONENTS.keys()) + list(seen))
    for base in ("tools", "_hexp_inspect", "rea", "rea-agents-src", "launcher", "prompts", "playbook"):
        full = os.path.join(ROOT, base)
        if not os.path.isdir(full):
            continue
        for name in sorted(os.listdir(full)):
            rel = base + "/" + name
            if rel in seen or rel in COMPONENTS or name.startswith("."):
                continue
            if rel.startswith(covered_prefixes):
                continue          # inside a component that already has a row
            path = os.path.join(full, name)
            if not os.path.isdir(path):
                continue
            rows.append({
                "path": rel,
                "name": name,
                "verdict": BLOCKER,
                "license": "unknown",
                "url": "",
                "rule": "not in the curated table and no license file",
                "note": "attribute it, or fetch it at install",
                "license_files": find_licenses(path),
                "detected": guess_license(path),
                "present": True,
            })
            seen.add(rel)

    order = {BLOCKER: 0, FETCH: 1, DEPEND: 2, COPYLEFT: 3, SHIP: 4}
    rows.sort(key=lambda r: (order.get(r["verdict"], 9), r["path"]))
    return rows


def write_inventory(rows):
    lines = []
    lines.append("# Third-party inventory\n")
    lines.append("Generated by `tools/license_audit.py`. "
                 "A component may be shipped only with the verdict **SHIP** or **SHIP+SOURCE** "
                 "and the notice it carries; **FETCH** components are downloaded from the "
                 "official release on the target machine at install time; **DEPEND** components "
                 "are used at run time instead of being vendored; **BLOCKER** components must "
                 "not ship until they are resolved.\n")
    lines.append("| component | verdict | license | may be redistributed | upstream | license file found |")
    lines.append("|---|---|---|---|---|---|")
    for r in rows:
        found = ", ".join(r["license_files"]) if r["license_files"] else ("detected: %s" % (r["detected"] or "-"))
        lines.append("| `%s` | **%s** | %s | %s | %s | %s |" % (
            r["path"], r["verdict"], r["license"], r["rule"],
            r["url"] or "-", found))
    lines.append("")
    lines.append("## Blockers\n")
    blockers = [r for r in rows if r["verdict"] == BLOCKER]
    if not blockers:
        lines.append("none.\n")
    else:
        for r in blockers:
            lines.append("- `%s` — %s%s" % (r["path"], r["name"], (": " + r["note"]) if r["note"] else ""))
        lines.append("")
    lines.append("## Fetch at install\n")
    for r in rows:
        if r["verdict"] == FETCH:
            lines.append("- `%s` — %s — %s" % (r["path"], r["name"], r["url"] or "(no url recorded)"))
    lines.append("")
    path = os.path.join(ROOT, "LICENSE-INVENTORY.md")
    with io.open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines))
    return path


def write_manifest(rows):
    """the install-time fetch list

    An existing manifest is merged, not replaced: the sha256 digests and the
    resolved asset URLs that fetch_third_party.py wrote are kept."""
    third = os.path.join(ROOT, "third_party")
    os.makedirs(third, exist_ok=True)
    path = os.path.join(third, "manifest.json")

    previous = {}
    if os.path.isfile(path):
        try:
            with io.open(path, "r", encoding="utf-8") as fh:
                for old in json.load(fh).get("components", []):
                    previous[old.get("name")] = old
        except Exception:
            previous = {}

    items = []
    for r in rows:
        meta0 = COMPONENTS.get(r["path"], {})
        if (r["verdict"] not in (FETCH, BLOCKER) and not meta0.get("fetch")) or not r["url"]:
            continue
        meta = COMPONENTS.get(r["path"], {})
        old = previous.get(r["name"], {})
        # dest defaults to tools/<folder>, but a component that lives at the
        # root (the REA source next to the built copy) names its own, and a
        # vendored component says fetch=False so the installer and the doctor
        # both stop treating it as something still to download.
        dest = meta.get("dest") or os.path.join("tools", os.path.basename(r["path"]))
        items.append({
            "name": r["name"],
            "url": r["url"],
            "repo": meta.get("repo"),
            "asset": meta.get("asset"),
            "dest": dest,
            "license": r["license"],
            "sha256": old.get("sha256"),
            "release": old.get("release"),
            "asset_url": old.get("asset_url"),
            "fetched": old.get("fetched", bool(meta.get("fetch") is False)),
            "fetch": meta.get("fetch", True),
            "verify": "fill in the sha256 of the release before shipping the installer",
        })
    with io.open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump({"schema": 1, "note": "download at install time, do not vendor", "components": items},
                  fh, indent=1)
    return path


def main():
    ap = argparse.ArgumentParser(description="inventory the third-party content of supertool")
    ap.add_argument("--json", action="store_true", help="machine readable output")
    ap.add_argument("--no-write", action="store_true", help="do not write the inventory files")
    args = ap.parse_args()

    rows = audit()
    counts = {}
    for r in rows:
        counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1

    if args.json:
        print(json.dumps({"root": ROOT, "components": rows, "summary": counts}, indent=1))
    else:
        width = max(len(r["path"]) for r in rows)
        for r in rows:
            print("%-14s %-*s  %s" % (r["verdict"], width, r["path"], r["name"]))
        print()
        print("  ".join("%s %d" % (k, v) for k, v in sorted(counts.items())))
        if not args.no_write:
            print()
            print("wrote %s" % os.path.relpath(write_inventory(rows), ROOT))
            print("wrote %s" % os.path.relpath(write_manifest(rows), ROOT))

    return 1 if counts.get(BLOCKER) else 0


if __name__ == "__main__":
    raise SystemExit(main())
