#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
rethemida.py - static Themida / WinLicense (Oreans) protection triage.

    python tools/rethemida.py TARGET [TARGET ...]
    python tools/rethemida.py ./drop --recurse --quiet
    python tools/rethemida.py app.exe --json

Read-only, like the rest of the toolkit: it never executes, unpacks, or writes
to the file. It answers one question - "is this sealed with Themida/WinLicense,
and what does the seal look like from the outside?" - by scoring independent
indicators and printing the evidence behind every point of the score.

It does NOT guess a Themida version. Newer builds randomise section names and
there is no static field I can verify that names a version, so the report lists
observations and leaves the version as a GAP.

Exit status: 0 = at least one target scored "likely", 1 = none did, 2 = no input.
"""

import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import retriage  # noqa: E402

# Section names Oreans products stamp on their output. .themida / .winlice are
# specific; .boot is weak on its own (other tooling uses it).
STRONG_SECTIONS = {".themida": "Themida", ".winlice": "WinLicense"}
WEAK_SECTIONS = {".boot": "Oreans boot stub (weak on its own)"}

# Byte strings, with the weight they add and what they mean. Matching is
# case-sensitive on the raw file: these appear as ASCII in the protector stub.
STRING_MARKERS = [
    (b"Oreans Technologies", 30, "vendor name embedded"),
    (b"SecureEngine", 30, "SecureEngine runtime name"),
    (b"WinLicense", 25, "WinLicense product string"),
    (b"Themida", 25, "Themida product string"),
]

# Names a normal compiler/linker emits. Anything else after these is "extra".
COMMON_SECTIONS = {
    ".text", ".data", ".rdata", ".bss", ".idata", ".edata", ".pdata", ".xdata",
    ".rsrc", ".reloc", ".tls", ".crt", ".didat", ".gfids", ".00cfg", "CODE",
    "DATA", "BSS", ".CRT", ".ndata", ".code",
}

LIKELY, POSSIBLE = 60, 35
BLOB_CAP = 32 << 20
VM_SCAN_CAP = 16 << 20

# x64 encodings of push/pop for rax..rdi (50-57 / 58-5F) and r8..r15 (41 50-57 / 41 58-5F)
PUSH_RUN = re.compile(rb"(?:\x41[\x50-\x57]|[\x50-\x57]){12,}")
POP_RUN = re.compile(rb"(?:\x41[\x58-\x5f]|[\x58-\x5f]){12,}")


def _sec_of_rva(sections, rva):
    for i, s in enumerate(sections):
        if s["vaddr"] <= rva < s["vaddr"] + max(s["vsize"], s["raw_size"]):
            return i, s
    return None, None


def _blob(data):
    if len(data) <= 2 * BLOB_CAP:
        return bytes(data)
    return bytes(data[:BLOB_CAP]) + bytes(data[-BLOB_CAP:])


def analyse(path):
    with open(path, "rb") as fh:
        data = fh.read()
    rep = {"file": path, "size": len(data), "is_pe": False, "score": 0,
           "verdict": "not a PE", "evidence": [], "notes": [], "gaps": []}
    pe = retriage.parse_pe(data)
    if not pe or "sections" not in pe:
        rep["notes"].append("no parseable PE header - nothing to score")
        return rep

    rep["is_pe"] = True
    rep["format"] = "%s %s" % (pe.get("format"), pe.get("machine"))
    secs = pe["sections"]
    rep["sections"] = secs
    score = 0

    def hit(points, text):
        nonlocal score
        score += points
        rep["evidence"].append({"points": points, "what": text})

    # 1. section names
    for s in secs:
        low = s["name"].lower()
        if low in STRONG_SECTIONS:
            hit(60, "section %s is the %s section" % (s["name"], STRONG_SECTIONS[low]))
            break
    else:
        for s in secs:
            if s["name"].lower() in WEAK_SECTIONS:
                hit(15, "section %s - %s" % (s["name"], WEAK_SECTIONS[s["name"].lower()]))
                break

    # 2. vendor strings
    blob = _blob(data)
    for needle, pts, why in STRING_MARKERS:
        if needle in blob:
            hit(pts, "string %r - %s" % (needle.decode(), why))

    # 3. entry point placement
    ep_i, ep_s = _sec_of_rva(secs, pe.get("entry_rva", 0))
    if ep_s is not None:
        rep["entry_section"] = ep_s["name"]
        if ep_i == len(secs) - 1 and len(secs) > 1:
            hit(15, "entry point 0x%x is in the LAST section (%s) - stub runs before the payload"
                % (pe["entry_rva"], ep_s["name"]))
        elif ep_i > 0 and ep_s["name"] not in COMMON_SECTIONS:
            hit(10, "entry point is in non-standard section %s" % ep_s["name"])
    elif pe.get("entry_rva"):
        hit(10, "entry point 0x%x maps to no section" % pe["entry_rva"])

    # 4. encrypted body
    big_hot = [s for s in secs if s["entropy"] >= 7.2 and s["raw_size"] >= (256 << 10)]
    if big_hot:
        hit(15, "large high-entropy section(s): " + ", ".join(
            "%s %s H=%.2f" % (s["name"], retriage.human(s["raw_size"]), s["entropy"])
            for s in big_hot))

    # 5. sections that exist only in memory
    husks = [s for s in secs if s["raw_size"] == 0 and s["vsize"] >= (64 << 10)]
    if husks:
        hit(10, "section(s) with no file bytes but large virtual size (filled at runtime): "
            + ", ".join("%s %s" % (s["name"], retriage.human(s["vsize"])) for s in husks))

    # 6. rwx
    rwx = [s["name"] for s in secs if all(c in s["flags"] for c in "xrw")]
    if rwx:
        hit(10, "read+write+execute section(s): " + ", ".join(rwx))

    # 7. starved import table
    imports = pe.get("imports", [])
    nfuncs = sum(len(d["functions"]) for d in imports)
    rep["import_functions"] = nfuncs
    if 0 < nfuncs <= 20:
        hit(15, "only %d imported functions from %d DLL(s) - APIs resolved at runtime"
            % (nfuncs, len(imports)))
    elif nfuncs == 0 and pe.get("directories", {}).get("import") is None:
        hit(10, "no import directory at all")

    # 8. extra non-standard sections (informational weight only)
    extra = [s["name"] for s in secs if s["name"] not in COMMON_SECTIONS
             and s["name"].lower() not in STRONG_SECTIONS]
    if len(extra) >= 2:
        hit(5, "%d non-standard section names: %s" % (len(extra), ", ".join(extra[:6])))

    # 9. VM ENTER / EXIT shape (from Themida-Research: the VM saves all 15 GPRs +
    # flags on entry and restores them on exit). Compilers push/pop at most ~8
    # registers in a row, so 12+ consecutive is distinctive. Real builds may
    # interleave junk between them, so absence proves nothing.
    saves = restores = 0
    for s in secs:
        if "x" not in s["flags"] or not s["raw_size"]:
            continue
        code_bytes = data[s["raw_ptr"]:s["raw_ptr"] + min(s["raw_size"], VM_SCAN_CAP)]
        saves += len(PUSH_RUN.findall(code_bytes))
        restores += len(POP_RUN.findall(code_bytes))
    rep["vm_context_runs"] = {"saves": saves, "restores": restores}
    if saves and restores:
        hit(10, "%d register-save run(s) and %d restore run(s) of 12+ consecutive GPR "
            "push/pop - matches the VM ENTER/EXIT shape (UNVERIFIED against a real sample)"
            % (saves, restores))
    elif saves or restores:
        hit(4, "%d save / %d restore run(s) of 12+ consecutive GPR push/pop - "
            "one half of the VM ENTER/EXIT shape" % (saves, restores))

    if pe.get("directories", {}).get("tls"):
        rep["notes"].append("TLS directory present - Themida can hook anti-debug here; "
                            "look at TLS callbacks before the entry point")

    rep["score"] = min(100, score)
    rep["verdict"] = ("likely Themida/WinLicense" if score >= LIKELY
                      else "possible protector (not conclusive)" if score >= POSSIBLE
                      else "no evidence of Themida/WinLicense")
    rep["gaps"].append("version: not determinable statically from these indicators")
    if rep["score"] >= LIKELY and not any(s["name"].lower() in STRONG_SECTIONS for s in secs):
        rep["notes"].append("section names are not the classic .themida/.winlice - "
                            "consistent with a build that randomises them; this rests on the "
                            "structural indicators, so treat it as UNVERIFIED")
    return rep


def render(rep):
    out = ["== %s ==" % rep["file"]]
    if not rep["is_pe"]:
        out.append("   %s" % rep["notes"][0])
        return "\n".join(out)
    out.append("   %s | %s | score %d/100" % (rep["format"], rep["verdict"], rep["score"]))
    if rep["evidence"]:
        out.append("   evidence:")
        for e in rep["evidence"]:
            out.append("     +%-3d %s" % (e["points"], e["what"]))
    else:
        out.append("   evidence: none")
    out.append("   sections:")
    for s in rep["sections"]:
        out.append("     %-10s va=0x%08x vsize=%-9s raw=%-9s %-4s H=%.2f" % (
            s["name"], s["vaddr"], retriage.human(s["vsize"]),
            retriage.human(s["raw_size"]), s["flags"], s["entropy"]))
    if rep.get("entry_section"):
        out.append("   entry point section: %s" % rep["entry_section"])
    for n in rep["notes"]:
        out.append("   note: %s" % n)
    for g in rep["gaps"]:
        out.append("   GAP: %s" % g)
    return "\n".join(out)


def one_line(rep):
    return "%-46s %3d  %s" % (os.path.basename(rep["file"])[:46], rep["score"], rep["verdict"])


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="rethemida", description="Static Themida/WinLicense protection triage (read-only).")
    ap.add_argument("targets", nargs="+", help="files and/or directories")
    ap.add_argument("--json", action="store_true", help="emit JSON")
    ap.add_argument("--quiet", action="store_true", help="one line per file")
    ap.add_argument("--recurse", action="store_true", help="walk directories recursively")
    ap.add_argument("--ext", metavar="LIST", default=".exe,.dll,.sys,.ocx,.scr",
                    help="extension filter for directories (default .exe,.dll,.sys,.ocx,.scr)")
    ap.add_argument("--max-files", type=int, default=500, metavar="N")
    args = ap.parse_args(argv)

    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    exts = tuple(e.strip().lower() for e in args.ext.split(",") if e.strip())
    files = []
    for t in args.targets:
        if os.path.isdir(t):
            for root, dirs, names in os.walk(t):
                files += [os.path.join(root, n) for n in sorted(names)
                          if n.lower().endswith(exts)]
                if not args.recurse:
                    break
        elif os.path.isfile(t):
            files.append(t)
        else:
            print("skip %s: not found" % t, file=sys.stderr)
    files = files[:args.max_files]
    if not files:
        print("nothing to analyse", file=sys.stderr)
        return 2

    reports = []
    if args.quiet and not args.json:
        print("%-46s %3s  %s" % ("name", "scr", "verdict"))
    for f in files:
        try:
            r = analyse(f)
        except OSError as exc:
            print("skip %s: %s" % (f, exc), file=sys.stderr)
            continue
        reports.append(r)
        if not args.json:
            print(one_line(r) if args.quiet else render(r))
    if args.json:
        print(json.dumps(reports[0] if len(reports) == 1 else reports, indent=2, default=str))
    return 0 if any(r["score"] >= LIKELY for r in reports) else 1


if __name__ == "__main__":
    sys.exit(main())
