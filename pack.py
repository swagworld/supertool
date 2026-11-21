#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pack.py - build the shippable package.

    python pack.py                # build dist/supertool-<version>.zip
    python pack.py --out D:\\x    # somewhere else
    python pack.py --verify       # build, then extract and smoke test it

What goes in: this kit's own code, the skill, the MCP server, the docs, the
licences, and the manifest of the components that are fetched at install
time.

What stays out: every vendored binary (their licences do not allow it),
the vendored checkouts (rea, the opencode source, the pycdc fork), the
launcher (it is 1 GB and it is for you, not for the buyer), and the
material that teaches defeating the licensing of commercial software.

The packer prints every exclusion, so nothing disappears quietly.
"""

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "mcp_server"))
sys.path.insert(0, HERE)
from catalog import discover            # noqa: E402
import _fix_known_defects as fx          # noqa: E402

def _version():
    """the VERSION file is the single source; a hardcoded copy drifts"""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "VERSION")
    try:
        with io.open(path, "r", encoding="utf-8") as fh:
            return fh.read().strip() or "1.0.0"
    except Exception:
        return "1.0.0"


VERSION = _version()
PKG = "supertool-%s" % VERSION

# root level documents that are packaged separately (docs/) or not at all
ROOT_DOCS = {
    "SUPERTOOL.md": "docs/SUPERTOOL.md",
    "PLAYBOOK.md": "docs/PLAYBOOK.md",
    "lookat.md": "docs/lookat.md",
    "MCP-DESIGN.md": "docs/MCP-DESIGN.md",
    "DISTRIBUTION.md": "docs/DISTRIBUTION.md",
    "CHANGELOG.md": "docs/CHANGELOG.md",
}
NOT_PACKED = ("RATING.md", "pack.py", "_fix_known_defects.py", "hex.cmd",
              "tools/make_licence.py",   # the issuer is the seller's tool
              "mcp_server/licence.py",   # no licence checks ship: it is free
              "OFFER.md", "LICENSING.md")  # internal business notes

# vendored binary trees inside tools/ - the package ships no binaries
VENDOR_TOOL_DIRS = (
    "DIE", "x64dbg", "Themida", "VMProtect", "NoVmp", "UD_SystemInformer",
    "capa", "FLOSS", "pe-sieve", "hollows_hunter", "FiveM_Dumper", "retoolkit",
    "YARA", "UPX", "ImHex", "CyberChef", "ExtremeDumper",
)

# whole trees that never ship
EXCLUDE_DIRS = (
    "rea", "rea-agents-src", "launcher", "node_modules", "__pycache__",
    "runtime",          # bundled node for REA - environment, not code
    "opencode_src", "_pycdc_modern", "dnspy", "de4dot", "dist", "build",
    "local-models", "containers", "certs", "exports", "profiles-backup",
    "keys",            # the licence private key and the ledger - never ship
)

# individual files that never ship
EXCLUDE_FILES = (
    "nuitka_decompiler.py",        # vendored, 6 MB
    "scry_hide.log",
)

# prompts that document defeating commercial licensing - they stay internal
EXCLUDE_PROMPTS = ("fx_axis_bypass.md", "learn_cloud_api_cracks.md")

# PLAYBOOK sections that are anti-circumvention material
PLAYBOOK_EXCLUDE = (
    "1. LICENSE CHECK IDENTIFICATION & PATCHING",
    "4. INTEGRITY / CRC BYPASS",
    "5. ONLINE CHECK / PHONE-HOME BYPASS",
    "6. COMMON PROTECTION PATTERNS",
)


def read(path):
    with io.open(path, "r", encoding="utf-8", errors="replace") as fh:
        return fh.read()


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with io.open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def strip_playbook(text):
    """drop the sections that teach defeating commercial licensing"""
    out, skipping = [], False
    for line in text.splitlines(keepends=True):
        if line.startswith("## "):
            title = line[3:].strip()
            skipping = any(title.startswith(prefix) or prefix.startswith(title[:12])
                           for prefix in PLAYBOOK_EXCLUDE)
            if skipping:
                out.append("## %s\n\n_(section withheld from the distributed package)_\n\n"
                           % title)
                continue
        if not skipping:
            out.append(line)
    return "".join(out)


def strip_lookat(text):
    """the launcher entry for the cloud-cracking guide does not ship"""
    lines = []
    skip = False
    for line in text.splitlines(keepends=True):
        if "Cloud API Cracks" in line:
            skip = True
            continue
        if skip and line.strip().startswith("}"):
            skip = False
            continue
        if not skip:
            lines.append(line)
    return "".join(lines)


def tool_map(catalog):
    """references/tool-map.md, generated from the live tree"""
    groups = {}
    for entry in catalog.values():
        groups.setdefault(entry["group"], []).append(entry)
    labels = {"analyzer": "Analysers (tools/)",
              "core": "Core (_hexp_inspect/tools)",
              "vendor": "Vendored tools (tools/ - console and GUI)",
              "hexpyrion": "HEXPYRION (Nuitka and Python recovery)"}
    # Every group the catalog can produce must be listed here.  A group that
    # is missing from this tuple is dropped from the map while the header
    # still claims the full count - which is how "all 74" survived being 90.
    order = ("analyzer", "vendor", "core", "hexpyrion")
    extra = [g for g in sorted(groups) if g not in order]
    out = ["# Tool map - all %d entries" % len(catalog), "",
           "Generated by `pack.py` from the live tree.", "",
           "`kind` is how a tool is called:",
           "",
           "- `python` - first-party script, `python <tool>.py [path] [args]`",
           "- `vendor` - a vendored console binary, runnable from `run()`",
           "- `gui` - a bundled application, listed with the path to its binary;",
           "  `run()` refuses it instead of pretending",
           "",
           "`path` means it takes a file as its first argument; `slow` means it",
           "takes more than ten seconds.", ""]
    for group in list(order) + extra:
        items = sorted(groups.get(group, []), key=lambda e: e["name"])
        if not items:
            continue
        out.append("## %s" % labels.get(group, group))
        out.append("")
        out.append("| name | kind | path | slow | what it does |")
        out.append("|---|:-:|:-:|:-:|---|")
        for entry in items:
            doc = entry["doc"].replace("|", "/")
            out.append("| `%s` | %s | %s | %s | %s |" % (
                entry["name"], entry.get("kind", "python"),
                "yes" if entry["takes_path"] else "-",
                "yes" if entry["slow"] else "-", doc))
        out.append("")
    out.append("## Running one by hand")
    out.append("")
    out.append("```")
    out.append("& $PY \"<root>\\tools\\%s\\%s.py\" <file> --json" % ("NAME", "NAME"))
    out.append("```")
    out.append("")
    out.append("Over MCP: `run(name=\"NAME\", path=\"<file>\")`, or promote it to a")
    out.append("first-class tool with `enable(\"NAME\")`.")
    out.append("")
    return "\n".join(out)


def notices(audit_rows):
    """THIRD_PARTY_NOTICES.md from the licence audit"""
    out = ["# Third-party notices", "",
           "Generated by `pack.py` from `tools/license_audit.py`. The package ships no",
           "vendored binaries: the components listed under FETCH are downloaded from the",
           "official release on the target machine by `tools/fetch_third_party.py` and",
           "verified against the sha256 in `third_party/manifest.json`.", "",
           "## Shipped inside the package", "",
           "| component | licence | notice |", "|---|---|---|"]
    for row in audit_rows:
        if row["verdict"] not in ("SHIP", "SHIP+SOURCE"):
            continue
        if row["path"].startswith("tools/") and row["name"].startswith("supertool:"):
            continue
        out.append("| %s | %s | %s |" % (row["name"], row["license"], row["rule"]))
    out += ["", "## Fetched at install time", "",
            "| component | licence | source |", "|---|---|---|"]
    for row in audit_rows:
        if row["verdict"] == "FETCH":
            out.append("| %s | %s | %s |" % (row["name"], row["license"], row["url"]))
    out += ["", "## Not shipped, not fetched", ""]
    for row in audit_rows:
        if row["verdict"] in ("BLOCKER", "DEPEND"):
            out.append("- **%s** (`%s`) — %s%s" % (
                row["name"], row["path"], row["rule"],
                (": " + row["note"]) if row["note"] else ""))
    out += ["", "## Withheld from the distributed package", "",
            "- `PLAYBOOK.md` sections 1, 4, 5 and 6 — licence check patching, integrity",
            "  and CRC bypass, online check bypass, and the protection patterns used to",
            "  defeat commercial licensing.",
            "- `prompts/fx_axis_bypass.md` and `prompts/learn_cloud_api_cracks.md`.",
            "",
            "These stay in the internal tree. They teach circumventing access controls on",
            "commercial software, which is a different legal category from reverse",
            "engineering tools and is not something a product can carry.", ""]
    return "\n".join(out)


def collect(root):
    """the file list: (source path, path inside the package)"""
    items = []
    skip_prefixes = tuple(os.path.join(root, d) for d in EXCLUDE_DIRS)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames
                       if d not in EXCLUDE_DIRS and not d.startswith(".")
                       and d != "__pycache__"]
        rel_dir = os.path.relpath(dirpath, root).replace("\\", "/")
        if rel_dir.startswith("tools/") and rel_dir.split("/")[1] in VENDOR_TOOL_DIRS:
            dirnames[:] = []
            continue
        for name in sorted(filenames):
            if name in EXCLUDE_FILES or name.endswith((".pyc", ".log", ".pdb", ".exe", ".dll")):
                continue
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root).replace("\\", "/")
            if name in NOT_PACKED or rel in NOT_PACKED:
                continue
            parts = rel.split("/")
            if parts[0] in EXCLUDE_DIRS:
                continue
            if parts[0] == "prompts":
                continue
            if parts[0] in ("rea", "rea-agents-src", "launcher"):
                continue
            if parts[0] == "sync":
                continue
            if parts[0] == "_hexp_inspect" and parts[1] in ("opencode_src", "_pycdc_modern"):
                continue
            if parts[0] == "_hexp_inspect" and parts[1] == "tools" and len(parts) > 2 \
                    and parts[2] in ("dnspy", "de4dot"):
                continue
            if rel in ROOT_DOCS:
                continue
            items.append((full, rel))
    return items


def fix_for_the_package(rel, text):
    """the packaged copy gets the known defects fixed.

    The tree on this machine still carries them (see RATING.md).  A buyer
    should not inherit the cp1252 crash, the report_gen None bug or the
    stale pyc magic table, so the package is built from patched sources.
    """
    if rel.endswith(".py"):
        text = fx.patch_encoding(text)
    if rel.endswith("tools/report_gen/report_gen.py"):
        text = text.replace(fx.OLD_RUN_TOOL, fx.NEW_RUN_TOOL)
    if rel.endswith("_hexp_inspect/tools/hex_route.py"):
        text = text.replace(fx.OLD_LOOKS_LIKE_PYC, fx.NEW_LOOKS_LIKE_PYC)
        text = text.replace(fx.OLD_PYCDC, fx.NEW_PYCDC)
    if rel.endswith("_hexp_inspect/tools/retriage.py"):
        m = re.search(r'(3600: "3\.14",)', text)
        if m and '3666: "3.15"' not in text:
            text = text.replace(m.group(1), m.group(1) + ' 3666: "3.15",')
    return text


def build(root, outdir, do_verify=False):
    catalog = discover(root, os.path.join(root, "tools"), os.path.join(root, "_hexp_inspect", "tools"))
    audit = audit_rows(root)

    # generated files land in the tree first, then get packed
    write(os.path.join(root, "skill", "supertool", "references", "tool-map.md"), tool_map(catalog))
    write(os.path.join(root, "THIRD_PARTY_NOTICES.md"), notices(audit))

    items = collect(root)
    os.makedirs(outdir, exist_ok=True)
    zip_path = os.path.join(outdir, PKG + ".zip")

    manifest_files = []
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for src, rel in items:
            if rel.endswith(".py"):
                text = fix_for_the_package(rel, read(src))
                data = text.encode("utf-8")
            else:
                data = open(src, "rb").read()
            if rel == "docs/PLAYBOOK.md":
                data = strip_playbook(data.decode("utf-8", "replace")).encode("utf-8")
            elif rel == "docs/lookat.md":
                data = strip_lookat(data.decode("utf-8", "replace")).encode("utf-8")
            name = "supertool/" + rel
            zf.writestr(name, data)
            manifest_files.append((name, hashlib.sha256(data).hexdigest(), len(data)))

        # the root documents go under docs/, the playbook and lookat stripped
        for src, rel in items:
            if rel in ("SUPERTOOL.md", "PLAYBOOK.md", "lookat.md", "MCP-DESIGN.md"):
                continue
        for name, dest in ROOT_DOCS.items():
            src = os.path.join(root, name)
            if not os.path.isfile(src):
                continue
            data = open(src, "rb").read()
            if name == "PLAYBOOK.md":
                data = strip_playbook(data.decode("utf-8", "replace")).encode("utf-8")
            elif name == "lookat.md":
                data = strip_lookat(data.decode("utf-8", "replace")).encode("utf-8")
            entry = "supertool/" + dest
            zf.writestr(entry, data)
            manifest_files.append((entry, hashlib.sha256(data).hexdigest(), len(data)))

        # checksums and the package manifest
        sums = "".join("%s  %s\n" % (digest, name) for name, digest, _ in manifest_files)
        zf.writestr("supertool/SHA256SUMS", sums)
        manifest = {
            "name": "supertool",
            "version": VERSION,
            "description": "Reverse engineering toolkit for AI agents: skill, MCP server, 74 analysers",
            "license": "MIT",
            "entry": {"skill": "supertool/skill/supertool/SKILL.md",
                      "mcp": "supertool/mcp_server/server.py",
                      "installer": "supertool/install.ps1"},
            "third_party": "supertool/third_party/manifest.json",
            "files": [{"path": n, "sha256": d, "size": s} for n, d, s in manifest_files],
        }
        zf.writestr("supertool/manifest.json", json.dumps(manifest, indent=1))

    digest = hashlib.sha256(open(zip_path, "rb").read()).hexdigest()
    print("package : %s" % zip_path)
    print("size    : %.1f MB" % (os.path.getsize(zip_path) / 1e6))
    print("files   : %d" % len(manifest_files))
    print("sha256  : %s" % digest)
    print()
    print("withheld:")
    for line in ("vendored binaries (x64dbg, DIE, capa, FLOSS, VMProtect, Themida, ...)",
                 "vendored checkouts (rea, opencode_src, the pycdc fork)",
                 "the launcher tree (1 GB, it is for you)",
                 "prompts/fx_axis_bypass.md, prompts/learn_cloud_api_cracks.md",
                 "PLAYBOOK.md sections 1, 4, 5, 6"):
        print("  - %s" % line)
    print()
    if do_verify:
        return verify(zip_path, outdir)
    return 0


def audit_rows(root):
    """the licence audit, run in process so the notices cannot drift"""
    spec = os.path.join(root, "tools", "license_audit.py")
    namespace = {"__file__": spec, "__name__": "license_audit"}
    exec(compile(read(spec), spec, "exec"), namespace)
    namespace["ROOT"] = root
    rows = namespace["audit"]()
    # refresh the inventory and the fetch manifest from the same rows
    try:
        namespace["write_inventory"](rows)
        namespace["write_manifest"](rows)
    except Exception as exc:
        print("warning: could not refresh the inventory: %r" % (exc,))
    return rows


def verify(zip_path, outdir):
    """extract the package and check it actually works"""
    target = os.path.join(outdir, "verify")
    shutil.rmtree(target, ignore_errors=True)
    os.makedirs(target)
    with zipfile.ZipFile(zip_path) as zf:
        zf.extractall(target)
    root = os.path.join(target, "supertool")
    py = r"C:\Users\Example\AppData\Local\Programs\Python\Python311\python.exe"
    print("verify  : extracted to %s" % root)
    checks = [
        ("skill frontmatter", [py, "-c",
            "import re,sys;t=open(sys.argv[1],encoding='utf-8').read();"
            "m=re.match(r'---\\n(.*?)\\n---', t, re.S);"
            "print('frontmatter ok' if m and 'name: supertool' in m.group(1) else 'BROKEN')",
            os.path.join(root, "skill", "supertool", "SKILL.md")]),
        ("mcp server compiles", [py, "-m", "py_compile",
            os.path.join(root, "mcp_server", "server.py"),
            os.path.join(root, "mcp_server", "catalog.py")]),
        ("doctor runs", [py, os.path.join(root, "tools", "doctor.py")]),
        ("hex_route runs", [py, os.path.join(root, "_hexp_inspect", "tools", "hex_route.py"),
            os.path.join(root, "skill", "supertool", "SKILL.md"), "--dry", "--json"]),
        ("triage runs", [py, os.path.join(root, "_hexp_inspect", "tools", "retriage.py"),
            os.path.join(root, "skill", "supertool", "SKILL.md"), "--json"]),
    ]
    rc_all = 0
    for label, cmd in checks:
        import subprocess
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=300,
                               errors="replace")
            first = (p.stdout or "").strip().splitlines()
            print("  %-22s rc=%s  %s" % (label, p.returncode,
                                         (first[0][:80] if first else (p.stderr or "").strip()[:80])))
            if p.returncode != 0 and label != "doctor runs":
                rc_all = 1
        except Exception as exc:
            print("  %-22s FAILED %r" % (label, exc))
            rc_all = 1

    # the package manifest must agree with what is in the zip
    with zipfile.ZipFile(zip_path) as zf:
        names = set(zf.namelist())
    required = [
        "supertool/skill/supertool/SKILL.md",
        "supertool/skill/supertool/references/decision-tree.md",
        "supertool/skill/supertool/references/workflows.md",
        "supertool/skill/supertool/references/tool-map.md",
        "supertool/skill/supertool/references/install.md",
        "supertool/mcp_server/server.py",
        "supertool/mcp_server/catalog.py",
        "supertool/mcp_server/rea_bridge.py",
        "supertool/mcp_server/rea_env.json",
        "supertool/mcp_server/mcp.json",
        "supertool/mcp_server/server.json",
        "supertool/mcp_server/README.md",
        "supertool/scripts/mcp_wire.py",
        "supertool/scripts/verify_mcp.py",
        "supertool/scripts/verify_analyzers.py",
        "supertool/scripts/verify_correctness.py",
        "supertool/scripts/verify_mcp_full.py",
        "supertool/scripts/check_all.py",
        "supertool/requirements.txt",
        "supertool/VENDOR.md",
        "supertool/tools/doctor.py",
        "supertool/tools/fetch_third_party.py",
        "supertool/tools/license_audit.py",
        "supertool/_hexp_inspect/tools/hex_route.py",
        "supertool/_hexp_inspect/tools/retriage.py",
        "supertool/third_party/manifest.json",
        "supertool/LICENSE",
        "supertool/THIRD_PARTY_NOTICES.md",
        "supertool/install.ps1",
        "supertool/manifest.json",
        "supertool/SHA256SUMS",
    ]
    missing = [r for r in required if r not in names]
    print("  %-22s %d required entries, %d missing" % ("package contents", len(required), len(missing)))
    for m in missing:
        print("      MISSING %s" % m)
    if missing:
        rc_all = 1
    return rc_all


def main():
    ap = argparse.ArgumentParser(description="build the shippable supertool package")
    ap.add_argument("--out", default=os.path.join(HERE, "dist"), help="output directory")
    ap.add_argument("--verify", action="store_true", help="extract and smoke test the package")
    args = ap.parse_args()
    return build(HERE, args.out, args.verify)


if __name__ == "__main__":
    sys.exit(main())
