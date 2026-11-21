#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wallbreak.py - unified wall-breaking front door.

Merges the two stacks on this box into one pipeline:

    Recovery/_hexp_inspect/tools   analysis, recovery, routing
    ida95b1/kg_patch               binary patching, license material

    python wallbreak.py analyze TARGET          # triage + seal check + identify
    python wallbreak.py recover TARGET --out O  # route to the right engine
    python wallbreak.py patch TARGET --sig-file sigs.json
    python wallbreak.py patch TARGET --find HEX --replace HEX
    python wallbreak.py sweep DIR --sig-file sigs.json
    python wallbreak.py license --out idapro.hexlic
    python wallbreak.py run JOB.json            # whole campaign, one shot

Everything is stdlib-only. Patching never touches a file without a .bak
unless --no-backup is given. Analysis never executes the target.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import runpy
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
HEX = os.path.join(HERE, "hexpyrion")
KG_DIRS = [
    os.environ.get("WALLBREAK_KG", ""),
    os.path.join(HERE, "..", "..", "..", "ida95b1", "kg_patch"),
    os.path.join(HERE, "..", "..", "ida95b1", "kg_patch"),
    os.path.join(os.getcwd(), "ida95b1", "kg_patch"),
]

# name -> (script, purpose)
PIPELINE = {
    "triage":   (os.path.join(HERE, "retriage.py"), "static triage"),
    "themida":  (os.path.join(HERE, "rethemida.py"), "seal check"),
    "identify": (os.path.join(HEX, "hex_identify.py"), "toolchain + recovery route"),
    "ai":       (os.path.join(HERE, "reai.py"), "model layer"),
    "project":  (os.path.join(HERE, "reproject.py"), "whole-package mode"),
    "nuitka":   (os.path.join(HEX, "nuitka_decompiler.py"), "Nuitka recovery"),
    "pyrecover": (os.path.join(HEX, "hex_pyrecover.py"), "pyc/marshal recovery"),
    "pyinst":   (os.path.join(HEX, "pyi_extract.py"), "PyInstaller carve"),
    "selftest": (os.path.join(HERE, "selftest.py"), "deterministic checks"),
}


def real_python() -> str:
    """The Windows Store stub silently does nothing; pin the real interpreter."""
    cand = os.path.expandvars(
        r"%LOCALAPPDATA%\Programs\Python\Python311\python.exe")
    return cand if os.path.exists(cand) else sys.executable


def run_tool(script: str, args: list[str]) -> int:
    if not os.path.exists(script):
        print("missing: %s" % script, file=sys.stderr)
        return 2
    cmd = [real_python(), script] + list(args)
    return subprocess.call(cmd)


# ---------------------------------------------------------------------------
# generic patch engine - the kg_patch muscle, generalised
# ---------------------------------------------------------------------------
def parse_hex(s: str) -> bytes:
    s = "".join(s.split())
    if len(s) % 2:
        raise ValueError("odd hex length")
    return bytes.fromhex(s)


def load_sigs(path: str) -> list[dict]:
    """Signature file: JSON list of {name, find, replace, optional max_hits}.

    find/replace are hex strings or {"ascii": "..."} forms. Wildcards are
    not supported in find - a signature is exact bytes or it does not fire.
    """
    with open(path, "r", encoding="utf-8") as f:
        raw = json.load(f)
    sigs = []
    for i, ent in enumerate(raw):
        find = _to_bytes(ent.get("find"))
        repl = _to_bytes(ent.get("replace"))
        if not find or not repl:
            raise ValueError("sig %d: empty find or replace" % i)
        if len(find) != len(repl):
            raise ValueError(
                "sig %d: find/replace length mismatch (%d vs %d)"
                % (i, len(find), len(repl)))
        sigs.append({
            "name": ent.get("name", "sig%d" % i),
            "find": find,
            "replace": repl,
            "max_hits": int(ent.get("max_hits", 0)),
        })
    return sigs


def _to_bytes(spec) -> bytes:
    if spec is None:
        return b""
    if isinstance(spec, str):
        return parse_hex(spec)
    if isinstance(spec, dict):
        if "hex" in spec:
            return parse_hex(spec["hex"])
        if "ascii" in spec:
            return spec["ascii"].encode("latin-1")
    raise ValueError("bad byte spec: %r" % (spec,))


def patch_buffer(buf: bytearray, find: bytes, replace: bytes,
                 max_hits: int = 0) -> int:
    """In-place replace. Bounded: max_hits 0 means unbounded-but-exact-match."""
    count = 0
    idx = buf.find(find)
    while idx != -1:
        if max_hits and count >= max_hits:
            break
        buf[idx:idx + len(find)] = replace
        count += 1
        idx = buf.find(find, idx + len(find))
    return count


def file_digest(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def patch_file(path: str, sigs: list[dict], dry_run: bool = False,
               backup: bool = True) -> dict:
    """Apply every signature to one file. Returns a result record."""
    rec = {"file": path, "sha256_before": file_digest(path), "hits": [],
           "changed": False, "error": None}
    try:
        with open(path, "rb") as f:
            buf = bytearray(f.read())
    except OSError as exc:
        rec["error"] = str(exc)
        return rec

    for sig in sigs:
        n = patch_buffer(buf, sig["find"], sig["replace"], sig["max_hits"])
        if n:
            rec["hits"].append({"sig": sig["name"], "count": n})

    if not rec["hits"]:
        return rec

    rec["changed"] = True
    rec["sha256_after"] = hashlib.sha256(bytes(buf)).hexdigest()
    if dry_run:
        rec["written"] = False
        return rec

    if backup:
        bak = path + ".bak"
        if not os.path.exists(bak):
            shutil.copy2(path, bak)
            rec["backup"] = bak
    with open(path, "wb") as f:
        f.write(buf)
    rec["written"] = True
    return rec


def sweep(root: str, sigs: list[dict], dry_run: bool = False,
          backup: bool = True, exts: tuple[str, ...] = ()) -> list[dict]:
    out = []
    for dp, _dn, files in os.walk(root):
        for fn in files:
            if fn.endswith(".bak"):
                continue
            if exts and not any(fn.lower().endswith(e) for e in exts):
                continue
            full = os.path.join(dp, fn)
            rec = patch_file(full, sigs, dry_run=dry_run, backup=backup)
            if rec["changed"] or rec["error"]:
                out.append(rec)
    return out


def print_records(recs: list[dict]) -> None:
    for r in recs:
        if r["error"]:
            print("ERR  %s: %s" % (r["file"], r["error"]))
            continue
        if not r["changed"]:
            continue
        verb = "would patch" if not r.get("written") else "patched"
        hitstr = ", ".join("%s x%d" % (h["sig"], h["count"]) for h in r["hits"])
        print("%-12s %s  [%s]" % (verb, r["file"], hitstr))
        print("             %s -> %s" % (
            r["sha256_before"][:16], r.get("sha256_after", "?")[:16]))
        if r.get("backup"):
            print("             backup: %s" % r["backup"])


# ---------------------------------------------------------------------------
# analysis pipeline
# ---------------------------------------------------------------------------
def cmd_analyze(target: str, out_dir: str | None) -> int:
    rc = 0
    print("== seal check ==")
    rc |= run_tool(PIPELINE["themida"][0], [target, "--quiet"])
    print("== triage ==")
    args = [target]
    if out_dir:
        args += ["--out", out_dir]
    rc |= run_tool(PIPELINE["triage"][0], args)
    print("== identify / route ==")
    rc |= run_tool(PIPELINE["identify"][0], [target])
    return rc


def cmd_recover(target: str, out_dir: str | None, extra: list[str]) -> int:
    # identify first so the route is known before spending time
    idf = run_tool(PIPELINE["identify"][0], [target])
    if idf != 0:
        print("identify returned %d - continuing with explicit engine" % idf)
    engine = extra[0] if extra else "nuitka"
    rest = extra[1:] if extra else []
    if engine not in PIPELINE:
        print("unknown engine %r; known: %s" % (
            engine, ", ".join(PIPELINE)), file=sys.stderr)
        return 2
    args = [target] + (["--out", out_dir] if out_dir else []) + rest
    return run_tool(PIPELINE[engine][0], args)


# ---------------------------------------------------------------------------
# campaign runner
# ---------------------------------------------------------------------------
def cmd_run(job_path: str) -> int:
    """Job file:

    {
      "target": "app.exe"            or  "target_dir": "drop/",
      "sigs": "sigs.json",
      "analyze": true,
      "recover": {"engine": "pyrecover", "out": "out/", "args": []},
      "patch": {"dry_run": false, "backup": true, "exts": [".dll"]},
      "license": {"out": "idapro.hexlic"}
    }
    """
    with open(job_path, "r", encoding="utf-8") as f:
        job = json.load(f)
    os.chdir(os.path.dirname(os.path.abspath(job_path)) or ".")
    rc = 0

    target = job.get("target")
    tdir = job.get("target_dir")

    if job.get("analyze"):
        t = target or tdir
        if not t:
            print("job: analyze needs target or target_dir", file=sys.stderr)
            return 2
        rc |= cmd_analyze(t, job.get("out"))

    rec = job.get("recover")
    if rec:
        t = target or tdir
        rc |= cmd_recover(t, rec.get("out"), [rec.get("engine", "nuitka")]
                          + list(rec.get("args", [])))

    p = job.get("patch")
    if p:
        if not job.get("sigs"):
            print("job: patch needs sigs", file=sys.stderr)
            return 2
        sigs = load_sigs(job["sigs"])
        opts = dict(dry_run=bool(p.get("dry_run")),
                    backup=bool(p.get("backup", True)))
        if target:
            recs = [patch_file(target, sigs, **opts)]
        elif tdir:
            recs = sweep(tdir, sigs, exts=tuple(p.get("exts", ())), **opts)
        else:
            print("job: patch needs target or target_dir", file=sys.stderr)
            return 2
        print_records(recs)
        if p.get("report"):
            with open(p["report"], "w", encoding="utf-8") as f:
                json.dump(recs, f, indent=2)

    lic = job.get("license")
    if lic:
        kg = next((d for d in KG_DIRS if d and os.path.isdir(d)), None)
        if not kg:
            print("job: license needs kg_patch dir (set WALLBREAK_KG)",
                  file=sys.stderr)
            return 2
        rc |= subprocess.call(
            [real_python(), os.path.join(kg, "keygen.py"),
             "--out", lic.get("out", "idapro.hexlic")])
    return rc


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        print("commands: analyze recover patch sweep license run selftest")
        return 0

    cmd, rest = argv[0], argv[1:]

    if cmd == "analyze":
        ap = argparse.ArgumentParser(prog="wallbreak analyze")
        ap.add_argument("target")
        ap.add_argument("--out")
        a = ap.parse_args(rest)
        return cmd_analyze(a.target, a.out)

    if cmd == "recover":
        ap = argparse.ArgumentParser(prog="wallbreak recover")
        ap.add_argument("target")
        ap.add_argument("--out")
        ap.add_argument("engine", nargs="?", default="nuitka")
        ap.add_argument("args", nargs=argparse.REMAINDER)
        a = ap.parse_args(rest)
        return cmd_recover(a.target, a.out, [a.engine] + a.args)

    if cmd in ("patch", "sweep"):
        ap = argparse.ArgumentParser(prog="wallbreak " + cmd)
        ap.add_argument("target")
        ap.add_argument("--sig-file")
        ap.add_argument("--find")
        ap.add_argument("--replace")
        ap.add_argument("--max-hits", type=int, default=0)
        ap.add_argument("--name", default="inline")
        ap.add_argument("--dry-run", action="store_true")
        ap.add_argument("--no-backup", action="store_true")
        ap.add_argument("--ext", action="append", default=[])
        ap.add_argument("--report")
        a = ap.parse_args(rest)

        if a.sig_file:
            sigs = load_sigs(a.sig_file)
        elif a.find and a.replace:
            sigs = [{"name": a.name, "find": parse_hex(a.find),
                     "replace": parse_hex(a.replace),
                     "max_hits": a.max_hits}]
        else:
            print("need --sig-file or --find/--replace", file=sys.stderr)
            return 2

        opts = dict(dry_run=a.dry_run, backup=not a.no_backup)
        if cmd == "patch":
            recs = [patch_file(a.target, sigs, **opts)]
        else:
            recs = sweep(a.target, sigs, exts=tuple(a.ext), **opts)
        print_records(recs)
        if a.report:
            with open(a.report, "w", encoding="utf-8") as f:
                json.dump(recs, f, indent=2)
        return 0

    if cmd == "license":
        ap = argparse.ArgumentParser(prog="wallbreak license")
        ap.add_argument("--out", default="idapro.hexlic")
        ap.add_argument("args", nargs=argparse.REMAINDER)
        a = ap.parse_args(rest)
        kg = next((d for d in KG_DIRS if d and os.path.isdir(d)), None)
        if not kg:
            print("kg_patch dir not found; set WALLBREAK_KG", file=sys.stderr)
            return 2
        return subprocess.call(
            [real_python(), os.path.join(kg, "keygen.py"),
             "--out", a.out] + a.args)

    if cmd == "run":
        ap = argparse.ArgumentParser(prog="wallbreak run")
        ap.add_argument("job")
        a = ap.parse_args(rest)
        return cmd_run(a.job)

    if cmd == "selftest":
        return run_tool(PIPELINE["selftest"][0], rest)

    print("unknown command %r" % cmd, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
