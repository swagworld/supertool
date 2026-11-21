#!/usr/bin/env python3
"""hex_cleanup — triage + safe auto-clean for HEXPYRION-recovered source.

The problem: recovered modules carry three very different levels of damage, and
you can't tell which is which by eye across 130 files. This tool:

  1. CLASSIFIES every module into an honest bucket:
       CLEAN    - parses, 0 undefined names, no native residue  -> drop-in
       COSMETIC - parses, 0 undefined, only cosmetic temp names  -> auto-cleanable
       PARTIAL  - parses but has undefined names / C-API residue  -> behavior-only,
                  needs real reverse-engineering, NOT mechanically fixable
       BROKEN   - does not even parse                             -> skeleton only
  2. SAFELY cleans CLEAN/COSMETIC files (collapse blank runs, rename _vN/_obN/
     _ndx temps per-scope) and ONLY keeps the result if it still compiles and the
     undefined-name count does not increase. Never makes a file worse.
  3. Writes a report so you know exactly what's usable.

Usage:
  python hex_cleanup.py <src_dir> [--out <dir>] [--report <file>] [--apply]
    (without --apply it only classifies; with --apply it also writes cleaned files)
"""
from __future__ import annotations

import argparse
import ast
import io
import os
import re
import sys

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

# ---- residue detectors -----------------------------------------------------
# C-API pseudo-calls and helpers the native lifter emits when it can't recover
# real Python. Their presence = behavior-only reconstruction.
_CAPI_RE = re.compile(
    r'\b(Py[A-Z][A-Za-z0-9]+_[A-Za-z0-9]+|_type_of|_type_check|'
    r'PyObject_|PyErr_|_unpack_iterable|_descriptor_get)\b')
_SUB_RE = re.compile(r'\bsub_[0-9a-f]{4,}\b')
_TEMP_RE = re.compile(r'\b(_v\d+|_ndx_value_\d+|_ob[0-9a-f]{4,})\b')
_BLANKRUN_RE = re.compile(r'\n[ \t]*\n(?:[ \t]*\n)+')


def _undefined_names(src: str):
    """Return set of undefined names via pyflakes; empty set if pyflakes absent."""
    try:
        from pyflakes.api import check
        from pyflakes.reporter import Reporter
    except Exception:
        return set()
    out, err = io.StringIO(), io.StringIO()
    try:
        check(src, '<m>', Reporter(out, err))
    except Exception:
        return set()
    names = set()
    for line in out.getvalue().splitlines():
        m = re.search(r"undefined name '([^']+)'", line)
        if m:
            names.add(m.group(1))
    return names


def classify(path: str):
    src = open(path, encoding='utf-8', errors='replace').read()
    info = {
        'file': os.path.basename(path), 'lines': src.count('\n') + 1,
        'temps': len(_TEMP_RE.findall(src)),
        'capi': len(_CAPI_RE.findall(src)),
        'subs': len(_SUB_RE.findall(src)),
    }
    try:
        ast.parse(src)
        info['parses'] = True
    except SyntaxError as e:
        info['parses'] = False
        info['bucket'] = 'BROKEN'
        info['detail'] = f'{e.msg} @ line {e.lineno}'
        info['undef'] = -1
        return info, src
    undef = _undefined_names(src)
    info['undef'] = len(undef)
    if info['capi'] > 0 or len(undef) > 0:
        info['bucket'] = 'PARTIAL'
        info['detail'] = (f'{len(undef)} undefined, {info["capi"]} C-API residue'
                          f'{" (" + ", ".join(sorted(undef)[:4]) + ")" if undef else ""}')
    elif info['temps'] > 0 or info['subs'] > 0:
        info['bucket'] = 'COSMETIC'
        info['detail'] = f'{info["temps"]} temps, {info["subs"]} sub_ names'
    else:
        info['bucket'] = 'CLEAN'
        info['detail'] = 'drop-in'
    return info, src


# ---- safe cleanup (only run on CLEAN / COSMETIC) ---------------------------
class _TempRenamer(ast.NodeTransformer):
    """Rename per-function local temp names (_vN/_obN/_ndx_value_N) to tN."""
    def __init__(self):
        self.stack = [{}]  # scope stack: original -> new

    def _map(self, name):
        if not _TEMP_RE.fullmatch(name):
            return name
        scope = self.stack[-1]
        if name not in scope:
            scope[name] = f't{len(scope)}'
        return scope[name]

    def visit_FunctionDef(self, node):
        self.stack.append({})
        self.generic_visit(node)
        self.stack.pop()
        return node

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Name(self, node):
        node.id = self._map(node.id)
        return node

    def visit_arg(self, node):
        node.arg = self._map(node.arg)
        return node


def clean_source(src: str):
    """Return cleaned src, or None if it can't be improved safely."""
    src2 = _BLANKRUN_RE.sub('\n\n', src)  # collapse blank-line runs
    try:
        tree = ast.parse(src2)
    except SyntaxError:
        return src2 if src2 != src else None
    try:
        tree = _TempRenamer().visit(tree)
        ast.fix_missing_locations(tree)
        renamed = ast.unparse(tree)
        ast.parse(renamed)  # must still parse
        # safety gate: undefined count must not increase
        if len(_undefined_names(renamed)) <= len(_undefined_names(src2)):
            src2 = renamed
    except Exception:
        pass
    return src2 if src2 != src else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('src')
    ap.add_argument('--out')
    ap.add_argument('--report', default=None)
    ap.add_argument('--apply', action='store_true')
    a = ap.parse_args()

    files = sorted(f for f in os.listdir(a.src) if f.endswith('.py'))
    buckets = {'CLEAN': [], 'COSMETIC': [], 'PARTIAL': [], 'BROKEN': []}
    rows, cleaned = [], 0
    outdir = a.out or os.path.join(a.src, '_cleaned')
    if a.apply:
        os.makedirs(outdir, exist_ok=True)

    for f in files:
        p = os.path.join(a.src, f)
        info, src = classify(p)
        buckets[info['bucket']].append(info)
        rows.append(info)
        if a.apply and info['bucket'] in ('CLEAN', 'COSMETIC'):
            new = clean_source(src)
            dst = os.path.join(outdir, f)
            open(dst, 'w', encoding='utf-8').write(new if new else src)
            if new:
                cleaned += 1

    lines = []
    lines.append(f'HEXPYRION cleanup triage — {a.src}')
    lines.append(f'{len(files)} modules\n')
    for b in ('CLEAN', 'COSMETIC', 'PARTIAL', 'BROKEN'):
        items = buckets[b]
        tl = sum(i['lines'] for i in items)
        lines.append(f'== {b}: {len(items)} files, {tl:,} lines ==')
        for i in sorted(items, key=lambda x: -x['lines']):
            lines.append(f'  {i["file"]:<32} {i["lines"]:>7,}L  {i["detail"]}')
        lines.append('')
    if a.apply:
        lines.append(f'auto-cleaned {cleaned} files -> {outdir}')
    report = '\n'.join(lines)
    print(report)
    if a.report:
        open(a.report, 'w', encoding='utf-8').write(report)
        print(f'\nreport written: {a.report}')


if __name__ == '__main__':
    main()
