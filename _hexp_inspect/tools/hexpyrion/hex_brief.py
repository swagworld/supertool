#!/usr/bin/env python3
"""hex_brief — compact reconstruction brief for a single (often huge) module.

The giants (skele.py 47k lines, pv2kcv_main.py 46k) are too expensive to read
whole. But after de-lifting, most of a giant is already clean — only the lines
still carrying residue need human/LLM attention. This tool emits a focused brief:

  * imports and module-level constants (the recovered "data")
  * every class/function SIGNATURE (so the API/shape is known cheaply)
  * ONLY the functions that still contain residue, with their exact residue lines
  * a ranked list of residue hotspots

So reconstruction reads ~hundreds of lines of real problems instead of tens of
thousands. Costs zero model credits to run.

Usage: python hex_brief.py <file.py> [--context 1] [--out brief.txt]
"""
from __future__ import annotations

import argparse
import ast
import re
import sys

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

_RESID = re.compile(
    r'\b(Py[A-Z][A-Za-z0-9]+_[A-Za-z0-9]+|_type_of|_type_check|via_Py\w+|'
    r'_ndx_unresolved\w*|_ndx_value_\d+|_moddict|_make_function|_stackaddr|'
    r'sub_[0-9a-f]{4,}|UPDATE_STRING_DICT\d*|_v\d+)\b')


def _fn_span(node):
    return node.lineno, getattr(node, 'end_lineno', node.lineno)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('file')
    ap.add_argument('--context', type=int, default=0,
                    help='extra lines around each residue line')
    ap.add_argument('--out', default=None)
    a = ap.parse_args()

    src = open(a.file, encoding='utf-8', errors='replace').read()
    srclines = src.splitlines()
    try:
        tree = ast.parse(src)
    except SyntaxError as e:
        print(f'{a.file}: does NOT parse ({e.msg} @ {e.lineno}) — skeleton only')
        return

    out = [f'BRIEF: {a.file}  ({len(srclines):,} lines)']

    # imports
    imps = []
    for n in tree.body:
        if isinstance(n, (ast.Import, ast.ImportFrom)):
            imps.append(ast.unparse(n))
    if imps:
        out.append('\n== imports ==')
        out.extend('  ' + i for i in imps)

    # module-level simple constants
    consts = []
    for n in tree.body:
        if isinstance(n, ast.Assign) and len(n.targets) == 1 and \
                isinstance(n.targets[0], ast.Name):
            try:
                txt = ast.unparse(n)
            except Exception:
                continue
            if len(txt) < 120 and not _RESID.search(txt):
                consts.append(txt)
    if consts:
        out.append('\n== module constants (recovered data) ==')
        out.extend('  ' + c for c in consts[:80])

    # walk defs
    clean_sigs, dirty = [], []

    def sig(node, prefix=''):
        if isinstance(node, ast.ClassDef):
            bases = ', '.join(ast.unparse(b) for b in node.bases)
            return f'{prefix}class {node.name}({bases})'
        args = ast.unparse(node.args)
        return f'{prefix}def {node.name}({args})'

    def scan(node, prefix=''):
        for child in getattr(node, 'body', []):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                s, e = _fn_span(child)
                body_txt = '\n'.join(srclines[s - 1:e])
                hits = sorted(set(_RESID.findall(body_txt)))
                if hits:
                    resid_lines = [(i + 1, srclines[i])
                                   for i in range(s - 1, min(e, len(srclines)))
                                   if _RESID.search(srclines[i])]
                    dirty.append((sig(child, prefix), hits, resid_lines))
                else:
                    clean_sigs.append(sig(child, prefix))
            elif isinstance(child, ast.ClassDef):
                clean_sigs.append(sig(child, prefix))
                scan(child, prefix + '    ')

    scan(tree)

    out.append(f'\n== CLEAN signatures ({len(clean_sigs)}) — reconstruct-free '
               f'shape ==')
    out.extend('  ' + s for s in clean_sigs)

    out.append(f'\n== NEEDS WORK ({len(dirty)} functions with residue) ==')
    for s, hits, rlines in sorted(dirty, key=lambda x: -len(x[2])):
        out.append(f'\n  {s}')
        out.append('    residue: ' + ', '.join(hits[:12]))
        for ln, text in rlines[:40]:
            out.append(f'    {ln:>6}: {text.strip()[:140]}')

    report = '\n'.join(out)
    if a.out:
        open(a.out, 'w', encoding='utf-8').write(report)
        print(f'brief written: {a.out}  '
              f'({len(clean_sigs)} clean sigs, {len(dirty)} need work)')
    else:
        # console may be cp1252; don't die on non-ASCII source text
        enc = (getattr(sys.stdout, 'encoding', None) or 'utf-8')
        sys.stdout.write(report.encode(enc, 'replace').decode(enc) + '\n')


if __name__ == '__main__':
    main()
