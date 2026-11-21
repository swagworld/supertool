#!/usr/bin/env python3
"""hex_rank — decide which recovered modules ACTUALLY MATTER.

Instead of reconstructing all 50 modules, rank them by real importance so effort
(and credits) go only where they pay off. Importance =
  * reachability from the app entry points (main / boot / run) via imports
  * in-degree (how many other modules import this one)
  * whether it's a leaf utility vs a core hub

Also emits a reconstruction ORDER: matters-most first, and within that,
smallest-and-cleanest first (best ROI), using residue counts as a difficulty
proxy. Pure static analysis — costs zero model credits to run.

Usage: python hex_rank.py <src_dir> [--entry main,pv2kcv_main,pv2k_boot] [--report f]
"""
from __future__ import annotations

import argparse
import ast
import os
import re
from collections import defaultdict, deque
import sys

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

_CAPI_RE = re.compile(r'\b(Py[A-Z][A-Za-z0-9]+_[A-Za-z0-9]+|_type_of|via_Py'
                      r'|_ndx_unresolved|sub_[0-9a-f]{4,})\b')


def _local_imports(path, local_names):
    src = open(path, encoding='utf-8', errors='replace').read()
    deps = set()
    try:
        tree = ast.parse(src)
    except SyntaxError:
        for m in re.finditer(r'^\s*(?:import|from)\s+([A-Za-z_][\w.]*)', src,
                             re.M):
            base = m.group(1).split('.')[0]
            if base in local_names:
                deps.add(base)
        return deps, src
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                base = a.name.split('.')[0]
                if base in local_names:
                    deps.add(base)
        elif isinstance(n, ast.ImportFrom) and n.module:
            base = n.module.split('.')[0]
            if base in local_names:
                deps.add(base)
    return deps, src


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('src')
    ap.add_argument('--entry', default='main,pv2kcv_main,pv2kcv_run,pv2k_boot,'
                                        'pvx_boot,updater,pegasus_installer_gui')
    ap.add_argument('--report', default=None)
    a = ap.parse_args()

    files = [f for f in os.listdir(a.src) if f.endswith('.py')]
    names = {f[:-3] for f in files}
    deps, resid, loc = {}, {}, {}
    for f in files:
        mod = f[:-3]
        d, src = _local_imports(os.path.join(a.src, f), names)
        d.discard(mod)
        deps[mod] = d
        resid[mod] = len(_CAPI_RE.findall(src))
        loc[mod] = src.count('\n') + 1

    indeg = defaultdict(int)
    for m, ds in deps.items():
        for x in ds:
            indeg[x] += 1

    # reachability (BFS) from entry points
    entries = [e.strip() for e in a.entry.split(',') if e.strip() in names]
    reachable, q = set(), deque(entries)
    while q:
        m = q.popleft()
        if m in reachable:
            continue
        reachable.add(m)
        q.extend(deps.get(m, ()))

    def score(m):
        return (10 if m in reachable else 0) + indeg[m] * 2 + (
            3 if m in entries else 0)

    ranked = sorted(names, key=lambda m: (-score(m), loc[m]))

    lines = [f'hex_rank — {a.src}', f'{len(files)} modules; '
             f'{len(reachable)} reachable from entry points {entries}\n']
    lines.append(f'{"module":<30}{"score":>6}{"indeg":>6}{"reach":>6}'
                 f'{"lines":>8}{"residue":>8}  difficulty')
    for m in ranked:
        diff = ('easy' if resid[m] < 20 and loc[m] < 1500 else
                'hard' if (resid[m] > 200 or loc[m] > 10000) else 'medium')
        lines.append(f'{m:<30}{score(m):>6}{indeg[m]:>6}'
                     f'{("yes" if m in reachable else "-"):>6}{loc[m]:>8,}'
                     f'{resid[m]:>8,}  {diff}')

    # suggested order: matters (reachable/high indeg) AND easy first
    order = sorted([m for m in names if score(m) >= 10],
                   key=lambda m: (resid[m] + loc[m] // 50))
    lines.append('\nSUGGESTED RECONSTRUCTION ORDER (matters + best ROI first):')
    for i, m in enumerate(order, 1):
        lines.append(f'  {i:>2}. {m:<28} {loc[m]:>7,}L  residue={resid[m]}')

    unreached = [m for m in names if m not in reachable]
    if unreached:
        lines.append('\nNOT reachable from entry points (likely skip / dead):')
        lines.append('  ' + ', '.join(sorted(unreached)))

    report = '\n'.join(lines)
    print(report)
    if a.report:
        open(a.report, 'w', encoding='utf-8').write(report)


if __name__ == '__main__':
    main()
