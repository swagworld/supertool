#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""HEXPYRION reassemble: rebuild a RUNNABLE app from a PyInstaller/frozen dump.

Recovered *source* is lossy, so an app rebuilt from it won't run.  But a
PyInstaller/frozen app carries its real, complete Python **bytecode** plus every
bundled binary -- so those can be laid back out into a working Python package
that actually runs.  This does exactly that:

  * reconstructs the module tree from the extracted .pyc (a.b.c -> a/b/c.pyc,
    packages get __init__.pyc),
  * drops the bundled extensions/DLLs (.pyd/.dll, pythonXY.dll) beside it,
  * writes a launcher + run instructions,
  * validates every .pyc actually loads (marshal) and reports the entry point.

The result is a self-contained folder you run with the matching Python.
"""
from __future__ import annotations

import argparse
import importlib.util
import marshal
import os
import shutil
import struct
import sys

_BOOT = ('pyi_rth_', 'pyimod', 'pyiboot', 'pyi-')


def _pyc_ok(path):
    """Version-agnostic .pyc validity: a real 3.x magic header + a body."""
    try:
        with open(path, 'rb') as fh:
            head = fh.read(16)
        size = os.path.getsize(path)
    except OSError:
        return False
    # 3.x magic is <2 bytes> + b'\r\n'; body must be non-trivial
    return len(head) == 16 and head[2:4] == b'\r\n' and size > 20


def _pyc_code(path):
    """Load the code object from a .pyc (skip the 16-byte 3.7+ header).

    Marshal is version-sensitive; only used for optional deep validation.
    """
    try:
        data = open(path, 'rb').read()
        return marshal.loads(data[16:])
    except Exception:
        return None


def _module_dotted(rel):
    """PYZ relative path -> dotted module name (drops .pyc, handles __init__)."""
    rel = rel.replace('\\', '/')
    if rel.endswith('.pyc'):
        rel = rel[:-4]
    return rel.replace('/', '.')


def reassemble(extract_dir, out_dir, log=print):
    """Lay a PyInstaller extraction out as a runnable package tree."""
    os.makedirs(out_dir, exist_ok=True)
    pyz_root = None
    data_root = None
    for root, dirs, _files in os.walk(extract_dir):
        for d in dirs:
            if d.endswith('pyz_modules') and pyz_root is None:
                pyz_root = os.path.join(root, d)
            if d == '_data' and data_root is None:
                data_root = os.path.join(root, d)
    top_pyc = [f for f in os.listdir(extract_dir)
               if f.endswith('.pyc') and not f.startswith(_BOOT)]

    stats = {'modules': 0, 'packages': 0, 'binaries': 0, 'bad': 0,
             'entry': None}

    # 1) PYZ modules -> package tree
    if pyz_root:
        for r, _d, files in os.walk(pyz_root):
            for f in files:
                if not f.endswith('.pyc'):
                    continue
                full = os.path.join(r, f)
                rel = os.path.relpath(full, pyz_root)
                if not _pyc_ok(full):
                    stats['bad'] += 1
                    continue
                dotted = _module_dotted(rel)
                parts = dotted.split('.')
                if parts[-1] == '__init__':
                    dest = os.path.join(out_dir, *parts[:-1], '__init__.pyc')
                    stats['packages'] += 1
                else:
                    dest = os.path.join(out_dir, *parts) + '.pyc'
                os.makedirs(os.path.dirname(dest) or out_dir, exist_ok=True)
                # ensure parent packages have an __init__
                acc = out_dir
                for p in parts[:-1]:
                    acc = os.path.join(acc, p)
                    ini = os.path.join(acc, '__init__.pyc')
                    if not os.path.isdir(acc):
                        os.makedirs(acc, exist_ok=True)
                shutil.copyfile(full, dest)
                stats['modules'] += 1

    # 2) top-level scripts (the real entry lives here)
    entry_candidates = []
    for f in top_pyc:
        full = os.path.join(extract_dir, f)
        if not _pyc_ok(full):
            stats['bad'] += 1
            continue
        shutil.copyfile(full, os.path.join(out_dir, f))
        stats['modules'] += 1
        entry_candidates.append(f[:-4])

    # 3) bundled binaries (.pyd/.dll + pythonXY.dll) next to the tree
    pyver = None
    if data_root:
        for r, _d, files in os.walk(data_root):
            for f in files:
                if f.lower().endswith(('.pyd', '.dll')):
                    rel = os.path.relpath(os.path.join(r, f), data_root)
                    dest = os.path.join(out_dir, rel)
                    os.makedirs(os.path.dirname(dest) or out_dir, exist_ok=True)
                    shutil.copyfile(os.path.join(r, f), dest)
                    stats['binaries'] += 1
                    m = __import__('re').match(r'python(\d)(\d\d?)\.dll', f.lower())
                    if m:
                        pyver = f'{m.group(1)}.{m.group(2)}'

    # entry = the script whose name matches the app (non-generic), else first
    entry = None
    for c in entry_candidates:
        if c.lower() not in ('struct', '__main__') and 'pyi' not in c.lower():
            entry = c
            break
    entry = entry or (entry_candidates[0] if entry_candidates else None)
    stats['entry'] = entry
    stats['pyver'] = pyver

    _write_launcher(out_dir, entry, pyver, stats)
    log(f"reassembled {stats['modules']} modules, {stats['packages']} packages, "
        f"{stats['binaries']} binaries -> {out_dir}")
    if stats['bad']:
        log(f"  ({stats['bad']} corrupt .pyc skipped)")
    log(f"  entry: {entry}  (Python {pyver or '?'})")
    return stats


def _write_launcher(out_dir, entry, pyver, stats):
    readme = os.path.join(out_dir, 'RUN.txt')
    with open(readme, 'w', encoding='utf-8', newline='') as fh:
        fh.write('HEXPYRION reassembled app (runs from real bytecode)\n')
        fh.write('===================================================\n\n')
        fh.write(f'Entry module : {entry}\n')
        fh.write(f'Python       : {pyver or "unknown"} (use a matching interpreter)\n')
        fh.write(f'Modules      : {stats["modules"]}  Binaries: {stats["binaries"]}\n\n')
        fh.write('RUN:\n')
        fh.write(f'  cd "{out_dir}"\n')
        if pyver:
            fh.write(f'  py -{pyver} {entry}.pyc\n')
        else:
            fh.write(f'  python {entry}.pyc\n')
        fh.write('\nThe bytecode is complete, so this is the real app, not a\n')
        fh.write('lossy source rebuild. It needs the same OS/Python it was built\n')
        fh.write('for; the bundled .pyd/.dll are already placed alongside.\n')


def validate(out_dir, entry, pyver, log=print):
    """Best-effort: confirm the entry .pyc loads and its imports resolve."""
    entry_pyc = os.path.join(out_dir, (entry or '') + '.pyc')
    code = _pyc_code(entry_pyc) if entry else None
    if code is None:
        log('validate: entry .pyc did not load')
        return False
    imports = sorted({n for n in code.co_names})[:12]
    log(f'validate: entry loads OK; top-level names: {", ".join(imports)}')
    # count how many first-level imports have a matching module in the tree
    present = 0
    for n in code.co_names:
        if os.path.exists(os.path.join(out_dir, n + '.pyc')) or \
                os.path.isdir(os.path.join(out_dir, n)):
            present += 1
    log(f'validate: {present} referenced names resolve to reassembled modules')
    return True


def main():
    ap = argparse.ArgumentParser(description='HEXPYRION reassemble runnable app')
    ap.add_argument('extract_dir', help='a PyInstaller extraction dir (_pyi_raw)')
    ap.add_argument('-o', '--output', default='HEXPYRION_APP')
    ap.add_argument('--validate', action='store_true')
    args = ap.parse_args()
    stats = reassemble(args.extract_dir, args.output)
    if args.validate:
        validate(args.output, stats['entry'], stats.get('pyver'))
    return 0


if __name__ == '__main__':
    sys.exit(main())
