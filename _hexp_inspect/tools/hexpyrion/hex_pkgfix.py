#!/usr/bin/env python3
"""hex_pkgfix — repair module-vs-package collisions in a recovered tree.

Nuitka flattens a package's `__init__` into a sibling module, so recovery yields
BOTH `pkg/core.py` AND `pkg/core/` for the same dotted name `pkg.core`. Python
resolves `core.py` first, so it shadows the directory and EVERY submodule under
it becomes unimportable:

    ModuleNotFoundError: No module named 'twokmate.core.clock';
                         'twokmate.core' is not a package

The fix is mechanical: `X.py` + `X/` -> move `X.py` into `X/__init__.py`
(only when `X/__init__.py` does not already exist, or is empty/boilerplate).

Usage:
  python hex_pkgfix.py <tree_dir> [--apply]     # dry-run unless --apply
"""
from __future__ import annotations

import argparse
import os
import shutil
import sys

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


def _is_trivial(path):
    """True if a file is absent, empty, or just a docstring/comments."""
    if not os.path.exists(path):
        return True
    import ast
    try:
        src = open(path, encoding='utf-8', errors='replace').read()
        tree = ast.parse(src)
    except Exception:
        return False
    body = [n for n in tree.body
            if not (isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant)
                    and isinstance(n.value.value, str))]
    return not body


def find_collisions(root):
    out = []
    for dp, dn, fn in os.walk(root):
        if '__pycache__' in dp:
            continue
        for d in dn:
            if d == '__pycache__':
                continue
            sibling = os.path.join(dp, d + '.py')
            if os.path.exists(sibling):
                out.append((sibling, os.path.join(dp, d)))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('tree')
    ap.add_argument('--apply', action='store_true')
    a = ap.parse_args()

    cols = find_collisions(a.tree)
    if not cols:
        print('no module/package collisions found')
        return
    print(f'{len(cols)} module-vs-package collision(s):\n')
    fixed = skipped = 0
    for mod_py, pkg_dir in cols:
        init = os.path.join(pkg_dir, '__init__.py')
        rel = os.path.relpath(mod_py, a.tree)
        if _is_trivial(init):
            print(f'  {rel}  ->  {os.path.relpath(init, a.tree)}')
            if a.apply:
                os.makedirs(pkg_dir, exist_ok=True)
                shutil.move(mod_py, init)
            fixed += 1
        else:
            print(f'  SKIP {rel}: {os.path.relpath(init, a.tree)} already has '
                  f'real content — merge by hand')
            skipped += 1
    print(f'\n{fixed} fixable, {skipped} need manual merge'
          + ('' if a.apply else '   (dry run — pass --apply to write)'))


if __name__ == '__main__':
    main()
