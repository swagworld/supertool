#!/usr/bin/env python3
"""hex_imports — restore import statements the lifter dropped.

Nuitka resolves imports at build time, so the recovered source often USES a name
it never IMPORTS. The module then dies at import with `NameError: name 'Backend'
is not defined` even though every line of real logic is intact.

This finds each undefined name and, where it can prove the source, adds the
import back:

  1. **Inside the package** — scan the tree for `class NAME` / `def NAME` /
     `NAME = ...` at module level. If exactly ONE module defines it, add a
     relative import (`from ..farming.backends.base import Backend`).
     If several define it, report the ambiguity instead of picking.
  2. **Well-known symbols** — a small table of unambiguous stdlib / common
     third-party names (`dataclass` -> dataclasses, `HTTPAdapter` ->
     requests.adapters).

Anything it cannot prove is listed, not guessed. Every added line is marked
`# hex_imports: restored`.

Usage:
  python hex_imports.py <tree_dir> [--apply]
"""
from __future__ import annotations

import argparse
import ast
import io
import os
from collections import defaultdict

MARK = '  # hex_imports: restored'

# Bare modules that hex_submap resolves helpers INTO (sub_XXXX() -> json, numpy,
# ...). Those rewrites leave the module name undefined unless it is imported, so
# a plain `import X` is needed — `from X import Y` cannot express it.
MODULE_IMPORTS = {
    'json', 'time', 'numpy', 'cv2', 'struct', 'hashlib', 'requests', 'math',
    'threading', 'traceback', 'datetime', 'socket', 'base64', 'os', 'sys',
    'random', 'shutil', 'subprocess', 'platform', 'uuid', 'copy', 're',
}

WELL_KNOWN = {
    'dataclass': 'dataclasses', 'field': 'dataclasses', 'asdict': 'dataclasses',
    'HTTPAdapter': 'requests.adapters', 'Retry': 'urllib3.util.retry',
    'defaultdict': 'collections', 'OrderedDict': 'collections',
    'deque': 'collections', 'Counter': 'collections', 'namedtuple': 'collections',
    'Path': 'pathlib', 'Decimal': 'decimal', 'Fraction': 'fractions',
    'datetime': 'datetime', 'timedelta': 'datetime', 'timezone': 'datetime',
    'Enum': 'enum', 'IntEnum': 'enum', 'auto': 'enum',
    'Any': 'typing', 'Optional': 'typing', 'Iterable': 'typing',
    'Callable': 'typing', 'Sequence': 'typing',
    'suppress': 'contextlib', 'contextmanager': 'contextlib',
    'wraps': 'functools', 'lru_cache': 'functools', 'partial': 'functools',
    'uuid4': 'uuid', 'Thread': 'threading', 'Lock': 'threading',
    'Empty': 'queue', 'Queue': 'queue',
    'Process': 'multiprocessing', 'Pool': 'multiprocessing',
    'Event': 'threading', 'RLock': 'threading',
    # PySide6 (the app's Qt binding) — the module-table rewrite surfaces these
    # as bare names (Signal/Slot/Qt/QObject...).
    'Signal': 'PySide6.QtCore', 'Slot': 'PySide6.QtCore',
    'Qt': 'PySide6.QtCore', 'QObject': 'PySide6.QtCore',
    'QTimer': 'PySide6.QtCore', 'QThread': 'PySide6.QtCore',
    'QSize': 'PySide6.QtCore', 'QPoint': 'PySide6.QtCore',
    'QRect': 'PySide6.QtCore', 'QEvent': 'PySide6.QtCore',
}


import re as _re
import sys

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

# Names that are NEVER a missing import, and must be excluded from both the
# symbol index and the candidate list:
#   tN            - de-lift renamed local temps. Several modules end up with a
#                   module-level `t0 = ...`, so indexing them makes the tool
#                   "resolve" an undefined local by importing an unrelated
#                   module's temp. Actively harmful.
#   sub_XXXX      - unidentified native helpers (fix with hex_helperid/hex_submap)
#   _stackaddr…   - Nuitka internals; no Python definition exists anywhere
_NEVER_IMPORT = _re.compile(
    r'^(t\d+|sub_[0-9a-fx]{4,}|via_Py\w+|_tp_slot|_stackaddr|_gaddr|_moddict|'
    r'_make_function|_unknown_callable|_ndx_\w*|PyCell_New|Py[A-Z]\w+_\w+)$')


def undefined_names(src):
    """Undefined names pyflakes reports, in order."""
    try:
        from pyflakes.api import check
        from pyflakes.reporter import Reporter
    except Exception:
        return []
    out, err = io.StringIO(), io.StringIO()
    try:
        check(src, '<m>', Reporter(out, err))
    except Exception:
        return []
    import re
    names = []
    for ln in out.getvalue().splitlines():
        m = re.search(r"undefined name '([^']+)'", ln)
        if m and m.group(1) not in names and not _NEVER_IMPORT.match(m.group(1)):
            names.append(m.group(1))
    return names


def build_symbol_index(root):
    """symbol -> [dotted module paths that define it at module level]

    Also indexes each submodule under its BARE name, so a bare use of a sibling
    module (`_pubkey._pub()` where `_pubkey.py` sits next to it) resolves to
    `from ..licensing import _pubkey`.
    """
    idx = defaultdict(list)
    pkg_root = os.path.basename(root)
    for dp, dn, fn in os.walk(root):
        dn[:] = [d for d in dn if d != '__pycache__']
        for f in fn:
            if not f.endswith('.py'):
                continue
            p = os.path.join(dp, f)
            rel = os.path.relpath(p, os.path.dirname(root)).replace(os.sep, '.')
            mod = rel[:-3]
            if mod.endswith('.__init__'):
                mod = mod[:-9]
            # index the module by its own bare name -> its PARENT package,
            # so a sibling can `from parent import thismodule`.
            leaf = mod.rsplit('.', 1)[-1]
            parent = mod.rsplit('.', 1)[0] if '.' in mod else pkg_root
            if leaf and leaf != '__init__' and not _NEVER_IMPORT.match(leaf):
                idx.setdefault('\x00mod:' + leaf, []).append(parent)
            try:
                tree = ast.parse(open(p, encoding='utf-8',
                                      errors='replace').read())
            except SyntaxError:
                continue
            for n in tree.body:
                if isinstance(n, (ast.ClassDef, ast.FunctionDef,
                                  ast.AsyncFunctionDef)):
                    if not _NEVER_IMPORT.match(n.name):
                        idx[n.name].append(mod)
                elif isinstance(n, ast.Assign):
                    for t in n.targets:
                        if isinstance(t, ast.Name) and                                 not _NEVER_IMPORT.match(t.id):
                            idx[t.id].append(mod)
    return idx


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('tree', help='the package dir, e.g. out/twokmate')
    ap.add_argument('--apply', action='store_true')
    a = ap.parse_args()

    idx = build_symbol_index(a.tree)
    added = ambiguous = unknown = 0
    unresolved = defaultdict(list)

    for dp, dn, fn in os.walk(a.tree):
        dn[:] = [d for d in dn if d != '__pycache__']
        for f in fn:
            if not f.endswith('.py'):
                continue
            p = os.path.join(dp, f)
            src = open(p, encoding='utf-8', errors='replace').read()
            names = undefined_names(src)
            if not names:
                continue
            rel = os.path.relpath(p, os.path.dirname(a.tree)).replace(os.sep, '.')
            self_mod = rel[:-3]
            if self_mod.endswith('.__init__'):
                self_mod = self_mod[:-9]
            lines = []
            for nm in names:
                owners = [m for m in set(idx.get(nm, [])) if m != self_mod]
                mod_owners = [m for m in set(idx.get('\x00mod:' + nm, []))
                              if f'{m}.{nm}' != self_mod]
                if len(owners) == 1:
                    lines.append(f'from {owners[0]} import {nm}{MARK}')
                    added += 1
                elif not owners and len(mod_owners) == 1:
                    # a sibling MODULE used by its bare name
                    lines.append(f'from {mod_owners[0]} import {nm}{MARK}')
                    added += 1
                elif len(owners) > 1:
                    ambiguous += 1
                    unresolved['AMBIGUOUS (defined in several modules)'].append(
                        f'{nm} in {os.path.relpath(p, a.tree)} -> {owners[:3]}')
                elif nm in MODULE_IMPORTS:
                    lines.append(f'import {nm}{MARK}')
                    added += 1
                elif nm in WELL_KNOWN:
                    lines.append(f'from {WELL_KNOWN[nm]} import {nm}{MARK}')
                    added += 1
                else:
                    unknown += 1
                    unresolved['UNRESOLVED (no definition found)'].append(
                        f'{nm} in {os.path.relpath(p, a.tree)}')
            if not lines:
                continue
            print(f'  {os.path.relpath(p, a.tree)}: +{len(lines)} import(s)')
            for ln in lines:
                print(f'      {ln}')
            if a.apply:
                out = _insert_imports(src, lines)
                open(p, 'w', encoding='utf-8').write(out)

    print(f'\nrestored={added}  ambiguous={ambiguous}  unresolved={unknown}'
          + ('' if a.apply else '   (dry run — pass --apply to write)'))
    for kind, items in unresolved.items():
        print(f'\n{kind}: {len(items)}')
        for i in items[:12]:
            print(f'   {i}')


def _insert_imports(src, lines):
    """Insert after the module docstring / existing imports."""
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return src
    at = 0
    for n in tree.body:
        if isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant) \
                and isinstance(n.value.value, str):
            at = max(at, getattr(n, 'end_lineno', n.lineno))
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            at = max(at, getattr(n, 'end_lineno', n.lineno))
        else:
            break
    body = src.splitlines()
    return '\n'.join(body[:at] + lines + body[at:]) + '\n'


if __name__ == '__main__':
    main()
