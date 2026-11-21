#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""HEXPYRION rebuild: turn recovered sources into an importable package.

Recovered modules carry artifacts (``_type_of``, ``sub_XXXX``, stray ``_vN``,
unresolved globals) that raise ``NameError`` when the code runs.  This pass
does NOT pretend to fix recovery -- it makes the pile *usable*: it finds every
undefined name per module and generates a shim that binds each to a tolerant
placeholder, then prepends the shim import.  The result imports and runs
(stubbed where recovery was incomplete), so you can execute it, see how far it
gets, and replace stubs function-by-function.

    python hex_rebuild.py <recovered_dir> [-o OUT_DIR]
"""
from __future__ import annotations

import argparse
import ast
import builtins
import os
import re
import sys

_BUILTINS = set(dir(builtins)) | {
    '__file__', '__name__', '__doc__', '__builtins__', '__spec__',
    '__loader__', '__package__', '__path__', '__dict__', '__class__',
    '__import__', '__annotations__', 'self', 'cls',
}


def _module_defined_names(tree):
    """Names bound at module level (imports, defs, classes, assignments)."""
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for a in node.names:
                names.add((a.asname or a.name).split('.')[0])
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                               ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            names.add(node.id)
        elif isinstance(node, ast.Global):
            names.update(node.names)
    return names


def _bound_in_scope(fn):
    """Params + locals + imports + defs inside a function scope."""
    bound = set()
    args = getattr(fn, 'args', None)
    if args:
        for grp in (args.posonlyargs, args.args, args.kwonlyargs):
            bound.update(a.arg for a in grp)
        for solo in (args.vararg, args.kwarg):
            if solo:
                bound.add(solo.arg)
    for node in ast.walk(fn):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            bound.add(node.id)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                               ast.ClassDef)):
            bound.add(node.name)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for a in node.names:
                bound.add((a.asname or a.name).split('.')[0])
        elif isinstance(node, ast.Global):
            bound.update(node.names)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            bound.add(node.name)
        elif isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp,
                               ast.GeneratorExp)):
            for gen in node.generators:
                for t in ast.walk(gen.target):
                    if isinstance(t, ast.Name):
                        bound.add(t.id)
    return bound


def undefined_names(source):
    """Loaded names that are neither builtin, module-defined, nor scope-bound.

    Conservative: a name bound in *any* function scope in the module is not
    reported (avoids false positives from the flat walk).
    """
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return set()
    module_names = _module_defined_names(tree)
    scope_bound = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            scope_bound |= _bound_in_scope(node)
    known = _BUILTINS | module_names | scope_bound
    missing = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            if node.id not in known:
                missing.add(node.id)
    return missing


_SHIM = '''"""HEXPYRION rebuild shim - tolerant placeholders for names the native
recovery could not resolve.  Each is a permissive stub so a recovered module
imports and runs; replace them as you clean up individual functions."""


class _Stub:
    """Callable/attr/index/iter-tolerant placeholder that returns itself."""
    __slots__ = ('_n',)

    def __init__(self, n='?'):
        object.__setattr__(self, '_n', n)

    def __call__(self, *a, **k):
        return self
    def __getattr__(self, k):
        return self
    def __getitem__(self, k):
        return self
    def __setitem__(self, k, v):
        pass
    def __setattr__(self, k, v):
        pass
    def __iter__(self):
        return iter(())
    def __bool__(self):
        return False
    def __int__(self):
        return 0
    def __float__(self):
        return 0.0
    def __len__(self):
        return 0
    def __contains__(self, x):
        return False
    def __repr__(self):
        return f'<hexpyrion-stub {object.__getattribute__(self, "_n")}>'
    def __add__(self, o): return self
    def __radd__(self, o): return o
    def __sub__(self, o): return self
    def __mul__(self, o): return self
    def __truediv__(self, o): return self
    def __or__(self, o): return o
    def __and__(self, o): return self


def _type_of(x=None):
    """`type_of` op leaks as this; the Python-level meaning is type(x)."""
    return type(x) if x is not None else object


def _make_stub(name):
    return _Stub(name)
'''


def build_shim(all_missing):
    """Generate a shim module binding every missing name to a placeholder."""
    lines = [_SHIM, '', '# ---- resolved placeholders ----']
    for name in sorted(all_missing):
        if name == '_type_of':
            continue                        # defined above
        lines.append(f'{name} = _make_stub({name!r})')
    lines.append('')
    return '\n'.join(lines)


def rebuild(src_dir, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    py_files = []
    for root, _d, files in os.walk(src_dir):
        for f in files:
            if f.endswith('.py'):
                py_files.append(os.path.join(root, f))
    if not py_files:
        return None

    all_missing = set()
    per_file = {}
    for path in py_files:
        src = open(path, encoding='utf-8', errors='replace').read()
        miss = undefined_names(src)
        per_file[path] = miss
        all_missing |= miss

    shim_path = os.path.join(out_dir, '_hexpyrion_shim.py')
    with open(shim_path, 'w', encoding='utf-8', newline='') as fh:
        fh.write(build_shim(all_missing))

    imported = 0
    written = 0
    for path in py_files:
        src = open(path, encoding='utf-8', errors='replace').read()
        miss = per_file[path]
        rel = os.path.basename(path)
        dest = os.path.join(out_dir, rel)
        header = ''
        if miss:
            names = ', '.join(sorted(miss - {'_type_of'})) or ''
            imp = 'from _hexpyrion_shim import _type_of'
            if names:
                imp += ', ' + names
            header = (f'# HEXPYRION rebuild: {len(miss)} unresolved name(s) '
                      f'bound to tolerant stubs below.\n{imp}\n\n')
        with open(dest, 'w', encoding='utf-8', newline='') as fh:
            fh.write(header + src)
        written += 1

    return {'modules': written, 'shim': shim_path,
            'total_stubs': len(all_missing), 'out_dir': out_dir}


def verify_imports(out_dir):
    """Import each rebuilt module in a subprocess-free check; count successes."""
    ok, fail = 0, []
    added = out_dir not in sys.path
    if added:
        sys.path.insert(0, out_dir)
    import importlib
    for f in sorted(os.listdir(out_dir)):
        if not f.endswith('.py') or f == '_hexpyrion_shim.py':
            continue
        mod = f[:-3]
        try:
            importlib.import_module(mod)
            ok += 1
        except Exception as exc:                        # noqa: BLE001
            fail.append((mod, f'{type(exc).__name__}: {exc}'))
        finally:
            sys.modules.pop(mod, None)
    return ok, fail


def main():
    ap = argparse.ArgumentParser(description='HEXPYRION rebuild to importable package')
    ap.add_argument('src', help='directory of recovered .py sources')
    ap.add_argument('-o', '--output', default='HEXPYRION_REBUILT')
    ap.add_argument('--verify', action='store_true',
                    help='try importing each rebuilt module and report')
    args = ap.parse_args()
    info = rebuild(args.src, args.output)
    if not info:
        print('no .py sources found', file=sys.stderr)
        return 1
    print(f"rebuilt {info['modules']} modules -> {info['out_dir']}")
    print(f"shim binds {info['total_stubs']} unresolved names -> {info['shim']}")
    if args.verify:
        ok, fail = verify_imports(args.output)
        print(f"import check: {ok} OK, {len(fail)} failed")
        for mod, err in fail[:15]:
            print(f"  FAIL {mod}: {err[:100]}")
    return 0


if __name__ == '__main__':
    sys.exit(main())
