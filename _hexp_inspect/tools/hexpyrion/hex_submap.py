#!/usr/bin/env python3
"""hex_submap — rewrite identified native helpers (sub_XXXX) via a mapping file.

Nuitka externalises common builtins into unnamed native helpers. Because every
module in an app comes from ONE binary, a helper address means the same thing
everywhere — so identifying a helper once fixes it across the whole tree.

This applies a mapping file to a package tree (recursively), AST-based, with the
same safety gate as hex_delift: the result must still parse and must not increase
the undefined-name count, else that file is left untouched.

Mapping file format (one rule per line, `#` comments allowed):

    sub_1400ded70  subscript        # f(a, b)      -> a[b]
    sub_14002b3a0  call:iter        # f(x)         -> iter(x)
    sub_1422a5890  const:{}         # f()          -> {}
    sub_1401a44f0  identity         # f(a, ...)    -> a
    sub_141b18d90  name:numpy       # f()          -> numpy
    sub_1422908a0  call:str         # f(x)         -> str(x)
    sub_140635f60  const:()         # f()          -> ()
    sub_141ec4020  name:Qt          # f()          -> Qt

Kinds:
  subscript   2 args -> args[0][args[1]]
  call:NAME   f(*a)  -> NAME(*a)
  name:NAME   0 args -> NAME
  const:EXPR  0 args -> the literal EXPR (parsed once)
  identity    f(a,…) -> a          (for no-op check helpers)
  method:M    f(a,b) -> a.M(b)     (e.g. via_PyUnicode_Join -> sep.join(seq))
  add         f(a,b) -> a + b      (concat/add helper)
  mul         f(a,b) -> a * b      (scale helper)

Usage:
  python hex_submap.py <tree_dir> --map mate.map --out <out_dir> [--report r.txt]
"""
from __future__ import annotations

import argparse
import ast
import io
import os
import re
import shutil
import sys

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

_SUB = re.compile(r'^sub_[0-9a-fx]+$')


def _undef_count(src: str) -> int:
    try:
        from pyflakes.api import check
        from pyflakes.reporter import Reporter
    except Exception:
        return 0
    out, err = io.StringIO(), io.StringIO()
    try:
        check(src, '<m>', Reporter(out, err))
    except Exception:
        return 10 ** 9
    return sum('undefined name' in ln for ln in out.getvalue().splitlines())


def load_map(path):
    rules = {}
    for raw in open(path, encoding='utf-8'):
        line = raw.split('#', 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        name, kind = parts[0], parts[1]
        rules[name] = kind
    return rules


class _Mapper(ast.NodeTransformer):
    def __init__(self, rules):
        self.rules = rules
        self.counts = {}
        self._const_cache = {}

    def _const(self, expr):
        if expr not in self._const_cache:
            self._const_cache[expr] = ast.parse(expr, mode='eval').body
        import copy
        return copy.deepcopy(self._const_cache[expr])

    def visit_Call(self, node):
        self.generic_visit(node)
        f = node.func
        if not (isinstance(f, ast.Name) and f.id in self.rules):
            return node
        kind = self.rules[f.id]
        args = node.args
        new = None
        if kind == 'subscript' and len(args) == 2 and not node.keywords:
            new = ast.Subscript(value=args[0], slice=args[1], ctx=ast.Load())
        elif kind.startswith('call:'):
            new = ast.Call(func=ast.Name(id=kind[5:], ctx=ast.Load()),
                           args=args, keywords=node.keywords)
        elif kind.startswith('name:') and not args and not node.keywords:
            new = ast.Name(id=kind[5:], ctx=ast.Load())
        elif kind.startswith('const:') and not args and not node.keywords:
            try:
                new = self._const(kind[6:])
            except Exception:
                new = None
        elif kind == 'identity' and args:
            new = args[0]
        elif kind == 'add' and len(args) == 2 and not node.keywords:
            new = ast.BinOp(left=args[0], op=ast.Add(), right=args[1])
        elif kind == 'mul' and len(args) == 2 and not node.keywords:
            new = ast.BinOp(left=args[0], op=ast.Mult(), right=args[1])
        elif kind.startswith('method:') and len(args) == 2 and not node.keywords:
            new = ast.Call(func=ast.Attribute(value=args[0], attr=kind[7:],
                                              ctx=ast.Load()),
                           args=[args[1]], keywords=[])
        if new is None:
            return node
        self.counts[f.id] = self.counts.get(f.id, 0) + 1
        return ast.copy_location(new, node)


def apply_to_source(src, rules):
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return None, {}
    m = _Mapper(rules)
    try:
        tree = m.visit(tree)
        ast.fix_missing_locations(tree)
        out = ast.unparse(tree)
        ast.parse(out)
    except Exception:
        return None, {}
    if _undef_count(out) <= _undef_count(src):
        return out, m.counts
    return None, {}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('tree')
    ap.add_argument('--map', required=True)
    ap.add_argument('--out', required=True)
    ap.add_argument('--report', default=None)
    a = ap.parse_args()
    rules = load_map(a.map)
    total, changed, files = {}, 0, 0

    for dp, dn, fn in os.walk(a.tree):
        dn[:] = [d for d in dn if d != '__pycache__']
        rel = os.path.relpath(dp, a.tree)
        outd = os.path.join(a.out, rel) if rel != '.' else a.out
        os.makedirs(outd, exist_ok=True)
        for f in fn:
            src_p = os.path.join(dp, f)
            dst_p = os.path.join(outd, f)
            if not f.endswith('.py'):
                shutil.copy2(src_p, dst_p)
                continue
            files += 1
            src = open(src_p, encoding='utf-8', errors='replace').read()
            new, counts = apply_to_source(src, rules)
            open(dst_p, 'w', encoding='utf-8').write(new if new else src)
            if new:
                changed += 1
                for k, v in counts.items():
                    total[k] = total.get(k, 0) + v

    lines = [f'hex_submap: {files} files, {changed} rewritten -> {a.out}',
             f'rules: {len(rules)}', '', 'helpers resolved:']
    for k, v in sorted(total.items(), key=lambda x: -x[1]):
        lines.append(f'  {k:<18} {rules.get(k,""):<12} {v:>6,}')
    lines.append(f'  {"TOTAL":<18} {"":<12} {sum(total.values()):>6,}')
    report = '\n'.join(lines)
    print(report)
    if a.report:
        open(a.report, 'w', encoding='utf-8').write(report)


if __name__ == '__main__':
    main()
