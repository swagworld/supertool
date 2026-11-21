#!/usr/bin/env python3
"""hex_delift — deterministic un-lifting of Nuitka native-reconstruction idioms.

This is the "make it cheaper" tool. The HEXPYRION native lifter emits a small
set of MECHANICAL idioms that a machine can rewrite perfectly, so a human (or an
LLM) never has to spend attention on them. Running this first removes thousands
of artifacts across all modules for free, leaving only the genuinely-lost logic
to reconstruct by hand.

Transforms (each AST-based, each reverted per-file if it would break parsing or
increase the undefined-name count — never makes a file worse):

  1. slice recovery:   X[sub_1800xxxx(a, b, c)]        -> X[a:b:c]
  2. type():           _type_of(x)                      -> type(x)
  3. module globals:   UPDATE_STRING_DICT0(_moddict(N), 'k', v)  -> globals()['k'] = v
  4. import folding:    __import__('ctypes').WinDLL      -> ctypes.WinDLL   (if imported)
  5. multiply idiom:   via_PyErr_Format(x, <num literal>) -> x * <num literal>
                       (only when the 2nd arg is a numeric constant; the lifter's
                       generic residue for a scaling multiply — ms/percent math.
                       1-arg / dynamic-2nd-arg forms are left alone.)
  6. temp renaming:    _vN / _obHEX / _ndx_value_N       -> tN  (per function scope)
  7. blank-run collapse

Usage:
  python hex_delift.py <src_dir> --out <dir> [--report <file>]
"""
from __future__ import annotations

import argparse
import ast
import io
import os
import re
from keyword import iskeyword
import sys

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

_SUB_RE = re.compile(r'^sub_[0-9a-fx]+$')
_TEMP_RE = re.compile(r'^(_v\d+|_ndx_value_\d+|_ob[0-9a-f]{4,})$')
_BLANKRUN_RE = re.compile(r'\n[ \t]*\n(?:[ \t]*\n)+')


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


def _is_numeric_literal(node):
    """True for 1000.0, 100, -18.0 etc. (Constant or unary +/- of a Constant)."""
    if isinstance(node, ast.Constant):
        return isinstance(node.value, (int, float)) and not isinstance(
            node.value, bool)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
        return _is_numeric_literal(node.operand)
    return False


def _none_or(node):
    """A slice bound: None if the arg is the constant None, else the node."""
    if isinstance(node, ast.Constant) and node.value is None:
        return None
    if isinstance(node, ast.Name) and node.id == 'None':
        return None
    return node


class _Delifter(ast.NodeTransformer):
    def __init__(self, imported):
        self.imported = imported
        self.scopes = [{}]
        self.counts = {'slice': 0, 'type': 0, 'globals': 0, 'import': 0,
                       'preamble': 0, 'temp': 0, 'mul': 0, 'strcall': 0}

    # ---- scope-limited temp renaming --------------------------------------
    def _rename(self, name):
        if not _TEMP_RE.match(name):
            return name
        scope = self.scopes[-1]
        if name not in scope:
            scope[name] = f't{len(scope)}'
            self.counts['temp'] += 1
        return scope[name]

    def visit_FunctionDef(self, node):
        self.scopes.append({})
        self.generic_visit(node)
        self.scopes.pop()
        return node

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Name(self, node):
        node.id = self._rename(node.id)
        return node

    def visit_arg(self, node):
        node.arg = self._rename(node.arg)
        return node

    # ---- slice recovery ----------------------------------------------------
    def visit_Subscript(self, node):
        self.generic_visit(node)
        s = node.slice
        if (isinstance(s, ast.Call) and isinstance(s.func, ast.Name)
                and _SUB_RE.match(s.func.id) and not s.keywords
                and 2 <= len(s.args) <= 3):
            a = [_none_or(x) for x in s.args]
            lower, upper = a[0], a[1]
            step = a[2] if len(a) == 3 else None
            node.slice = ast.Slice(lower=lower, upper=upper, step=step)
            self.counts['slice'] += 1
        return node

    # ---- call rewrites (type / __import__) ---------------------------------
    def visit_Call(self, node):
        self.generic_visit(node)
        f = node.func
        if isinstance(f, ast.Name) and f.id == '_type_of' and len(node.args) == 1:
            self.counts['type'] += 1
            return ast.Call(func=ast.Name(id='type', ctx=ast.Load()),
                            args=node.args, keywords=[])
        if (isinstance(f, ast.Name) and f.id == '__import__'
                and len(node.args) == 1 and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
                and node.args[0].value in self.imported):
            self.counts['import'] += 1
            return ast.Name(id=node.args[0].value, ctx=ast.Load())
        # 'uuid4'() -> uuid4()   /   'Lock'() -> Lock()
        # The lifter knew the callee's NAME but lost its binding, so it emitted a
        # string literal in the callee slot. As-is that is a guaranteed
        # TypeError ("'str' object is not callable"); restoring the identifier
        # makes the call correct wherever the name is in scope, and greppable
        # where it is not. Only fires for valid, non-keyword identifiers.
        if (isinstance(f, ast.Constant) and isinstance(f.value, str)
                and f.value.isidentifier() and not iskeyword(f.value)):
            self.counts['strcall'] = self.counts.get('strcall', 0) + 1
            return ast.Call(func=ast.Name(id=f.value, ctx=ast.Load()),
                            args=node.args, keywords=node.keywords)
        # via_PyErr_Format(x, <numeric literal>) -> x * <literal>  (scaling multiply)
        if (isinstance(f, ast.Name) and f.id == 'via_PyErr_Format'
                and len(node.args) == 2 and not node.keywords
                and _is_numeric_literal(node.args[1])):
            self.counts['mul'] += 1
            return ast.BinOp(left=node.args[0], op=ast.Mult(), right=node.args[1])
        return node

    # ---- UPDATE_STRING_DICT0(...) -> globals()['k'] = v --------------------
    def visit_Expr(self, node):
        self.generic_visit(node)
        v = node.value
        if (isinstance(v, ast.Call) and isinstance(v.func, ast.Name)
                and v.func.id in ('UPDATE_STRING_DICT0', 'UPDATE_STRING_DICT')
                and len(v.args) == 3 and isinstance(v.args[1], ast.Constant)
                and isinstance(v.args[1].value, str)):
            key = v.args[1].value
            target = ast.Subscript(
                value=ast.Call(func=ast.Name(id='globals', ctx=ast.Load()),
                               args=[], keywords=[]),
                slice=ast.Constant(value=key), ctx=ast.Store())
            self.counts['globals'] += 1
            return ast.Assign(targets=[target], value=v.args[2])
        return node


# Nuitka module-init boilerplate: loader bookkeeping the lifter emits into every
# module. Not user code — Python's own import machinery does this. Some of it is
# actively broken (e.g. `os.path.dirname()` with no args would raise on import),
# so stripping it is both safe and necessary for a module to be usable.
_NUITKA_INTERNALS = {'PyObject_GetAttrString', 'getImportLibBootstrapModule',
                     '_tp_slot', '_make_function', '_gaddr', '_stackaddr'}
_SPEC_ATTRS = {'has_location', 'submodule_search_locations', '_initializing'}


def _refs_internal(node):
    for n in ast.walk(node):
        if isinstance(n, ast.Name) and n.id in _NUITKA_INTERNALS:
            return True
    return False


def _is_spec_bookkeeping(stmt):
    if not isinstance(stmt, ast.Assign):
        return False
    for t in stmt.targets:
        if isinstance(t, ast.Attribute) and t.attr in _SPEC_ATTRS:
            return True
        if isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) \
                and t.value.id == '__spec__':
            return True
    return False


def _is_dead_import_expr(stmt):
    """A bare module-level expression rooted at __import__(...) — lifter noise."""
    if not isinstance(stmt, ast.Expr) or isinstance(stmt.value, ast.Constant):
        return False
    for n in ast.walk(stmt.value):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) \
                and n.func.id == '__import__':
            return True
    return False


def _strip_module_preamble(tree):
    """Drop Nuitka loader boilerplate from module level. Returns count removed.

    CRITICAL: only ever considers simple module-level statements (a bare
    expression or a plain assignment). Never a def/class/if/try/for/while/with
    or an import — a real `class Foo:` can mention an internal name deep inside
    its body, and deleting the whole class because of that destroys the module.
    """
    kept, removed = [], 0
    for stmt in tree.body:
        if not isinstance(stmt, (ast.Expr, ast.Assign)):
            kept.append(stmt)
            continue
        if _refs_internal(stmt) or _is_spec_bookkeeping(stmt) or \
                _is_dead_import_expr(stmt):
            removed += 1
            continue
        kept.append(stmt)
    tree.body = kept
    return removed


def _imported_names(tree):
    names = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                names.add((a.asname or a.name).split('.')[0])
        elif isinstance(n, ast.ImportFrom) and n.module:
            for a in n.names:
                names.add(a.asname or a.name)
    return names


def delift_source(src: str):
    src2 = _BLANKRUN_RE.sub('\n\n', src)
    try:
        tree = ast.parse(src2)
    except SyntaxError:
        return (src2 if src2 != src else None), {}
    d = _Delifter(_imported_names(tree))
    try:
        d.counts['preamble'] = _strip_module_preamble(tree)
        tree = d.visit(tree)
        ast.fix_missing_locations(tree)
        out = ast.unparse(tree)
        ast.parse(out)
    except Exception:
        return (src2 if src2 != src else None), {}
    # Gate 1: never lose real content. A transform that shrinks a module a lot is
    # DELETING code, not cleaning it. The undefined-name gate alone cannot catch
    # this — removing code also removes its undefined names, so that count FALLS.
    try:
        src_stmts = len([n for n in ast.walk(ast.parse(src2))
                         if isinstance(n, ast.stmt)])
        out_stmts = len([n for n in ast.walk(ast.parse(out))
                         if isinstance(n, ast.stmt)])
    except SyntaxError:
        return (src2 if src2 != src else None), {}
    # The only transform that removes statements is the preamble strip, and that
    # boilerplate is a BOUNDED handful (2-5 stmts) regardless of module size. So
    # cap the absolute loss: anything more means we're eating real code.
    # (A proportional cap would wrongly block tiny modules, where 3 boilerplate
    # statements are a large fraction of the file.)
    if (src_stmts - out_stmts) > 12:
        return (src2 if src2 != src else None), {}
    # Gate 2: must not introduce undefined names — EXCEPT for the 'X'() -> X()
    # restorations, each of which legitimately turns a hidden runtime TypeError
    # into a visible, correctly-named undefined. Allow the count to rise by at
    # most that many, so the gate still catches everything else.
    allowance = d.counts.get('strcall', 0)
    if _undef_count(out) <= _undef_count(src2) + allowance:
        return out, d.counts
    return (src2 if src2 != src else None), {}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('src')
    ap.add_argument('--out', required=True)
    ap.add_argument('--report', default=None)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    files = sorted(f for f in os.listdir(a.src) if f.endswith('.py'))
    total = {'slice': 0, 'type': 0, 'globals': 0, 'import': 0, 'temp': 0,
             'preamble': 0, 'mul': 0, 'strcall': 0}
    lines, changed = [], 0
    for f in files:
        src = open(os.path.join(a.src, f), encoding='utf-8', errors='replace').read()
        new, counts = delift_source(src)
        open(os.path.join(a.out, f), 'w', encoding='utf-8').write(new or src)
        if counts:
            for k in total:
                total[k] += counts.get(k, 0)
        if new:
            changed += 1
            hits = ', '.join(f'{k}:{v}' for k, v in (counts or {}).items() if v)
            lines.append(f'  {f:<32} {hits}')
    report = ('hex_delift — deterministic un-lifting\n'
              f'{len(files)} modules, {changed} rewritten -> {a.out}\n\n'
              'idioms removed for free:\n'
              + '\n'.join(f'  {k:<9} {v:>7,}' for k, v in total.items())
              + '\n\nper-file:\n' + '\n'.join(lines))
    print(report)
    if a.report:
        open(a.report, 'w', encoding='utf-8').write(report)


if __name__ == '__main__':
    main()
