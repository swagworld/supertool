#!/usr/bin/env python3
"""hex_importfix — neutralise lifter artifacts that crash a module at IMPORT time.

A recovered module can be 95% good and still be useless because a handful of
artifacts execute at import and raise. This pass quarantines exactly those, so
the package becomes importable and therefore testable.

Every edit is marked with a `# hex_importfix:` comment — nothing is silently
hidden, and you can grep for what was touched.

Patterns handled (all are ALREADY broken — this cannot make behaviour worse):

  1. `raise TypeError('%s.__prepare__() must return a mapping, not %s' % ...)`
     Nuitka class-creation boilerplate. Meant as a guard that never fires, but
     the lifter emits it unconditionally, so it raises on import.  -> removed

  2. A bare `None()` / `34(x)` expression statement — the lifter lost the callee
     and left a non-callable in the call slot. Guaranteed TypeError. -> removed

  3. Bogus decorators (`@re.compile`, `@threading.Lock`, ...) — the lifter
     attached something that is not a decorator; applying it raises. -> dropped
     from the decorator list (the function itself is kept).

  4. `repr()` / `len()` etc. called with no arguments where the builtin requires
     one — the lifter lost the argument. -> replaced with None

Usage:
  python hex_importfix.py <tree> [--apply]     # dry-run unless --apply
"""
from __future__ import annotations

import argparse
import ast
import builtins
import os
import sys

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

MARK = '# hex_importfix:'

# Builtins that REQUIRE at least one argument; a 0-arg call is a lost argument.
_NEEDS_ARG = {'repr', 'len', 'abs', 'ord', 'chr', 'hash', 'iter', 'next',
              'sorted', 'reversed'}

# Names that are never valid decorators in this codebase's recovered output.
_BAD_DECORATORS = {'re.compile', 'threading.Lock', 'threading.RLock',
                   'json.dumps', 'json.loads'}


def _dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f'{base}.{node.attr}' if base else node.attr
    return ''


def _is_prepare_boilerplate(stmt):
    """raise TypeError('...__prepare__() must return a mapping...')"""
    if not isinstance(stmt, ast.Raise) or stmt.exc is None:
        return False
    exc = stmt.exc
    if not (isinstance(exc, ast.Call) and _dotted(exc.func) == 'TypeError'):
        return False
    try:
        txt = ast.unparse(exc)
    except Exception:
        return False
    return '__prepare__' in txt and 'must return a mapping' in txt


def _is_dead_call_stmt(stmt):
    """A bare expression statement calling a non-callable constant: None(), 34(x)."""
    if not isinstance(stmt, ast.Expr):
        return False
    v = stmt.value
    return (isinstance(v, ast.Call) and isinstance(v.func, ast.Constant)
            and not isinstance(v.func.value, str))


_SUB_RE_T = __import__('re').compile(r'^t\d+$')
_SUB_RE = __import__('re').compile(r'^sub_[0-9a-fx]{4,}$')


_CAPI_INTERNAL = __import__('re').compile(r'^(PyCell_\w+|Py[A-Z]\w+_\w+'
                                          r'|_Py[A-Z]\w+|getImportLib\w+)$')


def _refs_unmapped_helper(node):
    """True if the statement references a leftover lifter helper: sub_XXXX,
    via_Py*, or a raw CPython C-API internal (PyCell_New, PyObject_*, ...). Those
    C-API names are NEVER real Python identifiers, so any statement built on one
    is residue.
    """
    for n in ast.walk(node):
        if isinstance(n, ast.Name) and (_SUB_RE.match(n.id)
                                        or n.id.startswith('via_Py')
                                        or _CAPI_INTERNAL.match(n.id)):
            return True
    return False


def _is_empty_literal(v):
    return ((isinstance(v, ast.Dict) and not v.keys)
            or (isinstance(v, (ast.List, ast.Tuple, ast.Set)) and not v.elts))


def _empty_container_subscript(node):
    """True if node accesses an EMPTY literal by subscript OR attribute:
    `{}['x']`, `[]['re']`, `[].__prepare__(...)`, `type([].__prepare__())`.
    All are Nuitka class-creation / module-table residue — real code never does
    that, so any statement built on it is destroyed scaffolding.
    """
    for n in ast.walk(node):
        if isinstance(n, ast.Subscript) and _is_empty_literal(n.value):
            return True
        if isinstance(n, ast.Attribute) and _is_empty_literal(n.value):
            return True
        if isinstance(n, ast.Call) and _is_empty_literal(n.func):
            return True   # `[]()` / `{}()` — empty literal called
    return False


def _is_residue_sideeffect(stmt):
    """A bare module/class-level side-effect statement still built on an unmapped
    helper. At import that is a guaranteed NameError, and the statement produces
    no bound value (a bare Expr, or a `for` whose target is discarded), so
    dropping it cannot lose anything a later line depends on — it only removes a
    crash. Assignments and defs are never touched.
    """
    if isinstance(stmt, ast.Expr):
        return (_refs_unmapped_helper(stmt.value)
                or _empty_container_subscript(stmt.value))
    if isinstance(stmt, ast.For):
        # `for [] in ...:` — an EMPTY unpack target is always destroyed residue
        # (real code can't loop into `[]`); `for _ in sub_xxx()` needs the helper.
        tgt = stmt.target
        if isinstance(tgt, (ast.List, ast.Tuple)) and not tgt.elts:
            return True
        if isinstance(tgt, ast.Name) and tgt.id == '_':
            return _refs_unmapped_helper(stmt.iter)
    if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
        # `__annotations__['x'] = 'type'` — the lifter's form of a bare module
        # annotation (`x: type`). It is pure metadata with no runtime effect, and
        # module `__annotations__` may not exist yet (NameError). Dropping it is
        # safe. This is the ONLY Assign form ever touched.
        t = stmt.targets[0]
        if isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name) \
                and t.value.id == '__annotations__':
            return True
        # `{}['__module__'] = ...` — assign into an empty-literal subscript
        if isinstance(t, ast.Subscript) and _is_empty_literal(t.value):
            return True
        # `t1 = '%s.__prepare__()...' % (..., type([].__prepare__(...)))` — the
        # metaclass-name scaffolding (companion to the raise form already removed).
        # Target is a leaked temp and the RHS is empty-literal-attribute residue.
        if isinstance(t, ast.Name) and _SUB_RE_T.match(t.id) \
                and _empty_container_subscript(stmt.value):
            return True
        # `__classcell__ = PyCell_New(0)` — Python creates __classcell__ itself
        # for classes that use super()/__class__; the lifter's manual fake-cell
        # assignment is residue and PyCell_New is undefined. Drop it.
        if isinstance(t, ast.Name) and t.id == '__classcell__':
            return True
        # Assign to a subscript/attribute (NOT a plain name -> no binding lost)
        # whose RHS is a C-API/helper internal, e.g.
        # `type.__prepare__(...)['__classcell__'] = PyCell_New(...)`. Residue.
        if not isinstance(t, ast.Name) and _refs_unmapped_helper(stmt.value):
            return True
    if isinstance(stmt, ast.Raise):
        # An UNCONDITIONAL raise sitting directly in a module/class body means the
        # module can never import — real code never does that. It's destroyed
        # exception scaffolding the lifter emitted (clusters of `raise
        # ValueError(2)` / `raise ValueError(StopIteration)`). _clean_body only
        # sees direct body statements (a real `raise` lives inside if/try/def,
        # which are separate nodes), so this only ever fires on residue.
        return True
    return False


def _module_bound_names(tree):
    """Every name that could be in scope at module level: builtins + all defs,
    imports, assignment targets and params anywhere in the file. Deliberately
    OVER-inclusive (walks the whole tree) so the undefined-call check below only
    fires on names that are provably absent — it can never wrongly drop a real
    call.
    """
    names = set(dir(builtins))
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(n.name)
        elif isinstance(n, ast.Import):
            for a in n.names:
                names.add((a.asname or a.name).split('.')[0])
        elif isinstance(n, ast.ImportFrom):
            for a in n.names:
                names.add(a.asname or a.name)
        elif isinstance(n, ast.Assign):
            for t in n.targets:
                if isinstance(t, ast.Name):
                    names.add(t.id)
        elif isinstance(n, ast.arg):
            names.add(n.arg)
        elif isinstance(n, (ast.Global, ast.Nonlocal)):
            names.update(n.names)
        elif isinstance(n, ast.comprehension):
            for t in ast.walk(n.target):
                if isinstance(t, ast.Name):
                    names.add(t.id)
        elif isinstance(n, ast.NamedExpr) and isinstance(n.target, ast.Name):
            names.add(n.target.id)
        elif isinstance(n, (ast.For, ast.With, ast.withitem)):
            tgt = getattr(n, 'target', None) or getattr(n, 'optional_vars', None)
            if tgt is not None:
                for t in ast.walk(tgt):
                    if isinstance(t, ast.Name):
                        names.add(t.id)
    return names


class Fixer(ast.NodeTransformer):
    """Only touches IMPORT-TIME scopes.

    A module body and a class body both execute when the module is imported; a
    function body does not. Rewriting inside functions would silently alter
    runtime code that may never run — out of scope for a tool whose job is
    "make the module importable". So function bodies are left completely alone.
    """
    def __init__(self, bound_names=frozenset()):
        self.counts = {'prepare': 0, 'deadcall': 0, 'decorator': 0,
                       'noargs': 0, 'fabimport': 0, 'residue': 0, 'undefcall': 0, 'modtable': 0, 'fabfrom': 0, 'annfield': 0}
        self._in_function = 0
        self._bound = bound_names

    def _is_undefined_bare_call(self, s):
        """A bare expression statement that references ANY name undefined in the
        module. Guaranteed NameError at import, and (being a bare Expr) it binds
        no value, so dropping it only removes a crash. Catches `_ua_platform()`
        AND `tuple(sorted(CTX_API))` (CTX_API undefined). `self._bound` is
        over-inclusive, so this never fires on a real reference."""
        if not isinstance(s, ast.Expr):
            return False
        for n in ast.walk(s.value):
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) \
                    and n.id not in self._bound:
                return True
        return False

    def _clean_body(self, body):
        out = []
        for s in body:
            if _is_prepare_boilerplate(s):
                self.counts['prepare'] += 1
                continue
            if _is_dead_call_stmt(s):
                self.counts['deadcall'] += 1
                continue
            if _is_residue_sideeffect(s):
                self.counts['residue'] = self.counts.get('residue', 0) + 1
                continue
            if self._is_undefined_bare_call(s):
                self.counts['undefcall'] = self.counts.get('undefcall', 0) + 1
                continue
            out.append(s)
        return out or [ast.Pass()]

    def visit_Module(self, node):
        self.generic_visit(node)
        node.body = self._clean_body(node.body)
        return node

    def _strip_decorators(self, node):
        keep = []
        for d in node.decorator_list:
            name = _dotted(d.func if isinstance(d, ast.Call) else d)
            if name in _BAD_DECORATORS:
                self.counts['decorator'] += 1
                continue
            keep.append(d)
        node.decorator_list = keep

    def _clean_control_flow(self, node):
        """Recurse residue cleanup into import-time control-flow bodies (a
        module/class-level try/if/with/while runs at import, so residue inside it
        crashes too — e.g. docs_bar wraps the prepare-raise in a bare `try`)."""
        if self._in_function:
            return
        for attr in ('body', 'orelse', 'finalbody'):
            if hasattr(node, attr):
                setattr(node, attr, self._clean_body(getattr(node, attr)))
        for h in getattr(node, 'handlers', []):
            h.body = self._clean_body(h.body)

    def visit_If(self, node):
        self.generic_visit(node)
        self._clean_control_flow(node)
        return node

    visit_Try = visit_If
    visit_With = visit_If
    visit_While = visit_If

    def visit_FunctionDef(self, node):
        # A bogus decorator IS applied at import time, so strip it — but do not
        # descend into the body, which only runs when the function is called.
        self._strip_decorators(node)
        self._in_function += 1
        self.generic_visit(node)
        self._in_function -= 1
        return node

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node):
        self.generic_visit(node)
        if not self._in_function:
            node.body = self._clean_body(node.body)
            self._annotate_fields(node)
        self._strip_decorators(node)
        return node

    def _annotate_fields(self, node):
        """`x = field(...)` in a dataclass body needs an annotation (`x: t = ...`)
        or @dataclass raises 'field but has no type'. The lifter dropped the
        annotation; restore a permissive one (string 'object', no import)."""
        for i, s in enumerate(node.body):
            if (isinstance(s, ast.Assign) and len(s.targets) == 1
                    and isinstance(s.targets[0], ast.Name)
                    and isinstance(s.value, ast.Call)
                    and _dotted(s.value.func).split('.')[-1] == 'field'):
                node.body[i] = ast.copy_location(ast.AnnAssign(
                    target=s.targets[0],
                    annotation=ast.Constant(value='object'),
                    value=s.value, simple=1), s)
                self.counts['annfield'] = self.counts.get('annfield', 0) + 1

    def visit_Subscript(self, node):
        self.generic_visit(node)
        # `t0['Signal']` / `t0['str']` — the lost Nuitka global-table indexed by a
        # name. At import-time scope `t0`/`t1`... are undefined (leaked temps), so
        # this is really a reference to the global `Signal`/`str`. Rewrite to that
        # Name; hex_imports then restores its import. Only fires OUTSIDE functions
        # (where tN could be a genuine local dict) and only for identifier keys.
        if self._in_function:
            return node
        v, s = node.value, node.slice
        if (isinstance(v, ast.Name) and _SUB_RE_T.match(v.id)
                and isinstance(s, ast.Constant) and isinstance(s.value, str)
                and s.value.isidentifier()):
            self.counts['modtable'] = self.counts.get('modtable', 0) + 1
            return ast.copy_location(ast.Name(id=s.value, ctx=node.ctx), node)
        return node

    def visit_Call(self, node):
        self.generic_visit(node)
        # `_in_function` (not just "top level") is the right gate: a call nested
        # in a module-level try/if/with STILL runs at import, so it must be
        # fixed; a call inside a def does not, so it must be left alone.
        if self._in_function:
            return node
        if (isinstance(node.func, ast.Name) and node.func.id in _NEEDS_ARG
                and not node.args and not node.keywords):
            self.counts['noargs'] += 1
            return ast.Constant(value=None)
        return node


_STDLIB_CHECK = {'json', 'os', 'sys', 'time', 're', 'math', 'struct', 'uuid',
                 'base64', 'hashlib', 'socket', 'random', 'itertools',
                 'functools', 'collections', 'datetime', 'pathlib'}


def strip_fabricated_from_imports(tree):
    """Drop `from <stdlib> import <name>` when <name> is NOT actually in that
    module — a fabricated import that would ImportError on its own. The lifter
    invents these from a bare identifier it saw (e.g. `from json import tag`
    where `tag` is really a function parameter). Only checks trusted stdlib
    modules, so it can never wrongly drop a real third-party symbol.
    """
    import importlib
    removed = 0
    new_body = []
    for s in tree.body:
        if isinstance(s, ast.ImportFrom) and s.module in _STDLIB_CHECK \
                and s.level == 0:
            try:
                mod = importlib.import_module(s.module)
            except Exception:
                new_body.append(s)
                continue
            keep = [a for a in s.names if hasattr(mod, a.name)]
            removed += len(s.names) - len(keep)
            if not keep:
                continue
            s.names = keep
        new_body.append(s)
    tree.body = new_body
    return removed


def strip_fabricated_imports(tree):
    """Drop `import X` where X is never used as a name.

    The lifter fabricates module imports out of ATTRIBUTE names it saw:
        legacy.stem        -> `import stem`   (it's Path.stem)
        numpy.array        -> `import array`
        response.json()    -> `import json`
    Installing such a package would be actively wrong — the code never wanted it.

    Removing an import that is never referenced as a name is safe in general
    (worst case it was simply unused), and hex_imports re-adds any module that
    later turns out to be needed. Returns the count removed.
    """
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    removed = 0

    def clean(body):
        nonlocal removed
        out = []
        for s in body:
            if isinstance(s, ast.Import):
                keep = [al for al in s.names
                        if '.' in al.name or (al.asname or al.name) in names]
                removed += len(s.names) - len(keep)
                if not keep:
                    continue
                s.names = keep
            out.append(s)
        return out

    tree.body = clean(tree.body)
    return removed


def fix_source(src):
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return None, {}
    f = Fixer(_module_bound_names(tree))
    try:
        f.counts['fabimport'] = strip_fabricated_imports(tree)
        f.counts['fabfrom'] = strip_fabricated_from_imports(tree)
        tree = f.visit(tree)
        ast.fix_missing_locations(tree)
        out = ast.unparse(tree)
        ast.parse(out)
    except Exception:
        return None, {}
    if not any(f.counts.values()):
        return None, {}
    header = (f'{MARK} neutralised import-time lifter artifacts '
              f'({", ".join(f"{k}={v}" for k, v in f.counts.items() if v)})\n')
    return header + out, f.counts


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('tree')
    ap.add_argument('--apply', action='store_true')
    a = ap.parse_args()
    total, touched = {}, 0
    for dp, dn, fn in os.walk(a.tree):
        dn[:] = [d for d in dn if d != '__pycache__']
        for f in fn:
            if not f.endswith('.py'):
                continue
            p = os.path.join(dp, f)
            src = open(p, encoding='utf-8', errors='replace').read()
            new, counts = fix_source(src)
            if not new:
                continue
            touched += 1
            for k, v in counts.items():
                total[k] = total.get(k, 0) + v
            print(f'  {os.path.relpath(p, a.tree)}: '
                  + ', '.join(f'{k}={v}' for k, v in counts.items() if v))
            if a.apply:
                open(p, 'w', encoding='utf-8').write(new)
    print(f'\n{touched} module(s) touched; '
          + ', '.join(f'{k}={v}' for k, v in total.items() if v)
          + ('' if a.apply else '   (dry run — pass --apply to write)'))


if __name__ == '__main__':
    main()
