#!/usr/bin/env python3
"""hex_receiver — recover lost method/attribute receivers (`None.attr`).

Nuitka's build scrambles some attribute receivers to a bare `None`: a load or
store of `x.attr` where `x` was `self` (or a module) comes back as `None.attr`.
The object identity is lost, but it is *recoverable* for two proven cases:

  1. **self** — `None.attr` inside a method whose first parameter is `self`
     (or `cls`), where `attr` is a member of the enclosing class. Membership is
     proven from the class body itself: a method def, a class-level assignment,
     or an attribute assigned on `self`/`None` anywhere in the class. This is the
     dominant case (instance state, timers, threads, `on_*` handlers, `ui`).

  2. **stdlib module** — `None.attr` where `attr` is an unambiguous module
     method (`loads`->json, `uniform`->random, `sha256`->hashlib, ...) AND `attr`
     is NOT a member of the enclosing class. The module name is substituted and
     `hex_imports` restores the import afterwards.

Everything else — generic method names on a lost object (`None.get`,
`None.send`, `None.items`) — is LEFT UNTOUCHED and reported. Those receivers are
genuinely lost and need per-site reconstruction; guessing would corrupt them.

Safety: this pass only *renames receivers*. It never adds, removes, or reorders
statements. The output must parse and keep the same line count; a mismatch
aborts the file. Every changed receiver is counted, not silently applied.

Usage:
  python hex_receiver.py <tree_or_file> [--apply] [--module-attrs]
"""
from __future__ import annotations

import argparse
import ast
import os
import sys

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

# attr -> module, for the UNAMBIGUOUS stdlib methods only. Deliberately excludes
# generic names (get/items/append/send/format/open/load/run/close/...) whose
# lost receiver could be any object.
STDLIB_ATTRS = {
    'loads': 'json', 'dumps': 'json', 'JSONDecodeError': 'json',
    'uniform': 'random', 'randint': 'random', 'randrange': 'random',
    'shuffle': 'random', 'gauss': 'random', 'sample': 'random',
    'sha256': 'hashlib', 'sha1': 'hashlib', 'sha512': 'hashlib',
    'md5': 'hashlib', 'blake2b': 'hashlib', 'pbkdf2_hmac': 'hashlib',
    'fullmatch': 're', 'findall': 're', 'finditer': 're',
}
# 'search'/'match'/'sub'/'compile'/'random'/'choice' are intentionally omitted:
# they collide too often with instance members or builtins to map blindly.

# Window-level QMainWindow/QWidget methods: on a lost `None` receiver inside a
# window subclass these are almost always `self` (they act on the window, not a
# child widget). Widget-level setters (setStyleSheet/setAttribute/...) are left
# out on purpose — their lost receiver could be any child widget.
QT_SELF_METHODS = {
    'setWindowIcon', 'setWindowTitle', 'setWindowFlags', 'setWindowState',
    'setWindowOpacity', 'showMinimized', 'showMaximized', 'showFullScreen',
    'showNormal', 'activateWindow', 'setFixedSize', 'setMinimumSize',
    'setMaximumSize', 'setGeometry', 'windowHandle', 'centralWidget',
    'setCentralWidget', 'menuBar', 'statusBar', 'setWindowModality',
}


def _self_method_names(cls: ast.ClassDef) -> set[str]:
    """Methods of `cls` whose first parameter is self/cls (callable via self)."""
    out: set[str] = set()
    for n in cls.body:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if n.args.args and n.args.args[0].arg in ('self', 'cls'):
                out.add(n.name)
    return out


def _module_bound(tree: ast.Module) -> set[str]:
    """Names bound at module level (defs, classes, imports, top-level assigns)."""
    out: set[str] = set()
    for n in tree.body:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            out.add(n.name)
        elif isinstance(n, ast.Import):
            for al in n.names:
                out.add((al.asname or al.name).split('.')[0])
        elif isinstance(n, ast.ImportFrom):
            for al in n.names:
                out.add(al.asname or al.name)
        elif isinstance(n, ast.Assign):
            for t in n.targets:
                if isinstance(t, ast.Name):
                    out.add(t.id)
    return out


def _func_locals(fn) -> set[str]:
    """Names bound within a function body (params + any Store name + nested
    def/class names). Over-inclusive on purpose: a name bound here is NOT a lost
    self-method call, so skipping it is the safe choice."""
    out = {a.arg for a in list(fn.args.args) + list(fn.args.kwonlyargs)}
    if fn.args.vararg:
        out.add(fn.args.vararg.arg)
    if fn.args.kwarg:
        out.add(fn.args.kwarg.arg)
    for node in ast.walk(fn):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            out.add(node.id)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                               ast.ClassDef)) and node is not fn:
            out.add(node.name)
    return out


def _member_names(cls: ast.ClassDef) -> set[str]:
    """Names provably belonging to `cls`: methods, nested classes, class-level
    assignments, and every attribute stored on self/None inside the class."""
    members: set[str] = set()
    for n in cls.body:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            members.add(n.name)
        elif isinstance(n, ast.Assign):
            for t in n.targets:
                if isinstance(t, ast.Name):
                    members.add(t.id)
        elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name):
            members.add(n.target.id)
    # attributes stored on self/None anywhere within the class
    for node in ast.walk(cls):
        if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Store):
            v = node.value
            if (isinstance(v, ast.Name) and v.id in ('self', 'cls')) or \
               (isinstance(v, ast.Constant) and v.value is None):
                members.add(node.attr)
    return members


class _Fixer(ast.NodeVisitor):
    """Collects (lineno, col, 'None'->replacement) for each recoverable receiver.
    Only records; the caller splices the text so comments/formatting survive."""

    def __init__(self, use_modules: bool, module_bound: set[str]):
        self.use_modules = use_modules
        self.module_bound = module_bound
        self.class_stack: list[set[str]] = []
        self.method_stack: list[set[str]] = []    # self-method names per class
        self.recv_stack: list[str | None] = []    # first-param name per function
        self.locals_stack: list[set[str]] = []    # bound names per function
        # edits: (line, col, expected_bytes, replacement) — overwrite the
        # expected bytes at col with the replacement (expected b'' = insertion).
        self.edits: list[tuple[int, int, bytes, str]] = []
        self.self_fixes = 0
        self.module_fixes = 0
        self.call_fixes = 0
        self.left: dict[str, int] = {}

    def visit_ClassDef(self, node):
        self.class_stack.append(_member_names(node))
        self.method_stack.append(_self_method_names(node))
        self.generic_visit(node)
        self.class_stack.pop()
        self.method_stack.pop()

    def _visit_func(self, node):
        first = node.args.args[0].arg if node.args.args else None
        self.recv_stack.append(first)
        self.locals_stack.append(_func_locals(node))
        self.generic_visit(node)
        self.recv_stack.pop()
        self.locals_stack.pop()

    visit_FunctionDef = _visit_func
    visit_AsyncFunctionDef = _visit_func

    def _in_method(self):
        return bool(self.recv_stack) and self.recv_stack[-1] in ('self', 'cls')

    def visit_Call(self, node):
        # bare-name call that lost `self.`: `_apply_window_tag()` -> `self._apply_window_tag()`
        f = node.func
        if (isinstance(f, ast.Name) and isinstance(f.ctx, ast.Load)
                and self._in_method() and self.method_stack
                and f.id in self.method_stack[-1]
                and f.id not in self.module_bound
                and f.id not in self.locals_stack[-1]):
            self.edits.append((f.lineno, f.col_offset, b'',
                               self.recv_stack[-1] + '.'))
            self.call_fixes += 1
        self.generic_visit(node)

    def visit_Attribute(self, node):
        self.generic_visit(node)
        v = node.value
        if not (isinstance(v, ast.Constant) and v.value is None):
            return
        attr = node.attr
        members = self.class_stack[-1] if self.class_stack else set()
        if self._in_method() and (attr in members or attr in QT_SELF_METHODS):
            self.edits.append((v.lineno, v.col_offset, b'None', self.recv_stack[-1]))
            self.self_fixes += 1
        elif self.use_modules and attr in STDLIB_ATTRS and attr not in members:
            self.edits.append((v.lineno, v.col_offset, b'None', STDLIB_ATTRS[attr]))
            self.module_fixes += 1
        else:
            self.left[attr] = self.left.get(attr, 0) + 1


def process(src: str, use_modules: bool):
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return None, (0, 0, 0, {})
    fx = _Fixer(use_modules, _module_bound(tree))
    fx.visit(tree)
    if not fx.edits:
        return None, (0, 0, 0, fx.left)
    # ast col_offset is a UTF-8 BYTE offset, so splice on encoded bytes to stay
    # aligned on lines that contain multibyte (e.g. Chinese) text before a fix.
    lines = [ln.encode('utf-8') for ln in src.splitlines(keepends=True)]
    # apply right-to-left within each line so earlier col offsets stay valid
    for line, col, expect, repl in sorted(fx.edits, key=lambda e: (e[0], e[1]),
                                          reverse=True):
        s = lines[line - 1]
        n = len(expect)
        if s[col:col + n] != expect:      # position guard — never blind-splice
            return None, (-1, -1, -1, fx.left)
        lines[line - 1] = s[:col] + repl.encode('utf-8') + s[col + n:]
    out = b''.join(lines).decode('utf-8')
    try:                                   # must still parse
        ast.parse(out)
    except SyntaxError:
        return None, (-1, -1, -1, fx.left)
    return out, (fx.self_fixes, fx.module_fixes, fx.call_fixes, fx.left)


def _iter(path):
    if os.path.isfile(path):
        yield path
        return
    for dp, dn, fn in os.walk(path):
        dn[:] = [d for d in dn if d != '__pycache__']
        for f in fn:
            if f.endswith('.py'):
                yield os.path.join(dp, f)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('target')
    ap.add_argument('--apply', action='store_true')
    ap.add_argument('--module-attrs', action='store_true',
                    help='also remap unambiguous stdlib receivers (loads->json)')
    a = ap.parse_args()

    tot_self = tot_mod = tot_call = 0
    left_all: dict[str, int] = {}
    for p in _iter(a.target):
        src = open(p, encoding='utf-8', errors='replace').read()
        out, (sf, mf, cf, left) = process(src, a.module_attrs)
        for k, v in left.items():
            left_all[k] = left_all.get(k, 0) + v
        if out is None:
            if sf == -1:
                print(f'  SKIP (gate) {p}: splice/parse guard tripped')
            continue
        tot_self += sf
        tot_mod += mf
        tot_call += cf
        rel = os.path.relpath(p, a.target if os.path.isdir(a.target) else '.')
        print(f'  {rel}: self={sf} module={mf} call={cf}')
        if a.apply:
            open(p, 'w', encoding='utf-8').write(out)

    print(f'\nself-receivers={tot_self}  module-receivers={tot_mod}  '
          f'self-calls={tot_call}'
          + ('' if a.apply else '   (dry run — pass --apply)'))
    if left_all:
        items = sorted(left_all.items(), key=lambda kv: -kv[1])
        total = sum(left_all.values())
        print(f'\nLEFT (lost receiver, needs per-site work): {total}')
        print('   ' + '  '.join(f'{k}({v})' for k, v in items[:30]))


if __name__ == '__main__':
    main()
