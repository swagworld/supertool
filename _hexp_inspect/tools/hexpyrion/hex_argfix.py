#!/usr/bin/env python3
"""hex_argfix — strip the spurious trailing `0` argument HEXPYRION's executable
recovery mode appends to calls.

In `recon_executable` recoveries, many calls come back with an extra trailing
positional `0` that is not in the real source (`QTimer(self, 0)`,
`label.setText('...', 0)`, `Signal(str, 0)`, `x.timeout.connect(fn, 0)`). Left in,
they raise `TypeError` at runtime.

This removes a trailing positional arg that is exactly the int literal `0`, but
ONLY when it is safe:
  * there is at least one preceding positional arg (so a real `f(0)` is kept),
  * the last arg is a plain int `0` (not `False`, not `0.0`, not a name),
  * there are no keyword/star args after it,
  * the callee is NOT a known default-taking method/builtin, where `, 0` is a
    legitimate default or numeric argument (`d.get(k, 0)`, `range(n, 0)`, ...).

Per file it re-parses and py_compiles the result; if anything breaks, the file is
left untouched. Every changed line is left otherwise identical (AST-splice free —
we rebuild only changed call arg lists via ast.unparse of the single call? no:
we edit the source text by removing the `, 0` token run at the call's arg span).

Usage:
  python hex_argfix.py <tree_or_file> [--apply]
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

# callee names where a trailing literal 0 is a legitimate default / argument
PRESERVE_ATTR = {
    'get', 'pop', 'setdefault', 'getint', 'getfloat', 'getboolean',
    'nlargest', 'nsmallest', 'seek', 'rotate', 'most_common', 'read', 'recv',
    'truncate', 'index', 'find', 'rfind', 'insert', 'rindex', 'move',
}
PRESERVE_NAME = {
    'range', 'round', 'int', 'float', 'pow', 'divmod', 'complex', 'min', 'max',
    'exit', 'sys.exit', 'chr', 'sleep',
}


def _callee_name(call):
    f = call.func
    if isinstance(f, ast.Attribute):
        return ('attr', f.attr)
    if isinstance(f, ast.Name):
        return ('name', f.id)
    return (None, None)


def _find_edits(tree):
    """Yield (lineno, col_offset, end_lineno, end_col_offset) spans of the LAST
    arg (a literal 0) to remove, for eligible calls."""
    edits = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if node.keywords or any(isinstance(a, ast.Starred) for a in node.args):
            continue
        if len(node.args) < 2:            # keep single-arg f(0)
            continue
        last = node.args[-1]
        if not (isinstance(last, ast.Constant) and last.value == 0
                and isinstance(last.value, int)
                and not isinstance(last.value, bool)):
            continue
        kind, name = _callee_name(node)
        if kind == 'attr' and name in PRESERVE_ATTR:
            continue
        if kind == 'name' and name in PRESERVE_NAME:
            continue
        prev = node.args[-2]
        edits.append((prev.end_lineno, prev.end_col_offset,
                      last.end_lineno, last.end_col_offset))
    return edits


def process(src):
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return None, 0
    edits = _find_edits(tree)
    if not edits:
        return None, 0
    lines = [ln.encode('utf-8') for ln in src.splitlines(keepends=True)]
    # remove from end of prev-arg to end of the `0` (drops `, 0`); right-to-left
    for sl, sc, el, ec in sorted(edits, key=lambda e: (e[0], e[1]), reverse=True):
        if sl != el:                      # only handle single-line arg tails
            continue
        b = lines[sl - 1]
        seg = b[sc:ec]
        # seg should look like  b", 0"  (optional spaces)
        if seg.strip() not in (b',0', b', 0'):
            # be strict: skip anything that isn't exactly a ", 0" tail
            if not (seg.startswith(b',') and seg.strip(b' ,') == b'0'):
                continue
        lines[sl - 1] = b[:sc] + b[ec:]
    out = b''.join(lines).decode('utf-8')
    try:
        compile(out, '<argfix>', 'exec')
    except SyntaxError:
        return None, 0
    return out, len(edits)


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
    a = ap.parse_args()
    total = 0
    for p in _iter(a.target):
        src = open(p, encoding='utf-8', errors='replace').read()
        if ', 0)' not in src and ',0)' not in src:
            continue
        out, n = process(src)
        if not out or n == 0:
            continue
        total += n
        rel = os.path.relpath(p, a.target if os.path.isdir(a.target) else '.')
        print(f'  {rel}: -{n} trailing-0 arg(s)')
        if a.apply:
            open(p, 'w', encoding='utf-8').write(out)
    print(f'\nremoved {total} trailing-0 args'
          + ('' if a.apply else '   (dry run — pass --apply)'))


if __name__ == '__main__':
    main()
