#!/usr/bin/env python3
"""hex_helperid — infer what each unnamed native helper (sub_XXXX) actually is.

Nuitka externalises builtins and module accessors into unnamed helpers. Because
every module of an app comes from ONE binary, an address means the same thing
everywhere — so identifying it once fixes it tree-wide (see hex_submap).

Identifying them by hand means grepping call sites and reading the shape. That's
mechanical, so this does it: for every helper it gathers usage evidence across
the whole tree and proposes a mapping line ready to paste into a .map file.

Evidence collected per helper:
  * call count, arity histogram
  * attributes accessed on the result:  f().GaussianBlur  -> {GaussianBlur}
  * how the result is consumed: subscripted / iterated / next() / called /
    compared / used as a slice / attribute-only
  * argument shapes: literals (and their types), names, nested calls

Inference:
  1. attribute sets are matched against known module signatures (numpy, cv2,
     json, threading, traceback, time, Qt, ...). A single distinctive attribute
     is usually decisive.
  2. otherwise structural rules fire (always `next(f(x))` -> iter, used in a
     subscript slot with 2-3 args -> slice, f(a,b) then result indexed -> a[b]).
  3. if nothing is decisive it says AMBIGUOUS and prints the evidence, so a
     human can judge — it never guesses.

Usage:
  python hex_helperid.py <tree_dir> [--min 5] [--out report.txt] [--map out.map]
"""
from __future__ import annotations

import argparse
import ast
import os
import re
from collections import Counter, defaultdict
import sys

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

HELPER_RE = re.compile(r'^(sub_[0-9a-fx]{4,}|via_Py[A-Za-z_]+)$')

# A few distinctive attributes are enough to name a module.
SIGNATURES = {
    'numpy': {'asarray', 'zeros', 'float64', 'uint8', 'percentile', 'clip',
              'float32', 'ndarray', 'arange', 'where', 'count_nonzero', 'mean'},
    'cv2': {'GaussianBlur', 'imencode', 'imdecode', 'resize', 'putText',
            'minMaxLoc', 'matchTemplate', 'cvtColor', 'COLOR_BGR2GRAY',
            'FONT_HERSHEY_SIMPLEX', 'threshold'},
    'json': {'dumps', 'loads', 'JSONDecodeError'},
    'threading': {'Lock', 'get_ident', 'Thread', 'Event', 'RLock',
                  'current_thread'},
    'traceback': {'format_exc', 'print_exc', 'format_exception'},
    'time': {'perf_counter', 'monotonic', 'sleep', 'strftime', 'localtime',
             'perf_counter_ns', 'time'},
    'datetime': {'now', 'utcnow', 'fromtimestamp', 'timedelta'},
    'os.path': {'dirname', 'basename', 'abspath', 'realpath', 'normcase',
                'splitext', 'isfile', 'isdir'},
    'struct': {'pack', 'unpack', 'calcsize', 'Struct'},
    'hashlib': {'sha256', 'md5', 'sha1', 'blake2b'},
    'base64': {'b64encode', 'b64decode', 'b85decode', 'b85encode'},
    'socket': {'socket', 'AF_INET', 'SOCK_DGRAM', 'gethostname'},
    'math': {'sqrt', 'radians', 'degrees', 'isfinite', 'atan2', 'hypot'},
    'Qt': {'AlignLeft', 'AlignTop', 'PointingHandCursor', 'NoTextInteraction',
           'AlignCenter', 'KeepAspectRatio'},
    'requests': {'get', 'post', 'Session', 'exceptions'},
    're': {'compile', 'search', 'match', 'sub', 'findall', 'escape',
           'fullmatch', 'split', 'IGNORECASE', 'MULTILINE'},
    'Path': {'home', 'cwd', 'mkdir', 'is_file', 'is_dir', 'resolve',
             'with_name', 'with_suffix', 'iterdir', 'expanduser'},
    'uuid': {'uuid4', 'uuid1', 'UUID', 'getnode'},
    'shutil': {'copy2', 'rmtree', 'which', 'disk_usage', 'move'},
    'subprocess': {'Popen', 'run', 'check_output', 'DEVNULL', 'CREATE_NO_WINDOW'},
    'platform': {'system', 'machine', 'release', 'node', 'processor'},
    'random': {'randint', 'choice', 'shuffle', 'uniform', 'random'},
}


# Attributes that appear on dicts / most objects and therefore identify NOTHING.
# Matching on these produced confident nonsense (e.g. anything with `.get`
# "matching" requests), so they are excluded from signature scoring.
GENERIC_ATTRS = {
    'get', 'items', 'keys', 'values', 'update', 'pop', 'copy', 'clear',
    'append', 'extend', 'insert', 'remove', 'add', 'discard', 'setdefault',
    'index', 'count', 'sort', 'reverse', 'join', 'split', 'strip', 'format',
    'encode', 'decode', 'read', 'write', 'close', 'open', 'start', 'stop',
    'run', 'send', 'name', 'value', 'data', 'result', 'status',
}


class Ev:
    """Evidence for one helper."""
    def __init__(self):
        self.calls = 0
        self.arity = Counter()
        self.attrs = Counter()          # f(...).X
        self.result_subscripted = 0
        self.result_called = 0
        self.in_next = 0                # next(f(x))
        self.in_for = 0                 # for _ in f(x)
        self.in_slice_slot = 0          # X[ f(a,b) ]
        self.arg_literal = Counter()    # type name of literal args
        self.str_keys = Counter()       # literal string args (key getters)
        self.samples = []


class Scan(ast.NodeVisitor):
    def __init__(self, ev, src_lines):
        self.ev = ev
        self.lines = src_lines

    def _rec(self, name):
        return self.ev.setdefault(name, Ev())

    def visit_Call(self, node):
        f = node.func
        if isinstance(f, ast.Name) and HELPER_RE.match(f.id):
            e = self._rec(f.id)
            e.calls += 1
            e.arity[len(node.args)] += 1
            for a in node.args:
                if isinstance(a, ast.Constant):
                    e.arg_literal[type(a.value).__name__] += 1
                    if isinstance(a.value, str) and len(a.value) < 40:
                        e.str_keys[a.value] += 1
            if len(e.samples) < 6:
                ln = getattr(node, 'lineno', 1) - 1
                if 0 <= ln < len(self.lines):
                    e.samples.append(self.lines[ln].strip()[:120])
        self.generic_visit(node)

    def visit_Attribute(self, node):
        # f(...).attr
        if isinstance(node.value, ast.Call) and \
                isinstance(node.value.func, ast.Name) and \
                HELPER_RE.match(node.value.func.id):
            self._rec(node.value.func.id).attrs[node.attr] += 1
        self.generic_visit(node)

    def visit_Subscript(self, node):
        # result of f(...) is indexed
        if isinstance(node.value, ast.Call) and \
                isinstance(node.value.func, ast.Name) and \
                HELPER_RE.match(node.value.func.id):
            self._rec(node.value.func.id).result_subscripted += 1
        # f(...) sits in the slice slot
        s = node.slice
        cands = [s] + (list(s.elts) if isinstance(s, ast.Tuple) else [])
        for c in cands:
            if isinstance(c, ast.Call) and isinstance(c.func, ast.Name) and \
                    HELPER_RE.match(c.func.id):
                self._rec(c.func.id).in_slice_slot += 1
        self.generic_visit(node)

    def visit_For(self, node):
        it = node.iter
        if isinstance(it, ast.Call) and isinstance(it.func, ast.Name) and \
                HELPER_RE.match(it.func.id):
            self._rec(it.func.id).in_for += 1
        self.generic_visit(node)


def _scan_next_calls(tree, ev):
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and \
                n.func.id == 'next' and n.args:
            a = n.args[0]
            if isinstance(a, ast.Call) and isinstance(a.func, ast.Name) and \
                    HELPER_RE.match(a.func.id):
                ev.setdefault(a.func.id, Ev()).in_next += 1
        # f(...)(...)  -> result is called
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Call) and \
                isinstance(n.func.func, ast.Name) and \
                HELPER_RE.match(n.func.func.id):
            ev.setdefault(n.func.func.id, Ev()).result_called += 1


# `via_PyXxx_Yyy` names come straight from the CPython C-API, so the name itself
# tells us the operation — no need to guess from usage.
VIA_KNOWN = {
    'via_PyUnicode_Join': ('method:join', 2,
                           'CPython PyUnicode_Join(sep, seq) -> sep.join(seq)'),
    'via_PyNumber_Multiply': ('mul', 2, 'CPython PyNumber_Multiply(a, b)'),
    'via_PyNumber_Add': ('add', 2, 'CPython PyNumber_Add(a, b)'),
    'via_PyObject_Str': ('call:str', 1, 'CPython PyObject_Str(x)'),
    'via_PyObject_Repr': ('call:repr', 1, 'CPython PyObject_Repr(x)'),
    'via_PyObject_Length': ('call:len', 1, 'CPython PyObject_Length(x)'),
    'via_PySequence_Contains': (None, 2, 'CPython PySequence_Contains -> `b in a`'),
}


def infer(name, e):
    """Return (kind_or_None, confidence, reason)."""
    # 0) the C-API name itself is the strongest evidence there is
    if name in VIA_KNOWN:
        kind, want_arity, why = VIA_KNOWN[name]
        if kind is None:
            return None, 'AMBIGUOUS', why + ' (no direct kind; rewrite by hand)'
        got = e.arity.most_common(1)[0][0] if e.arity else None
        if got == want_arity:
            return kind, 'HIGH', why
        return kind, 'MEDIUM', (f'{why}; but arity seen {dict(e.arity)} != '
                                f'{want_arity} — mixed call shapes, check them')
    # 1) module signature match on attributes — but only DISCRIMINATING ones.
    # `.get` lives on dicts and most APIs; matching on it "identifies" anything
    # as `requests`. Dunders are meaningless. Ignore that whole class.
    if e.attrs:
        attrs = set(e.attrs) - GENERIC_ATTRS
        attrs = {x for x in attrs if not x.startswith('__')}
        if not attrs:
            return None, 'AMBIGUOUS', (
                f'only generic attrs {{{", ".join(sorted(set(e.attrs))[:6])}}} — '
                f'these do not identify anything')
        best, score = None, 0
        for mod, sig in SIGNATURES.items():
            hit = len(attrs & (sig - GENERIC_ATTRS))
            if hit > score:
                best, score = mod, hit
        if best and score >= 1:
            frac = score / max(1, len(attrs))
            conf = 'HIGH' if (score >= 2 or frac >= 0.5) else 'MEDIUM'
            kind = f'name:{best}' if '.' not in best else f'name:{best}'
            shown = ', '.join(sorted(attrs)[:6])
            return kind, conf, f'result attrs {{{shown}}} match {best}'
        return None, 'AMBIGUOUS', \
            f'attrs {{{", ".join(sorted(attrs)[:6])}}} match no known module'

    # 2) structural rules
    mono = e.arity.most_common(1)[0][0] if e.arity else None
    if e.in_slice_slot and e.in_slice_slot >= e.calls * 0.5 and mono in (2, 3):
        return 'call:slice', 'HIGH', \
            f'used in a subscript slice slot {e.in_slice_slot}/{e.calls}, arity {mono}'
    iter_hits = e.in_next + e.in_for
    if iter_hits >= 2 and mono == 1:
        frac = iter_hits / max(1, e.calls)
        # A bare majority is NOT high confidence: the other half of the sites
        # would be silently rewritten too. Require a dominant pattern.
        if frac >= 0.8:
            return 'call:iter', 'HIGH', \
                f'consumed by next()/for {iter_hits}/{e.calls} ({frac:.0%}), arity 1'
        if frac >= 0.5:
            return 'call:iter', 'MEDIUM', \
                (f'next()/for only {iter_hits}/{e.calls} ({frac:.0%}) — the other '
                 f'{e.calls - iter_hits} sites would also be rewritten; check them')
    if mono == 2 and e.result_subscripted and not e.attrs:
        # WEAK on purpose: "the result gets indexed" only shows the helper
        # RETURNS a container. It does not show the helper IS `a[b]` — any 2-arg
        # accessor returning a dict/list fits equally. Needs a human look.
        return None, 'AMBIGUOUS', (
            f'arity 2, result indexed {e.result_subscripted}/{e.calls}x — proves '
            f'it returns a container, NOT that it is a[b]; could be any 2-arg '
            f'accessor. Inspect call sites.')
    if mono == 0 and e.result_called:
        return None, 'AMBIGUOUS', \
            f'0-arg, result is called {e.result_called}x (a function accessor)'
    if e.str_keys and mono == 1 and len(e.str_keys) <= 6:
        keys = ', '.join(repr(k) for k, _ in e.str_keys.most_common(5))
        return None, 'AMBIGUOUS', f'1-arg key getter; only keys seen: {keys}'
    return None, 'AMBIGUOUS', \
        f'arity {dict(e.arity)}, no attrs, no distinctive consumption'


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('tree')
    ap.add_argument('--min', type=int, default=5,
                    help='only report helpers with at least this many calls')
    ap.add_argument('--out', default=None)
    ap.add_argument('--map', default=None,
                    help='write confident inferences as a .map file')
    a = ap.parse_args()

    ev = {}
    for dp, dn, fn in os.walk(a.tree):
        dn[:] = [d for d in dn if d != '__pycache__']
        for f in fn:
            if not f.endswith('.py'):
                continue
            src = open(os.path.join(dp, f), encoding='utf-8',
                       errors='replace').read()
            try:
                tree = ast.parse(src)
            except SyntaxError:
                continue
            Scan(ev, src.splitlines()).visit(tree)
            _scan_next_calls(tree, ev)

    rows = [(n, e) for n, e in ev.items() if e.calls >= a.min]
    rows.sort(key=lambda r: -r[1].calls)

    out, maplines, conf_n = [], [], 0
    out.append(f'hex_helperid: {a.tree}')
    out.append(f'{len(ev)} helpers seen, {len(rows)} with >= {a.min} calls\n')
    for n, e in rows:
        kind, conf, why = infer(n, e)
        out.append(f'{n}   calls={e.calls}  arity={dict(e.arity)}')
        out.append(f'    -> {conf}: {kind or "(undecided)"}  [{why}]')
        if e.attrs:
            out.append('    attrs: ' + ', '.join(
                f'{k}({v})' for k, v in e.attrs.most_common(8)))
        for s in e.samples[:2]:
            out.append(f'    | {s}')
        out.append('')
        if kind and conf == 'HIGH':
            # NOTE the explicit spaces: a name exactly as wide as the field would
            # otherwise butt against the kind, and load_map splits on whitespace,
            # so the rule would be silently dropped.
            maplines.append(f'{n:<22} {kind:<16} # {why}')
            conf_n += 1

    out.append(f'CONFIDENT (HIGH) inferences ready to map: {conf_n}')
    report = '\n'.join(out)
    if a.out:
        open(a.out, 'w', encoding='utf-8').write(report)
        print(f'report -> {a.out}  ({len(rows)} helpers, {conf_n} confident)')
    else:
        print(report)
    if a.map and maplines:
        open(a.map, 'w', encoding='utf-8').write(
            '# auto-inferred by hex_helperid (HIGH confidence only).\n'
            '# REVIEW before use; then feed to hex_submap.\n'
            + '\n'.join(maplines) + '\n')
        print(f'map  -> {a.map}  ({conf_n} rules)')


if __name__ == '__main__':
    main()
