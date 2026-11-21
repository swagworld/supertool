#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""HEXPYRION helper-clusterer: identify what the unresolved sub_XXXX helpers do.

`sub_XXXX` leaks are native helper functions the classifier could not name.
Their addresses are per-binary, so a recognizer must key on *behaviour*, not
address.  This tool disassembles each unresolved helper, fingerprints the
CPython C-API it reaches (reusing HEXPYRION's own `_api_reach`), and clusters
identical behaviours together -- turning "548 mystery addresses" into a short
ranked list of distinct behaviours to write recognizers for.

    python hex_helper_id.py <binary> --from-source <recovered.py>
    python hex_helper_id.py <binary> --vas 0x18072c610,0x1400ded70
"""
from __future__ import annotations

import argparse
import collections
import importlib.util
import os
import re
import sys

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

_HERE = os.path.dirname(os.path.abspath(__file__))


def _load_hex():
    spec = importlib.util.spec_from_file_location(
        'hexcore', os.path.join(_HERE, 'nuitka_decompiler.py'))
    mod = importlib.util.module_from_spec(spec)
    sys.modules['hexcore'] = mod
    spec.loader.exec_module(mod)
    return mod


# Heuristic: map a CPython-API reach set to a likely helper purpose.
_PURPOSE = [
    (('PyObject_GetAttr', 'PyObject_GetAttrString', '_PyObject_GetAttrId'),
     'LOOKUP_ATTRIBUTE  (obj.attr)'),
    (('PyObject_SetAttr', 'PyObject_SetAttrString'),
     'SET_ATTRIBUTE  (obj.attr = x)'),
    (('PyObject_GetItem', 'PyObject_GetItemString'),
     'SUBSCRIPT  (obj[k])'),
    (('PyObject_SetItem',), 'SET_SUBSCRIPT  (obj[k] = v)'),
    (('PyObject_Vectorcall', 'PyObject_VectorcallDict',
      '_PyObject_MakeTpCall', 'PyObject_CallFunctionObjArgs',
      'PyObject_Call', '_PyObject_FastCallDict'),
     'CALL_FUNCTION  (f(...))'),
    (('PyObject_CallMethodObjArgs', '_PyObject_CallMethodId'),
     'CALL_METHOD  (obj.m(...))'),
    (('PyNumber_Add', 'PyNumber_Subtract', 'PyNumber_Multiply',
      'PyNumber_TrueDivide', 'PyNumber_Remainder', 'PyNumber_InPlaceAdd'),
     'BINOP  (arithmetic)'),
    (('PyObject_RichCompare', 'PyObject_RichCompareBool'),
     'COMPARE  (a <op> b)'),
    (('PyObject_GetIter', 'PyIter_Next'), 'ITERATE  (for / next)'),
    (('PyList_Append', 'PyList_SET_ITEM', '_PyList_Extend'),
     'LIST build/append'),
    (('PyDict_SetItem', 'PyDict_SetItemString', '_PyDict_SetItem_KnownHash'),
     'DICT set'),
    (('PyUnicode_Concat', 'PyUnicode_Append', 'PyUnicode_Format',
      'PyUnicode_Join', '_PyUnicodeWriter_WriteStr'),
     'STRING op / f-string'),
    (('PyObject_Str', 'PyObject_Repr', 'PyObject_Format'),
     'str()/repr()/format()'),
    (('PyErr_Format', 'PyErr_SetString', 'PyErr_SetObject'),
     'RAISE / error path'),
    (('PyObject_IsTrue', '_PyObject_IsTrue'), 'TRUTH test (bool)'),
    (('_PyObject_GC_New', '_PyObject_GC_NewVar', 'PyObject_Malloc'),
     'ALLOC (object/container)'),
    (('PyImport_ImportModule', 'PyImport_ImportModuleLevelObject'),
     'IMPORT'),
]


def _guess(apis):
    aset = set(apis)
    hits = [label for keys, label in _PURPOSE if aset & set(keys)]
    return ' + '.join(hits) if hits else ('unknown '
        + (', '.join(sorted(a for a in aset if a.startswith(('Py', '_Py')))[:5])
           or '(no CPython API reached — pure/native leaf)'))


def _sub_vas_from_source(path):
    counts = collections.Counter()
    for m in re.finditer(r'\bsub_([0-9a-fA-F]+)\b',
                         open(path, encoding='utf-8', errors='replace').read()):
        counts[int(m.group(1), 16)] += 1
    return counts


def main():
    ap = argparse.ArgumentParser(description='HEXPYRION helper clusterer')
    ap.add_argument('binary')
    ap.add_argument('--from-source', help='recovered .py to pull sub_ VAs + ref counts')
    ap.add_argument('--vas', help='comma-separated VAs (0x...)')
    ap.add_argument('--top', type=int, default=25)
    args = ap.parse_args()

    hx = _load_hex()
    data = open(args.binary, 'rb').read()
    img = hx.BinaryImage(data, args.binary)
    res = hx.HelperResolver(img)

    if args.from_source:
        counts = _sub_vas_from_source(args.from_source)
    elif args.vas:
        counts = collections.Counter(
            {int(v, 16): 1 for v in args.vas.split(',') if v.strip()})
    else:
        ap.error('need --from-source or --vas')

    clusters = collections.defaultdict(lambda: {'vas': [], 'refs': 0})
    resolved_now = 0
    for va, refs in counts.items():
        try:
            already = res.resolve(va)
        except Exception:
            already = None
        if already and already[1]:
            resolved_now += 1          # HEXPYRION already names it (stale source)
        try:
            apis = frozenset(res._api_reach(va))
        except Exception:
            apis = frozenset()
        c = clusters[apis]
        c['vas'].append(va)
        c['refs'] += refs

    print(f'binary: {os.path.basename(args.binary)}  ({img.fmt})')
    print(f'distinct sub_ helpers: {len(counts)}  |  '
          f'behaviour clusters: {len(clusters)}  |  '
          f'already-nameable now: {resolved_now}\n')
    ranked = sorted(clusters.items(), key=lambda kv: -kv[1]['refs'])
    for apis, info in ranked[:args.top]:
        print(f"[{info['refs']:>5} refs, {len(info['vas']):>3} funcs]  "
              f"{_guess(apis)}")
        sample_api = sorted(a for a in apis if a.startswith(('Py', '_Py')))[:8]
        if sample_api:
            print(f"        apis: {', '.join(sample_api)}")
        print(f"        e.g. sub_{info['vas'][0]:x}")
    return 0


if __name__ == '__main__':
    sys.exit(main())
