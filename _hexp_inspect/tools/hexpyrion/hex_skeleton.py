#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""HEXPYRION skeleton: static API surface of a native Python extension.

For modules that have no source decompiler (mypyc, Cython, hand-written C),
this reads the compiled ``.pyd``/``.so`` WITHOUT running it and recovers what
the C ABI still exposes: the module name, its ``PyMethodDef`` method tables
(names + docstrings), the CPython C-API it calls (a behaviour fingerprint),
and readable identifier/text constants.  The result is a ``.pyi``-style
skeleton -- not source, but the shape of the module: what it defines and does.

    python hex_skeleton.py <module.pyd> [-o skeleton.pyi]
"""
from __future__ import annotations

import argparse
import os
import re
import struct
import sys

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

_IDENT = re.compile(rb'^[A-Za-z_][A-Za-z0-9_]{1,60}$')


class _Img:
    def __init__(self, path):
        import pefile
        self.pe = pefile.PE(path, fast_load=True)
        self.base = self.pe.OPTIONAL_HEADER.ImageBase
        self.data = self.pe.__data__
        self.secs = [(s.VirtualAddress,
                      max(s.Misc_VirtualSize, s.SizeOfRawData),
                      s.PointerToRawData,
                      s.Name.rstrip(b'\x00').decode('latin1'))
                     for s in self.pe.sections]

    def rva_off(self, rva):
        for va, sz, po, _n in self.secs:
            if va <= rva < va + sz:
                return po + (rva - va)
        return None

    def va_off(self, va):
        return self.rva_off(va - self.base) if va >= self.base else None

    def sec_of(self, rva):
        for va, sz, _po, n in self.secs:
            if va <= rva < va + sz:
                return n
        return None

    def ascii_at(self, va, maxlen=200):
        off = self.va_off(va)
        if off is None:
            return None
        end = self.data.find(b'\x00', off, off + maxlen)
        if end < 0:
            return None
        s = self.data[off:end]
        try:
            return s.decode('ascii')
        except UnicodeDecodeError:
            return None

    def is_ident_at(self, va):
        s = self.ascii_at(va, 64)
        return s if (s and _IDENT.match(s.encode())) else None

    def in_text(self, va):
        return self.sec_of(va - self.base) in ('.text', '.text%')


def _method_tables(img):
    """Find PyMethodDef arrays: {char* name; void* meth; int flags; char* doc}.

    64-bit layout is 32 bytes/entry (8+8+4+pad+8).  An entry is accepted when
    name -> an ASCII identifier, meth -> executable code, flags is small, and
    doc -> ASCII or NULL.  Arrays end at a NULL name.
    """
    methods = []
    for va, sz, po, name in img.secs:
        if name not in ('.rdata', '.data', '.data.rel.ro'):
            continue
        blob = img.data[po:po + sz]
        i = 0
        while i + 32 <= len(blob):
            name_ptr, meth_ptr = struct.unpack_from('<QQ', blob, i)
            flags = struct.unpack_from('<I', blob, i + 16)[0]
            doc_ptr = struct.unpack_from('<Q', blob, i + 24)[0]
            nm = img.is_ident_at(name_ptr) if name_ptr else None
            if nm and 0 <= flags <= 0x2000 and meth_ptr and img.in_text(meth_ptr):
                doc = img.ascii_at(doc_ptr, 400) if doc_ptr else None
                methods.append((nm, flags, doc))
                i += 32
                # consume the rest of this contiguous table
                while i + 32 <= len(blob):
                    np2, mp2 = struct.unpack_from('<QQ', blob, i)
                    fl2 = struct.unpack_from('<I', blob, i + 16)[0]
                    dp2 = struct.unpack_from('<Q', blob, i + 24)[0]
                    n2 = img.is_ident_at(np2) if np2 else None
                    if not (n2 and 0 <= fl2 <= 0x2000 and mp2 and img.in_text(mp2)):
                        break
                    methods.append((n2, fl2, img.ascii_at(dp2, 400) if dp2 else None))
                    i += 32
            else:
                i += 8
    # dedupe, preserve order
    seen, out = set(), []
    for m in methods:
        if m[0] not in seen:
            seen.add(m[0])
            out.append(m)
    return out


_METH_FLAGS = {0x1: 'VARARGS', 0x2: 'KEYWORDS', 0x4: 'NOARGS',
               0x8: 'O', 0x10: 'CLASS', 0x20: 'STATIC', 0x80: 'FASTCALL'}


def _flag_hint(flags):
    parts = [n for b, n in _METH_FLAGS.items() if flags & b]
    if 'NOARGS' in parts:
        return '(self)'
    if 'O' in parts:
        return '(self, arg)'
    if 'STATIC' in parts:
        return '(*args, **kwargs)  # staticmethod'
    if 'CLASS' in parts:
        return '(cls, *args, **kwargs)  # classmethod'
    return '(self, *args, **kwargs)'


def _capi_fingerprint(img):
    """CPython API functions the module imports (a behaviour fingerprint)."""
    try:
        img.pe.parse_data_directories(directories=[
            __import__('pefile').DIRECTORY_ENTRY[
                'IMAGE_DIRECTORY_ENTRY_IMPORT']])
    except Exception:
        return [], []
    py, other = set(), set()
    for entry in getattr(img.pe, 'DIRECTORY_ENTRY_IMPORT', []):
        dll = entry.dll.decode('latin1').lower()
        for imp in entry.imports:
            if not imp.name:
                continue
            nm = imp.name.decode('latin1')
            if dll.startswith('python') or nm.startswith(('Py', '_Py')):
                py.add(nm)
            else:
                other.add(f'{dll}:{nm}')
    return sorted(py), sorted(other)


def _readable_strings(img, minlen=4, maxlen=80):
    out, seen = [], set()
    for _va, sz, po, name in img.secs:
        if name not in ('.rdata', '.data'):
            continue
        for m in re.finditer(rb'[\x20-\x7e]{%d,%d}' % (minlen, maxlen),
                             img.data[po:po + sz]):
            s = m.group().decode('ascii')
            if s not in seen:
                seen.add(s)
                out.append(s)
    return out


def extract(path):
    img = _Img(path)
    exports = []
    try:
        img.pe.parse_data_directories(directories=[
            __import__('pefile').DIRECTORY_ENTRY[
                'IMAGE_DIRECTORY_ENTRY_EXPORT']])
        exports = [e.name.decode('latin1')
                   for e in getattr(img.pe, 'DIRECTORY_ENTRY_EXPORT',
                                    type('x', (), {'symbols': []})).symbols
                   if e.name]
    except Exception:
        pass
    modname = None
    for e in exports:
        if e.startswith('PyInit_'):
            modname = e[len('PyInit_'):]
    methods = _method_tables(img)
    capi, _other = _capi_fingerprint(img)
    strings = _readable_strings(img)
    # heuristic: obfuscated if most method names look like random short tokens
    randomish = sum(1 for n, _f, _d in methods
                    if re.fullmatch(r'[a-z0-9]{2,6}', n) and
                    not re.search(r'[aeiou]{1}', n))
    obfuscated = methods and randomish > 0.5 * len(methods)
    return {'module': modname, 'exports': exports, 'methods': methods,
            'capi': capi, 'strings': strings, 'obfuscated': obfuscated}


def render(info, path):
    L = []
    mod = info['module'] or os.path.basename(path)
    L.append(f'# HEXPYRION static skeleton of {os.path.basename(path)}')
    L.append('# API surface recovered from the compiled extension (NOT source).')
    L.append('')
    if info['obfuscated']:
        L.append('# NOTE: method names look obfuscated/encrypted — the C ABI '
                 'exposes little here.')
        L.append('')
    dunder = [m for m in info['methods'] if m[0].startswith('__')]
    normal = [m for m in info['methods'] if not m[0].startswith('__')]
    if info['capi']:
        hi = [c for c in info['capi'] if any(k in c for k in (
            'Type_', 'MethodDef', 'ModuleDef', 'Err_', 'Arg_', 'Call',
            'Unicode', 'Long', 'Float', 'List', 'Dict', 'Tuple', 'Import'))]
        L.append('# CPython C-API used (behaviour fingerprint):')
        L.append('#   ' + ', '.join(hi[:24]))
        L.append('')
    L.append(f'# module: {mod}')
    if normal:
        L.append(f'# {len(normal)} module-level / method functions:')
        for nm, fl, doc in normal:
            L.append(f'def {nm}{_flag_hint(fl)}:')
            if doc:
                d = doc.replace('"""', "'''")[:300]
                L.append(f'    """{d}"""')
            L.append('    ...')
            L.append('')
    if dunder:
        L.append(f'# {len(dunder)} dunder/protocol slots: '
                 + ', '.join(sorted(m[0] for m in dunder)))
        L.append('')
    # class-name candidates from CamelCase strings
    classes = sorted({s for s in info['strings']
                      if re.fullmatch(r'[A-Z][A-Za-z0-9_]{2,40}', s)
                      and not s.isupper()})
    if classes:
        L.append('# CamelCase identifiers (likely class/type names):')
        L.append('#   ' + ', '.join(classes[:40]))
        L.append('')
    return '\n'.join(L)


def main():
    ap = argparse.ArgumentParser(description='HEXPYRION native module skeleton')
    ap.add_argument('module')
    ap.add_argument('-o', '--output')
    args = ap.parse_args()
    info = extract(args.module)
    text = render(info, args.module)
    if args.output:
        with open(args.output, 'w', encoding='utf-8', newline='') as fh:
            fh.write(text)
        print(f'wrote {args.output} '
              f'({len(info["methods"])} methods, '
              f'{"obfuscated" if info["obfuscated"] else "named"})')
    else:
        print(text)
    return 0


if __name__ == '__main__':
    sys.exit(main())
