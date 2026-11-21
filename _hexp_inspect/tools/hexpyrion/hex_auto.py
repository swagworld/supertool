#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""HEXPYRION auto pipeline: identify a target and run the right recovery.

One entry point for "drop a file, get source".  It classifies the target with
``hex_identify`` and dispatches:

  Nuitka module / standalone / onefile  -> the NDX engine (this file's own)
  PyInstaller onefile/onedir            -> pyi_extract -> pycdc on the .pyc
  raw .pyc                              -> pycdc directly
  frozen-CPython launcher               -> carve marshalled modules -> pycdc
  mypyc / Cython / native / .NET / Go   -> report the right external tool

pycdc is located via $HEXPYRION_PYCDC, then PATH, then a sibling build.  If it
is missing, .pyc are still extracted (byte-exact) and the user is told.
"""
from __future__ import annotations

import marshal
import os
import re
import shutil
import struct
import subprocess
import sys


def _find_pycdc():
    env = os.environ.get('HEXPYRION_PYCDC')
    if env and os.path.isfile(env):
        return env
    onpath = shutil.which('pycdc') or shutil.which('pycdc.exe')
    if onpath:
        return onpath
    here = os.path.dirname(os.path.abspath(__file__))
    for cand in (
        os.path.join(here, '..', 'work', 'pycdc', 'build', 'Release', 'pycdc.exe'),
        os.path.join(here, 'pycdc', 'build', 'Release', 'pycdc.exe'),
        os.path.join(here, '..', 'pycdc', 'build', 'Release', 'pycdc.exe'),
    ):
        if os.path.isfile(cand):
            return os.path.abspath(cand)
    return None


_STDLIB_PKG = re.compile(
    r'(^|/)(asyncio|email|encodings|ctypes|curses|dbm|html|http|json|logging|'
    r'msilib|multiprocessing|tkinter|unittest|urllib|venv|wsgiref|xml|xmlrpc|'
    r'zoneinfo|re|sqlite3|tomllib|concurrent|collections|ensurepip|importlib|'
    r'pydoc_data|lib2to3|distutils|pip|setuptools|wheel|pkg_resources|'
    r'site-packages|numpy|cv2|PySide6|shiboken6|PIL|requests|urllib3|certifi|'
    r'charset_normalizer|idna|torch|onnxruntime|pygame|OpenGL|win32|pywin|'
    r'google|yaml|cffi|pycparser|psutil|dateutil|attr|packaging)/')


def _pycdc_decompile(pycdc, pyc_path, out_py):
    try:
        proc = subprocess.run([pycdc, pyc_path], capture_output=True,
                              text=True, errors='replace', timeout=180)
        if proc.stdout and 'def ' in proc.stdout or (proc.stdout and
                                                     len(proc.stdout) > 40):
            with open(out_py, 'w', encoding='utf-8', newline='') as fh:
                fh.write(proc.stdout)
            return True
    except Exception:
        pass
    return False


def _is_first_party_pyc(rel):
    r = rel.replace('\\', '/')
    return not _STDLIB_PKG.search('/' + r)


def _recover_pyinstaller(path, out_dir, log):
    import pyi_extract
    raw_dir = os.path.join(out_dir, '_pyi_raw')
    log(f'PyInstaller: extracting archive -> {raw_dir}')
    pyver, pyzs = pyi_extract.extract(path, raw_dir)
    for pyz in pyzs:
        pyi_extract.extract_pyz(pyz, raw_dir, pyver)
    # collect first-party .pyc (top-level scripts + non-stdlib PYZ modules)
    pyc_files = []
    for root, _d, files in os.walk(raw_dir):
        for f in files:
            if not f.endswith('.pyc'):
                continue
            full = os.path.join(root, f)
            rel = os.path.relpath(full, raw_dir)
            if f.startswith(('pyi_rth_', 'pyimod', 'pyiboot')):
                continue
            if 'pyz_modules' in rel and not _is_first_party_pyc(
                    rel.split('pyz_modules', 1)[1]):
                continue
            pyc_files.append((full, rel))
    return pyver, pyc_files


def _carve_frozen(path, out_dir, log):
    """Carve marshalled first-party <module> code objects from a frozen exe."""
    data = open(path, 'rb').read()
    src_dir = os.path.join(out_dir, '_frozen_pyc')
    os.makedirs(src_dir, exist_ok=True)
    import importlib.util
    hdr = importlib.util.MAGIC_NUMBER + b'\x00' * 12
    out = []
    seen = set()
    for m in re.finditer(rb'\xe3\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00', data):
        try:
            code = marshal.loads(data[m.start():m.start() + 4000000])
        except Exception:
            continue
        if type(code).__name__ != 'code' or code.co_name != '<module>':
            continue
        fn = (code.co_filename or '').replace('\\', '/')
        if not fn or fn.startswith('<') or _STDLIB_PKG.search('/' + fn) \
                or ('/' not in fn and fn.endswith('.py')):
            continue
        key = fn
        if key in seen:
            continue
        seen.add(key)
        dest = os.path.join(src_dir, fn.replace('/', '_'))
        if not dest.endswith('.py'):
            dest += '.py'
        dest = dest[:-3] + '.pyc'
        with open(dest, 'wb') as fh:
            fh.write(hdr + marshal.dumps(code))
        out.append((dest, os.path.basename(dest)))
    log(f'frozen: carved {len(out)} first-party modules')
    return out


def auto_recover(target, out_dir, log=print, run_nuitka=None):
    """Classify *target* and recover it.  Returns a summary dict."""
    import hex_identify
    os.makedirs(out_dir, exist_ok=True)
    src_out = os.path.join(out_dir, 'sources')
    os.makedirs(src_out, exist_ok=True)
    pycdc = _find_pycdc()

    info = hex_identify.classify(target) if os.path.isfile(target) else \
        {'kind': 'directory'}
    kind = info.get('kind', '?')
    log(f'identify: {kind}')
    summary = {'target': target, 'kind': kind, 'sources': [], 'notes': []}

    def _decompile_all(pyc_list, pyver_note=''):
        if not pycdc:
            summary['notes'].append(
                'pycdc not found; .pyc extracted byte-exact but not decompiled '
                '(set HEXPYRION_PYCDC or build zrax/pycdc)')
        ok = 0
        for full, rel in pyc_list:
            name = os.path.splitext(os.path.basename(rel))[0]
            # keep the byte-exact pyc too
            shutil.copyfile(full, os.path.join(src_out, name + '.pyc'))
            if pycdc and _pycdc_decompile(pycdc, full,
                                          os.path.join(src_out, name + '.py')):
                ok += 1
                summary['sources'].append(name + '.py')
        log(f'decompiled {ok}/{len(pyc_list)} modules to source '
            f'-> {src_out}')

    if 'Nuitka' in kind:
        if run_nuitka is None:
            summary['notes'].append('Nuitka target: run with --ndx / --scan')
        else:
            log('Nuitka: handing to the NDX engine')
            run_nuitka(target, out_dir)
        return summary
    if 'PyInstaller' in kind:
        _pyver, pyc_files = _recover_pyinstaller(target, out_dir, log)
        _decompile_all(pyc_files)
        # also reassemble a RUNNABLE app from the complete bytecode + binaries
        try:
            import hex_reassemble
            raw = os.path.join(out_dir, '_pyi_raw')
            st = hex_reassemble.reassemble(raw, os.path.join(out_dir, 'app'),
                                           log=log)
            summary['app'] = {'modules': st['modules'],
                              'binaries': st['binaries'], 'entry': st['entry']}
        except Exception as exc:                        # noqa: BLE001
            summary['notes'].append(f'reassemble failed: {exc}')
        return summary
    if kind.startswith('CPython bytecode') or target.lower().endswith('.pyc'):
        _decompile_all([(target, os.path.basename(target))])
        return summary
    if 'frozen-CPython' in kind:
        _decompile_all(_carve_frozen(target, out_dir, log))
        return summary
    if any(t in kind for t in ('mypyc', 'Cython', 'native', '.NET', 'Go',
                               'Rust', 'C++', 'CPython-embedding')):
        # 1) static API skeleton (works for any Python extension)
        if os.path.isfile(target) and target.lower().endswith(
                ('.pyd', '.so', '.dll')):
            try:
                import hex_skeleton
                sinfo = hex_skeleton.extract(target)
                skel = os.path.join(src_out, os.path.splitext(
                    os.path.basename(target))[0] + '.skeleton.pyi')
                with open(skel, 'w', encoding='utf-8', newline='') as fh:
                    fh.write(hex_skeleton.render(sinfo, target))
                nmeth = len(sinfo.get('methods', []))
                log(f'skeleton: {nmeth} API functions '
                    f"({'obfuscated' if sinfo.get('obfuscated') else 'named'}) "
                    f'-> {skel}')
                summary['sources'].append(os.path.basename(skel))
            except Exception as exc:                    # noqa: BLE001
                summary['notes'].append(f'skeleton failed: {exc}')
        # 2) auto-run the native RE tool for real pseudo-code
        try:
            import hex_native
            res = hex_native.recover_native(target, os.path.join(out_dir,
                                            'native'), kind, log=log)
            if res.get('output'):
                summary['sources'].append(os.path.relpath(res['output'],
                                                          out_dir))
            elif res.get('error'):
                summary['notes'].append(res['error'])
        except Exception as exc:                        # noqa: BLE001
            summary['notes'].append(f'native RE dispatch failed: {exc}')
        return summary
    summary['notes'].append(f'unhandled kind: {kind}')
    return summary
