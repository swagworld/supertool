#!/usr/bin/env python3
"""hex_pyrecover — one-command .pyc / marshal-blob recovery with gap isolation.

Automates the exact flow used to recover Allstar Stabilizer 2.0's engine by hand:

  raw marshal blob (app_code.bin)  --wrap with correct .pyc header-->
  pycdc  --source-->  scan for "Decompyle incomplete"  --for each gap-->
  pycdas  --bytecode of just that function-->  GAPS report

So next time the only hand-work is reconstructing the flagged functions from
their disassembly — everything mechanical is done for free (no model credits).

Handles three input kinds:
  * .pyc                    — decompile directly.
  * raw marshal .bin blob   — has no header; wrap it (needs --pyver, or --ref a
                              sibling .pyc to copy the 16-byte header from).
  * a directory             — recover every .pyc and .bin under it.

Usage:
  python hex_pyrecover.py app_code.bin --ref "Allstar Stabilizer 2.0.pyc" --out out/
  python hex_pyrecover.py some.pyc --out out/
  python hex_pyrecover.py extracted_dir/ --pyver 312 --out out/
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    from pyi_extract import _pyc_header  # reuse the version->magic map
except Exception:
    _pyc_header = None


def _find_tool(name):
    env = os.environ.get('HEXPYRION_' + name.upper())
    if env and os.path.exists(env):
        return env
    here = os.path.dirname(os.path.abspath(__file__))
    for root in (here, os.path.join(here, '..'), os.getcwd()):
        for dp, _dn, fn in os.walk(root):
            if 'node_modules' in dp or '.git' in dp:
                continue
            if name + '.exe' in fn:
                return os.path.join(dp, name + '.exe')
            if name in fn and os.access(os.path.join(dp, name), os.X_OK):
                return os.path.join(dp, name)
    return name  # hope it's on PATH


def _header(pyver, ref):
    if ref and os.path.exists(ref):
        return open(ref, 'rb').read(16)
    if pyver and _pyc_header:
        return _pyc_header(int(pyver))
    return None


def _to_pyc(path, pyver, ref, out_dir):
    """Return a path to a .pyc for `path` (wrapping a raw blob if needed)."""
    if path.endswith('.pyc'):
        return path
    hdr = _header(pyver, ref)
    if hdr is None:
        raise SystemExit(f'{path}: raw blob needs --pyver or --ref <sibling.pyc>')
    dst = os.path.join(out_dir, os.path.basename(path).rsplit('.', 1)[0] + '.pyc')
    open(dst, 'wb').write(hdr + open(path, 'rb').read())
    return dst


def _run(tool, arg):
    try:
        r = subprocess.run([tool, arg], capture_output=True, text=True,
                           timeout=600)
        return r.stdout, r.stderr
    except Exception as e:
        return '', str(e)


# functions pycdc could not finish
_INCOMPLETE = re.compile(r'#\s*WARNING:\s*Decompyle incomplete', re.I)
_DEFLINE = re.compile(r'^\s*(?:async\s+)?(?:def|class)\s+([A-Za-z_]\w*)')


def _find_gaps(src_text):
    """Names of functions/classes whose body is 'Decompyle incomplete'."""
    lines = src_text.splitlines()
    gaps = []
    for i, ln in enumerate(lines):
        if _INCOMPLETE.search(ln):
            for j in range(i, -1, -1):     # walk back to the enclosing def/class
                m = _DEFLINE.match(lines[j])
                if m:
                    if m.group(1) not in gaps:
                        gaps.append(m.group(1))
                    break
    return gaps


def _extract_disasm(disasm_text, names):
    """Pull the [Disassembly] block for each named function from pycdas output."""
    out = []
    lines = disasm_text.splitlines()
    # locate each "Object Name: NAME" and copy until the next same-or-lower block
    idx = {}
    for i, ln in enumerate(lines):
        m = re.search(r'Object Name:\s*(\S+)', ln)
        if m:
            idx.setdefault(m.group(1), []).append(i)
    for name in names:
        for start in idx.get(name, []):
            # copy from this Object Name until the next Object Name line
            end = len(lines)
            for k in range(start + 1, len(lines)):
                if 'Object Name:' in lines[k]:
                    end = k
                    break
            out.append(f'===== {name} =====')
            out.extend(lines[start:end])
            out.append('')
    return '\n'.join(out) if out else '(no matching disassembly found)'


def recover_one(path, pyver, ref, out_dir, pycdc, pycdas):
    name = os.path.basename(path)
    pyc = _to_pyc(path, pyver, ref, out_dir)
    src, err = _run(pycdc, pyc)
    base = os.path.join(out_dir, name.rsplit('.', 1)[0])
    open(base + '.py', 'w', encoding='utf-8').write(src)
    gaps = _find_gaps(src)
    status = f'{name}: {len(src.splitlines())} lines'
    if gaps:
        dis, _ = _run(pycdas, pyc)
        gap_txt = _extract_disasm(dis, gaps)
        open(base + '_GAPS.txt', 'w', encoding='utf-8').write(
            f'# {name}: functions pycdc left incomplete — reconstruct these\n'
            f'# from the bytecode below.\n# gaps: {", ".join(gaps)}\n\n' + gap_txt)
        status += f'  |  {len(gaps)} GAP(s): {", ".join(gaps)} -> {base}_GAPS.txt'
    else:
        status += '  |  clean (no gaps)'
    return status


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('target', help='.pyc, raw marshal .bin, or a directory')
    ap.add_argument('--pyver', default=None, help='e.g. 312 (for raw blobs)')
    ap.add_argument('--ref', default=None, help='sibling .pyc to copy header from')
    ap.add_argument('--out', default='recovered')
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    pycdc = _find_tool('pycdc')
    pycdas = _find_tool('pycdas')

    targets = []
    if os.path.isdir(a.target):
        for dp, _dn, fn in os.walk(a.target):
            for f in fn:
                if f.endswith('.pyc') or f.endswith('.bin'):
                    targets.append(os.path.join(dp, f))
    else:
        targets = [a.target]

    print(f'hex_pyrecover: {len(targets)} target(s); pycdc={pycdc}')
    for t in targets:
        try:
            print('  ' + recover_one(t, a.pyver, a.ref, a.out, pycdc, pycdas))
        except SystemExit as e:
            print(f'  {os.path.basename(t)}: SKIP ({e})')
        except Exception as e:
            print(f'  {os.path.basename(t)}: ERROR ({e})')
    print(f'output -> {a.out}/')


if __name__ == '__main__':
    main()
