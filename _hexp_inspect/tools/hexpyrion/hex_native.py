#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""HEXPYRION native RE dispatch: auto-run the right tool for compiled code.

When recovery hits genuine native/managed code (hand-written C/C++, Rust, Go,
.NET), there is no source to recover -- but the right RE tool can still produce
readable pseudo-code.  This module locates and *runs* that tool automatically:

  C / C++ / Rust / Go  -> Ghidra headless (analyzeHeadless) -> pseudo-C
  .NET / CLR           -> ilspycmd -> C#

If the tool is not installed, it prints the exact one-time setup instead of
failing (nothing is downloaded automatically).
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))


def find_ghidra():
    """Locate Ghidra's analyzeHeadless launcher, or None."""
    env = os.environ.get('HEXPYRION_GHIDRA') or os.environ.get('GHIDRA_HOME')
    cands = []
    ext = '.bat' if os.name == 'nt' else ''
    if env:
        cands += [os.path.join(env, 'support', 'analyzeHeadless' + ext),
                  os.path.join(env, 'analyzeHeadless' + ext), env]
    onpath = shutil.which('analyzeHeadless') or shutil.which('analyzeHeadless.bat')
    if onpath:
        cands.append(onpath)
    roots = [r'C:\ghidra', r'C:\Program Files\ghidra', r'C:\Tools\ghidra',
             os.path.expanduser('~/ghidra'), os.path.expanduser('~/Downloads'),
             '/opt', '/usr/share']
    for root in roots:
        if not os.path.isdir(root):
            continue
        try:
            for name in os.listdir(root):
                if name.lower().startswith('ghidra'):
                    p = os.path.join(root, name, 'support', 'analyzeHeadless' + ext)
                    if os.path.isfile(p):
                        cands.append(p)
        except OSError:
            pass
    for c in cands:
        if c and os.path.isfile(c):
            return c
    return None


# analyzeHeadless.bat is a cmd.exe batch file: these characters break its
# unquoted argument parsing (e.g. a folder like "App-Setup (1)" fails with
# '") was unexpected at this time"').  When any path we hand it contains one,
# we stage the run in a clean temp dir instead.
_BATCH_HOSTILE = set('()&^%!')


def _path_is_batch_safe(*paths):
    return not any(set(p) & _BATCH_HOSTILE for p in paths if p)


def run_ghidra(binary, out_dir, log=print, timeout=1800):
    """Import + auto-analyze + decompile-all a binary with Ghidra headless."""
    launcher = find_ghidra()
    if not launcher:
        return None, _ghidra_setup_hint()
    os.makedirs(out_dir, exist_ok=True)
    out_c = os.path.join(out_dir,
                         os.path.splitext(os.path.basename(binary))[0] + '.decompiled.c')
    script_dir = os.path.join(_HERE, 'hex_ghidra_scripts')

    # On Windows the launcher is a .bat; if any path it will see contains a
    # cmd-hostile character, run entirely inside a temp dir with a safe path
    # and copy the result back.  (The user's file, our install dir, or the
    # output dir may all sit under such a path.)
    staging = None
    run_binary, proj_dir, run_script_dir, run_out_c = (
        binary, os.path.join(out_dir, '_ghidra_proj'), script_dir, out_c)
    on_bat = launcher.lower().endswith('.bat')
    if on_bat and not _path_is_batch_safe(binary, out_dir, script_dir, launcher):
        if not _path_is_batch_safe(launcher):
            return None, ('ghidra is installed under a path with special '
                          f'characters ()&^%!) which its .bat cannot handle: '
                          f'{launcher}. Move Ghidra to e.g. C:\\ghidra.')
        import tempfile
        staging = tempfile.mkdtemp(prefix='hexghidra_')
        run_binary = os.path.join(staging, os.path.basename(binary))
        shutil.copyfile(binary, run_binary)
        run_script_dir = os.path.join(staging, 'scripts')
        shutil.copytree(script_dir, run_script_dir)
        proj_dir = os.path.join(staging, 'proj')
        run_out_c = os.path.join(staging, os.path.basename(out_c))
        log('ghidra: staging in a clean temp path (source path has '
            'characters the .bat launcher cannot parse)')
    os.makedirs(proj_dir, exist_ok=True)

    env = dict(os.environ, HEX_DECOMP_OUT=run_out_c)
    cmd = [launcher, proj_dir, 'hexpyrion', '-import', run_binary,
           '-scriptPath', run_script_dir,
           '-postScript', 'DecompileAllToC.java',
           '-deleteProject', '-analysisTimeoutPerFile', str(timeout)]
    log(f'ghidra: analyzing {os.path.basename(binary)} (headless, may take '
        f'several minutes)...')
    try:
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True,
                              errors='replace', timeout=timeout + 300)
    except subprocess.TimeoutExpired:
        return None, 'ghidra timed out'
    except Exception as exc:                            # noqa: BLE001
        return None, f'ghidra failed to launch: {exc}'
    finally:
        pass
    # copy result out of staging (if used) and clean up
    produced = run_out_c
    if os.path.isfile(produced) and os.path.getsize(produced) > 100:
        if staging:
            shutil.copyfile(produced, out_c)
            shutil.rmtree(staging, ignore_errors=True)
        return out_c, None
    tail = (proc.stdout or '')[-500:] + (proc.stderr or '')[-500:]
    if staging:
        shutil.rmtree(staging, ignore_errors=True)
    return None, f'ghidra produced no output (exit {proc.returncode}): {tail}'


def run_ilspy(binary, out_dir, log=print):
    tool = shutil.which('ilspycmd')
    if not tool:
        return None, ('.NET: install ILSpy CLI -> `dotnet tool install -g '
                      'ilspycmd`, then re-run')
    os.makedirs(out_dir, exist_ok=True)
    out_cs = os.path.join(out_dir,
                          os.path.splitext(os.path.basename(binary))[0] + '.cs')
    try:
        with open(out_cs, 'w', encoding='utf-8') as fh:
            proc = subprocess.run([tool, binary], stdout=fh,
                                  stderr=subprocess.PIPE, text=True, timeout=600)
        if os.path.getsize(out_cs) > 100:
            return out_cs, None
    except Exception as exc:                            # noqa: BLE001
        return None, f'ilspycmd failed: {exc}'
    return None, 'ilspycmd produced no output'


def _ghidra_setup_hint():
    java = shutil.which('java')
    j = 'Java 17+ detected.' if java else 'Also install Java 17+ (JDK).'
    return ('Ghidra not found. One-time setup for automatic C/C++ pseudo-code:\n'
            '  1. Download Ghidra: https://github.com/NationalSecurityAgency/'
            'ghidra/releases (unzip anywhere)\n'
            '  2. set HEXPYRION_GHIDRA=<that folder>  (or add support/ to PATH)\n'
            f'  3. re-run --auto.   {j}')


def recover_native(binary, out_dir, kind, log=print):
    """Dispatch a native/managed binary to the right RE tool."""
    if '.NET' in kind or 'CLR' in kind:
        path, err = run_ilspy(binary, out_dir, log)
        tool = 'ILSpy'
    else:
        path, err = run_ghidra(binary, out_dir, log)
        tool = 'Ghidra'
    if path:
        log(f'{tool}: wrote pseudo-code -> {path}')
        return {'tool': tool, 'output': path}
    return {'tool': tool, 'error': err or f'{tool}: no output'}


if __name__ == '__main__':
    import argparse
    ap = argparse.ArgumentParser(description='HEXPYRION native RE dispatch')
    ap.add_argument('binary')
    ap.add_argument('-o', '--output', default='HEXPYRION_NATIVE')
    ap.add_argument('--kind', default='native C/C++')
    args = ap.parse_args()
    r = recover_native(args.binary, args.output, args.kind)
    sys.exit(0 if r.get('output') else 1)
