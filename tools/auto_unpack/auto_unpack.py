#!/usr/bin/env python3
"""
auto_unpack.py — automated unpacking orchestrator for supertool.
Built by Olivia — https://discord.gg/ojailbreaks

Chains: DIE (identify) → strategy select → unpack → fix IAT → verify clean.

Usage:
    python auto_unpack.py target.exe
    python auto_unpack.py target.exe --output unpacked.exe
    python auto_unpack.py target.exe --dry-run
    python auto_unpack.py target.exe --json
"""

import sys, os, subprocess, json, argparse, shutil, re

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

SUPERTOOL_ROOT = os.environ.get(
    "SUPERTOOL_ROOT",
    os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
)
PYTHON = os.environ.get(
    "SUPERTOOL_PYTHON",
    r"C:\Users\Example\AppData\Local\Programs\Python\Python311\python.exe"
)

PACKER_STRATEGIES = {
    'upx': {
        'name': 'UPX',
        'auto': True,
        'cmd': lambda target, out: [_find_tool('UPX', 'upx.exe'), '-d', target, '-o', out],
        'notes': 'trivial unpack — upx -d',
    },
    'aspack': {
        'name': 'ASPack',
        'auto': False,
        'manual': 'x64dbg → bp on pushad → hardware bp on ESP after pushad → run → OEP after popad → dump + Scylla',
        'notes': 'ESP trick works reliably',
    },
    'vmprotect': {
        'name': 'VMProtect',
        'auto': False,
        'manual': 'NoVmp for devirtualization. Manual: x64dbg → find VM entry → trace handlers → reconstruct. Or dump at OEP + Scylla',
        'tools': ['NoVmp.exe'],
        'notes': 'code is virtualized — full recovery not always possible',
    },
    'themida': {
        'name': 'Themida/WinLicense',
        'auto': False,
        'manual': 'x64dbg + ScyllaHide → anti-anti-debug → find OEP → dump + Scylla IAT fix. Watch for nanomites + stolen bytes',
        'notes': 'heavy protection — nanomites, stolen bytes, VM. requires patience',
    },
    'enigma': {
        'name': 'Enigma Protector',
        'auto': False,
        'manual': 'x64dbg → trace past virtual box → find OEP in original code section → dump + fix',
        'notes': 'virtual box layer must be bypassed first',
    },
    '.net reactor': {
        'name': '.NET Reactor',
        'auto': True,
        'cmd': lambda target, out: [_find_tool('de4dot', 'de4dot.exe'), '-f', target, '-o', out],
        'notes': '.NET — de4dot handles most variants',
    },
    'confuserex': {
        'name': 'ConfuserEx',
        'auto': True,
        'cmd': lambda target, out: [_find_tool('de4dot', 'de4dot.exe'), '-f', target, '-o', out],
        'notes': '.NET — de4dot cleans control flow + strings',
    },
    'dotnet_generic': {
        'name': '.NET (generic)',
        'auto': True,
        'cmd': lambda target, out: [_find_tool('de4dot', 'de4dot.exe'), '-f', target, '-o', out],
        'notes': 'de4dot auto-detects .NET protector',
    },
    'fsg': {
        'name': 'FSG',
        'auto': False,
        'manual': 'x64dbg → ESP trick → hardware bp on ESP after pushad → run → trace to OEP → dump',
        'notes': 'ESP trick — straightforward',
    },
    'pecompact': {
        'name': 'PECompact',
        'auto': True,
        'cmd': lambda target, out: [_find_tool('UPX', 'upx.exe'), '-d', target, '-o', out],
        'notes': 'PECompact v2 often UPX-compatible. If upx -d fails: x64dbg → bp VirtualProtect → trace to OEP → dump + Scylla',
    },
    'mpress': {
        'name': 'MPRESS',
        'auto': True,
        'cmd': lambda target, out: [_find_tool('UPX', 'upx.exe'), '-d', target, '-o', out],
        'notes': 'MPRESS uses UPX-compatible format — upx -d often works. If not: x64dbg → bp VirtualProtect → trace to OEP → dump',
    },
    'nspack': {
        'name': 'NSPack',
        'auto': False,
        'manual': 'x64dbg → ESP trick → OEP → dump + Scylla',
        'notes': 'ESP trick works',
    },
    'armadillo': {
        'name': 'Armadillo',
        'auto': False,
        'manual': 'ArmInline x64dbg plugin, or manual nanomite reconstruction',
        'notes': 'nanomites require special handling',
    },
    'obsidium': {
        'name': 'Obsidium',
        'auto': False,
        'manual': 'x64dbg + ScyllaHide → trace past anti-debug layers → find OEP → dump',
        'notes': 'heavy anti-debug — ScyllaHide required',
    },
}


def _find_tool(folder, exe):
    paths = [
        os.path.join(SUPERTOOL_ROOT, 'tools', folder, exe),
        os.path.join(SUPERTOOL_ROOT, 'tools', exe),
    ]
    for p in paths:
        if os.path.isfile(p):
            return p
    return exe


def _run(cmd, timeout=120):
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return result.stdout + result.stderr, result.returncode
    except FileNotFoundError:
        return f"[!] tool not found: {cmd[0]}", -1
    except subprocess.TimeoutExpired:
        return "[!] timed out", -2


def identify_packer(target):
    die_exe = _find_tool('DIE', 'diec.exe')
    output, code = _run([die_exe, target])
    if code != 0 and code != -1:
        output, code = _run([die_exe, '-d', target])

    result = {
        'raw_output': output,
        'packers': [],
        'compilers': [],
        'is_dotnet': False,
    }

    # the packers are strings, so the matched keys are kept apart
    matched_keys = set()
    for line in output.splitlines():
        ll = line.lower().strip()
        if not ll:
            continue

        if 'packer' in ll or 'protector' in ll or 'cryptor' in ll:
            result['packers'].append(line.strip())
        elif 'compiler' in ll or 'linker' in ll:
            result['compilers'].append(line.strip())

        if '.net' in ll or 'msil' in ll:
            result['is_dotnet'] = True

        for key in PACKER_STRATEGIES:
            if key in ll:
                if key not in matched_keys:
                    matched_keys.add(key)
                    result['packers'].append(line.strip())

    return result


def select_strategy(die_result):
    raw = die_result['raw_output'].lower()
    packers_text = ' '.join(die_result['packers']).lower()
    search_text = raw + ' ' + packers_text

    for key, strat in PACKER_STRATEGIES.items():
        if key in search_text:
            return key, strat

    if die_result['is_dotnet']:
        return 'dotnet_generic', PACKER_STRATEGIES['dotnet_generic']

    if die_result['packers']:
        return 'unknown', {
            'name': 'Unknown packer',
            'auto': False,
            'manual': 'x64dbg → bp on VirtualProtect/VirtualAlloc → trace to OEP → dump + Scylla IAT fix',
            'notes': 'generic approach — may need manual analysis',
        }

    return None, None


def run_post_checks(unpacked_path):
    checks = []

    # run capa on unpacked
    capa_exe = _find_tool('capa', 'capa.exe')
    if os.path.isfile(capa_exe):
        output, code = _run([capa_exe, unpacked_path], timeout=180)
        checks.append({'tool': 'capa', 'code': code, 'output': output[:3000]})

    # run FLOSS on unpacked
    floss_exe = _find_tool('FLOSS', 'floss.exe')
    if os.path.isfile(floss_exe):
        output, code = _run([floss_exe, unpacked_path], timeout=180)
        checks.append({'tool': 'floss', 'code': code, 'output': output[:3000]})

    # run DIE on unpacked to verify clean
    die_exe = _find_tool('DIE', 'diec.exe')
    output, code = _run([die_exe, unpacked_path])
    checks.append({'tool': 'die_verify', 'code': code, 'output': output[:1000]})

    return checks


def auto_unpack(target, output_path, dry_run=False, json_mode=False):
    r = {
        'target': target,
        'output': output_path,
        'steps': [],
    }

    # step 1: identify
    print(f"\n  [1/4] identifying packer with DIE...")
    die_result = identify_packer(target)
    r['die_result'] = {
        'packers': die_result['packers'],
        'compilers': die_result['compilers'],
        'is_dotnet': die_result['is_dotnet'],
    }

    if die_result['packers']:
        print(f"  found: {', '.join(die_result['packers'][:3])}")
    else:
        print(f"  no packer detected — file may be clean")
        if not die_result['is_dotnet']:
            r['verdict'] = 'clean or unknown packer'
            if json_mode:
                print(json.dumps(r, indent=2))
            return r

    # step 2: select strategy
    print(f"\n  [2/4] selecting unpack strategy...")
    key, strategy = select_strategy(die_result)
    if not strategy:
        print(f"  no packer signatures — file appears clean")
        r['verdict'] = 'clean'
        if json_mode:
            print(json.dumps(r, indent=2))
        return r

    r['strategy'] = {'key': key, 'name': strategy['name'], 'auto': strategy['auto']}
    print(f"  strategy: {strategy['name']} (auto={strategy['auto']})")
    print(f"  notes: {strategy.get('notes', '')}")

    # step 3: unpack
    if strategy['auto']:
        print(f"\n  [3/4] unpacking...")
        if dry_run:
            cmd = strategy['cmd'](target, output_path)
            print(f"  [dry-run] would run: {' '.join(cmd)}")
            r['dry_run'] = True
        else:
            cmd = strategy['cmd'](target, output_path)
            r['steps'].append({'action': 'unpack', 'cmd': ' '.join(cmd)})
            output, code = _run(cmd)
            r['steps'][-1]['exit_code'] = code
            r['steps'][-1]['output'] = output[:2000]

            if code == 0 and os.path.isfile(output_path):
                print(f"  unpacked → {output_path}")
                orig_size = os.path.getsize(target)
                new_size = os.path.getsize(output_path)
                print(f"  size: {orig_size:,} → {new_size:,} bytes")
                r['unpack_success'] = True
            else:
                print(f"  [!] unpack failed (exit code {code})")
                print(f"  {output[:500]}")
                r['unpack_success'] = False
                if json_mode:
                    print(json.dumps(r, indent=2))
                return r
    else:
        print(f"\n  [3/4] manual unpack required:")
        manual = strategy.get('manual', 'see SUPERTOOL.md for strategy')
        print(f"  {manual}")
        r['manual_required'] = True
        r['manual_instructions'] = manual
        if json_mode:
            print(json.dumps(r, indent=2))
        return r

    # step 4: post-unpack verification
    if not dry_run and os.path.isfile(output_path):
        print(f"\n  [4/4] running post-unpack checks...")
        checks = run_post_checks(output_path)
        r['post_checks'] = checks
        for check in checks:
            status = 'ok' if check['code'] == 0 else 'failed'
            print(f"    {check['tool']}: {status}")

    r['verdict'] = 'unpacked' if r.get('unpack_success') else 'needs manual unpack'
    print(f"\n  verdict: {r['verdict']}")

    if json_mode:
        print(json.dumps(r, indent=2))
    return r


def main():
    ap = argparse.ArgumentParser(description='auto_unpack — automated unpacking pipeline. Built by Olivia.')
    ap.add_argument('target', help='packed executable')
    ap.add_argument('--output', '-o', help='output path for unpacked file')
    ap.add_argument('--dry-run', action='store_true', help='show what would run without executing')
    ap.add_argument('--json', action='store_true', help='JSON output')
    args = ap.parse_args()

    if not os.path.isfile(args.target):
        print(f"  [!] file not found: {args.target}")
        sys.exit(1)

    output = args.output or os.path.splitext(args.target)[0] + '_unpacked' + os.path.splitext(args.target)[1]
    auto_unpack(args.target, output, dry_run=args.dry_run, json_mode=args.json)


if __name__ == '__main__':
    main()
