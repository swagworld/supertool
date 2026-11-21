#!/usr/bin/env python3
"""
ida_import.py — import IDA exports back into supertool's analysis pipeline.
Reads JSON exports from ida_supertool.py and feeds them to retriage, reai, blobread.

Built by Olivia — https://discord.gg/ojailbreaks

Usage:
    python ida_import.py list                              # list available exports
    python ida_import.py info <export.json>                # summary of an export
    python ida_import.py functions <funcs.json>            # analyze function list
    python ida_import.py functions <funcs.json> --reai     # feed to reai for naming
    python ida_import.py strings <strings.json>            # analyze string table
    python ida_import.py strings <strings.json> --classify # classify strings (URLs, IPs, licensing, etc.)
    python ida_import.py imports <imports.json>             # analyze import table
    python ida_import.py decompiled <decomp.c> --reai      # feed decompilation to reai
"""

import sys, os, json, argparse, re
from pathlib import Path
from collections import Counter

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

SUPERTOOL_ROOT = os.environ.get(
    "SUPERTOOL_ROOT",
    os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
)
EXPORTS_DIR = os.path.join(SUPERTOOL_ROOT, "exports")
PYTHON_PATH = os.environ.get(
    "SUPERTOOL_PYTHON",
    r"C:\Users\Example\AppData\Local\Programs\Python\Python311\python.exe"
)


def cmd_list(args):
    if not os.path.isdir(EXPORTS_DIR):
        print(f"  no exports directory at {EXPORTS_DIR}")
        return
    files = sorted(Path(EXPORTS_DIR).glob("*.json")) + sorted(Path(EXPORTS_DIR).glob("*.c"))
    if not files:
        print("  no exports found")
        return
    print(f"\n  === IDA EXPORTS ({EXPORTS_DIR}) ===\n")
    for f in files:
        size = f.stat().st_size
        print(f"  {f.name:<45s}  {size:>10,} bytes")
    print()


def cmd_info(args):
    data = _load_json(args.file)
    if not data:
        return
    print(f"\n  === EXPORT INFO: {os.path.basename(args.file)} ===\n")
    print(f"  source:   {data.get('source', '?')}")
    print(f"  binary:   {data.get('binary', '?')}")
    for key in data:
        if key.endswith('_count'):
            print(f"  {key}: {data[key]}")
    print()


def cmd_functions(args):
    data = _load_json(args.file)
    if not data or 'functions' not in data:
        print("  [!] not a function export")
        return
    funcs = data['functions']
    print(f"\n  === FUNCTION ANALYSIS: {data.get('binary', '?')} ===\n")
    print(f"  total functions: {len(funcs)}")

    sizes = [f.get('size', 0) for f in funcs]
    if sizes:
        print(f"  size range:      {min(sizes)} — {max(sizes)} bytes")
        print(f"  avg size:        {sum(sizes) // len(sizes)} bytes")
        print(f"  total code:      {sum(sizes):,} bytes")

    named = [f for f in funcs if not f['name'].startswith('sub_')]
    unnamed = [f for f in funcs if f['name'].startswith('sub_')]
    print(f"  named:           {len(named)}")
    print(f"  unnamed (sub_):  {len(unnamed)}")

    prefixes = Counter()
    for f in funcs:
        name = f['name']
        if '::' in name:
            prefixes[name.split('::')[0]] += 1
        elif name.startswith('_'):
            prefixes['_underscore'] += 1
    if prefixes:
        print(f"\n  top namespaces/prefixes:")
        for ns, count in prefixes.most_common(15):
            print(f"    {ns:<30s}  {count}")

    largest = sorted(funcs, key=lambda f: f.get('size', 0), reverse=True)[:10]
    print(f"\n  largest functions:")
    for f in largest:
        print(f"    {f['address']}  {f['name']:<40s}  {f.get('size', 0):>8} bytes")

    tiny = [f for f in funcs if f.get('size', 0) <= 8]
    if tiny:
        print(f"\n  tiny functions (≤8 bytes): {len(tiny)} — likely thunks/stubs")

    if args.reai:
        _feed_reai_functions(args.file, data)

    print()


def cmd_strings(args):
    data = _load_json(args.file)
    if not data or 'strings' not in data:
        print("  [!] not a string export")
        return
    strings = data['strings']
    print(f"\n  === STRING ANALYSIS: {data.get('binary', '?')} ===\n")
    print(f"  total strings: {len(strings)}")

    if args.classify:
        categories = {
            'url': [], 'ip': [], 'path': [], 'registry': [],
            'guid': [], 'email': [], 'sensitive': [], 'licensing': [],
            'crypto': [], 'debug': [], 'error': [], 'other': [],
        }
        for s in strings:
            val = s.get('value', '')
            cat = _classify_string(val)
            categories.get(cat, categories['other']).append(s)

        print(f"\n  classified breakdown:")
        for cat, items in sorted(categories.items(), key=lambda x: -len(x[1])):
            if items:
                print(f"    {cat:<15s}  {len(items):>6}")

        for cat in ['url', 'ip', 'sensitive', 'licensing', 'crypto']:
            items = categories[cat]
            if items:
                print(f"\n  [{cat}]:")
                for s in items[:20]:
                    print(f"    {s.get('address', '?')}  {s.get('value', '')[:80]}")
                if len(items) > 20:
                    print(f"    ... ({len(items) - 20} more)")
    else:
        for s in strings[:30]:
            print(f"  {s.get('address', '?')}  {s.get('value', '')[:100]}")
        if len(strings) > 30:
            print(f"  ... ({len(strings) - 30} more, use --classify for breakdown)")

    print()


def cmd_imports(args):
    data = _load_json(args.file)
    if not data or 'imports' not in data:
        print("  [!] not an import export")
        return
    imports = data['imports']
    print(f"\n  === IMPORT ANALYSIS: {data.get('binary', '?')} ===\n")
    print(f"  modules: {len(imports)}")
    total = sum(m.get('count', 0) for m in imports)
    print(f"  total imports: {total}")

    suspicious_dlls = {
        'ws2_32.dll': 'networking',
        'wininet.dll': 'internet/C2',
        'winhttp.dll': 'internet/C2',
        'urlmon.dll': 'URL download',
        'crypt32.dll': 'crypto',
        'advapi32.dll': 'registry/crypto/services',
        'ntdll.dll': 'syscalls/evasion',
        'psapi.dll': 'process enumeration',
        'dbghelp.dll': 'debug/symbols',
        'wintrust.dll': 'signature verification',
    }

    suspicious_apis = {
        'VirtualAlloc': 'memory allocation (injection?)',
        'VirtualAllocEx': 'remote memory allocation (injection)',
        'WriteProcessMemory': 'process injection',
        'CreateRemoteThread': 'remote thread (injection)',
        'NtUnmapViewOfSection': 'process hollowing',
        'IsDebuggerPresent': 'anti-debug',
        'CheckRemoteDebuggerPresent': 'anti-debug',
        'NtQueryInformationProcess': 'anti-debug',
        'GetProcAddress': 'dynamic resolve (evasion)',
        'LoadLibrary': 'dynamic load',
        'RegOpenKey': 'registry access',
        'InternetOpen': 'internet/C2',
        'HttpSendRequest': 'HTTP comms',
        'CryptEncrypt': 'encryption',
        'CryptDecrypt': 'decryption',
    }

    print(f"\n  modules:")
    for m in sorted(imports, key=lambda x: -x.get('count', 0)):
        tag = ''
        mod_lower = m['module'].lower() if m['module'] else ''
        if mod_lower in suspicious_dlls:
            tag = f"  ← {suspicious_dlls[mod_lower]}"
        print(f"    {m.get('module', '?'):<25s}  {m.get('count', 0):>4} imports{tag}")

    hits = []
    for m in imports:
        for e in m.get('entries', []):
            name = e.get('name', '')
            for api, desc in suspicious_apis.items():
                if api.lower() in name.lower():
                    hits.append((m.get('module', '?'), name, desc))
    if hits:
        print(f"\n  suspicious imports ({len(hits)}):")
        for mod, name, desc in hits:
            print(f"    {mod}!{name:<35s}  ← {desc}")

    print()


def cmd_decompiled(args):
    if not os.path.isfile(args.file):
        print(f"  [!] file not found: {args.file}")
        return
    with open(args.file, 'r', errors='replace') as f:
        content = f.read()

    func_count = content.count('/* ---- ')
    failed = content.count('FAILED')
    print(f"\n  === DECOMPILATION SUMMARY ===\n")
    print(f"  file:      {args.file}")
    print(f"  size:      {len(content):,} chars")
    print(f"  functions: {func_count}")
    print(f"  failed:    {failed}")

    if args.reai:
        _feed_reai_decompiled(args.file)

    print()


def _feed_reai_functions(export_file, data):
    reai = os.path.join(SUPERTOOL_ROOT, "_hexp_inspect", "tools", "reai.py")
    if not os.path.isfile(reai):
        print("  [!] reai.py not found — skipping model analysis")
        return
    binary = data.get('binary', '')
    if not binary or not os.path.isfile(binary):
        print(f"  [!] original binary not found at {binary} — skipping reai")
        return
    print(f"\n  [*] feeding to reai --task rename ...")
    import subprocess
    result = subprocess.run(
        [PYTHON_PATH, reai, binary, "--task", "rename", "--dry-run"],
        capture_output=True, text=True, timeout=60
    )
    if result.stdout:
        print(result.stdout[:3000])


def _feed_reai_decompiled(decomp_file):
    reai = os.path.join(SUPERTOOL_ROOT, "_hexp_inspect", "tools", "reai.py")
    if not os.path.isfile(reai):
        print("  [!] reai.py not found")
        return
    print(f"\n  [*] feeding decompilation to reai --task refine ...")
    print(f"  [*] run manually: {PYTHON_PATH} {reai} <binary> --task refine --evidence-file {decomp_file}")


def _classify_string(s):
    sl = s.lower()
    if re.match(r'https?://', s, re.IGNORECASE): return 'url'
    if re.match(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', s): return 'ip'
    if re.match(r'[a-zA-Z]:\\', s) or s.startswith('/usr/') or s.startswith('/etc/'): return 'path'
    if s.startswith('HKEY_'): return 'registry'
    if re.match(r'[0-9a-f]{8}-[0-9a-f]{4}-', s, re.IGNORECASE): return 'guid'
    if '@' in s and '.' in s.split('@')[-1]: return 'email'
    if any(k in sl for k in ('password', 'secret', 'token', 'api_key', 'private')): return 'sensitive'
    if any(k in sl for k in ('license', 'trial', 'expire', 'activate', 'serial', 'register')): return 'licensing'
    if any(k in sl for k in ('aes', 'rsa', 'sha', 'md5', 'crypt', 'cipher', 'hmac')): return 'crypto'
    if any(k in sl for k in ('debug', 'assert', 'trace', 'breakpoint')): return 'debug'
    if any(k in sl for k in ('error', 'fail', 'exception', 'invalid')): return 'error'
    return 'other'


def _load_json(path):
    try:
        with open(path, 'r', encoding='utf-8-sig') as f:
            return json.load(f)
    except Exception as e:
        print(f"  [!] failed to load {path}: {e}")
        return None


def main():
    parser = argparse.ArgumentParser(
        description='ida_import — import IDA exports into supertool. Built by Olivia.',
    )
    sub = parser.add_subparsers(dest='command')

    sub.add_parser('list', help='list available IDA exports')

    p_info = sub.add_parser('info', help='show export summary')
    p_info.add_argument('file')

    p_func = sub.add_parser('functions', help='analyze function export')
    p_func.add_argument('file')
    p_func.add_argument('--reai', action='store_true', help='feed to reai for naming')

    p_str = sub.add_parser('strings', help='analyze string export')
    p_str.add_argument('file')
    p_str.add_argument('--classify', action='store_true', help='classify strings by type')

    p_imp = sub.add_parser('imports', help='analyze import export')
    p_imp.add_argument('file')

    p_dec = sub.add_parser('decompiled', help='analyze decompilation export')
    p_dec.add_argument('file')
    p_dec.add_argument('--reai', action='store_true', help='feed to reai for refinement')

    args = parser.parse_args()
    if not args.command:
        parser.print_help()
        return

    {'list': cmd_list, 'info': cmd_info, 'functions': cmd_functions,
     'strings': cmd_strings, 'imports': cmd_imports, 'decompiled': cmd_decompiled}[args.command](args)


if __name__ == '__main__':
    main()
