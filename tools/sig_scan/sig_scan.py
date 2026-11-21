#!/usr/bin/env python3
"""
sig_scan.py — byte pattern scanner with wildcards for supertool.
Built by Olivia — https://discord.gg/ojailbreaks

Scan binaries for byte patterns with ?? wildcards (like IDA binary search).
v2: mmap support, multi-file batch, named patterns, built-in pattern library.

Usage:
    python sig_scan.py target.exe "48 8B 05 ?? ?? ?? ?? 48 85 C0"
    python sig_scan.py target.exe --pattern-file sigs.txt
    python sig_scan.py target.exe "E8 ?? ?? ?? ?? 85 C0 74" --all
    python sig_scan.py --dir ./samples "CC CC CC 55 8B EC"
    python sig_scan.py target.exe --named anti-debug
    python sig_scan.py target.exe --json
"""

import sys, os, json, argparse, re, struct, glob

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

try:
    import mmap as mmap_mod
    HAS_MMAP = True
except ImportError:
    HAS_MMAP = False

NAMED_PATTERNS = {
    'anti-debug': [
        ('IsDebuggerPresent check', '64 A1 30 00 00 00 0F B6 40 02'),
        ('PEB NtGlobalFlag x86', '64 A1 30 00 00 00 8B 40 68'),
        ('PEB NtGlobalFlag x64', '65 48 8B 04 25 60 00 00 00 8B 80 BC 00 00 00'),
        ('INT 2D anti-debug', 'CD 2D'),
        ('INT 3 trap', 'CC'),
        ('RDTSC timing', '0F 31'),
    ],
    'crypto': [
        ('AES S-box start', '63 7C 77 7B F2 6B 6F C5 30 01 67 2B FE D7 AB 76'),
        ('RC4 KSA init', '00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F'),
        ('ChaCha20 constant', '65 78 70 61 6E 64 20 33 32 2D 62 79 74 65 20 6B'),
        ('MD5 init', '01 23 45 67 89 AB CD EF FE DC BA 98 76 54 32 10'),
        ('Base64 alphabet', '41 42 43 44 45 46 47 48 49 4A 4B 4C 4D 4E 4F 50'),
    ],
    'shellcode': [
        ('API hash ROR13+ADD', 'C1 ?? 0D 03'),
        ('WinExec hash', 'E8 ?? ?? ?? ?? 31 C0 50 68'),
        ('fs:[0x30] PEB access', '64 A1 30 00 00 00'),
        ('gs:[0x60] PEB x64', '65 48 8B 04 25 60 00 00 00'),
    ],
    'injection': [
        ('VirtualAllocEx+Write pattern', 'FF 15 ?? ?? ?? ?? 48 89 C3 48 89 ?? FF 15'),
        ('NtCreateThreadEx syscall', 'B8 C7 00 00 00 0F 05'),
    ],
    'packer': [
        ('UPX header', '55 50 58 30'),
        ('UPX header 1', '55 50 58 31'),
        ('VMProtect stub', 'EB ?? 56 4D 50 72 6F 74'),
        ('Themida TLS', '55 8B EC 83 EC ?? 53 56 57'),
    ],
}


def compile_pattern(pattern_str):
    pattern_str = pattern_str.strip()
    # IDA-style: "48 8B 05 ?? ?? ?? ??"
    # also accept: "488B05????????"
    tokens = pattern_str.split()
    if len(tokens) == 1 and len(tokens[0]) > 2:
        t = tokens[0]
        tokens = [t[i:i+2] for i in range(0, len(t), 2)]

    compiled = []
    for tok in tokens:
        tok = tok.strip()
        if not tok:
            continue
        if tok in ('??', '?', 'xx', 'XX', '..'):
            compiled.append(None)
        else:
            try:
                compiled.append(int(tok, 16))
            except ValueError:
                print(f"  [!] invalid byte in pattern: {tok}")
                return None
    return compiled


def scan(data, pattern, find_all=False):
    if not pattern:
        return []

    results = []
    plen = len(pattern)

    for i in range(len(data) - plen + 1):
        match = True
        for j in range(plen):
            if pattern[j] is not None and data[i + j] != pattern[j]:
                match = False
                break
        if match:
            results.append(i)
            if not find_all:
                break

    return results


def scan_mmap(filepath, pattern, find_all=False):
    """Memory-mapped scan for large files."""
    if not HAS_MMAP:
        return scan(open(filepath, 'rb').read(), pattern, find_all)

    results = []
    plen = len(pattern)
    fsize = os.path.getsize(filepath)
    if fsize < plen:
        return results

    with open(filepath, 'rb') as f:
        with mmap_mod.mmap(f.fileno(), 0, access=mmap_mod.ACCESS_READ) as mm:
            for i in range(fsize - plen + 1):
                match = True
                for j in range(plen):
                    if pattern[j] is not None and mm[i + j] != pattern[j]:
                        match = False
                        break
                if match:
                    results.append(i)
                    if not find_all:
                        break
    return results


def scan_file(filepath, patterns, args):
    use_mmap = HAS_MMAP and os.path.getsize(filepath) > 50 * 1024 * 1024
    data = open(filepath, 'rb').read() if not use_mmap else None

    r = {
        'filepath': filepath,
        'size': len(data),
        'results': [],
    }

    for pat_item in patterns:
        if isinstance(pat_item, tuple):
            pat_name, pat_str = pat_item
        else:
            pat_name, pat_str = None, pat_item

        pattern = compile_pattern(pat_str)
        if not pattern:
            continue

        if use_mmap:
            offsets = scan_mmap(filepath, pattern, find_all=args.all)
        else:
            offsets = scan(data, pattern, find_all=args.all)

        entry = {
            'pattern': pat_str,
            'pattern_length': len(pattern),
            'matches': len(offsets),
            'offsets': [],
        }
        if pat_name:
            entry['name'] = pat_name

        for off in offsets:
            if use_mmap:
                with open(filepath, 'rb') as f:
                    f.seek(max(0, off - 8))
                    ctx_data = f.read(len(pattern) + 16)
                context_start = max(0, off - 8)
                context = ctx_data.hex()
                match_off_in_ctx = off - context_start
                match_bytes = ctx_data[match_off_in_ctx:match_off_in_ctx + len(pattern)].hex()
            else:
                context_start = max(0, off - 8)
                context_end = min(len(data), off + len(pattern) + 8)
                context = data[context_start:context_end].hex()
                match_bytes = data[off:off + len(pattern)].hex()

            entry['offsets'].append({
                'offset': off,
                'hex': f'0x{off:X}',
                'match_bytes': match_bytes,
                'context': context,
                'context_start': f'0x{context_start:X}',
            })

        r['results'].append(entry)

    return r


def print_result(r, args):
    if args.json:
        print(json.dumps(r, indent=2))
        return

    print(f"\n  {'='*60}")
    print(f"  SIGNATURE SCAN: {os.path.basename(r['filepath'])}")
    print(f"  {'='*60}\n")
    print(f"  file: {r['filepath']}")
    print(f"  size: {r['size']:,} bytes\n")

    for entry in r['results']:
        print(f"  pattern: {entry['pattern']}")
        print(f"  length:  {entry['pattern_length']} bytes")
        print(f"  matches: {entry['matches']}")

        if entry['offsets']:
            print()
            for hit in entry['offsets'][:50]:
                print(f"    {hit['hex']:>12s}  {hit['match_bytes']}")
                if args.context:
                    print(f"    {'':>12s}  context @ {hit['context_start']}: {hit['context']}")
            if len(entry['offsets']) > 50:
                print(f"    ... ({len(entry['offsets']) - 50} more)")
        else:
            print(f"    no matches")
        print()


def main():
    ap = argparse.ArgumentParser(description='sig_scan — byte pattern scanner. Built by Olivia.')
    ap.add_argument('target', help='file to scan')
    ap.add_argument('pattern', nargs='?', help='byte pattern (e.g. "48 8B 05 ?? ?? ??")')
    ap.add_argument('--pattern-file', '-f', help='file with one pattern per line')
    ap.add_argument('--all', '-a', action='store_true', help='find all matches (not just first)')
    ap.add_argument('--context', '-c', action='store_true', help='show surrounding bytes')
    ap.add_argument('--named', '-n', choices=list(NAMED_PATTERNS.keys()), help='use built-in pattern set')
    ap.add_argument('--list-named', action='store_true', help='list named pattern sets')
    ap.add_argument('--dir', '-d', help='scan all files in directory')
    ap.add_argument('--json', action='store_true')
    args = ap.parse_args()

    if args.list_named:
        print(f"\n  named pattern sets:")
        for name, pats in NAMED_PATTERNS.items():
            print(f"    [{name}] ({len(pats)} patterns)")
            for pname, ppat in pats:
                print(f"      {pname}: {ppat}")
        return

    patterns = []
    if args.pattern:
        patterns.append(args.pattern)
    if args.pattern_file:
        if os.path.isfile(args.pattern_file):
            for line in open(args.pattern_file):
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                if '=' in line:
                    name, pat = line.split('=', 1)
                    patterns.append((name.strip(), pat.strip()))
                else:
                    patterns.append(line)
        else:
            print(f"  [!] pattern file not found: {args.pattern_file}")
            sys.exit(1)
    if args.named:
        patterns.extend(NAMED_PATTERNS[args.named])

    if not patterns:
        ap.print_help()
        return

    if args.dir:
        files = glob.glob(os.path.join(args.dir, '*'))
        files = [f for f in files if os.path.isfile(f)]
        all_results = []
        for fp in files:
            result = scan_file(fp, patterns, args)
            total_hits = sum(e['matches'] for e in result['results'])
            if total_hits > 0 or not args.dir:
                all_results.append(result)
        if args.json:
            print(json.dumps(all_results, indent=2))
        else:
            for result in all_results:
                print_result(result, args)
    else:
        if not args.target or not os.path.isfile(args.target):
            print(f"  [!] file not found: {args.target}")
            sys.exit(1)
        result = scan_file(args.target, patterns, args)
        print_result(result, args)


if __name__ == '__main__':
    main()
