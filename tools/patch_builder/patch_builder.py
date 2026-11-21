#!/usr/bin/env python3
"""
patch_builder.py — binary patch builder for supertool.
Built by Olivia — https://discord.gg/ojailbreaks

Generates standalone patcher scripts from binary diffs.
Compare original vs patched → outputs a Python patcher that applies the same changes.

Usage:
    python patch_builder.py original.exe patched.exe
    python patch_builder.py original.exe patched.exe --output my_patcher.py
    python patch_builder.py original.exe patched.exe --format bat
    python patch_builder.py original.exe patched.exe --json
"""

import sys, os, json, argparse, hashlib, struct

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


def compute_hash(data):
    return hashlib.sha256(data).hexdigest()


def find_diffs(original, patched, max_diffs=5000):
    diffs = []
    length = min(len(original), len(patched))
    i = 0

    while i < length and len(diffs) < max_diffs:
        if original[i] != patched[i]:
            start = i
            orig_bytes = []
            patch_bytes = []
            while i < length and original[i] != patched[i]:
                orig_bytes.append(original[i])
                patch_bytes.append(patched[i])
                i += 1
            diffs.append({
                'offset': start,
                'original': bytes(orig_bytes),
                'patched': bytes(patch_bytes),
                'size': len(orig_bytes),
            })
        else:
            i += 1

    if len(patched) > len(original):
        diffs.append({
            'offset': len(original),
            'original': b'',
            'patched': patched[len(original):],
            'size': len(patched) - len(original),
            'append': True,
        })

    return diffs


def classify_patch(diff):
    orig = diff['original']
    patch = diff['patched']

    if len(patch) == 1 and patch[0] == 0x90:
        return 'NOP'
    if all(b == 0x90 for b in patch):
        return 'NOP fill'
    if len(orig) >= 2 and len(patch) >= 2:
        if orig[0] == 0x74 and patch[0] == 0xEB:
            return 'JZ → JMP'
        if orig[0] == 0x75 and patch[0] == 0xEB:
            return 'JNZ → JMP'
        if orig[0] == 0x74 and patch[0] == 0x75:
            return 'JZ → JNZ'
        if orig[0] == 0x75 and patch[0] == 0x74:
            return 'JNZ → JZ'
    if len(patch) >= 2 and patch[0] == 0x31 and patch[1] == 0xC0:
        return 'XOR EAX,EAX (return 0)'
    if len(patch) >= 3 and patch[0] == 0xB8 and patch[1] == 0x01 and patch[2] == 0x00:
        return 'MOV EAX,1 (return 1)'
    if len(patch) == 1 and patch[0] == 0xC3:
        return 'RET'
    if diff.get('append'):
        return 'APPEND'
    return 'PATCH'


def gen_python_patcher(diffs, orig_hash, orig_name, patched_name):
    lines = [
        '#!/usr/bin/env python3',
        '"""',
        f'Patcher for {orig_name}',
        'Built by Olivia — https://discord.gg/ojailbreaks',
        '"""',
        '',
        'import sys, os, hashlib, shutil',
        '',
        f'ORIGINAL_HASH = "{orig_hash}"',
        f'ORIGINAL_NAME = "{orig_name}"',
        '',
        'PATCHES = [',
    ]

    for d in diffs:
        classification = classify_patch(d)
        orig_hex = d['original'].hex()
        patch_hex = d['patched'].hex()
        lines.append(f'    # 0x{d["offset"]:X}: {classification}')
        lines.append(f'    (0x{d["offset"]:X}, bytes.fromhex("{orig_hex}"), bytes.fromhex("{patch_hex}")),')

    lines.extend([
        ']',
        '',
        '',
        'def patch(filepath):',
        '    if not os.path.isfile(filepath):',
        '        print(f"[!] file not found: {filepath}")',
        '        return False',
        '',
        '    data = bytearray(open(filepath, "rb").read())',
        '    file_hash = hashlib.sha256(data).hexdigest()',
        '',
        '    if file_hash != ORIGINAL_HASH:',
        '        print(f"[!] hash mismatch — expected: {ORIGINAL_HASH[:16]}...")',
        '        print(f"[!] got:                      {file_hash[:16]}...")',
        '        resp = input("[?] continue anyway? (y/n): ").strip().lower()',
        '        if resp != "y":',
        '            return False',
        '',
        '    # backup',
        '    backup = filepath + ".bak"',
        '    if not os.path.exists(backup):',
        '        shutil.copy2(filepath, backup)',
        '        print(f"[+] backup: {backup}")',
        '',
        '    applied = 0',
        '    skipped = 0',
        '    for offset, orig, patch in PATCHES:',
        '        if offset + len(orig) > len(data):',
        '            if not orig:  # append',
        '                data.extend(patch)',
        '                applied += 1',
        '                continue',
        '            print(f"  [!] skip 0x{offset:X}: offset beyond file")',
        '            skipped += 1',
        '            continue',
        '',
        '        current = data[offset:offset + len(orig)]',
        '        if current == patch:',
        '            print(f"  [=] 0x{offset:X}: already patched")',
        '            continue',
        '        if current != orig:',
        '            print(f"  [!] 0x{offset:X}: unexpected bytes, patching anyway")',
        '',
        '        data[offset:offset + len(patch)] = patch',
        '        applied += 1',
        '',
        '    open(filepath, "wb").write(data)',
        '    print(f"[+] patched {applied} locations ({skipped} skipped)")',
        '    return True',
        '',
        '',
        'if __name__ == "__main__":',
        '    if len(sys.argv) < 2:',
        '        print(f"usage: {sys.argv[0]} <target>")',
        '        sys.exit(1)',
        '    success = patch(sys.argv[1])',
        '    sys.exit(0 if success else 1)',
        '',
    ])

    return '\n'.join(lines)


def gen_bat_patcher(diffs, orig_hash, orig_name):
    lines = [
        '@echo off',
        f':: Patcher for {orig_name}',
        ':: Built by Olivia — https://discord.gg/ojailbreaks',
        ':: Uses certutil + PowerShell for binary patching',
        '',
        'if "%~1"=="" (',
        f'    echo usage: %~nx0 ^<target^>',
        '    exit /b 1',
        ')',
        '',
        'set TARGET=%~1',
        '',
        ':: backup',
        'if not exist "%TARGET%.bak" (',
        '    copy /b "%TARGET%" "%TARGET%.bak" >nul',
        '    echo [+] backup: %TARGET%.bak',
        ')',
        '',
        ':: apply patches via PowerShell',
        'powershell -Command "& {',
        '    $f = [System.IO.File]::ReadAllBytes(\'%TARGET%\')',
    ]

    for d in diffs:
        if d.get('append'):
            continue
        classification = classify_patch(d)
        for i, b in enumerate(d['patched']):
            lines.append(f'    $f[0x{d["offset"] + i:X}] = 0x{b:02X}  # {classification}')

    lines.extend([
        '    [System.IO.File]::WriteAllBytes(\'%TARGET%\', $f)',
        '    Write-Host \'[+] patched successfully\'',
        '}"',
        '',
    ])

    return '\n'.join(lines)


def analyze(orig_path, patched_path, args):
    orig_data = open(orig_path, 'rb').read()
    patched_data = open(patched_path, 'rb').read()

    orig_hash = compute_hash(orig_data)
    patched_hash = compute_hash(patched_data)

    diffs = find_diffs(orig_data, patched_data)

    r = {
        'original': {
            'path': orig_path,
            'size': len(orig_data),
            'sha256': orig_hash,
        },
        'patched': {
            'path': patched_path,
            'size': len(patched_data),
            'sha256': patched_hash,
        },
        'diff_count': len(diffs),
        'diffs': [],
    }

    for d in diffs:
        entry = {
            'offset': d['offset'],
            'hex_offset': f'0x{d["offset"]:X}',
            'size': d['size'],
            'classification': classify_patch(d),
            'original_bytes': d['original'].hex(),
            'patched_bytes': d['patched'].hex(),
        }
        r['diffs'].append(entry)

    return r, diffs, orig_hash


def main():
    ap = argparse.ArgumentParser(description='patch_builder — binary patch builder. Built by Olivia.')
    ap.add_argument('original', help='original binary')
    ap.add_argument('patched', help='patched binary')
    ap.add_argument('--output', '-o', help='output patcher filename')
    ap.add_argument('--format', '-f', choices=['py', 'bat'], default='py', help='patcher format')
    ap.add_argument('--json', action='store_true', help='output diff as JSON')
    args = ap.parse_args()

    for p in [args.original, args.patched]:
        if not os.path.isfile(p):
            print(f"  [!] file not found: {p}")
            sys.exit(1)

    result, diffs, orig_hash = analyze(args.original, args.patched, args)

    if args.json:
        print(json.dumps(result, indent=2))
        return

    print(f"\n  {'='*60}")
    print(f"  PATCH BUILDER")
    print(f"  {'='*60}\n")
    print(f"  original: {result['original']['path']}")
    print(f"    size:   {result['original']['size']:,} bytes")
    print(f"    sha256: {result['original']['sha256']}")
    print(f"  patched:  {result['patched']['path']}")
    print(f"    size:   {result['patched']['size']:,} bytes")
    print(f"    sha256: {result['patched']['sha256']}")
    print(f"\n  diffs: {result['diff_count']}\n")

    for d in result['diffs'][:50]:
        print(f"    {d['hex_offset']:>12s}  [{d['size']:>4d} bytes]  {d['classification']}")
        if d['size'] <= 16:
            print(f"    {'':>12s}  {d['original_bytes']} → {d['patched_bytes']}")

    if result['diff_count'] > 50:
        print(f"\n    ... ({result['diff_count'] - 50} more)")

    # generate patcher
    orig_name = os.path.basename(args.original)
    patched_name = os.path.basename(args.patched)

    if args.format == 'bat':
        patcher = gen_bat_patcher(diffs, orig_hash, orig_name)
        ext = '.bat'
    else:
        patcher = gen_python_patcher(diffs, orig_hash, orig_name, patched_name)
        ext = '.py'

    output = args.output or f"patch_{os.path.splitext(orig_name)[0]}{ext}"
    with open(output, 'w', newline='\n') as f:
        f.write(patcher)

    print(f"\n  [+] patcher written: {output}")
    print(f"  [+] {result['diff_count']} patches embedded")
    print()


if __name__ == '__main__':
    main()
