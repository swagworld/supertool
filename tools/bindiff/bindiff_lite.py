#!/usr/bin/env python3
"""
bindiff_lite.py — binary diff tool for supertool.
Built by Olivia — https://discord.gg/ojailbreaks

Compare two PE files byte-by-byte. Find patched bytes, section changes,
import differences. Useful for patch analysis and update diffing.

Usage:
    python bindiff_lite.py original.exe patched.exe
    python bindiff_lite.py original.exe patched.exe --json
    python bindiff_lite.py original.exe patched.exe --context 16
    python bindiff_lite.py original.exe patched.exe --max-diffs 100
"""

import sys, os, struct, hashlib, json, argparse, math

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


def file_info(path):
    data = open(path, 'rb').read()
    return {
        'path': path,
        'size': len(data),
        'md5': hashlib.md5(data).hexdigest(),
        'sha256': hashlib.sha256(data).hexdigest(),
        'data': data,
    }


def find_diffs(data_a, data_b, max_diffs=500):
    diffs = []
    min_len = min(len(data_a), len(data_b))
    in_diff = False
    diff_start = 0
    diff_bytes_a = bytearray()
    diff_bytes_b = bytearray()

    for i in range(min_len):
        if data_a[i] != data_b[i]:
            if not in_diff:
                diff_start = i
                diff_bytes_a = bytearray()
                diff_bytes_b = bytearray()
                in_diff = True
            diff_bytes_a.append(data_a[i])
            diff_bytes_b.append(data_b[i])
        else:
            if in_diff:
                diffs.append({
                    'offset': diff_start,
                    'length': len(diff_bytes_a),
                    'original': diff_bytes_a.hex(),
                    'patched': diff_bytes_b.hex(),
                })
                in_diff = False
                if len(diffs) >= max_diffs:
                    break

    if in_diff:
        diffs.append({
            'offset': diff_start,
            'length': len(diff_bytes_a),
            'original': diff_bytes_a.hex(),
            'patched': diff_bytes_b.hex(),
        })

    return diffs


def parse_sections(data):
    if len(data) < 64 or data[:2] != b'MZ':
        return []
    pe_off = struct.unpack_from('<I', data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b'PE\x00\x00':
        return []
    nsec = struct.unpack_from('<H', data, pe_off + 6)[0]
    optsz = struct.unpack_from('<H', data, pe_off + 20)[0]
    sec_off = pe_off + 24 + optsz
    sections = []
    for i in range(nsec):
        s = sec_off + i * 40
        if s + 40 > len(data):
            break
        name = data[s:s + 8].rstrip(b'\x00').decode('ascii', errors='replace')
        vs, va, rs, ra = struct.unpack_from('<IIII', data, s + 8)
        sections.append({'name': name, 'vaddr': va, 'vsize': vs, 'raddr': ra, 'rsize': rs})
    return sections


def offset_to_section(offset, sections):
    for s in sections:
        if s['raddr'] <= offset < s['raddr'] + s['rsize']:
            return s['name']
    return 'header' if offset < (sections[0]['raddr'] if sections else 0x200) else 'overlay'


def classify_diff(diff, sections_a):
    sec = offset_to_section(diff['offset'], sections_a)
    orig = bytes.fromhex(diff['original'])
    patched = bytes.fromhex(diff['patched'])

    # detect common patterns
    patterns = []
    if diff['length'] <= 6:
        if orig == b'\x74' or orig == b'\x0f\x84':
            patterns.append('JZ→patched')
        if orig == b'\x75' or orig == b'\x0f\x85':
            patterns.append('JNZ→patched')
        if patched == b'\xeb':
            patterns.append('→JMP (unconditional)')
        if patched == b'\x90' * diff['length']:
            patterns.append('→NOP')
        if patched == b'\x74':
            patterns.append('→JZ')
        if patched == b'\x75':
            patterns.append('→JNZ')
        if orig == b'\xe8' or orig[0:1] == b'\xe8':
            patterns.append('CALL patched')
        if patched == b'\xc3':
            patterns.append('→RET')
        if patched == b'\x31\xc0\xc3' or patched == b'\x33\xc0\xc3':
            patterns.append('→return 0')
        if patched == b'\xb8\x01\x00\x00\x00\xc3':
            patterns.append('→return 1')

    return sec, patterns


def parse_imports(data):
    if len(data) < 64 or data[:2] != b'MZ':
        return {}
    pe_off = struct.unpack_from('<I', data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b'PE\x00\x00':
        return {}
    magic = struct.unpack_from('<H', data, pe_off + 24)[0]
    is_64 = magic == 0x20B
    imp_rva_off = pe_off + (24 + 104) if not is_64 else pe_off + (24 + 120)
    if imp_rva_off + 8 > len(data):
        return {}
    imp_rva, imp_size = struct.unpack_from('<II', data, imp_rva_off)
    if not imp_rva or not imp_size:
        return {}
    sections = parse_sections(data)
    def rva_to_raw(rva):
        for s in sections:
            if s['vaddr'] <= rva < s['vaddr'] + s['vsize']:
                return rva - s['vaddr'] + s['raddr']
        return rva
    imports = {}
    off = rva_to_raw(imp_rva)
    while off + 20 <= len(data):
        ilt_rva, ts, fc, name_rva, iat_rva = struct.unpack_from('<IIIII', data, off)
        if not name_rva:
            break
        name_off = rva_to_raw(name_rva)
        if name_off < len(data):
            dll = data[name_off:name_off + 128].split(b'\x00', 1)[0].decode('ascii', errors='replace').lower()
            imports.setdefault(dll, [])
            thunk_rva = ilt_rva if ilt_rva else iat_rva
            if thunk_rva:
                t_off = rva_to_raw(thunk_rva)
                entry_size = 8 if is_64 else 4
                for _ in range(500):
                    if t_off + entry_size > len(data):
                        break
                    val = struct.unpack_from('<Q' if is_64 else '<I', data, t_off)[0]
                    if not val:
                        break
                    ordinal_flag = 1 << (63 if is_64 else 31)
                    if val & ordinal_flag:
                        imports[dll].append(f"ord_{val & 0xFFFF}")
                    else:
                        hint_off = rva_to_raw(val & 0x7FFFFFFF)
                        if hint_off + 2 < len(data):
                            fname = data[hint_off + 2:hint_off + 130].split(b'\x00', 1)[0].decode('ascii', errors='replace')
                            imports[dll].append(fname)
                    t_off += entry_size
        off += 20
    return imports


def extract_strings(data, min_len=6):
    import re
    return set(s.decode('ascii') for s in re.findall(rb'[\x20-\x7e]{' + str(min_len).encode() + rb',}', data))


def find_functions(data, sections):
    funcs = []
    for sec in sections:
        if not (sec.get('name', '') in ('.text', 'CODE', '.code') or sec['raddr'] < 0x1000):
            continue
        start = sec['raddr']
        end = min(start + sec['rsize'], len(data))
        i = start
        while i < end - 3:
            if data[i] == 0x55 and data[i + 1] == 0x8B and data[i + 2] == 0xEC:
                func_start = i
                j = i + 3
                while j < end - 1 and j < i + 0x10000:
                    if data[j] == 0xC3 or data[j] == 0xC2:
                        func_end = j + 1
                        if data[j] == 0xC2:
                            func_end += 2
                        func_data = data[func_start:func_end]
                        func_hash = hashlib.md5(func_data).hexdigest()
                        funcs.append({
                            'offset': func_start,
                            'size': func_end - func_start,
                            'hash': func_hash,
                            'section': sec['name'],
                        })
                        i = func_end
                        break
                    j += 1
                else:
                    i += 1
            elif i + 4 < end and data[i] == 0x48 and data[i + 1] == 0x89 and data[i + 2] == 0x5C and data[i + 3] == 0x24:
                func_start = i
                j = i + 4
                while j < end - 1 and j < i + 0x10000:
                    if data[j] == 0xC3:
                        func_end = j + 1
                        func_data = data[func_start:func_end]
                        func_hash = hashlib.md5(func_data).hexdigest()
                        funcs.append({
                            'offset': func_start,
                            'size': func_end - func_start,
                            'hash': func_hash,
                            'section': sec['name'],
                        })
                        i = func_end
                        break
                    j += 1
                else:
                    i += 1
            else:
                i += 1
    return funcs


def compare(file_a, file_b, args):
    info_a = file_info(file_a)
    info_b = file_info(file_b)

    r = {
        'original': {'path': file_a, 'size': info_a['size'], 'md5': info_a['md5'], 'sha256': info_a['sha256']},
        'patched': {'path': file_b, 'size': info_b['size'], 'md5': info_b['md5'], 'sha256': info_b['sha256']},
        'same': info_a['sha256'] == info_b['sha256'],
        'size_delta': info_b['size'] - info_a['size'],
    }

    if r['same']:
        print("  files are identical")
        if args.json:
            print(json.dumps(r, indent=2))
        return r

    sections_a = parse_sections(info_a['data'])
    sections_b = parse_sections(info_b['data'])

    # section diff
    sec_changes = []
    names_a = {s['name'] for s in sections_a}
    names_b = {s['name'] for s in sections_b}
    for name in names_b - names_a:
        sec_changes.append(f"added section: {name}")
    for name in names_a - names_b:
        sec_changes.append(f"removed section: {name}")
    for sa in sections_a:
        for sb in sections_b:
            if sa['name'] == sb['name']:
                if sa['rsize'] != sb['rsize']:
                    sec_changes.append(f"{sa['name']}: size {sa['rsize']:x} → {sb['rsize']:x}")
                if sa['vsize'] != sb['vsize']:
                    sec_changes.append(f"{sa['name']}: vsize {sa['vsize']:x} → {sb['vsize']:x}")
    r['section_changes'] = sec_changes

    # byte diffs
    diffs = find_diffs(info_a['data'], info_b['data'], max_diffs=args.max_diffs)
    r['diff_count'] = len(diffs)
    r['total_bytes_changed'] = sum(d['length'] for d in diffs)

    classified = []
    for d in diffs:
        sec, patterns = classify_diff(d, sections_a)
        d['section'] = sec
        d['patterns'] = patterns
        classified.append(d)
    r['diffs'] = classified

    # section breakdown
    by_section = {}
    for d in classified:
        by_section.setdefault(d['section'], {'count': 0, 'bytes': 0})
        by_section[d['section']]['count'] += 1
        by_section[d['section']]['bytes'] += d['length']
    r['by_section'] = by_section

    # function-level matching
    if args.functions:
        funcs_a = find_functions(info_a['data'], sections_a)
        funcs_b = find_functions(info_b['data'], sections_b)
        hashes_a = {f['hash']: f for f in funcs_a}
        hashes_b = {f['hash']: f for f in funcs_b}
        matched = set(hashes_a.keys()) & set(hashes_b.keys())
        only_a = set(hashes_a.keys()) - set(hashes_b.keys())
        only_b = set(hashes_b.keys()) - set(hashes_a.keys())
        r['functions'] = {
            'total_a': len(funcs_a), 'total_b': len(funcs_b),
            'matched': len(matched), 'changed_a': len(only_a), 'new_b': len(only_b),
            'changed': [{'offset': hashes_a[h]['offset'], 'size': hashes_a[h]['size']} for h in sorted(only_a)[:50]],
            'new': [{'offset': hashes_b[h]['offset'], 'size': hashes_b[h]['size']} for h in sorted(only_b)[:50]],
        }

    # import diff
    imports_a = parse_imports(info_a['data'])
    imports_b = parse_imports(info_b['data'])
    imp_added = {}
    imp_removed = {}
    for dll in set(list(imports_a.keys()) + list(imports_b.keys())):
        a_set = set(imports_a.get(dll, []))
        b_set = set(imports_b.get(dll, []))
        added = b_set - a_set
        removed = a_set - b_set
        if added:
            imp_added[dll] = sorted(added)
        if removed:
            imp_removed[dll] = sorted(removed)
    if imp_added or imp_removed:
        r['import_changes'] = {'added': imp_added, 'removed': imp_removed}

    # string diff
    if args.strings:
        strs_a = extract_strings(info_a['data'])
        strs_b = extract_strings(info_b['data'])
        new_strs = sorted(strs_b - strs_a)[:100]
        removed_strs = sorted(strs_a - strs_b)[:100]
        if new_strs or removed_strs:
            r['string_changes'] = {'added': new_strs, 'removed': removed_strs}

    if not args.json:
        print_result(r, info_a, info_b, args)
    else:
        for d in r['diffs']:
            if len(d['original']) > 64:
                d['original'] = d['original'][:64] + '...'
                d['patched'] = d['patched'][:64] + '...'
        print(json.dumps(r, indent=2))

    return r


def print_result(r, info_a, info_b, args):
    print(f"\n  {'='*60}")
    print(f"  BINARY DIFF")
    print(f"  {'='*60}\n")
    print(f"  original: {r['original']['path']}")
    print(f"  patched:  {r['patched']['path']}")
    print(f"  size:     {r['original']['size']:,} → {r['patched']['size']:,} (delta: {r['size_delta']:+,})")
    print(f"  md5 A:    {r['original']['md5']}")
    print(f"  md5 B:    {r['patched']['md5']}")

    if r.get('section_changes'):
        print(f"\n  --- section changes ---")
        for c in r['section_changes']:
            print(f"    {c}")

    print(f"\n  --- byte diffs ({r['diff_count']} regions, {r['total_bytes_changed']} bytes) ---")

    if r.get('by_section'):
        print(f"\n  by section:")
        for sec, info in sorted(r['by_section'].items()):
            print(f"    {sec:<12s}  {info['count']:>4} diffs  {info['bytes']:>6} bytes")

    print(f"\n  {'offset':<12s}  {'len':>4s}  {'section':<10s}  {'original':<20s}  {'patched':<20s}  pattern")
    print(f"  {'-'*12}  {'-'*4}  {'-'*10}  {'-'*20}  {'-'*20}  {'-'*15}")

    ctx = args.context
    for d in r['diffs'][:100]:
        orig_hex = d['original'][:ctx * 2]
        patch_hex = d['patched'][:ctx * 2]
        if len(d['original']) > ctx * 2:
            orig_hex += '..'
            patch_hex += '..'
        pat = ', '.join(d['patterns']) if d['patterns'] else ''
        print(f"  0x{d['offset']:08x}  {d['length']:>4}  {d['section']:<10s}  {orig_hex:<20s}  {patch_hex:<20s}  {pat}")

    if r['diff_count'] > 100:
        print(f"\n  ... ({r['diff_count'] - 100} more diffs)")

    if r.get('functions'):
        fn = r['functions']
        print(f"\n  --- function matching ---")
        print(f"  original: {fn['total_a']} functions")
        print(f"  patched:  {fn['total_b']} functions")
        print(f"  matched:  {fn['matched']}  changed: {fn['changed_a']}  new: {fn['new_b']}")
        if fn['changed']:
            print(f"\n  changed functions (in original):")
            for f in fn['changed'][:20]:
                print(f"    0x{f['offset']:08x}  ({f['size']} bytes)")
        if fn['new']:
            print(f"\n  new functions (in patched):")
            for f in fn['new'][:20]:
                print(f"    0x{f['offset']:08x}  ({f['size']} bytes)")

    if r.get('import_changes'):
        ic = r['import_changes']
        print(f"\n  --- import changes ---")
        if ic['added']:
            print(f"  added:")
            for dll, funcs in sorted(ic['added'].items()):
                for fn in funcs:
                    print(f"    + {dll}!{fn}")
        if ic['removed']:
            print(f"  removed:")
            for dll, funcs in sorted(ic['removed'].items()):
                for fn in funcs:
                    print(f"    - {dll}!{fn}")

    if r.get('string_changes'):
        sc = r['string_changes']
        print(f"\n  --- string changes ---")
        if sc['added']:
            print(f"  new strings ({len(sc['added'])}):")
            for s in sc['added'][:30]:
                print(f"    + {s[:80]}")
        if sc['removed']:
            print(f"  removed strings ({len(sc['removed'])}):")
            for s in sc['removed'][:30]:
                print(f"    - {s[:80]}")
    print()


def main():
    ap = argparse.ArgumentParser(description='bindiff_lite — binary diff. Built by Olivia.')
    ap.add_argument('original', help='original file')
    ap.add_argument('patched', help='patched file')
    ap.add_argument('--json', action='store_true')
    ap.add_argument('--context', type=int, default=16, help='hex bytes to show per diff')
    ap.add_argument('--max-diffs', type=int, default=500, help='max diff regions')
    ap.add_argument('--functions', '-f', action='store_true', help='function-level matching (prologue scan + hash)')
    ap.add_argument('--strings', '-s', action='store_true', help='diff extracted strings')
    args = ap.parse_args()

    for f in [args.original, args.patched]:
        if not os.path.isfile(f):
            print(f"  [!] file not found: {f}")
            sys.exit(1)

    compare(args.original, args.patched, args)


if __name__ == '__main__':
    main()
