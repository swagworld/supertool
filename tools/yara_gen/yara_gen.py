#!/usr/bin/env python3
"""
yara_gen.py — automatic YARA rule generator for supertool.
Built by Olivia — https://discord.gg/ojailbreaks

Generates YARA rules from binary samples based on unique strings, imports,
section names, byte patterns, rich header, PDB paths, mutexes, and more.

Usage:
    python yara_gen.py sample.exe
    python yara_gen.py sample.exe --name MyMalware_Rule
    python yara_gen.py sample.exe --output rules/sample.yar
    python yara_gen.py sample.exe --strict
    python yara_gen.py sample.exe --json
    python yara_gen.py --dir samples/ --output family.yar
"""

import sys, os, struct, re, json, argparse, hashlib, string

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


def compute_hashes(data):
    return {
        'md5': hashlib.md5(data).hexdigest(),
        'sha256': hashlib.sha256(data).hexdigest(),
        'size': len(data),
    }


def extract_strings(data, min_len=6, max_count=200):
    """Extract printable ASCII and wide strings."""
    ascii_strings = []
    wide_strings = []

    # ASCII
    current = []
    for i, b in enumerate(data):
        if 0x20 <= b < 0x7f:
            current.append(chr(b))
        else:
            if len(current) >= min_len:
                s = ''.join(current)
                ascii_strings.append((i - len(current), s))
            current = []
    if len(current) >= min_len:
        ascii_strings.append((len(data) - len(current), ''.join(current)))

    # Wide (UTF-16LE)
    current = []
    start = 0
    for i in range(0, len(data) - 1, 2):
        c = data[i]
        n = data[i + 1]
        if 0x20 <= c < 0x7f and n == 0:
            if not current:
                start = i
            current.append(chr(c))
        else:
            if len(current) >= min_len:
                wide_strings.append((start, ''.join(current)))
            current = []
    if len(current) >= min_len:
        wide_strings.append((start, ''.join(current)))

    return ascii_strings[:max_count], wide_strings[:max_count]


def score_string(s):
    """Score a string for uniqueness/usefulness in a YARA rule."""
    score = 0
    text = s.lower()

    # high value: URLs, IPs, paths, mutexes, registry
    if re.match(r'https?://', text):
        score += 50
    if re.match(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', text):
        score += 40
    if 'mutex' in text or 'mtx' in text:
        score += 45
    if re.search(r'HKLM|HKCU|HKEY_', s):
        score += 35
    if re.search(r'\\AppData\\|\\Temp\\|\\ProgramData\\|%APPDATA%', s):
        score += 30
    if re.search(r'\.bat|\.ps1|\.vbs|\.cmd|\.exe|\.dll|\.sys', text):
        score += 25
    if re.search(r'schtasks|powershell|cmd\.exe|wscript|cscript|mshta|regsvr32|rundll32', text):
        score += 40

    # medium value: error messages, version strings, PDB paths
    if '.pdb' in text:
        score += 35
    if re.search(r'v\d+\.\d+', text):
        score += 15
    if 'error' in text or 'failed' in text or 'exception' in text:
        score += 10
    if 'bot' in text or 'agent' in text or 'client' in text or 'server' in text:
        score += 15
    if 'password' in text or 'credential' in text or 'token' in text:
        score += 20
    if '@' in text and '.' in text:
        score += 30

    # length bonus
    if len(s) >= 20:
        score += 10
    if len(s) >= 40:
        score += 10

    # penalize common/generic strings
    generic = ['microsoft', 'windows', 'copyright', 'version', 'http://', 'https://www.',
               'this program', 'runtime error', 'visual c++', 'msvcr', 'kernel32',
               'ntdll', 'user32', 'advapi32', '.text', '.data', '.rdata', '.rsrc',
               'padding', 'rich', 'dos mode', 'abcdefgh', '0123456', 'aaaaaaaa']
    for g in generic:
        if g in text:
            score -= 20
            break

    # penalize very short
    if len(s) < 8:
        score -= 10

    return max(score, 0)


def extract_pe_info(data):
    """Extract PE-specific info for rule generation."""
    info = {}
    if len(data) < 0x40 or data[:2] != b'MZ':
        return info

    try:
        pe_off = struct.unpack_from('<I', data, 0x3C)[0]
        if pe_off + 24 > len(data) or data[pe_off:pe_off+4] != b'PE\x00\x00':
            return info

        machine = struct.unpack_from('<H', data, pe_off + 4)[0]
        info['machine'] = {0x14c: 'x86', 0x8664: 'x64', 0x1c0: 'ARM', 0xaa64: 'ARM64'}.get(machine, f'0x{machine:x}')

        num_sections = struct.unpack_from('<H', data, pe_off + 6)[0]
        opt_size = struct.unpack_from('<H', data, pe_off + 20)[0]
        section_start = pe_off + 24 + opt_size

        sections = []
        for i in range(min(num_sections, 96)):
            off = section_start + i * 40
            if off + 40 > len(data):
                break
            name = data[off:off+8].rstrip(b'\x00').decode('ascii', errors='replace')
            sections.append(name)
        info['sections'] = sections

        # imports
        imports = set()
        import_dlls = set()
        # scan for common DLL name patterns
        for m in re.finditer(rb'([a-zA-Z][a-zA-Z0-9_]{2,20}\.dll)\x00', data, re.IGNORECASE):
            dll = m.group(1).decode('ascii', errors='replace').lower()
            import_dlls.add(dll)
        info['import_dlls'] = sorted(import_dlls)

        # PDB path
        for m in re.finditer(rb'([A-Za-z]:\\[\x20-\x7e]+\.pdb)\x00', data):
            info['pdb_path'] = m.group(1).decode('ascii', errors='replace')
            break

        # rich header hash
        rich_start = data.find(b'Rich')
        if rich_start > 0 and rich_start < pe_off:
            info['has_rich_header'] = True
            # extract rich hash (4 bytes after "Rich")
            if rich_start + 8 <= len(data):
                rich_hash = struct.unpack_from('<I', data, rich_start + 4)[0]
                info['rich_hash'] = f'0x{rich_hash:08X}'

        # imphash-like: first 8 import DLLs concatenated
        if import_dlls:
            imp_str = ','.join(sorted(import_dlls)[:8])
            info['import_fingerprint'] = hashlib.md5(imp_str.encode()).hexdigest()[:16]

    except Exception:
        pass

    return info


def find_unique_byte_patterns(data, pattern_len=16, max_patterns=5):
    """Find byte sequences that appear exactly once — good for signatures."""
    patterns = []
    if len(data) < pattern_len:
        return patterns

    # sample at interesting offsets: entry area, after headers, mid-file
    offsets = set()
    if len(data) > 0x200:
        # PE entry point area
        if data[:2] == b'MZ':
            try:
                pe_off = struct.unpack_from('<I', data, 0x3C)[0]
                if pe_off + 0x28 < len(data):
                    entry = struct.unpack_from('<I', data, pe_off + 0x28)[0]
                    # rough raw offset estimate
                    offsets.add(min(entry, len(data) - pattern_len))
            except Exception:
                pass
        # sampled offsets
        for frac in [0.1, 0.2, 0.3, 0.5, 0.7]:
            offsets.add(int(len(data) * frac))

    for off in sorted(offsets):
        if off + pattern_len > len(data):
            continue
        pat = data[off:off + pattern_len]
        # skip all-zeros, all-same, all-0xFF
        if len(set(pat)) < 4:
            continue
        # verify unique
        first = data.find(pat)
        if first == -1:
            continue
        second = data.find(pat, first + 1)
        if second == -1:
            patterns.append({'offset': off, 'hex': pat.hex(), 'bytes': pat})
            if len(patterns) >= max_patterns:
                break

    return patterns


def escape_yara_string(s):
    """Escape a string for YARA rule."""
    out = []
    for c in s:
        if c == '\\':
            out.append('\\\\')
        elif c == '"':
            out.append('\\"')
        elif c == '\n':
            out.append('\\n')
        elif c == '\r':
            out.append('\\r')
        elif c == '\t':
            out.append('\\t')
        else:
            out.append(c)
    return ''.join(out)


def generate_rule(filepath, data, args):
    hashes = compute_hashes(data)
    ascii_strings, wide_strings = extract_strings(data, min_len=args.min_string_len)
    pe_info = extract_pe_info(data)
    byte_patterns = find_unique_byte_patterns(data)

    # score and select best strings
    scored_ascii = [(score_string(s), off, s, 'ascii') for off, s in ascii_strings]
    scored_wide = [(score_string(s), off, s, 'wide') for off, s in wide_strings]
    all_scored = sorted(scored_ascii + scored_wide, key=lambda x: -x[0])

    # deduplicate
    seen = set()
    best_strings = []
    for score, off, s, encoding in all_scored:
        if s.lower() not in seen and score > 0:
            seen.add(s.lower())
            best_strings.append((score, off, s, encoding))
            if len(best_strings) >= args.max_strings:
                break

    # rule name
    if args.name:
        rule_name = args.name
    else:
        base = os.path.splitext(os.path.basename(filepath))[0]
        rule_name = re.sub(r'[^a-zA-Z0-9_]', '_', base)
        if rule_name[0].isdigit():
            rule_name = 'sample_' + rule_name

    # build rule
    lines = []
    lines.append(f'rule {rule_name}')
    lines.append('{')

    # meta
    lines.append('    meta:')
    lines.append(f'        description = "Auto-generated rule for {os.path.basename(filepath)}"')
    lines.append(f'        author = "supertool yara_gen — Built by Olivia"')
    lines.append(f'        date = "{__import__("datetime").date.today().isoformat()}"')
    lines.append(f'        md5 = "{hashes["md5"]}"')
    lines.append(f'        sha256 = "{hashes["sha256"]}"')
    lines.append(f'        filesize = "{hashes["size"]}"')
    if pe_info.get('pdb_path'):
        lines.append(f'        pdb_path = "{escape_yara_string(pe_info["pdb_path"])}"')
    if pe_info.get('rich_hash'):
        lines.append(f'        rich_hash = "{pe_info["rich_hash"]}"')
    if pe_info.get('machine'):
        lines.append(f'        machine = "{pe_info["machine"]}"')

    # strings
    lines.append('')
    lines.append('    strings:')

    str_idx = 0
    for score, off, s, encoding in best_strings:
        tag = f'$s{str_idx}'
        escaped = escape_yara_string(s)
        if encoding == 'wide':
            lines.append(f'        {tag} = "{escaped}" wide  // score:{score} @ 0x{off:X}')
        else:
            lines.append(f'        {tag} = "{escaped}"  // score:{score} @ 0x{off:X}')
        str_idx += 1

    # byte patterns as hex strings
    for i, pat in enumerate(byte_patterns):
        tag = f'$h{i}'
        hex_str = ' '.join(pat['hex'][j:j+2] for j in range(0, len(pat['hex']), 2))
        lines.append(f'        {tag} = {{ {hex_str} }}  // unique @ 0x{pat["offset"]:X}')

    # condition
    lines.append('')
    lines.append('    condition:')

    conditions = []

    # PE check
    if data[:2] == b'MZ':
        conditions.append('uint16(0) == 0x5A4D')

    # filesize range
    size = len(data)
    low = max(1024, size - size // 4)
    high = size + size // 4
    conditions.append(f'filesize > {low} and filesize < {high}')

    # string condition
    total_str = str_idx + len(byte_patterns)
    if total_str > 0:
        if args.strict:
            threshold = max(1, total_str * 3 // 4)
        else:
            threshold = max(1, total_str // 2)

        all_tags = [f'$s{i}' for i in range(str_idx)] + [f'$h{i}' for i in range(len(byte_patterns))]
        tag_list = ', '.join(all_tags)

        if total_str <= 3:
            conditions.append(f'all of ({tag_list})')
        else:
            conditions.append(f'{threshold} of ({tag_list})')

    # section name checks for unusual sections
    unusual_sections = [s for s in pe_info.get('sections', []) if s not in ['.text', '.data', '.rdata', '.rsrc', '.reloc', '.bss', '.idata', '.edata', '.CRT', '.tls']]
    if unusual_sections and len(unusual_sections) <= 3:
        for sec in unusual_sections[:2]:
            pass  # could add pe.sections[x].name but needs pe module import

    if len(conditions) == 1:
        lines.append(f'        {conditions[0]}')
    else:
        lines.append(f'        {conditions[0]} and')
        for c in conditions[1:-1]:
            lines.append(f'        {c} and')
        lines.append(f'        {conditions[-1]}')

    lines.append('}')

    rule_text = '\n'.join(lines) + '\n'

    result = {
        'rule_name': rule_name,
        'rule_text': rule_text,
        'stats': {
            'ascii_strings_found': len(ascii_strings),
            'wide_strings_found': len(wide_strings),
            'strings_in_rule': str_idx,
            'byte_patterns_in_rule': len(byte_patterns),
            'total_conditions': total_str,
            'pe_info': pe_info,
        },
        'hashes': hashes,
    }

    return result


def main():
    ap = argparse.ArgumentParser(description='yara_gen — automatic YARA rule generator. Built by Olivia.')
    ap.add_argument('target', nargs='?', help='sample binary')
    ap.add_argument('--dir', '-d', help='directory of samples (generates combined rule)')
    ap.add_argument('--name', '-n', help='rule name (default: derived from filename)')
    ap.add_argument('--output', '-o', help='output .yar file')
    ap.add_argument('--strict', action='store_true', help='higher match threshold (3/4 instead of 1/2)')
    ap.add_argument('--max-strings', type=int, default=20, help='max strings in rule (default: 20)')
    ap.add_argument('--min-string-len', type=int, default=6, help='min string length (default: 6)')
    ap.add_argument('--json', action='store_true')
    args = ap.parse_args()

    targets = []
    if args.target:
        targets.append(args.target)
    if args.dir:
        if os.path.isdir(args.dir):
            for f in os.listdir(args.dir):
                fp = os.path.join(args.dir, f)
                if os.path.isfile(fp):
                    targets.append(fp)

    if not targets:
        ap.print_help()
        return

    all_rules = []
    for t in targets:
        if not os.path.isfile(t):
            print(f"  [!] skip: {t}")
            continue
        data = open(t, 'rb').read()
        result = generate_rule(t, data, args)
        all_rules.append(result)

    if args.json:
        print(json.dumps(all_rules if len(all_rules) > 1 else all_rules[0], indent=2, default=str))
        return

    combined = []
    for r in all_rules:
        combined.append(r['rule_text'])
        print(f"\n  {'='*60}")
        print(f"  YARA RULE: {r['rule_name']}")
        print(f"  {'='*60}")
        print(f"  strings in rule: {r['stats']['strings_in_rule']}")
        print(f"  byte patterns:   {r['stats']['byte_patterns_in_rule']}")
        print(f"  md5:  {r['hashes']['md5']}")
        print(f"  sha256: {r['hashes']['sha256']}")
        print()
        print(r['rule_text'])

    if args.output:
        header = '// Auto-generated YARA rules — Built by Olivia — https://discord.gg/ojailbreaks\n\n'
        with open(args.output, 'w') as f:
            f.write(header)
            f.write('\n'.join(combined))
        print(f"  [+] written: {args.output} ({len(all_rules)} rule(s))")


if __name__ == '__main__':
    main()
