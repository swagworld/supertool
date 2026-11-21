#!/usr/bin/env python3
"""
obfuscation_detect.py — Cross-platform obfuscation detector for supertool.
Built by Olivia — https://discord.gg/ojailbreaks

Detects obfuscation techniques: control flow flattening, opaque predicates,
dead code insertion, string encryption, import obfuscation, code virtualization,
junk code, metamorphism markers, and .NET/Java obfuscation.

Usage:
    python obfuscation_detect.py target.exe
    python obfuscation_detect.py target.exe --deep
    python obfuscation_detect.py target.apk
    python obfuscation_detect.py target.exe --json
"""

import sys, os, struct, re, json, argparse, hashlib, math

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


def entropy(data):
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    ent = 0.0
    length = len(data)
    for f in freq:
        if f > 0:
            p = f / length
            ent -= p * math.log2(p)
    return round(ent, 3)


def get_pe_sections(data):
    """Extract PE section info."""
    sections = []
    if len(data) < 0x40 or data[:2] != b'MZ':
        return sections
    pe_off = struct.unpack_from('<I', data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off:pe_off+4] != b'PE\x00\x00':
        return sections

    num_sec = struct.unpack_from('<H', data, pe_off + 6)[0]
    opt_size = struct.unpack_from('<H', data, pe_off + 20)[0]
    sec_start = pe_off + 24 + opt_size

    for i in range(min(num_sec, 96)):
        off = sec_start + i * 40
        if off + 40 > len(data):
            break
        name = data[off:off+8].rstrip(b'\x00').decode('ascii', errors='replace')
        vsize = struct.unpack_from('<I', data, off + 8)[0]
        raw_size = struct.unpack_from('<I', data, off + 16)[0]
        raw_ptr = struct.unpack_from('<I', data, off + 20)[0]
        chars = struct.unpack_from('<I', data, off + 36)[0]

        sec_data = data[raw_ptr:raw_ptr+raw_size] if raw_ptr + raw_size <= len(data) else b''
        sections.append({
            'name': name,
            'vsize': vsize,
            'raw_size': raw_size,
            'raw_ptr': raw_ptr,
            'chars': chars,
            'entropy': entropy(sec_data),
            'executable': bool(chars & 0x20000000),
            'writable': bool(chars & 0x80000000),
        })
    return sections


def detect_control_flow_flattening(data, sections):
    """Detect CFF: switch-based dispatch, state variables, loop-back jumps."""
    indicators = []
    score = 0

    for sec in sections:
        if not sec['executable']:
            continue
        sec_data = data[sec['raw_ptr']:sec['raw_ptr']+sec['raw_size']]

        # indirect jump tables (jmp [reg*4+addr] patterns)
        jmp_tables = len(re.findall(rb'\xFF\x24[\x85\x8D\x95\xA5\xB5]', sec_data))
        if jmp_tables > 10:
            score += min(jmp_tables, 50)
            indicators.append(f'{jmp_tables} indirect jump table refs in {sec["name"]}')

        # switch/case dispatchers: cmp + series of je/jne
        cmp_chains = len(re.findall(rb'\x83[\xF8\xF9\xFA\xFB\xFC\xFD\xFE\xFF].\x0F[\x84\x85]', sec_data))
        if cmp_chains > 20:
            score += min(cmp_chains // 2, 40)
            indicators.append(f'{cmp_chains} compare-branch chains in {sec["name"]}')

        # state variable pattern: mov [mem], imm; jmp back
        state_vars = len(re.findall(rb'\xC7[\x05\x45\x85].{4,6}\xE9', sec_data))
        if state_vars > 5:
            score += min(state_vars, 30)
            indicators.append(f'{state_vars} state-variable-then-jump patterns in {sec["name"]}')

    return score, indicators


def detect_opaque_predicates(data, sections):
    """Detect opaque predicates: always-true/false conditions."""
    indicators = []
    score = 0

    for sec in sections:
        if not sec['executable']:
            continue
        sec_data = data[sec['raw_ptr']:sec['raw_ptr']+sec['raw_size']]

        # xor reg, reg; test reg, reg; jnz (always false)
        always_false = len(re.findall(rb'\x33[\xC0\xC9\xD2\xDB\xE4\xED\xF6\xFF]\x85[\xC0\xC9\xD2\xDB]\x0F\x85', sec_data))
        if always_false > 3:
            score += always_false * 5
            indicators.append(f'{always_false} xor-test-jnz opaque predicates')

        # push imm; pop reg; cmp reg, imm; jne (always-true/false known)
        push_pop_cmp = len(re.findall(rb'\x6A.\x58\x3C.\x0F[\x84\x85]', sec_data))
        if push_pop_cmp > 5:
            score += push_pop_cmp * 3
            indicators.append(f'{push_pop_cmp} push-pop-cmp opaque predicates')

    return score, indicators


def detect_dead_code(data, sections):
    """Detect dead code insertion: NOP sleds, unreachable code after ret/jmp."""
    indicators = []
    score = 0

    for sec in sections:
        if not sec['executable']:
            continue
        sec_data = data[sec['raw_ptr']:sec['raw_ptr']+sec['raw_size']]

        # long NOP sequences (>16 bytes)
        nop_sleds = len(re.findall(rb'\x90{16,}', sec_data))
        if nop_sleds > 5:
            score += nop_sleds * 2
            indicators.append(f'{nop_sleds} NOP sleds (>16 bytes)')

        # multi-byte NOPs
        multi_nop = len(re.findall(rb'(\x0F\x1F[\x00\x40\x44\x80\x84]){4,}', sec_data))
        if multi_nop > 3:
            score += multi_nop * 3
            indicators.append(f'{multi_nop} multi-byte NOP sequences')

        # code after unconditional jmp/ret (dead code)
        dead_after_ret = 0
        for m in re.finditer(rb'[\xC3\xC2]\x55\x8B\xEC', sec_data):
            dead_after_ret += 1
        # this is actually function prologues, skip — look for non-prologue code after ret
        for m in re.finditer(rb'\xC3[^\xCC\x00\x90]{4,16}\xC3', sec_data):
            dead_after_ret += 1

        if dead_after_ret > 20:
            score += min(dead_after_ret, 30)
            indicators.append(f'{dead_after_ret} potential dead code blocks after ret')

    return score, indicators


def detect_string_encryption(data, sections):
    """Detect encrypted/obfuscated strings."""
    indicators = []
    score = 0

    # low ratio of printable strings to file size
    printable = 0
    for b in data:
        if 0x20 <= b <= 0x7E:
            printable += 1
    ratio = printable / len(data) if data else 0

    if ratio < 0.05:
        score += 30
        indicators.append(f'very low printable ratio: {ratio:.2%} (strings likely encrypted)')
    elif ratio < 0.15:
        score += 15
        indicators.append(f'low printable ratio: {ratio:.2%} (possible string encryption)')

    # XOR decryption loops in code
    for sec in sections:
        if not sec['executable']:
            continue
        sec_data = data[sec['raw_ptr']:sec['raw_ptr']+sec['raw_size']]

        xor_loops = len(re.findall(rb'\x30[\x00-\x3F]|\x32[\x00-\x3F]', sec_data))
        if xor_loops > 50:
            score += min(xor_loops // 5, 25)
            indicators.append(f'{xor_loops} byte-XOR instructions in {sec["name"]}')

    # stack string construction (mov byte [rbp+xx], imm)
    stack_strings = len(re.findall(rb'\xC6\x45[\x00-\xFF][\x20-\x7E]', data))
    if stack_strings > 30:
        score += min(stack_strings // 3, 25)
        indicators.append(f'{stack_strings} stack string constructions')

    return score, indicators


def detect_import_obfuscation(data):
    """Detect import hiding: GetProcAddress, LoadLibrary, hash-based resolution."""
    indicators = []
    score = 0

    gpa_count = len(re.findall(rb'GetProcAddress', data))
    ll_count = len(re.findall(rb'LoadLibrary[AW]', data))

    if gpa_count > 20:
        score += min(gpa_count, 30)
        indicators.append(f'{gpa_count} GetProcAddress calls (dynamic import resolution)')

    if ll_count > 10:
        score += min(ll_count, 20)
        indicators.append(f'{ll_count} LoadLibrary calls')

    # hash-based import: ror/add pattern
    hash_resolve = len(re.findall(rb'\xC1[\xC0-\xCF]\x0D\x03', data))
    if hash_resolve > 3:
        score += hash_resolve * 10
        indicators.append(f'{hash_resolve} ROR13+ADD patterns (API hashing)')

    # LdrGetProcedureAddress (ntdll direct)
    if b'LdrGetProcedureAddress' in data:
        score += 10
        indicators.append('LdrGetProcedureAddress (ntdll-level import resolution)')

    return score, indicators


def detect_virtualization(data, sections):
    """Detect code virtualization (VMProtect, Themida VM, custom)."""
    indicators = []
    score = 0

    # VMProtect markers
    vmp_markers = [b'.vmp0', b'.vmp1', b'VMProtect', b'vmp_']
    for marker in vmp_markers:
        if marker in data:
            score += 40
            indicators.append(f'VMProtect marker: {marker.decode("ascii", errors="replace")}')

    # Themida markers
    themida_markers = [b'Themida', b'WinLicense', b'.themida', b'.winlice']
    for marker in themida_markers:
        if marker in data:
            score += 40
            indicators.append(f'Themida/WinLicense marker: {marker.decode("ascii", errors="replace")}')

    # Generic VM handler patterns: large switch on bytecode
    for sec in sections:
        if not sec['executable']:
            continue
        # high entropy in executable section = possible VM bytecode
        if sec['entropy'] > 6.8:
            score += 15
            indicators.append(f'{sec["name"]} entropy {sec["entropy"]} (possible VM bytecode)')

        # VM dispatch: movzx + jmp [reg*4+table]
        sec_data = data[sec['raw_ptr']:sec['raw_ptr']+sec['raw_size']]
        vm_dispatch = len(re.findall(rb'\x0F\xB6[\x00-\x3F]\xFF\x24', sec_data))
        if vm_dispatch > 3:
            score += vm_dispatch * 10
            indicators.append(f'{vm_dispatch} VM dispatch patterns (movzx+indirect jmp)')

    # Obsidium
    if b'.obsidium' in data or b'Obsidium' in data:
        score += 35
        indicators.append('Obsidium protection detected')

    # Code Virtualizer
    if b'CodeVirtualizer' in data or b'.cv' in data[:0x400]:
        score += 35
        indicators.append('Code Virtualizer marker')

    return score, indicators


def detect_dotnet_obfuscation(data):
    """Detect .NET-specific obfuscation."""
    indicators = []
    score = 0

    if b'_CorExeMain' not in data and b'_CorDllMain' not in data:
        return 0, []

    # ConfuserEx
    if b'ConfuserEx' in data or b'Confuser' in data:
        score += 30
        indicators.append('ConfuserEx detected')

    # .NET Reactor
    if b'.NET Reactor' in data or b'Eziriz' in data:
        score += 30
        indicators.append('.NET Reactor detected')

    # Dotfuscator
    if b'Dotfuscator' in data or b'PreEmptive' in data:
        score += 20
        indicators.append('Dotfuscator detected')

    # Babel
    if b'Babel' in data:
        score += 20
        indicators.append('Babel obfuscator detected')

    # CryptoObfuscator
    if b'CryptoObfuscator' in data:
        score += 25
        indicators.append('CryptoObfuscator detected')

    # SmartAssembly
    if b'SmartAssembly' in data or b'{SmartAssembly}' in data:
        score += 20
        indicators.append('SmartAssembly detected')

    # Agile.NET / CliSecure
    if b'Agile.NET' in data or b'CliSecure' in data:
        score += 25
        indicators.append('Agile.NET / CliSecure detected')

    # ILProtector
    if b'ILProtector' in data:
        score += 25
        indicators.append('ILProtector detected')

    # generic: unprintable method/type names
    weird_names = len(re.findall(rb'[\x01-\x1F]{3,}', data))
    if weird_names > 100:
        score += 15
        indicators.append(f'{weird_names} unprintable name sequences (renamed symbols)')

    return score, indicators


def detect_metamorphism(data, sections):
    """Detect metamorphic/polymorphic engine indicators."""
    indicators = []
    score = 0

    for sec in sections:
        if not sec['executable']:
            continue
        sec_data = data[sec['raw_ptr']:sec['raw_ptr']+sec['raw_size']]

        # self-modifying code: write to own code section
        if sec['writable'] and sec['executable']:
            score += 20
            indicators.append(f'{sec["name"]} is RWX (self-modifying code)')

        # register shuffling: many xchg/mov between regs
        reg_shuffle = len(re.findall(rb'[\x87\x86][\xC0-\xFF]', sec_data))
        if reg_shuffle > 50:
            score += min(reg_shuffle // 5, 20)
            indicators.append(f'{reg_shuffle} register exchange instructions')

        # instruction substitution: lea reg,[reg+0] instead of nop
        lea_nop = len(re.findall(rb'\x8D[\x40\x49\x52\x5B\x64\x6D\x76\x7F]\x00', sec_data))
        if lea_nop > 20:
            score += min(lea_nop // 2, 15)
            indicators.append(f'{lea_nop} LEA-as-NOP substitutions')

    return score, indicators


def classify_obfuscation(scores):
    total = sum(scores.values())
    if total == 0:
        return 'none', 'no obfuscation detected'
    elif total < 30:
        return 'minimal', 'basic obfuscation — standard tools should handle'
    elif total < 80:
        return 'moderate', 'moderate obfuscation — may need deobfuscation passes'
    elif total < 150:
        return 'heavy', 'heavily obfuscated — manual analysis + tool chain needed'
    else:
        return 'extreme', 'extreme obfuscation / virtualization — expect significant RE effort'


def analyze(filepath, args):
    data = open(filepath, 'rb').read()

    r = {
        'filepath': filepath,
        'size': len(data),
        'md5': hashlib.md5(data).hexdigest(),
        'sha256': hashlib.sha256(data).hexdigest(),
        'entropy': entropy(data),
    }

    sections = get_pe_sections(data)
    r['is_pe'] = len(sections) > 0

    scores = {}
    all_indicators = {}

    s, ind = detect_control_flow_flattening(data, sections)
    scores['control_flow_flattening'] = s
    all_indicators['control_flow_flattening'] = ind

    s, ind = detect_opaque_predicates(data, sections)
    scores['opaque_predicates'] = s
    all_indicators['opaque_predicates'] = ind

    s, ind = detect_dead_code(data, sections)
    scores['dead_code'] = s
    all_indicators['dead_code'] = ind

    s, ind = detect_string_encryption(data, sections)
    scores['string_encryption'] = s
    all_indicators['string_encryption'] = ind

    s, ind = detect_import_obfuscation(data)
    scores['import_obfuscation'] = s
    all_indicators['import_obfuscation'] = ind

    s, ind = detect_virtualization(data, sections)
    scores['virtualization'] = s
    all_indicators['virtualization'] = ind

    s, ind = detect_dotnet_obfuscation(data)
    scores['dotnet_obfuscation'] = s
    all_indicators['dotnet_obfuscation'] = ind

    if args.deep:
        s, ind = detect_metamorphism(data, sections)
        scores['metamorphism'] = s
        all_indicators['metamorphism'] = ind

    r['scores'] = scores
    r['total_score'] = sum(scores.values())

    # filter to non-empty categories
    r['indicators'] = {k: v for k, v in all_indicators.items() if v}

    level, description = classify_obfuscation(scores)
    r['obfuscation_level'] = level
    r['obfuscation_summary'] = description

    # section entropy analysis
    r['sections'] = []
    for sec in sections:
        r['sections'].append({
            'name': sec['name'],
            'entropy': sec['entropy'],
            'rwx': sec['writable'] and sec['executable'],
            'size': sec['raw_size'],
        })

    return r


def print_result(r, args):
    if args.json:
        print(json.dumps(r, indent=2))
        return

    print(f"\n  {'='*70}")
    print(f"  OBFUSCATION ANALYSIS: {os.path.basename(r['filepath'])}")
    print(f"  {'='*70}\n")
    print(f"  file:         {r['filepath']}")
    print(f"  size:         {r['size']:,} bytes")
    print(f"  entropy:      {r['entropy']}")
    print(f"  obfuscation:  {r['obfuscation_level'].upper()}")
    print(f"  summary:      {r['obfuscation_summary']}")
    print(f"  total score:  {r['total_score']}")

    if r.get('scores'):
        print(f"\n  --- TECHNIQUE SCORES ---\n")
        for technique, score in sorted(r['scores'].items(), key=lambda x: -x[1]):
            if score > 0:
                bar = '#' * min(score // 2, 30)
                print(f"    {technique:<30s}  {score:>4d}  {bar}")

    if r.get('sections'):
        print(f"\n  --- SECTION ENTROPY ---\n")
        for sec in r['sections']:
            flags = ' [RWX!]' if sec['rwx'] else ''
            high = ' [HIGH]' if sec['entropy'] > 6.8 else ''
            print(f"    {sec['name']:<12s}  {sec['entropy']:.3f}  {sec['size']:>10,}B{flags}{high}")

    if r.get('indicators'):
        print(f"\n  --- INDICATORS ---\n")
        for category, inds in r['indicators'].items():
            print(f"  [{category}]")
            for ind in inds:
                print(f"    - {ind}")
            print()

    print()


def main():
    ap = argparse.ArgumentParser(description='obfuscation_detect — obfuscation analyzer. Built by Olivia.')
    ap.add_argument('target', help='binary to analyze')
    ap.add_argument('--deep', action='store_true', help='include metamorphism detection')
    ap.add_argument('--json', action='store_true')
    args = ap.parse_args()

    if not os.path.isfile(args.target):
        print(f"  [!] file not found: {args.target}")
        sys.exit(1)

    result = analyze(args.target, args)
    print_result(result, args)


if __name__ == '__main__':
    main()
