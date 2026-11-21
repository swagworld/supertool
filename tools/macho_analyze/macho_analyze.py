#!/usr/bin/env python3
"""
macho_analyze.py — macOS Mach-O binary analyzer for supertool.
Built by Olivia — https://discord.gg/ojailbreaks

Analyzes Mach-O binaries: header, load commands, segments, sections,
symbols, imports, code signing, entitlements, FAT/Universal detection.

Usage:
    python macho_analyze.py target
    python macho_analyze.py target.dylib --json
    python macho_analyze.py target --symbols
    python macho_analyze.py target --entitlements
"""

import sys, os, struct, json, argparse, hashlib, math

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


# Mach-O constants
MH_MAGIC_32 = 0xFEEDFACE
MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_32 = 0xCEFAEDFE
MH_CIGAM_64 = 0xCFFAEDFE
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA

CPU_TYPE = {
    1: 'VAX', 6: 'MC680x0', 7: 'x86', 0x01000007: 'x86_64',
    10: 'MC98000', 11: 'HPPA', 12: 'ARM', 0x0100000C: 'ARM64',
    0x0200000C: 'ARM64_32', 13: 'MC88000', 14: 'SPARC', 15: 'i860',
    18: 'PowerPC', 0x01000012: 'PowerPC64',
}

FILE_TYPE = {
    1: 'OBJECT', 2: 'EXECUTE', 3: 'FVMLIB', 4: 'CORE', 5: 'PRELOAD',
    6: 'DYLIB', 7: 'DYLINKER', 8: 'BUNDLE', 9: 'DYLIB_STUB',
    10: 'DSYM', 11: 'KEXT_BUNDLE', 12: 'FILESET',
}

LC_NAMES = {
    0x1: 'SEGMENT', 0x2: 'SYMTAB', 0x4: 'THREAD', 0x5: 'UNIXTHREAD',
    0xB: 'DYSYMTAB', 0xC: 'LOAD_DYLIB', 0xD: 'ID_DYLIB',
    0xE: 'LOAD_DYLINKER', 0xF: 'ID_DYLINKER',
    0x19: 'SEGMENT_64', 0x1D: 'ID_DYLIB',
    0x22: 'DYLD_INFO', 0x24: 'VERSION_MIN_MACOSX',
    0x25: 'VERSION_MIN_IPHONEOS', 0x26: 'FUNCTION_STARTS',
    0x27: 'DYLD_ENVIRONMENT', 0x28: 'MAIN',
    0x29: 'DATA_IN_CODE', 0x2A: 'SOURCE_VERSION',
    0x2B: 'DYLIB_CODE_SIGN_DRS',
    0x32: 'BUILD_VERSION', 0x33: 'DYLD_EXPORTS_TRIE',
    0x34: 'DYLD_CHAINED_FIXUPS',
    0x80000022: 'DYLD_INFO_ONLY',
    0x80000028: 'MAIN',
    0x8000001D: 'LOAD_WEAK_DYLIB',
    0x8000001F: 'REEXPORT_DYLIB',
    0x80000018: 'LOAD_UPWARD_DYLIB',
}
# code signature
LC_CODE_SIGNATURE = 0x1D
LC_NAMES[LC_CODE_SIGNATURE] = 'CODE_SIGNATURE'
LC_NAMES[0x80000002] = 'RPATH'
LC_NAMES[0x2E] = 'LINKER_OPTION'
LC_NAMES[0x2F] = 'LINKER_OPTIMIZATION_HINT'

FLAGS = {
    0x1: 'NOUNDEFS', 0x2: 'INCRLINK', 0x4: 'DYLDLINK', 0x8: 'BINDATLOAD',
    0x10: 'PREBOUND', 0x20: 'SPLIT_SEGS', 0x80: 'TWOLEVEL',
    0x100: 'FORCE_FLAT', 0x200: 'NOMULTIDEFS', 0x400: 'NOFIXPREBINDING',
    0x800: 'PREBINDABLE', 0x1000: 'ALLMODSBOUND', 0x2000: 'SUBSECTIONS_VIA_SYMBOLS',
    0x4000: 'CANONICAL', 0x8000: 'WEAK_DEFINES', 0x10000: 'BINDS_TO_WEAK',
    0x20000: 'ALLOW_STACK_EXECUTION', 0x40000: 'ROOT_SAFE',
    0x80000: 'SETUID_SAFE', 0x100000: 'NO_REEXPORTED_DYLIBS',
    0x200000: 'PIE', 0x400000: 'DEAD_STRIPPABLE_DYLIB',
    0x800000: 'HAS_TLV_DESCRIPTORS', 0x1000000: 'NO_HEAP_EXECUTION',
    0x2000000: 'APP_EXTENSION_SAFE', 0x4000000: 'NLIST_OUTOFSYNC_WITH_DYLDINFO',
    0x8000000: 'SIM_SUPPORT', 0x80000000: 'DYLIB_IN_CACHE',
}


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


def read_cstring(data, offset):
    if offset >= len(data):
        return ''
    end = data.find(b'\x00', offset)
    if end == -1:
        return data[offset:offset+256].decode('ascii', errors='replace')
    return data[offset:end].decode('ascii', errors='replace')


def parse_macho(data, offset, args):
    """Parse a single Mach-O binary starting at offset."""
    r = {}

    magic = struct.unpack_from('<I', data, offset)[0]
    is64 = magic in (MH_MAGIC_64, MH_CIGAM_64)
    is_swap = magic in (MH_CIGAM_32, MH_CIGAM_64)
    fmt = '>' if is_swap else '<'

    # header
    if is64:
        _, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, _ = \
            struct.unpack_from(f'{fmt}IiIIIIII', data, offset)
        hdr_size = 32
    else:
        _, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags = \
            struct.unpack_from(f'{fmt}IiIIIII', data, offset)
        hdr_size = 28

    r['cpu_type'] = CPU_TYPE.get(cputype, f'0x{cputype:X}')
    r['file_type'] = FILE_TYPE.get(filetype, f'{filetype}')
    r['ncmds'] = ncmds
    r['is_64'] = is64

    flag_list = [name for bit, name in FLAGS.items() if flags & bit]
    r['flags'] = flag_list
    r['pie'] = 'PIE' in flag_list
    r['allow_stack_exec'] = 'ALLOW_STACK_EXECUTION' in flag_list

    # load commands
    load_commands = []
    segments = []
    dylibs = []
    rpaths = []
    entry_point = None
    code_sig_offset = 0
    code_sig_size = 0

    cmd_offset = offset + hdr_size
    for i in range(min(ncmds, 512)):
        if cmd_offset + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from(f'{fmt}II', data, cmd_offset)
        cmd_name = LC_NAMES.get(cmd, f'0x{cmd:X}')

        lc = {'cmd': cmd_name, 'size': cmdsize}

        # SEGMENT / SEGMENT_64
        if cmd in (0x1, 0x19):
            if cmd == 0x19:  # 64
                segname = data[cmd_offset+8:cmd_offset+24].rstrip(b'\x00').decode('ascii', errors='replace')
                vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, seg_flags = \
                    struct.unpack_from(f'{fmt}QQQQIIII', data, cmd_offset + 24)
            else:  # 32
                segname = data[cmd_offset+8:cmd_offset+24].rstrip(b'\x00').decode('ascii', errors='replace')
                vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, seg_flags = \
                    struct.unpack_from(f'{fmt}IIIIIIII', data, cmd_offset + 24)

            prot_str = ''
            if initprot & 1: prot_str += 'R'
            if initprot & 2: prot_str += 'W'
            if initprot & 4: prot_str += 'X'

            seg = {
                'name': segname,
                'vmaddr': f'0x{vmaddr:X}',
                'vmsize': vmsize,
                'fileoff': fileoff,
                'filesize': filesize,
                'prot': prot_str,
                'nsects': nsects,
                'sections': [],
            }

            # parse sections
            if cmd == 0x19:
                sec_off = cmd_offset + 72
                sec_size = 80
            else:
                sec_off = cmd_offset + 56
                sec_size = 68

            for j in range(min(nsects, 256)):
                so = sec_off + j * sec_size
                if so + sec_size > len(data):
                    break
                sectname = data[so:so+16].rstrip(b'\x00').decode('ascii', errors='replace')
                if cmd == 0x19:
                    sec_addr, sec_sz = struct.unpack_from(f'{fmt}QQ', data, so + 32)
                    sec_offset = struct.unpack_from(f'{fmt}I', data, so + 48)[0]
                else:
                    sec_addr, sec_sz = struct.unpack_from(f'{fmt}II', data, so + 32)
                    sec_offset = struct.unpack_from(f'{fmt}I', data, so + 40)[0]

                sec_ent = 0.0
                if sec_sz > 0 and sec_offset + sec_sz <= len(data):
                    sec_ent = entropy(data[sec_offset:sec_offset + sec_sz])

                seg['sections'].append({
                    'name': sectname,
                    'addr': f'0x{sec_addr:X}',
                    'size': sec_sz,
                    'entropy': sec_ent,
                })

            segments.append(seg)

        # LOAD_DYLIB, LOAD_WEAK_DYLIB, REEXPORT_DYLIB
        elif cmd in (0xC, 0x8000001D, 0x8000001F, 0x1D):
            if cmdsize > 12:
                name_offset = struct.unpack_from(f'{fmt}I', data, cmd_offset + 8)[0]
                lib_name = read_cstring(data, cmd_offset + name_offset)
                dylibs.append(lib_name)

        # RPATH
        elif cmd == 0x80000002:
            if cmdsize > 12:
                path_offset = struct.unpack_from(f'{fmt}I', data, cmd_offset + 8)[0]
                rpath = read_cstring(data, cmd_offset + path_offset)
                rpaths.append(rpath)

        # MAIN
        elif cmd in (0x28, 0x80000028):
            entry_offset = struct.unpack_from(f'{fmt}Q' if is64 else f'{fmt}I', data, cmd_offset + 8)[0]
            entry_point = f'0x{entry_offset:X}'

        # CODE_SIGNATURE
        elif cmd == 0x1D:
            if cmdsize >= 16:
                code_sig_offset = struct.unpack_from(f'{fmt}I', data, cmd_offset + 8)[0]
                code_sig_size = struct.unpack_from(f'{fmt}I', data, cmd_offset + 12)[0]

        load_commands.append(lc)
        cmd_offset += cmdsize

    r['load_commands'] = load_commands
    r['segments'] = segments
    r['dylibs'] = dylibs
    r['rpaths'] = rpaths
    if entry_point:
        r['entry_point'] = entry_point

    # code signature
    r['code_signed'] = code_sig_size > 0
    if code_sig_size > 0:
        r['code_sig'] = {'offset': f'0x{code_sig_offset:X}', 'size': code_sig_size}

    # entitlements (search for XML plist in code signature region or embedded)
    if args.entitlements:
        ent_start = data.find(b'<?xml', code_sig_offset if code_sig_offset else 0)
        if ent_start != -1:
            ent_end = data.find(b'</plist>', ent_start)
            if ent_end != -1 and ent_end - ent_start < 0x10000:
                r['entitlements'] = data[ent_start:ent_end + 8].decode('utf-8', errors='replace')
        # also check for embedded entitlements blob
        ent_magic = data.find(b'\xfa\xde\x71\x71')
        if ent_magic != -1 and ent_magic + 8 < len(data):
            blob_size = struct.unpack_from('>I', data, ent_magic + 4)[0]
            if blob_size < 0x10000:
                blob = data[ent_magic + 8:ent_magic + blob_size]
                xml_start = blob.find(b'<?xml')
                if xml_start != -1:
                    r['entitlements'] = blob[xml_start:].decode('utf-8', errors='replace')

    # security
    security = {}
    security['PIE'] = 'enabled' if r['pie'] else 'disabled'
    security['Stack exec'] = 'ALLOWED (dangerous!)' if r['allow_stack_exec'] else 'not allowed'
    security['Code signed'] = 'yes' if r['code_signed'] else 'no'

    # check for __RESTRICT segment
    has_restrict = any(s['name'] == '__RESTRICT' for s in segments)
    security['__RESTRICT'] = 'present (anti-injection)' if has_restrict else 'not present'

    r['security'] = security

    return r


def analyze(filepath, args):
    data = open(filepath, 'rb').read()

    r = {
        'filepath': filepath,
        'size': len(data),
        'md5': hashlib.md5(data).hexdigest(),
        'sha256': hashlib.sha256(data).hexdigest(),
        'entropy': entropy(data),
    }

    if len(data) < 4:
        r['error'] = 'File too small'
        return r

    magic = struct.unpack_from('<I', data, 0)[0]

    # FAT/Universal binary
    if magic in (FAT_MAGIC, FAT_CIGAM):
        is_swap = magic == FAT_CIGAM
        fmt = '>' if not is_swap else '<'
        nfat = struct.unpack_from(f'{fmt}I', data, 4)[0]
        r['fat'] = True
        r['architectures'] = []

        for i in range(min(nfat, 16)):
            off = 8 + i * 20
            if off + 20 > len(data):
                break
            cputype, cpusubtype, arch_offset, arch_size, align = \
                struct.unpack_from(f'{fmt}iiIII', data, off)
            cpu_name = CPU_TYPE.get(cputype, f'0x{cputype:X}')

            arch_info = {
                'cpu': cpu_name,
                'offset': f'0x{arch_offset:X}',
                'size': arch_size,
            }

            if arch_offset + 4 <= len(data):
                arch_result = parse_macho(data, arch_offset, args)
                arch_info['analysis'] = arch_result

            r['architectures'].append(arch_info)
        return r

    # single Mach-O
    if magic in (MH_MAGIC_32, MH_MAGIC_64, MH_CIGAM_32, MH_CIGAM_64):
        r['fat'] = False
        r.update(parse_macho(data, 0, args))
        return r

    r['error'] = f'Not a Mach-O file (magic: 0x{magic:08X})'
    return r


def print_result(r, args):
    if args.json:
        print(json.dumps(r, indent=2))
        return

    print(f"\n  {'='*70}")
    print(f"  MACH-O ANALYSIS: {os.path.basename(r['filepath'])}")
    print(f"  {'='*70}\n")
    print(f"  file:    {r['filepath']}")
    print(f"  size:    {r['size']:,} bytes")
    print(f"  md5:     {r['md5']}")
    print(f"  sha256:  {r['sha256']}")
    print(f"  entropy: {r['entropy']}")

    if r.get('error'):
        print(f"\n  [!] {r['error']}")
        return

    if r.get('fat'):
        print(f"\n  FAT/UNIVERSAL binary — {len(r.get('architectures',[]))} architecture(s)")
        for arch in r.get('architectures', []):
            print(f"\n  ─── {arch['cpu']} (offset {arch['offset']}, {arch['size']:,} bytes) ───")
            a = arch.get('analysis', {})
            _print_macho_details(a, args)
    else:
        _print_macho_details(r, args)

    print()


def _print_macho_details(r, args):
    print(f"\n  cpu:       {r.get('cpu_type', '?')}")
    print(f"  type:      {r.get('file_type', '?')}")
    print(f"  64-bit:    {r.get('is_64', '?')}")
    if r.get('entry_point'):
        print(f"  entry:     {r['entry_point']}")
    print(f"  commands:  {r.get('ncmds', '?')}")
    if r.get('flags'):
        print(f"  flags:     {', '.join(r['flags'][:10])}")

    if r.get('segments'):
        print(f"\n  --- SEGMENTS ---\n")
        for seg in r['segments']:
            rwx_warn = ' [RWX!]' if 'R' in seg['prot'] and 'W' in seg['prot'] and 'X' in seg['prot'] else ''
            print(f"    {seg['name']:<20s}  {seg['prot']:<5s}  {seg['vmaddr']:>14s}  {seg['vmsize']:>10,}{rwx_warn}")
            for sec in seg['sections']:
                ent_warn = ' !!!' if sec['entropy'] > 7.0 else ''
                print(f"      {sec['name']:<20s}  {sec['addr']:>14s}  {sec['size']:>10,}  ent:{sec['entropy']:.3f}{ent_warn}")

    if r.get('dylibs'):
        print(f"\n  --- DYLIBS ({len(r['dylibs'])}) ---\n")
        for lib in r['dylibs']:
            print(f"    {lib}")

    if r.get('rpaths'):
        print(f"\n  --- RPATHS ---\n")
        for rp in r['rpaths']:
            print(f"    {rp}")

    if r.get('security'):
        print(f"\n  --- SECURITY ---\n")
        for check, status in r['security'].items():
            warn = ' ⚠' if 'disabled' in status.lower() or 'ALLOWED' in status or 'no' == status else ''
            print(f"    {check:<16s}  {status}{warn}")

    if r.get('entitlements'):
        print(f"\n  --- ENTITLEMENTS ---\n")
        for line in r['entitlements'].splitlines()[:50]:
            print(f"    {line}")

    if r.get('load_commands'):
        print(f"\n  --- LOAD COMMANDS ({len(r['load_commands'])}) ---\n")
        for lc in r['load_commands'][:50]:
            print(f"    {lc['cmd']:<30s}  {lc['size']:>6d} bytes")


def main():
    ap = argparse.ArgumentParser(description='macho_analyze — macOS Mach-O analyzer. Built by Olivia.')
    ap.add_argument('target', help='Mach-O binary to analyze')
    ap.add_argument('--symbols', '-s', action='store_true', help='include symbols')
    ap.add_argument('--entitlements', '-e', action='store_true', help='extract entitlements')
    ap.add_argument('--json', action='store_true')
    args = ap.parse_args()

    if not os.path.isfile(args.target):
        print(f"  [!] file not found: {args.target}")
        sys.exit(1)

    result = analyze(args.target, args)
    print_result(result, args)


if __name__ == '__main__':
    main()
