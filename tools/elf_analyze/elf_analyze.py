#!/usr/bin/env python3
"""
elf_analyze.py — Linux ELF binary analyzer for supertool.
Built by Olivia — https://discord.gg/ojailbreaks

Analyzes ELF binaries: headers, sections, segments, symbols, dynamic,
GOT/PLT, RELRO/PIE/NX/stack canary checks, entropy, string extraction.

Usage:
    python elf_analyze.py target.elf
    python elf_analyze.py target.so --json
    python elf_analyze.py target --symbols
    python elf_analyze.py target --dynamic
"""

import sys, os, struct, json, argparse, hashlib, math

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


# ELF constants
EI_CLASS = {1: 'ELF32', 2: 'ELF64'}
EI_DATA = {1: 'little-endian', 2: 'big-endian'}
EI_OSABI = {0: 'UNIX System V', 3: 'Linux', 6: 'Solaris', 9: 'FreeBSD', 12: 'OpenBSD'}
ET_TYPE = {0: 'NONE', 1: 'REL', 2: 'EXEC', 3: 'DYN', 4: 'CORE'}
EM_MACHINE = {
    0: 'None', 2: 'SPARC', 3: 'x86', 6: 'Intel 80486', 8: 'MIPS',
    20: 'PowerPC', 21: 'PowerPC64', 22: 'S/390', 40: 'ARM', 43: 'SPARC V9',
    50: 'IA-64', 62: 'x86-64', 183: 'AArch64', 243: 'RISC-V',
    247: 'BPF', 258: 'LoongArch',
}
SHT_TYPE = {
    0: 'NULL', 1: 'PROGBITS', 2: 'SYMTAB', 3: 'STRTAB', 4: 'RELA',
    5: 'HASH', 6: 'DYNAMIC', 7: 'NOTE', 8: 'NOBITS', 9: 'REL',
    10: 'SHLIB', 11: 'DYNSYM', 14: 'INIT_ARRAY', 15: 'FINI_ARRAY',
    0x6ffffff6: 'GNU_HASH', 0x6ffffffd: 'VERDEF', 0x6ffffffe: 'VERNEED',
    0x6fffffff: 'VERSYM',
}
PT_TYPE = {
    0: 'NULL', 1: 'LOAD', 2: 'DYNAMIC', 3: 'INTERP', 4: 'NOTE',
    5: 'SHLIB', 6: 'PHDR', 7: 'TLS', 0x6474e550: 'GNU_EH_FRAME',
    0x6474e551: 'GNU_STACK', 0x6474e552: 'GNU_RELRO', 0x6474e553: 'GNU_PROPERTY',
}
DT_TAG = {
    0: 'NULL', 1: 'NEEDED', 2: 'PLTRELSZ', 3: 'PLTGOT', 4: 'HASH',
    5: 'STRTAB', 6: 'SYMTAB', 7: 'RELA', 8: 'RELASZ', 9: 'RELAENT',
    10: 'STRSZ', 11: 'SYMENT', 12: 'INIT', 13: 'FINI', 14: 'SONAME',
    15: 'RPATH', 17: 'REL', 20: 'PLTREL', 21: 'DEBUG', 23: 'JMPREL',
    24: 'BIND_NOW', 25: 'INIT_ARRAY', 26: 'FINI_ARRAY',
    0x6ffffef5: 'GNU_HASH', 0x6ffffff0: 'VERSYM', 0x6ffffffb: 'FLAGS_1',
    0x6ffffffe: 'VERNEED', 0x6fffffff: 'VERNEEDNUM',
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
    end = data.find(b'\x00', offset)
    if end == -1:
        return data[offset:offset+256].decode('ascii', errors='replace')
    return data[offset:end].decode('ascii', errors='replace')


def analyze(filepath, args):
    data = open(filepath, 'rb').read()

    r = {
        'filepath': filepath,
        'size': len(data),
        'md5': hashlib.md5(data).hexdigest(),
        'sha256': hashlib.sha256(data).hexdigest(),
        'entropy': entropy(data),
    }

    if len(data) < 64 or data[:4] != b'\x7fELF':
        r['error'] = 'Not an ELF file'
        return r

    # ELF header
    ei_class = data[4]
    ei_data = data[5]
    ei_osabi = data[7]

    is64 = ei_class == 2
    is_le = ei_data == 1

    fmt = '<' if is_le else '>'
    hdr = {}
    hdr['class'] = EI_CLASS.get(ei_class, f'unknown({ei_class})')
    hdr['data'] = EI_DATA.get(ei_data, f'unknown({ei_data})')
    hdr['osabi'] = EI_OSABI.get(ei_osabi, f'0x{ei_osabi:x}')

    if is64:
        e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags, e_ehsize, \
            e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = \
            struct.unpack_from(f'{fmt}HHIQQQIHHHHHH', data, 16)
    else:
        e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags, e_ehsize, \
            e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = \
            struct.unpack_from(f'{fmt}HHIIIIIHHHHHH', data, 16)

    hdr['type'] = ET_TYPE.get(e_type, f'0x{e_type:x}')
    hdr['machine'] = EM_MACHINE.get(e_machine, f'0x{e_machine:x}')
    hdr['entry'] = f'0x{e_entry:X}'
    hdr['phoff'] = e_phoff
    hdr['shoff'] = e_shoff
    hdr['phnum'] = e_phnum
    hdr['shnum'] = e_shnum
    r['header'] = hdr

    # section string table
    shstrtab = b''
    if e_shstrndx < e_shnum and e_shoff > 0:
        strtab_off = e_shoff + e_shstrndx * e_shentsize
        if is64:
            _, _, _, _, sh_offset, sh_size = struct.unpack_from(f'{fmt}IIQQQI', data, strtab_off)
        else:
            sh_offset = struct.unpack_from(f'{fmt}I', data, strtab_off + 16)[0]
            sh_size = struct.unpack_from(f'{fmt}I', data, strtab_off + 20)[0]
        if sh_offset + sh_size <= len(data):
            shstrtab = data[sh_offset:sh_offset + sh_size]

    # sections
    sections = []
    for i in range(min(e_shnum, 256)):
        off = e_shoff + i * e_shentsize
        if off + e_shentsize > len(data):
            break

        if is64:
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize = \
                struct.unpack_from(f'{fmt}IIQQQQIIQQ', data, off)
        else:
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize = \
                struct.unpack_from(f'{fmt}IIIIIIIIII', data, off)

        name = read_cstring(shstrtab, sh_name) if sh_name < len(shstrtab) else f'<{sh_name}>'
        type_str = SHT_TYPE.get(sh_type, f'0x{sh_type:x}')

        flags_str = ''
        if sh_flags & 1: flags_str += 'W'
        if sh_flags & 2: flags_str += 'A'
        if sh_flags & 4: flags_str += 'X'

        sec_entropy = 0.0
        if sh_type != 8 and sh_size > 0 and sh_offset + sh_size <= len(data):
            sec_entropy = entropy(data[sh_offset:sh_offset + sh_size])

        sections.append({
            'name': name,
            'type': type_str,
            'flags': flags_str,
            'addr': f'0x{sh_addr:X}',
            'offset': f'0x{sh_offset:X}',
            'size': sh_size,
            'entropy': sec_entropy,
        })
    r['sections'] = sections

    # segments (program headers)
    segments = []
    has_gnu_stack = False
    gnu_stack_flags = 0
    has_gnu_relro = False
    is_pie = (e_type == 3)

    for i in range(min(e_phnum, 128)):
        off = e_phoff + i * e_phentsize
        if off + e_phentsize > len(data):
            break

        if is64:
            p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = \
                struct.unpack_from(f'{fmt}IIQQQQQQ', data, off)
        else:
            p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = \
                struct.unpack_from(f'{fmt}IIIIIIII', data, off)

        type_str = PT_TYPE.get(p_type, f'0x{p_type:x}')
        flags_str = ''
        if p_flags & 4: flags_str += 'R'
        if p_flags & 2: flags_str += 'W'
        if p_flags & 1: flags_str += 'X'

        if p_type == 0x6474e551:  # GNU_STACK
            has_gnu_stack = True
            gnu_stack_flags = p_flags
        if p_type == 0x6474e552:  # GNU_RELRO
            has_gnu_relro = True

        segments.append({
            'type': type_str,
            'flags': flags_str,
            'offset': f'0x{p_offset:X}',
            'vaddr': f'0x{p_vaddr:X}',
            'filesz': p_filesz,
            'memsz': p_memsz,
        })
    r['segments'] = segments

    # dynamic section
    dynamic = []
    needed = []
    soname = None
    rpath = None
    has_bind_now = False

    # find dynamic section
    dyn_offset = 0
    dyn_size = 0
    dynstr_offset = 0
    dynstr_size = 0

    for sec in sections:
        if sec['type'] == 'DYNAMIC':
            dyn_offset = int(sec['offset'], 16)
            dyn_size = sec['size']
        if sec['name'] == '.dynstr':
            dynstr_offset = int(sec['offset'], 16)
            dynstr_size = sec['size']

    dynstr = b''
    if dynstr_offset and dynstr_size and dynstr_offset + dynstr_size <= len(data):
        dynstr = data[dynstr_offset:dynstr_offset + dynstr_size]

    if dyn_offset and dyn_size:
        entry_size = 16 if is64 else 8
        for i in range(dyn_size // entry_size):
            off = dyn_offset + i * entry_size
            if off + entry_size > len(data):
                break
            if is64:
                d_tag, d_val = struct.unpack_from(f'{fmt}qQ', data, off)
            else:
                d_tag, d_val = struct.unpack_from(f'{fmt}iI', data, off)

            tag_str = DT_TAG.get(d_tag, f'0x{d_tag:x}')

            if d_tag == 0:
                break
            if d_tag == 1:  # NEEDED
                name = read_cstring(dynstr, d_val) if d_val < len(dynstr) else f'<{d_val}>'
                needed.append(name)
            if d_tag == 14:  # SONAME
                soname = read_cstring(dynstr, d_val) if d_val < len(dynstr) else None
            if d_tag == 15:  # RPATH
                rpath = read_cstring(dynstr, d_val) if d_val < len(dynstr) else None
            if d_tag == 24:  # BIND_NOW
                has_bind_now = True
            if d_tag == 0x6ffffffb:  # FLAGS_1
                if d_val & 1:  # DF_1_NOW
                    has_bind_now = True

            dynamic.append({'tag': tag_str, 'value': f'0x{d_val:X}' if d_tag != 1 else name})

    r['dynamic'] = dynamic[:100] if args.dynamic else []
    r['needed'] = needed
    if soname:
        r['soname'] = soname
    if rpath:
        r['rpath'] = rpath

    # symbols
    if args.symbols:
        symbols = []
        for sec in sections:
            if sec['type'] in ('SYMTAB', 'DYNSYM'):
                sym_off = int(sec['offset'], 16)
                sym_size = sec['size']
                entry_sz = 24 if is64 else 16
                # find associated string table
                # for .dynsym -> .dynstr, for .symtab -> .strtab
                strtab_name = '.dynstr' if sec['type'] == 'DYNSYM' else '.strtab'
                strtab = b''
                for s2 in sections:
                    if s2['name'] == strtab_name:
                        st_off = int(s2['offset'], 16)
                        st_sz = s2['size']
                        if st_off + st_sz <= len(data):
                            strtab = data[st_off:st_off + st_sz]

                for j in range(sym_size // entry_sz):
                    so = sym_off + j * entry_sz
                    if so + entry_sz > len(data):
                        break
                    if is64:
                        st_name, st_info, st_other, st_shndx, st_value, st_size = \
                            struct.unpack_from(f'{fmt}IBBHQQ', data, so)
                    else:
                        st_name, st_value, st_size, st_info, st_other, st_shndx = \
                            struct.unpack_from(f'{fmt}IIIBBH', data, so)

                    name = read_cstring(strtab, st_name) if st_name < len(strtab) else ''
                    if name and name != '':
                        bind = ['LOCAL', 'GLOBAL', 'WEAK'][st_info >> 4] if (st_info >> 4) < 3 else f'{st_info>>4}'
                        stype = ['NOTYPE', 'OBJECT', 'FUNC', 'SECTION', 'FILE'][st_info & 0xF] if (st_info & 0xF) < 5 else f'{st_info&0xF}'
                        symbols.append({
                            'name': name,
                            'value': f'0x{st_value:X}',
                            'size': st_size,
                            'bind': bind,
                            'type': stype,
                            'section': sec['type'],
                        })
        r['symbols'] = symbols[:500]

    # security checks
    security = {}

    # NX (No-Execute stack)
    if has_gnu_stack:
        security['NX'] = 'enabled' if not (gnu_stack_flags & 1) else 'DISABLED (executable stack!)'
    else:
        security['NX'] = 'unknown (no GNU_STACK segment)'

    # RELRO
    if has_gnu_relro and has_bind_now:
        security['RELRO'] = 'Full RELRO'
    elif has_gnu_relro:
        security['RELRO'] = 'Partial RELRO'
    else:
        security['RELRO'] = 'No RELRO'

    # PIE
    security['PIE'] = 'enabled (DYN)' if is_pie else 'disabled (EXEC)'

    # Stack canary
    has_canary = any(sec['name'] == '.note.stapsdt' for sec in sections) or \
                 b'__stack_chk_fail' in data or b'__stack_chk_guard' in data
    security['Stack canary'] = 'likely (found __stack_chk_fail)' if has_canary else 'not detected'

    # Fortify
    has_fortify = b'__fortify_fail' in data or b'__chk_fail' in data
    security['Fortify'] = 'likely (found fortify symbols)' if has_fortify else 'not detected'

    # RPATH/RUNPATH
    if rpath:
        security['RPATH'] = f'SET: {rpath} (potential hijack vector)'

    r['security'] = security

    # interesting strings
    suspicious_imports = []
    suspicious_funcs = ['execve', 'system', 'popen', 'dlopen', 'ptrace', 'fork',
                        'socket', 'connect', 'bind', 'listen', 'accept',
                        'mmap', 'mprotect', 'memfd_create', 'process_vm_readv',
                        'process_vm_writev', 'keyctl', 'init_module',
                        'delete_module', 'unlink', 'chmod', 'chown', 'setuid',
                        'setgid', 'seteuid', 'setreuid', 'prctl']
    for func in suspicious_funcs:
        if func.encode() + b'\x00' in data:
            suspicious_imports.append(func)
    r['suspicious_imports'] = suspicious_imports

    return r


def print_result(r, args):
    if args.json:
        print(json.dumps(r, indent=2))
        return

    print(f"\n  {'='*70}")
    print(f"  ELF ANALYSIS: {os.path.basename(r['filepath'])}")
    print(f"  {'='*70}\n")
    print(f"  file:    {r['filepath']}")
    print(f"  size:    {r['size']:,} bytes")
    print(f"  md5:     {r['md5']}")
    print(f"  sha256:  {r['sha256']}")
    print(f"  entropy: {r['entropy']}")

    if r.get('error'):
        print(f"\n  [!] {r['error']}")
        return

    hdr = r['header']
    print(f"\n  --- HEADER ---\n")
    print(f"    class:   {hdr['class']}")
    print(f"    data:    {hdr['data']}")
    print(f"    OS/ABI:  {hdr['osabi']}")
    print(f"    type:    {hdr['type']}")
    print(f"    machine: {hdr['machine']}")
    print(f"    entry:   {hdr['entry']}")

    if r.get('sections'):
        print(f"\n  --- SECTIONS ({len(r['sections'])}) ---\n")
        print(f"    {'NAME':<20s}  {'TYPE':<14s}  {'FLAGS':<5s}  {'ADDR':>12s}  {'SIZE':>10s}  {'ENTROPY':>7s}")
        print(f"    {'─'*20}  {'─'*14}  {'─'*5}  {'─'*12}  {'─'*10}  {'─'*7}")
        for s in r['sections']:
            ent_warn = ' !!!' if s['entropy'] > 7.0 else ''
            rwx_warn = ' [RWX!]' if 'W' in s['flags'] and 'X' in s['flags'] else ''
            print(f"    {s['name']:<20s}  {s['type']:<14s}  {s['flags']:<5s}  {s['addr']:>12s}  {s['size']:>10,}  {s['entropy']:>7.3f}{ent_warn}{rwx_warn}")

    if r.get('needed'):
        print(f"\n  --- SHARED LIBRARIES ({len(r['needed'])}) ---\n")
        for lib in r['needed']:
            print(f"    {lib}")

    if r.get('security'):
        print(f"\n  --- SECURITY ---\n")
        for check, status in r['security'].items():
            warn = ' ⚠' if 'DISABLED' in status.upper() or 'No ' in status or 'SET:' in status else ''
            print(f"    {check:<16s}  {status}{warn}")

    if r.get('suspicious_imports'):
        print(f"\n  --- SUSPICIOUS IMPORTS ({len(r['suspicious_imports'])}) ---\n")
        for imp in r['suspicious_imports']:
            print(f"    {imp}")

    if r.get('segments'):
        print(f"\n  --- SEGMENTS ({len(r['segments'])}) ---\n")
        for seg in r['segments']:
            print(f"    {seg['type']:<16s}  {seg['flags']:<5s}  {seg['vaddr']:>14s}  {seg['filesz']:>10,} / {seg['memsz']:>10,}")

    if r.get('symbols'):
        print(f"\n  --- SYMBOLS ({len(r['symbols'])}) ---\n")
        for sym in r['symbols'][:100]:
            print(f"    {sym['value']:>14s}  {sym['bind']:<6s}  {sym['type']:<8s}  {sym['name']}")
        if len(r['symbols']) > 100:
            print(f"    ... ({len(r['symbols']) - 100} more)")

    if r.get('dynamic') and args.dynamic:
        print(f"\n  --- DYNAMIC ({len(r['dynamic'])}) ---\n")
        for d in r['dynamic']:
            print(f"    {d['tag']:<20s}  {d['value']}")

    print()


def main():
    ap = argparse.ArgumentParser(description='elf_analyze — Linux ELF analyzer. Built by Olivia.')
    ap.add_argument('target', help='ELF binary to analyze')
    ap.add_argument('--symbols', '-s', action='store_true', help='include symbol tables')
    ap.add_argument('--dynamic', '-d', action='store_true', help='include full dynamic section')
    ap.add_argument('--json', action='store_true')
    args = ap.parse_args()

    if not os.path.isfile(args.target):
        print(f"  [!] file not found: {args.target}")
        sys.exit(1)

    result = analyze(args.target, args)
    print_result(result, args)


if __name__ == '__main__':
    main()
