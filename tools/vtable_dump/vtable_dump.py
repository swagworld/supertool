#!/usr/bin/env python3
"""
vtable_dump.py — C++ vtable reconstructor for supertool.
Built by Olivia — https://discord.gg/ojailbreaks

Scans binaries for C++ vtables, reconstructs class hierarchies,
maps virtual function pointers. Works on PE and ELF.

Usage:
    python vtable_dump.py target.exe
    python vtable_dump.py target.exe --min-entries 3
    python vtable_dump.py target.exe --json
    python vtable_dump.py target.exe --export vtables.hpp
"""

import sys, os, struct, json, argparse, hashlib, re

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


def get_pe_info(data):
    """Get code and data section ranges from PE."""
    info = {'sections': [], 'image_base': 0, 'is_pe': False, 'is_64': False}
    if len(data) < 0x40 or data[:2] != b'MZ':
        return info

    pe_off = struct.unpack_from('<I', data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off:pe_off+4] != b'PE\x00\x00':
        return info

    info['is_pe'] = True
    machine = struct.unpack_from('<H', data, pe_off + 4)[0]
    info['is_64'] = machine == 0x8664

    opt_off = pe_off + 24
    if info['is_64']:
        info['image_base'] = struct.unpack_from('<Q', data, opt_off + 24)[0]
    else:
        info['image_base'] = struct.unpack_from('<I', data, opt_off + 28)[0]

    num_sections = struct.unpack_from('<H', data, pe_off + 6)[0]
    opt_size = struct.unpack_from('<H', data, pe_off + 20)[0]
    sec_start = pe_off + 24 + opt_size

    for i in range(min(num_sections, 96)):
        off = sec_start + i * 40
        if off + 40 > len(data):
            break
        name = data[off:off+8].rstrip(b'\x00').decode('ascii', errors='replace')
        vsize = struct.unpack_from('<I', data, off + 8)[0]
        rva = struct.unpack_from('<I', data, off + 12)[0]
        raw_size = struct.unpack_from('<I', data, off + 16)[0]
        raw_ptr = struct.unpack_from('<I', data, off + 20)[0]
        chars = struct.unpack_from('<I', data, off + 36)[0]

        info['sections'].append({
            'name': name,
            'rva': rva,
            'vsize': vsize,
            'raw_ptr': raw_ptr,
            'raw_size': raw_size,
            'executable': bool(chars & 0x20000000),
            'readable': bool(chars & 0x40000000),
            'writable': bool(chars & 0x80000000),
        })

    return info


def get_elf_info(data):
    """Get section info from ELF binary (GCC/Clang/Itanium ABI)."""
    info = {'sections': [], 'is_elf': False, 'is_64': False}
    if len(data) < 64 or data[:4] != b'\x7fELF':
        return info
    info['is_elf'] = True
    info['is_64'] = data[4] == 2
    little = data[5] == 1
    fmt = '<' if little else '>'
    info['fmt'] = fmt

    if info['is_64']:
        e_shoff = struct.unpack_from(fmt + 'Q', data, 40)[0]
        e_shentsize = struct.unpack_from(fmt + 'H', data, 58)[0]
        e_shnum = struct.unpack_from(fmt + 'H', data, 60)[0]
        e_shstrndx = struct.unpack_from(fmt + 'H', data, 62)[0]
    else:
        e_shoff = struct.unpack_from(fmt + 'I', data, 32)[0]
        e_shentsize = struct.unpack_from(fmt + 'H', data, 46)[0]
        e_shnum = struct.unpack_from(fmt + 'H', data, 48)[0]
        e_shstrndx = struct.unpack_from(fmt + 'H', data, 50)[0]

    sections = []
    for i in range(min(e_shnum, 256)):
        off = e_shoff + i * e_shentsize
        if off + e_shentsize > len(data):
            break
        if info['is_64']:
            sh_name = struct.unpack_from(fmt + 'I', data, off)[0]
            sh_type = struct.unpack_from(fmt + 'I', data, off + 4)[0]
            sh_flags = struct.unpack_from(fmt + 'Q', data, off + 8)[0]
            sh_addr = struct.unpack_from(fmt + 'Q', data, off + 16)[0]
            sh_offset = struct.unpack_from(fmt + 'Q', data, off + 24)[0]
            sh_size = struct.unpack_from(fmt + 'Q', data, off + 32)[0]
        else:
            sh_name = struct.unpack_from(fmt + 'I', data, off)[0]
            sh_type = struct.unpack_from(fmt + 'I', data, off + 4)[0]
            sh_flags = struct.unpack_from(fmt + 'I', data, off + 8)[0]
            sh_addr = struct.unpack_from(fmt + 'I', data, off + 12)[0]
            sh_offset = struct.unpack_from(fmt + 'I', data, off + 16)[0]
            sh_size = struct.unpack_from(fmt + 'I', data, off + 20)[0]
        sections.append({
            'name_idx': sh_name, 'type': sh_type, 'flags': sh_flags,
            'addr': sh_addr, 'offset': sh_offset, 'size': sh_size,
            'executable': bool(sh_flags & 0x4), 'alloc': bool(sh_flags & 0x2),
            'writable': bool(sh_flags & 0x1), 'name': '',
        })

    if e_shstrndx < len(sections):
        strtab = sections[e_shstrndx]
        sd = data[strtab['offset']:strtab['offset'] + strtab['size']]
        for sec in sections:
            idx = sec['name_idx']
            if idx < len(sd):
                end = sd.find(b'\x00', idx)
                sec['name'] = sd[idx:end].decode('ascii', errors='replace') if end != -1 else ''

    info['sections'] = sections
    return info


def _elf_addr_to_offset(addr, sections):
    for sec in sections:
        if sec['alloc'] and sec['addr'] <= addr < sec['addr'] + sec['size']:
            return sec['offset'] + (addr - sec['addr'])
    return None


def scan_vtables_elf(data, elf_info, args):
    """Scan ELF for Itanium ABI vtable patterns (GCC/Clang)."""
    vtables = []
    is_64 = elf_info['is_64']
    ptr_size = 8 if is_64 else 4
    fmt_u = elf_info['fmt'] + ('Q' if is_64 else 'I')
    fmt_s = elf_info['fmt'] + ('q' if is_64 else 'i')
    min_entries = args.min_entries

    code_ranges = []
    data_sections = []
    for sec in elf_info['sections']:
        if sec['executable'] and sec['alloc']:
            code_ranges.append((sec['addr'], sec['addr'] + sec['size']))
        nm = sec.get('name', '')
        if nm in ('.rodata', '.data.rel.ro', '.data.rel.ro.local', '.data', '.got') and sec['alloc'] and not sec['executable']:
            data_sections.append(sec)

    def is_code(addr):
        for s, e in code_ranges:
            if s <= addr < e:
                return True
        return False

    for sec in data_sections:
        base = sec['offset']
        end = base + sec['size']
        for pos in range(base, end - ptr_size * (min_entries + 2), ptr_size):
            if pos + ptr_size * 3 > len(data):
                break
            ott = struct.unpack_from(fmt_s, data, pos)[0]
            if abs(ott) > 0x10000:
                continue
            ti_ptr = struct.unpack_from(fmt_u, data, pos + ptr_size)[0]
            first_vf = struct.unpack_from(fmt_u, data, pos + ptr_size * 2)[0]
            if not is_code(first_vf):
                continue
            entries = []
            for j in range(256):
                ep = pos + (j + 2) * ptr_size
                if ep + ptr_size > len(data):
                    break
                val = struct.unpack_from(fmt_u, data, ep)[0]
                if is_code(val):
                    entries.append({'index': j, 'address': f'0x{val:X}'})
                else:
                    break
            if len(entries) >= min_entries:
                va = sec['addr'] + (pos - base)
                vtables.append({
                    'offset': f'0x{pos:X}', 'va': f'0x{va:X}',
                    'section': sec.get('name', '?'),
                    'entry_count': len(entries),
                    'offset_to_top': ott,
                    'typeinfo_ptr': f'0x{ti_ptr:X}',
                    'abi': 'itanium',
                    'entries': entries,
                })

    vtables.sort(key=lambda v: -v['entry_count'])
    seen = set()
    unique = []
    for vt in vtables:
        off = int(vt['offset'], 16)
        if any(off >= s and off < s + 256 * ptr_size for s in seen):
            continue
        seen.add(off)
        unique.append(vt)
    return sorted(unique, key=lambda v: int(v['offset'], 16))


def try_resolve_itanium_rtti(data, ti_ptr, elf_info):
    """Resolve class name from Itanium ABI typeinfo (GCC/Clang)."""
    if ti_ptr == 0:
        return None
    off = _elf_addr_to_offset(ti_ptr, elf_info['sections'])
    if off is None:
        return None
    is_64 = elf_info['is_64']
    ptr_size = 8 if is_64 else 4
    fmt_u = elf_info['fmt'] + ('Q' if is_64 else 'I')
    if off + ptr_size * 2 > len(data):
        return None
    name_ptr = struct.unpack_from(fmt_u, data, off + ptr_size)[0]
    name_off = _elf_addr_to_offset(name_ptr, elf_info['sections'])
    if name_off is None or name_off >= len(data):
        return None
    end = data.find(b'\x00', name_off)
    if end == -1 or end - name_off > 256:
        return None
    mangled = data[name_off:end].decode('ascii', errors='replace')
    m = re.match(r'(\d+)(.*)', mangled)
    if m and len(m.group(2)) == int(m.group(1)):
        return m.group(2)
    if mangled.startswith('St') or mangled.startswith('N'):
        return mangled
    return mangled if mangled else None


def rva_to_offset(rva, sections):
    for sec in sections:
        if sec['rva'] <= rva < sec['rva'] + sec['raw_size']:
            return sec['raw_ptr'] + (rva - sec['rva'])
    return None


def is_valid_code_ptr(rva, sections, image_base):
    """Check if an RVA points into an executable section."""
    for sec in sections:
        if sec['executable'] and sec['rva'] <= rva < sec['rva'] + sec['vsize']:
            return True
    return False


def is_valid_data_ptr(rva, sections):
    """Check if an RVA points into a readable section."""
    for sec in sections:
        if sec['readable'] and sec['rva'] <= rva < sec['rva'] + sec['vsize']:
            return True
    return False


def scan_vtables_pe(data, pe_info, args):
    """Scan PE for vtable patterns: arrays of consecutive code pointers in .rdata/.data."""
    vtables = []
    is_64 = pe_info['is_64']
    image_base = pe_info['image_base']
    ptr_size = 8 if is_64 else 4
    fmt = '<Q' if is_64 else '<I'
    min_entries = args.min_entries

    # scan readable non-executable sections for vtable candidates
    for sec in pe_info['sections']:
        if sec['executable'] or not sec['readable']:
            continue
        if sec['name'] not in ['.rdata', '.data', '.rodata', '.text']:
            if not sec['name'].startswith('.'):
                continue

        sec_data_start = sec['raw_ptr']
        sec_data_end = sec['raw_ptr'] + sec['raw_size']

        # scan aligned positions
        for pos in range(sec_data_start, sec_data_end - ptr_size * min_entries, ptr_size):
            # read first pointer
            if pos + ptr_size > len(data):
                break
            first_val = struct.unpack_from(fmt, data, pos)[0]

            # must look like an address in the image
            if is_64:
                if first_val < image_base or first_val > image_base + 0x10000000:
                    continue
            else:
                if first_val < image_base or first_val > image_base + 0x10000000:
                    continue

            first_rva = first_val - image_base
            if not is_valid_code_ptr(first_rva, pe_info['sections'], image_base):
                continue

            # count consecutive code pointers
            entries = []
            for j in range(256):
                entry_pos = pos + j * ptr_size
                if entry_pos + ptr_size > len(data):
                    break
                val = struct.unpack_from(fmt, data, entry_pos)[0]
                rva = val - image_base if val >= image_base else val

                if is_valid_code_ptr(rva, pe_info['sections'], image_base):
                    entries.append({
                        'index': j,
                        'address': f'0x{val:X}',
                        'rva': f'0x{rva:X}',
                    })
                else:
                    break

            if len(entries) >= min_entries:
                vtable_rva = sec['rva'] + (pos - sec['raw_ptr'])
                vtables.append({
                    'offset': f'0x{pos:X}',
                    'rva': f'0x{vtable_rva:X}',
                    'va': f'0x{image_base + vtable_rva:X}',
                    'section': sec['name'],
                    'entry_count': len(entries),
                    'entries': entries,
                })

    # deduplicate overlapping vtables (keep the longest)
    vtables.sort(key=lambda v: -v['entry_count'])
    seen_offsets = set()
    unique = []
    for vt in vtables:
        off = int(vt['offset'], 16)
        if any(off >= s and off < s + 256 * ptr_size for s in seen_offsets):
            continue
        seen_offsets.add(off)
        unique.append(vt)

    return sorted(unique, key=lambda v: int(v['offset'], 16))


def try_resolve_rtti(data, vtable_offset, pe_info):
    """Try to resolve RTTI class name from vtable (MSVC pattern)."""
    # MSVC: vtable[-1] = pointer to RTTI Complete Object Locator
    is_64 = pe_info['is_64']
    image_base = pe_info['image_base']
    ptr_size = 8 if is_64 else 4
    fmt = '<Q' if is_64 else '<I'

    rtti_pos = vtable_offset - ptr_size
    if rtti_pos < 0 or rtti_pos + ptr_size > len(data):
        return None

    rtti_ptr = struct.unpack_from(fmt, data, rtti_pos)[0]
    if rtti_ptr < image_base:
        return None

    rtti_rva = rtti_ptr - image_base
    rtti_off = rva_to_offset(rtti_rva, pe_info['sections'])
    if rtti_off is None or rtti_off + 24 > len(data):
        return None

    # COL has type descriptor pointer at offset 12 (32-bit) or different for 64-bit
    if not is_64:
        td_rva = struct.unpack_from('<I', data, rtti_off + 12)[0]
        td_off = rva_to_offset(td_rva - image_base, pe_info['sections'])
        if td_off is None:
            return None
        # type descriptor: vtable ptr, spare, name (mangled)
        name_off = td_off + 8 + ptr_size
        if name_off < len(data):
            end = data.find(b'\x00', name_off)
            if end != -1 and end - name_off < 256:
                mangled = data[name_off:end].decode('ascii', errors='replace')
                # demangle basic MSVC names: .?AVClassName@@
                if mangled.startswith('.?AV') and mangled.endswith('@@'):
                    return mangled[4:-2]
                return mangled

    return None


def export_cpp_header(vtables, output_path):
    lines = [
        '// VTable dump — Built by Olivia — https://discord.gg/ojailbreaks',
        '#pragma once',
        '#include <cstdint>',
        '',
    ]

    for i, vt in enumerate(vtables):
        class_name = vt.get('class_name', f'VTable_{i}')
        lines.append(f'// {class_name} @ {vt["va"]} ({vt["entry_count"]} entries)')
        lines.append(f'namespace {class_name} {{')
        for entry in vt['entries']:
            lines.append(f'    constexpr uintptr_t vfunc_{entry["index"]} = {entry["address"]};')
        lines.append('}')
        lines.append('')

    with open(output_path, 'w') as f:
        f.write('\n'.join(lines))
    return len(vtables)


def analyze(filepath, args):
    data = open(filepath, 'rb').read()

    r = {
        'filepath': filepath,
        'size': len(data),
        'md5': hashlib.md5(data).hexdigest(),
        'sha256': hashlib.sha256(data).hexdigest(),
        'vtables': [],
    }

    pe_info = get_pe_info(data)
    elf_info = get_elf_info(data)

    if pe_info['is_pe']:
        r['arch'] = 'x64' if pe_info['is_64'] else 'x86'
        r['image_base'] = f'0x{pe_info["image_base"]:X}'
        r['abi'] = 'msvc'
        vtables = scan_vtables_pe(data, pe_info, args)
        for vt in vtables:
            off = int(vt['offset'], 16)
            class_name = try_resolve_rtti(data, off, pe_info)
            if class_name:
                vt['class_name'] = class_name
    elif elf_info['is_elf']:
        r['arch'] = 'x64' if elf_info['is_64'] else 'x86'
        r['abi'] = 'itanium (gcc/clang)'
        vtables = scan_vtables_elf(data, elf_info, args)
        for vt in vtables:
            ti = int(vt.get('typeinfo_ptr', '0x0'), 16)
            class_name = try_resolve_itanium_rtti(data, ti, elf_info)
            if class_name:
                vt['class_name'] = class_name
    else:
        r['error'] = 'Not a PE or ELF file'
        return r

    r['vtables'] = vtables[:args.max_vtables]
    r['total_found'] = len(vtables)

    if args.export:
        count = export_cpp_header(vtables, args.export)
        r['exported'] = args.export
        r['exported_count'] = count

    return r


def print_result(r, args):
    if args.json:
        print(json.dumps(r, indent=2))
        return

    print(f"\n  {'='*70}")
    print(f"  VTABLE DUMP: {os.path.basename(r['filepath'])}")
    print(f"  {'='*70}\n")
    print(f"  file:       {r['filepath']}")
    print(f"  size:       {r['size']:,} bytes")
    print(f"  arch:       {r.get('arch', '?')}")
    print(f"  image base: {r.get('image_base', '?')}")
    print(f"  vtables:    {r.get('total_found', 0)}")

    if r.get('error'):
        print(f"\n  [!] {r['error']}")
        return

    for vt in r['vtables']:
        class_name = vt.get('class_name', '(unknown)')
        print(f"\n  --- {class_name} ---")
        print(f"    VA:      {vt['va']}")
        print(f"    RVA:     {vt['rva']}")
        print(f"    Section: {vt['section']}")
        print(f"    Entries: {vt['entry_count']}")
        for entry in vt['entries'][:20]:
            print(f"      [{entry['index']:>3d}]  {entry['address']}")
        if vt['entry_count'] > 20:
            print(f"      ... ({vt['entry_count'] - 20} more)")

    if r.get('exported'):
        print(f"\n  [+] exported to: {r['exported']} ({r['exported_count']} vtables)")
    print()


def main():
    ap = argparse.ArgumentParser(description='vtable_dump — C++ vtable reconstructor. Built by Olivia.')
    ap.add_argument('target', help='binary to scan')
    ap.add_argument('--min-entries', type=int, default=3, help='min vtable entries (default: 3)')
    ap.add_argument('--max-vtables', type=int, default=100, help='max vtables to report (default: 100)')
    ap.add_argument('--export', '-e', help='export to C++ header file')
    ap.add_argument('--json', action='store_true')
    args = ap.parse_args()

    if not os.path.isfile(args.target):
        print(f"  [!] file not found: {args.target}")
        sys.exit(1)

    result = analyze(args.target, args)
    print_result(result, args)


if __name__ == '__main__':
    main()
