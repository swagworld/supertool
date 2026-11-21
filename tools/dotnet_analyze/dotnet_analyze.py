#!/usr/bin/env python3
"""
dotnet_analyze.py — .NET assembly analyzer for supertool.
Built by Olivia — https://discord.gg/ojailbreaks

Usage:
    python dotnet_analyze.py target.exe
    python dotnet_analyze.py target.dll --json
    python dotnet_analyze.py target.exe --types
    python dotnet_analyze.py target.exe --strings
"""

import sys, os, struct, json, argparse, re

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

try:
    import dnfile
    HAS_DNFILE = True
except ImportError:
    HAS_DNFILE = False

KNOWN_PROTECTORS = [
    ('.cctor', 'ConfuserEx', 'ConfuserEx — de4dot or manual'),
    ('Costura', 'Costura.Fody', 'embedded assemblies — extract with Costura decompressor'),
    ('SmartAssembly', 'SmartAssembly', 'SmartAssembly — de4dot handles most'),
    ('Dotfuscator', 'Dotfuscator', 'Dotfuscator — de4dot or manual'),
    ('DotNetReactor', '.NET Reactor', '.NET Reactor — de4dot or NETReactorSlayer'),
    ('Eziriz', '.NET Reactor', '.NET Reactor — de4dot'),
    ('Babel', 'Babel Obfuscator', 'Babel — de4dot'),
    ('Agile', 'AgileDotNet', 'AgileDotNet — de4dot'),
    ('CliSecure', 'CliSecure', 'CliSecure — de4dot'),
    ('CryptoObfuscator', 'Crypto Obfuscator', 'Crypto Obfuscator — de4dot'),
    ('ILProtector', 'ILProtector', 'ILProtector — dump at runtime with de4dot'),
    ('MaxtoCode', 'MaxtoCode', 'MaxtoCode — de4dot'),
    ('Spices', 'Spices.Net', 'Spices.Net — de4dot'),
    ('Xenocode', 'Xenocode', 'Xenocode — postbuild virtualizer'),
    ('CodeVeil', 'CodeVeil', 'CodeVeil — de4dot'),
    ('Phoenix', 'Phoenix Protector', 'Phoenix — de4dot'),
    ('Obfuscar', 'Obfuscar', 'Obfuscar — open-source, de4dot handles it'),
]


def analyze_manual(filepath):
    with open(filepath, 'rb') as f:
        data = f.read()

    if len(data) < 64 or data[:2] != b'MZ':
        print("  [!] not a PE file")
        return None

    pe_off = struct.unpack_from('<I', data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b'PE\x00\x00':
        print("  [!] invalid PE signature")
        return None

    machine = struct.unpack_from('<H', data, pe_off + 4)[0]
    opt = pe_off + 24
    magic = struct.unpack_from('<H', data, opt)[0]
    is64 = magic == 0x20b

    dd_offset = opt + (112 if is64 else 96)
    dd_count = struct.unpack_from('<I', data, opt + (108 if is64 else 92))[0]

    r = {
        'filepath': filepath, 'size': len(data),
        'is_dotnet': False, 'warnings': [], 'protectors': [],
        'strings_found': [],
    }

    if dd_count < 15:
        print("  [!] not a .NET assembly (no COM descriptor)")
        return r

    com_rva, com_size = struct.unpack_from('<II', data, dd_offset + 14 * 8)
    if com_rva == 0:
        print("  [!] no .NET COM descriptor — native PE")
        return r

    r['is_dotnet'] = True
    r['com_descriptor'] = {'rva': com_rva, 'size': com_size}

    # find .text section to convert RVA
    nsec = struct.unpack_from('<H', data, pe_off + 6)[0]
    optsz = struct.unpack_from('<H', data, pe_off + 20)[0]
    sec_off = opt + optsz
    sections = []
    for i in range(nsec):
        s = sec_off + i * 40
        if s + 40 > len(data):
            break
        name = data[s:s + 8].rstrip(b'\x00').decode('ascii', errors='replace')
        vs, va, rs, ra = struct.unpack_from('<IIII', data, s + 8)
        sections.append((name, va, vs, ra, rs))

    def rva_to_offset(rva):
        for _, sva, svs, sra, srs in sections:
            if sva <= rva < sva + max(svs, srs):
                return rva - sva + sra
        return None

    # read CLI header
    cli_off = rva_to_offset(com_rva)
    if cli_off is None or cli_off + 72 > len(data):
        r['warnings'].append("could not read CLI header")
        return r

    cli_size, major, minor = struct.unpack_from('<IHH', data, cli_off)
    meta_rva, meta_size = struct.unpack_from('<II', data, cli_off + 8)
    cli_flags = struct.unpack_from('<I', data, cli_off + 16)[0]
    entry_token = struct.unpack_from('<I', data, cli_off + 20)[0]

    r['cli_header'] = {
        'runtime': f'{major}.{minor}',
        'metadata_rva': f'0x{meta_rva:x}',
        'metadata_size': meta_size,
        'flags': cli_flags,
        'entry_token': f'0x{entry_token:08x}',
        'il_only': bool(cli_flags & 1),
        'strong_name': bool(cli_flags & 8),
        'native_entrypoint': bool(cli_flags & 0x10),
    }

    # read metadata root
    meta_off = rva_to_offset(meta_rva)
    if meta_off and meta_off + 20 < len(data):
        sig = struct.unpack_from('<I', data, meta_off)[0]
        if sig == 0x424A5342:
            ver_len = struct.unpack_from('<I', data, meta_off + 12)[0]
            ver_str = data[meta_off + 16:meta_off + 16 + ver_len].rstrip(b'\x00').decode('utf-8', errors='replace')
            r['runtime_version'] = ver_str.strip()

            streams_off = meta_off + 16 + ver_len
            streams_off = (streams_off + 3) & ~3
            flags, nstreams = struct.unpack_from('<HH', data, streams_off)
            streams_off += 4

            r['streams'] = []
            for _ in range(nstreams):
                if streams_off + 8 > len(data):
                    break
                soff, ssz = struct.unpack_from('<II', data, streams_off)
                streams_off += 8
                sname_end = data.index(b'\x00', streams_off) if b'\x00' in data[streams_off:streams_off + 32] else streams_off
                sname = data[streams_off:sname_end].decode('ascii', errors='replace')
                r['streams'].append({'name': sname, 'offset': soff, 'size': ssz})
                streams_off = sname_end + 1
                streams_off = (streams_off + 3) & ~3

    # protector detection from strings
    text = data.decode('utf-8', errors='replace')
    for marker, name, advice in KNOWN_PROTECTORS:
        if marker in text:
            r['protectors'].append({'name': name, 'advice': advice})

    # obfuscation heuristics
    unprintable_names = 0
    for m in re.finditer(rb'[\x01-\x08\x0e-\x1f]{3,}', data):
        unprintable_names += 1
    if unprintable_names > 20:
        r['warnings'].append(f"~{unprintable_names} unprintable name sequences — heavy obfuscation")

    if b'<Module>' in data and b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00' in data[meta_off:meta_off + meta_size] if meta_off else False:
        pass

    return r


def analyze_dnfile(filepath):
    dn = dnfile.dnPE(filepath)
    data = open(filepath, 'rb').read()

    r = {
        'filepath': filepath, 'size': len(data),
        'is_dotnet': True, 'warnings': [], 'protectors': [],
        'types': [], 'methods': [], 'references': [], 'strings_found': [],
    }

    # runtime version
    if hasattr(dn, 'net') and dn.net:
        if hasattr(dn.net, 'metadata') and dn.net.metadata:
            r['runtime_version'] = getattr(dn.net.metadata, 'Version', '?')

        if hasattr(dn.net, 'Flags'):
            flags = dn.net.Flags
            r['cli_flags'] = {
                'il_only': bool(flags.ILOnly) if hasattr(flags, 'ILOnly') else None,
                'strong_name': bool(flags.StrongNameSigned) if hasattr(flags, 'StrongNameSigned') else None,
            }

    # TypeDef table
    if hasattr(dn.net, 'mdtables') and dn.net.mdtables:
        td = dn.net.mdtables.TypeDef
        if td:
            for row in td:
                ns = str(row.TypeNamespace) if row.TypeNamespace else ''
                name = str(row.TypeName) if row.TypeName else ''
                r['types'].append({'namespace': ns, 'name': name})

        # MethodDef
        md = dn.net.mdtables.MethodDef
        if md:
            for row in md:
                name = str(row.Name) if row.Name else ''
                r['methods'].append({'name': name, 'rva': row.Rva if hasattr(row, 'Rva') else 0})

        # AssemblyRef
        ar = dn.net.mdtables.AssemblyRef
        if ar:
            for row in ar:
                name = str(row.Name) if row.Name else ''
                ver = f'{row.MajorVersion}.{row.MinorVersion}.{row.BuildNumber}.{row.RevisionNumber}' if hasattr(row, 'MajorVersion') else '?'
                r['references'].append({'name': name, 'version': ver})

    # user strings
    # the heap is not iterable in dnfile 0.18 - walk it by hand
    if hasattr(dn.net, 'user_strings') and dn.net.user_strings:
        us = dn.net.user_strings
        size = getattr(us.struct, 'Size', 0)
        offset = 1
        while offset < size:
            try:
                raw, offset = us.get_with_size(offset)
            except Exception:
                break
            if not raw:
                break
            try:
                val = raw[:-1].decode('utf-16le', errors='replace') if len(raw) > 1 else ''
            except Exception:
                val = ''
            if len(val) >= 4:
                r['strings_found'].append(val)

    # protector detection
    text = data.decode('utf-8', errors='replace')
    for marker, name, advice in KNOWN_PROTECTORS:
        if marker in text:
            r['protectors'].append({'name': name, 'advice': advice})

    # obfuscation heuristics
    if r['types']:
        weird = sum(1 for t in r['types'] if t['name'] and not t['name'].isascii())
        if weird > len(r['types']) * 0.3:
            r['warnings'].append(f"{weird}/{len(r['types'])} types have non-ASCII names — obfuscated")

    if r['methods']:
        weird_m = sum(1 for m in r['methods'] if m['name'] and not m['name'].isascii())
        if weird_m > len(r['methods']) * 0.3:
            r['warnings'].append(f"{weird_m}/{len(r['methods'])} methods have non-ASCII names — obfuscated")

    zero_rva = sum(1 for m in r['methods'] if m.get('rva', 0) == 0) if r['methods'] else 0
    if r['methods'] and zero_rva > len(r['methods']) * 0.5:
        r['warnings'].append(f"{zero_rva}/{len(r['methods'])} methods have RVA=0 — packed or encrypted methods")

    dn.close()
    return r


def print_result(r, args):
    if args.json:
        print(json.dumps(r, indent=2, default=str))
        return

    print(f"\n  {'='*60}")
    print(f"  .NET ANALYSIS: {os.path.basename(r['filepath'])}")
    print(f"  {'='*60}\n")
    print(f"  file:     {r['filepath']}")
    print(f"  size:     {r['size']:,} bytes")
    print(f"  .NET:     {'yes' if r['is_dotnet'] else 'NO — not a .NET assembly'}")

    if not r['is_dotnet']:
        return

    if 'runtime_version' in r:
        print(f"  runtime:  {r['runtime_version']}")
    if 'cli_header' in r:
        ch = r['cli_header']
        print(f"  IL-only:  {ch.get('il_only', '?')}")
        print(f"  entry:    {ch.get('entry_token', '?')}")
    if 'cli_flags' in r:
        cf = r['cli_flags']
        print(f"  IL-only:  {cf.get('il_only', '?')}")

    if 'streams' in r:
        print(f"\n  --- metadata streams ---")
        for s in r['streams']:
            print(f"    {s['name']:<12s}  offset=0x{s['offset']:x}  size={s['size']:,}")

    if r.get('types') and (args.types or not args.strings):
        namespaces = {}
        for t in r['types']:
            ns = t['namespace'] or '<global>'
            namespaces.setdefault(ns, []).append(t['name'])
        print(f"\n  --- types ({len(r['types'])}) ---")
        for ns in sorted(namespaces):
            print(f"    [{ns}]  ({len(namespaces[ns])} types)")
            if args.types:
                for name in namespaces[ns][:20]:
                    print(f"      {name}")
                if len(namespaces[ns]) > 20:
                    print(f"      ... ({len(namespaces[ns]) - 20} more)")

    if r.get('methods'):
        print(f"\n  --- methods: {len(r['methods'])} ---")

    if r.get('references'):
        print(f"\n  --- assembly references ---")
        for ref in r['references']:
            print(f"    {ref['name']:<40s}  {ref['version']}")

    if r.get('strings_found') and args.strings:
        print(f"\n  --- user strings ({len(r['strings_found'])}) ---")
        for s in r['strings_found'][:50]:
            print(f"    {s[:100]}")
        if len(r['strings_found']) > 50:
            print(f"    ... ({len(r['strings_found']) - 50} more)")

    if r.get('protectors'):
        print(f"\n  --- detected protectors ---")
        for p in r['protectors']:
            print(f"    [!] {p['name']}")
            print(f"        {p['advice']}")

    if r['warnings']:
        print(f"\n  --- warnings ---")
        for w in r['warnings']:
            print(f"    [!] {w}")

    # recommendations
    print(f"\n  --- recommended pipeline ---")
    if r.get('protectors'):
        print(f"    1. de4dot -f target.exe -o cleaned.exe")
        print(f"    2. dnSpy on cleaned.exe")
    else:
        print(f"    1. dnSpy for decompilation + debugging")
        print(f"    2. If methods encrypted at runtime: ExtremeDumper first")
    print()


def main():
    ap = argparse.ArgumentParser(description='dotnet_analyze — .NET assembly analyzer. Built by Olivia.')
    ap.add_argument('target', help='.NET assembly to analyze')
    ap.add_argument('--json', action='store_true')
    ap.add_argument('--types', action='store_true', help='list all types')
    ap.add_argument('--strings', action='store_true', help='dump user strings')
    args = ap.parse_args()

    if not os.path.isfile(args.target):
        print(f"  [!] file not found: {args.target}")
        sys.exit(1)

    if HAS_DNFILE:
        result = analyze_dnfile(args.target)
    else:
        print("  [*] dnfile not installed — limited mode. pip install dnfile")
        result = analyze_manual(args.target)

    if result:
        print_result(result, args)


if __name__ == '__main__':
    main()
