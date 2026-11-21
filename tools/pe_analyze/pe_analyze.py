#!/usr/bin/env python3
"""
pe_analyze.py — native PE file analyzer for supertool.
Built by Olivia — https://discord.gg/ojailbreaks

Usage:
    python pe_analyze.py target.exe
    python pe_analyze.py target.dll --json
    python pe_analyze.py target.exe --no-imports
    python pe_analyze.py target.exe --hashes
"""

import sys, os, struct, math, hashlib, json, argparse
from datetime import datetime, timezone

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

try:
    import pefile
    HAS_PEFILE = True
except ImportError:
    HAS_PEFILE = False

MACHINE_TYPES = {
    0x0: 'Unknown', 0x14c: 'i386', 0x166: 'MIPS R4000',
    0x1a2: 'SH3', 0x1a6: 'SH4', 0x1c0: 'ARM', 0x1c4: 'ARM NT',
    0x8664: 'AMD64', 0xaa64: 'ARM64', 0x5032: 'RISC-V32', 0x5064: 'RISC-V64',
}

SUBSYSTEMS = {
    0: 'Unknown', 1: 'Native', 2: 'Windows GUI', 3: 'Windows CUI',
    5: 'OS/2 CUI', 7: 'POSIX CUI', 9: 'Win CE', 10: 'EFI App',
    11: 'EFI Boot', 12: 'EFI Runtime', 14: 'Xbox', 16: 'Windows Boot',
}

SUSPICIOUS_IMPORTS = {
    'VirtualAlloc': 'memory alloc', 'VirtualAllocEx': 'remote alloc (injection)',
    'VirtualProtect': 'memory prot change', 'VirtualProtectEx': 'remote prot change',
    'WriteProcessMemory': 'process injection', 'ReadProcessMemory': 'memory read',
    'CreateRemoteThread': 'remote thread (injection)', 'CreateRemoteThreadEx': 'remote thread',
    'NtUnmapViewOfSection': 'process hollowing', 'NtWriteVirtualMemory': 'NT injection',
    'NtCreateThreadEx': 'NT remote thread', 'RtlCreateUserThread': 'user thread',
    'QueueUserAPC': 'APC injection', 'NtQueueApcThread': 'NT APC injection',
    'SetWindowsHookExA': 'hook injection', 'SetWindowsHookExW': 'hook injection',
    'IsDebuggerPresent': 'anti-debug', 'CheckRemoteDebuggerPresent': 'anti-debug',
    'NtQueryInformationProcess': 'anti-debug/evasion', 'NtSetInformationThread': 'thread hiding',
    'OutputDebugStringA': 'debug probe', 'GetTickCount': 'timing (anti-debug)',
    'QueryPerformanceCounter': 'timing (anti-debug)',
    'GetProcAddress': 'dynamic resolve', 'LoadLibraryA': 'dynamic load',
    'LoadLibraryW': 'dynamic load', 'LoadLibraryExA': 'dynamic load',
    'InternetOpenA': 'network/C2', 'InternetOpenW': 'network/C2',
    'InternetOpenUrlA': 'URL fetch', 'InternetConnectA': 'network/C2',
    'HttpOpenRequestA': 'HTTP/C2', 'HttpSendRequestA': 'HTTP/C2',
    'URLDownloadToFileA': 'file download', 'URLDownloadToFileW': 'file download',
    'WinExec': 'cmd exec', 'ShellExecuteA': 'cmd exec', 'ShellExecuteW': 'cmd exec',
    'CreateProcessA': 'process creation', 'CreateProcessW': 'process creation',
    'OpenProcess': 'process access',
    'CryptEncrypt': 'encryption', 'CryptDecrypt': 'decryption',
    'RegOpenKeyExA': 'registry', 'RegSetValueExA': 'registry write',
    'AdjustTokenPrivileges': 'priv escalation',
    'CreateServiceA': 'service (persistence)', 'CreateServiceW': 'service (persistence)',
    'CreateToolhelp32Snapshot': 'process enum', 'Process32First': 'process enum',
    'EnumWindows': 'window enum (callback inject)',
}

SUSPICIOUS_DLLS = {
    'ws2_32.dll': 'winsock', 'wininet.dll': 'internet/C2', 'winhttp.dll': 'HTTP/C2',
    'urlmon.dll': 'URL download', 'crypt32.dll': 'crypto', 'advapi32.dll': 'registry/crypto',
    'ntdll.dll': 'NT syscalls', 'psapi.dll': 'process enum', 'dbghelp.dll': 'debug/symbols',
    'wintrust.dll': 'sig verify', 'cabinet.dll': 'cab extract', 'iphlpapi.dll': 'IP helper',
    'dnsapi.dll': 'DNS', 'netapi32.dll': 'net mgmt',
}


def shannon_entropy(data):
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in freq if c)


def entropy_map(data, cells=64):
    if not data:
        return []
    chunk = max(1, len(data) // cells)
    return [round(shannon_entropy(data[i:i + chunk]), 2) for i in range(0, len(data), chunk)][:cells]


def section_perms(flags):
    p = []
    if flags & 0x40000000: p.append('R')
    if flags & 0x80000000: p.append('W')
    if flags & 0x20000000: p.append('X')
    return ''.join(p) or '---'


def fmt_ts(ts):
    if not ts:
        return '0 (not set)'
    try:
        return f"{datetime.fromtimestamp(ts, tz=timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')} (0x{ts:08x})"
    except Exception:
        return f'0x{ts:08x}'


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

    machine, nsec, ts, _, _, optsz, chars = struct.unpack_from('<HHIIIHH', data, pe_off + 4)
    opt = pe_off + 24
    magic = struct.unpack_from('<H', data, opt)[0]
    is64 = magic == 0x20b

    if is64:
        ep = struct.unpack_from('<I', data, opt + 16)[0]
        imgbase = struct.unpack_from('<Q', data, opt + 24)[0]
        subsys = struct.unpack_from('<H', data, opt + 68)[0]
    else:
        ep = struct.unpack_from('<I', data, opt + 16)[0]
        imgbase = struct.unpack_from('<I', data, opt + 28)[0]
        subsys = struct.unpack_from('<H', data, opt + 68)[0]

    r = {
        'filepath': filepath, 'size': len(data),
        'machine': MACHINE_TYPES.get(machine, f'0x{machine:04x}'),
        'is_64': is64, 'num_sections': nsec,
        'timestamp': ts, 'timestamp_str': fmt_ts(ts),
        'entry_point': ep, 'image_base': imgbase,
        'subsystem': SUBSYSTEMS.get(subsys, f'0x{subsys:04x}'),
        'characteristics': chars,
        'file_entropy': round(shannon_entropy(data), 4),
        'entropy_map': entropy_map(data),
        'hashes': {
            'md5': hashlib.md5(data).hexdigest(),
            'sha1': hashlib.sha1(data).hexdigest(),
            'sha256': hashlib.sha256(data).hexdigest(),
        },
        'sections': [], 'imports': [], 'exports': [],
        'resources': [], 'tls_callbacks': [], 'warnings': [],
    }

    sec_off = opt + optsz
    for i in range(nsec):
        s = sec_off + i * 40
        if s + 40 > len(data):
            break
        name = data[s:s + 8].rstrip(b'\x00').decode('ascii', errors='replace')
        vs, va, rs, ra = struct.unpack_from('<IIII', data, s + 8)
        flags = struct.unpack_from('<I', data, s + 36)[0]
        sd = data[ra:ra + rs] if ra + rs <= len(data) else b''
        ent = round(shannon_entropy(sd), 4)
        perm = section_perms(flags)
        r['sections'].append({
            'name': name, 'vsize': vs, 'vaddr': va,
            'rsize': rs, 'raddr': ra, 'entropy': ent, 'permissions': perm, 'flags': flags,
        })
        if ent > 7.0:
            r['warnings'].append(f"section {name} entropy {ent} — packed/encrypted")
        if 'W' in perm and 'X' in perm:
            r['warnings'].append(f"section {name} is RWX")
        if vs > 0 and rs > 0 and vs > rs * 5:
            r['warnings'].append(f"section {name} vsize >> rsize — runtime unpack")

    _check_packer_heuristics(r, data)
    return r


def analyze_pefile(filepath):
    pe = pefile.PE(filepath)
    data = open(filepath, 'rb').read()
    machine = pe.FILE_HEADER.Machine
    is64 = pe.OPTIONAL_HEADER.Magic == 0x20b

    r = {
        'filepath': filepath, 'size': len(data),
        'machine': MACHINE_TYPES.get(machine, f'0x{machine:04x}'),
        'is_64': is64,
        'num_sections': pe.FILE_HEADER.NumberOfSections,
        'timestamp': pe.FILE_HEADER.TimeDateStamp,
        'timestamp_str': fmt_ts(pe.FILE_HEADER.TimeDateStamp),
        'entry_point': pe.OPTIONAL_HEADER.AddressOfEntryPoint,
        'image_base': pe.OPTIONAL_HEADER.ImageBase,
        'subsystem': SUBSYSTEMS.get(pe.OPTIONAL_HEADER.Subsystem, str(pe.OPTIONAL_HEADER.Subsystem)),
        'image_size': pe.OPTIONAL_HEADER.SizeOfImage,
        'header_size': pe.OPTIONAL_HEADER.SizeOfHeaders,
        'checksum': pe.OPTIONAL_HEADER.CheckSum,
        'dll_characteristics': pe.OPTIONAL_HEADER.DllCharacteristics,
        'characteristics': pe.FILE_HEADER.Characteristics,
        'file_entropy': round(shannon_entropy(data), 4),
        'entropy_map': entropy_map(data),
        'hashes': {
            'md5': hashlib.md5(data).hexdigest(),
            'sha1': hashlib.sha1(data).hexdigest(),
            'sha256': hashlib.sha256(data).hexdigest(),
        },
        'sections': [], 'imports': [], 'exports': [],
        'resources': [], 'tls_callbacks': [], 'warnings': [],
        'security_features': [], 'char_flags': [],
    }

    # security features
    dc = pe.OPTIONAL_HEADER.DllCharacteristics
    if dc & 0x0040: r['security_features'].append('ASLR')
    if dc & 0x0100: r['security_features'].append('NX/DEP')
    if dc & 0x0400: r['security_features'].append('No SEH')
    if dc & 0x4000: r['security_features'].append('CFG')
    if dc & 0x1000: r['security_features'].append('AppContainer')
    if not r['security_features']:
        r['warnings'].append("no security mitigations (ASLR/NX/CFG)")

    ch = pe.FILE_HEADER.Characteristics
    if ch & 0x0002: r['char_flags'].append('EXECUTABLE')
    if ch & 0x0020: r['char_flags'].append('LARGE_ADDRESS_AWARE')
    if ch & 0x2000: r['char_flags'].append('DLL')
    if ch & 0x0100: r['char_flags'].append('32BIT')

    # sections
    for sec in pe.sections:
        name = sec.Name.rstrip(b'\x00').decode('ascii', errors='replace')
        sd = sec.get_data()
        ent = round(shannon_entropy(sd), 4)
        perm = section_perms(sec.Characteristics)
        r['sections'].append({
            'name': name, 'vsize': sec.Misc_VirtualSize, 'vaddr': sec.VirtualAddress,
            'rsize': sec.SizeOfRawData, 'raddr': sec.PointerToRawData,
            'entropy': ent, 'permissions': perm, 'flags': sec.Characteristics,
        })
        if ent > 7.0:
            r['warnings'].append(f"section {name} entropy {ent} — packed/encrypted")
        if 'W' in perm and 'X' in perm:
            r['warnings'].append(f"section {name} is RWX")
        if sec.Misc_VirtualSize > 0 and sec.SizeOfRawData > 0:
            ratio = sec.Misc_VirtualSize / sec.SizeOfRawData
            if ratio > 5:
                r['warnings'].append(f"section {name} vsize/rsize = {ratio:.1f} — runtime unpack")

    # imports
    if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode('ascii', errors='replace') if entry.dll else '?'
            dll_tag = SUSPICIOUS_DLLS.get(dll.lower(), '')
            entries = []
            for imp in entry.imports:
                name = imp.name.decode('ascii', errors='replace') if imp.name else f'ord_{imp.ordinal}'
                tag = SUSPICIOUS_IMPORTS.get(name, '')
                entries.append({'name': name, 'ordinal': imp.ordinal or 0, 'address': f'0x{imp.address:x}', 'tag': tag})
            r['imports'].append({'dll': dll, 'tag': dll_tag, 'count': len(entries), 'entries': entries})

    # exports
    if hasattr(pe, 'DIRECTORY_ENTRY_EXPORT'):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            name = exp.name.decode('ascii', errors='replace') if exp.name else f'ord_{exp.ordinal}'
            r['exports'].append({'name': name, 'ordinal': exp.ordinal, 'address': f'0x{exp.address:x}'})

    # resources
    RT = {1: 'Cursor', 2: 'Bitmap', 3: 'Icon', 4: 'Menu', 5: 'Dialog', 6: 'String',
          7: 'FontDir', 8: 'Font', 9: 'Accelerator', 10: 'RCData', 11: 'MsgTable',
          12: 'GroupCursor', 14: 'GroupIcon', 16: 'Version', 24: 'Manifest'}
    if hasattr(pe, 'DIRECTORY_ENTRY_RESOURCE'):
        for entry in pe.DIRECTORY_ENTRY_RESOURCE.entries:
            tid = entry.id if entry.id is not None else 0
            tname = RT.get(tid, entry.name.string.decode('utf-8', errors='replace') if entry.name else str(tid))
            count, total = 0, 0
            if hasattr(entry, 'directory'):
                for sub in entry.directory.entries:
                    if hasattr(sub, 'directory'):
                        for leaf in sub.directory.entries:
                            if hasattr(leaf, 'data'):
                                count += 1
                                total += leaf.data.struct.Size
                    elif hasattr(sub, 'data'):
                        count += 1
                        total += sub.data.struct.Size
            r['resources'].append({'type': tname, 'type_id': tid, 'count': count, 'total_size': total})

    # TLS callbacks
    if hasattr(pe, 'DIRECTORY_ENTRY_TLS'):
        cb_addr = pe.DIRECTORY_ENTRY_TLS.struct.AddressOfCallBacks
        if cb_addr:
            r['warnings'].append(f"TLS callback table at 0x{cb_addr:x} — anti-debug hiding spot")
            try:
                cb_rva = cb_addr - pe.OPTIONAL_HEADER.ImageBase
                for idx in range(20):
                    cb = pe.get_qword_at_rva(cb_rva + idx * 8) if is64 else pe.get_dword_at_rva(cb_rva + idx * 4)
                    if not cb:
                        break
                    r['tls_callbacks'].append(f'0x{cb:x}')
            except Exception:
                pass

    # rich header
    try:
        rich = pe.parse_rich_header()
        if rich:
            r['rich_header'] = {'entries': len(rich.get('values', []))}
            csum = rich.get('checksum', None)
            if csum is not None:
                r['rich_header']['checksum'] = f'0x{csum:08x}' if isinstance(csum, int) else str(csum)
    except Exception:
        pass

    # overlay
    try:
        ov_off = pe.get_overlay_data_start_offset()
        if ov_off:
            ov_sz = len(data) - ov_off
            r['overlay'] = {'offset': ov_off, 'size': ov_sz}
            r['warnings'].append(f"overlay: {ov_sz:,} bytes at 0x{ov_off:x}")
    except Exception:
        pass

    # digital signature
    try:
        sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
        if sec_dir.VirtualAddress and sec_dir.Size:
            r['signed'] = True
            r['signature'] = {'offset': sec_dir.VirtualAddress, 'size': sec_dir.Size}
        else:
            r['signed'] = False
    except Exception:
        r['signed'] = False

    # --- v2 additions ---

    # version info
    try:
        if hasattr(pe, 'FileInfo'):
            for fi in pe.FileInfo:
                for entry in fi:
                    if hasattr(entry, 'StringTable'):
                        vi = {}
                        for st in entry.StringTable:
                            for k, v in st.entries.items():
                                vi[k.decode('utf-8', errors='replace')] = v.decode('utf-8', errors='replace')
                        if vi:
                            r['version_info'] = vi
    except Exception:
        pass

    # debug directory
    try:
        if hasattr(pe, 'DIRECTORY_ENTRY_DEBUG'):
            r['debug_info'] = []
            debug_types = {0: 'UNKNOWN', 1: 'COFF', 2: 'CODEVIEW', 3: 'FPO',
                           4: 'MISC', 5: 'EXCEPTION', 6: 'FIXUP', 9: 'BORLAND',
                           10: 'BBT', 12: 'CLSID', 14: 'POGO', 16: 'REPRO'}
            for dbg in pe.DIRECTORY_ENTRY_DEBUG:
                entry = {'type': debug_types.get(dbg.struct.Type, f'0x{dbg.struct.Type:x}'),
                         'timestamp': fmt_ts(dbg.struct.TimeDateStamp),
                         'size': dbg.struct.SizeOfData}
                if dbg.struct.Type == 2 and hasattr(dbg, 'entry'):
                    cv = dbg.entry
                    if hasattr(cv, 'PdbFileName'):
                        entry['pdb'] = cv.PdbFileName.decode('utf-8', errors='replace').rstrip('\x00')
                    if hasattr(cv, 'Signature_String'):
                        entry['guid'] = cv.Signature_String
                r['debug_info'].append(entry)
    except Exception:
        pass

    # .NET detection
    try:
        com_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
        if com_dir.VirtualAddress and com_dir.Size:
            r['is_dotnet'] = True
            r['warnings'].append('.NET assembly detected — use dnSpy/ILSpy for analysis')
            clr_off = pe.get_offset_from_rva(com_dir.VirtualAddress)
            if clr_off and clr_off + 8 <= len(data):
                major, minor = struct.unpack_from('<HH', data, clr_off + 4)
                r['clr_version'] = f'{major}.{minor}'
        else:
            r['is_dotnet'] = False
    except Exception:
        r['is_dotnet'] = False

    # manifest (resource type 24)
    try:
        if hasattr(pe, 'DIRECTORY_ENTRY_RESOURCE'):
            for entry in pe.DIRECTORY_ENTRY_RESOURCE.entries:
                if entry.id == 24:
                    for sub in entry.directory.entries:
                        if hasattr(sub, 'directory'):
                            for leaf in sub.directory.entries:
                                if hasattr(leaf, 'data'):
                                    off = pe.get_offset_from_rva(leaf.data.struct.OffsetToData)
                                    sz = leaf.data.struct.Size
                                    if off and off + sz <= len(data):
                                        manifest = data[off:off+sz].decode('utf-8', errors='replace')
                                        r['manifest'] = manifest[:2000]
                                        if 'requireAdministrator' in manifest:
                                            r['warnings'].append('manifest requests admin (requireAdministrator)')
                                        if 'asInvoker' in manifest:
                                            r.setdefault('manifest_level', 'asInvoker')
                                        elif 'highestAvailable' in manifest:
                                            r.setdefault('manifest_level', 'highestAvailable')
                                        elif 'requireAdministrator' in manifest:
                                            r.setdefault('manifest_level', 'requireAdministrator')
    except Exception:
        pass

    # delay imports
    try:
        if hasattr(pe, 'DIRECTORY_ENTRY_DELAY_IMPORT'):
            r['delay_imports'] = []
            for entry in pe.DIRECTORY_ENTRY_DELAY_IMPORT:
                dll = entry.dll.decode('ascii', errors='replace') if entry.dll else '?'
                funcs = []
                for imp in entry.imports:
                    name = imp.name.decode('ascii', errors='replace') if imp.name else f'ord_{imp.ordinal}'
                    funcs.append(name)
                r['delay_imports'].append({'dll': dll, 'count': len(funcs), 'entries': funcs[:20]})
    except Exception:
        pass

    # bound imports
    try:
        if hasattr(pe, 'DIRECTORY_ENTRY_BOUND_IMPORT'):
            r['bound_imports'] = []
            for entry in pe.DIRECTORY_ENTRY_BOUND_IMPORT:
                dll = entry.name.decode('ascii', errors='replace') if entry.name else '?'
                r['bound_imports'].append({'dll': dll, 'timestamp': entry.struct.TimeDateStamp})
    except Exception:
        pass

    _check_packer_heuristics(r, data)
    pe.close()
    return r


def _check_packer_heuristics(r, data):
    names = [s['name'] for s in r['sections']]
    if 'UPX0' in names or 'UPX1' in names:
        r['warnings'].append("UPX packed — run `upx -d` to unpack")
    if any(n.startswith('.vmp') for n in names):
        r['warnings'].append("VMProtect sections — virtualized code")
    if '.themida' in names or '.winlice' in names:
        r['warnings'].append("Themida/WinLicense protection")
    if '.enigma' in names:
        r['warnings'].append("Enigma Protector")
    if '.aspack' in names or '.adata' in names:
        r['warnings'].append("ASPack compression")
    if '.nsp0' in names or '.nsp1' in names:
        r['warnings'].append("NSPack compression")
    if r['file_entropy'] > 7.2:
        r['warnings'].append(f"overall entropy {r['file_entropy']} — likely packed/encrypted")
    total_imp = sum(m['count'] for m in r['imports'])
    if total_imp < 10 and len(data) > 50000:
        r['warnings'].append(f"only {total_imp} imports for {len(data):,} bytes — packed or dynamically resolved")
    if r['sections']:
        last = r['sections'][-1]
        if last['raddr'] + last['rsize'] < len(data) and 'overlay' not in r:
            ov_sz = len(data) - (last['raddr'] + last['rsize'])
            if ov_sz > 0:
                r['overlay'] = {'offset': last['raddr'] + last['rsize'], 'size': ov_sz}


def print_result(r, args):
    if args.json:
        print(json.dumps(r, indent=2))
        return

    if args.hashes:
        for algo, h in r['hashes'].items():
            print(f"  {algo}: {h}")
        return

    print(f"\n  {'='*60}")
    print(f"  PE ANALYSIS: {os.path.basename(r['filepath'])}")
    print(f"  {'='*60}\n")
    print(f"  file:        {r['filepath']}")
    print(f"  size:        {r['size']:,} bytes (0x{r['size']:x})")
    print(f"  machine:     {r['machine']} ({'x64' if r['is_64'] else 'x86'})")
    print(f"  timestamp:   {r['timestamp_str']}")
    print(f"  entry point: 0x{r['entry_point']:x}")
    print(f"  image base:  0x{r['image_base']:x}")
    print(f"  subsystem:   {r['subsystem']}")
    if 'image_size' in r:
        print(f"  image size:  0x{r['image_size']:x} ({r['image_size']:,})")
    if 'checksum' in r:
        print(f"  checksum:    0x{r['checksum']:08x}")
    if r.get('char_flags'):
        print(f"  flags:       {', '.join(r['char_flags'])}")
    if r.get('signed') is not None:
        print(f"  signed:      {'yes' if r['signed'] else 'no'}")

    print(f"\n  --- hashes ---")
    for algo, h in r['hashes'].items():
        print(f"  {algo}:  {h}")

    if r.get('security_features'):
        print(f"\n  --- security mitigations ---")
        for f in r['security_features']:
            print(f"    [+] {f}")

    print(f"\n  --- sections ({len(r['sections'])}) ---")
    print(f"  {'name':<10s}  {'vsize':>10s}  {'rsize':>10s}  {'entropy':>8s}  {'perms':<5s}")
    print(f"  {'-'*10}  {'-'*10}  {'-'*10}  {'-'*8}  {'-'*5}")
    for s in r['sections']:
        print(f"  {s['name']:<10s}  0x{s['vsize']:08x}  0x{s['rsize']:08x}  {s['entropy']:>8.4f}  {s['permissions']}")

    print(f"\n  --- entropy ({r['file_entropy']}) ---")
    if r['entropy_map']:
        chars = ' ░▒▓█'
        bar = ''.join(chars[min(int(e / 8 * 4), 4)] for e in r['entropy_map'])
        print(f"  [{bar}]")

    if not args.no_imports and r['imports']:
        total = sum(m['count'] for m in r['imports'])
        print(f"\n  --- imports ({total} from {len(r['imports'])} modules) ---")
        for m in sorted(r['imports'], key=lambda x: -x['count']):
            tag = f"  ← {m['tag']}" if m.get('tag') else ''
            print(f"    {m['dll']:<25s}  {m['count']:>4} imports{tag}")
        suspicious = [(m['dll'], e['name'], e['tag']) for m in r['imports'] for e in m['entries'] if e.get('tag')]
        if suspicious:
            print(f"\n  suspicious imports ({len(suspicious)}):")
            for dll, name, tag in suspicious:
                print(f"    {dll}!{name:<35s}  ← {tag}")

    if r.get('exports'):
        print(f"\n  --- exports ({len(r['exports'])}) ---")
        for e in r['exports'][:30]:
            print(f"    ord {e['ordinal']:>4}  {e['name']:<40s}  {e['address']}")
        if len(r['exports']) > 30:
            print(f"    ... ({len(r['exports']) - 30} more)")

    if r.get('resources'):
        print(f"\n  --- resources ---")
        for res in r['resources']:
            print(f"    {res['type']:<15s}  x{res['count']}  {res['total_size']:,} bytes")

    if r.get('tls_callbacks'):
        print(f"\n  --- TLS callbacks ({len(r['tls_callbacks'])}) ---")
        for cb in r['tls_callbacks']:
            print(f"    {cb}")

    if r.get('rich_header'):
        rh = r['rich_header']
        print(f"\n  --- rich header ---")
        if 'checksum' in rh:
            print(f"    checksum: {rh['checksum']}")
        print(f"    entries:  {rh['entries']}")

    if r.get('overlay'):
        ov = r['overlay']
        print(f"\n  --- overlay ---")
        print(f"    offset: 0x{ov['offset']:x}  size: {ov['size']:,} bytes")

    if r.get('version_info'):
        print(f"\n  --- version info ---")
        for k, v in r['version_info'].items():
            print(f"    {k}: {v}")

    if r.get('debug_info'):
        print(f"\n  --- debug directory ---")
        for d in r['debug_info']:
            print(f"    type: {d['type']}  size: {d['size']}")
            if 'pdb' in d:
                print(f"    pdb:  {d['pdb']}")

    if r.get('is_dotnet'):
        print(f"\n  --- .NET ---")
        print(f"    CLR version: {r.get('clr_version', '?')}")

    if r.get('manifest_level'):
        print(f"\n  --- manifest ---")
        print(f"    execution level: {r['manifest_level']}")

    if r.get('delay_imports'):
        print(f"\n  --- delay imports ---")
        for di in r['delay_imports']:
            print(f"    {di['dll']}: {di['count']} functions")

    if r.get('bound_imports'):
        print(f"\n  --- bound imports ---")
        for bi in r['bound_imports']:
            print(f"    {bi['dll']}")

    if r['warnings']:
        print(f"\n  --- warnings ({len(r['warnings'])}) ---")
        for w in r['warnings']:
            print(f"    [!] {w}")
    print()


def main():
    ap = argparse.ArgumentParser(description='pe_analyze — PE file analyzer. Built by Olivia.')
    ap.add_argument('target', help='PE file to analyze')
    ap.add_argument('--json', action='store_true', help='JSON output')
    ap.add_argument('--no-imports', action='store_true', help='skip imports')
    ap.add_argument('--hashes', action='store_true', help='hashes only')
    args = ap.parse_args()

    if not os.path.isfile(args.target):
        print(f"  [!] file not found: {args.target}")
        sys.exit(1)

    if HAS_PEFILE:
        result = analyze_pefile(args.target)
    else:
        print("  [*] pefile not installed — limited mode. pip install pefile")
        result = analyze_manual(args.target)

    if result:
        print_result(result, args)


if __name__ == '__main__':
    main()
