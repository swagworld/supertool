#!/usr/bin/env python3
"""
anti_debug_lab.py — Anti-debug technique profiler for supertool.
Built by Olivia — https://discord.gg/ojailbreaks

Scans binaries for anti-debug, anti-VM, anti-sandbox, anti-dump,
and timing-based techniques. Reports what protections are present
and how to bypass each one.

Usage:
    python anti_debug_lab.py target.exe
    python anti_debug_lab.py target.exe --deep
    python anti_debug_lab.py target.exe --json
"""

import sys, os, struct, re, json, argparse, hashlib, math

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


ANTI_DEBUG_CHECKS = [
    # (name, category, severity, patterns, bypass)
    # API-based
    ('IsDebuggerPresent', 'api', 'low', [
        b'IsDebuggerPresent',
    ], 'PEB.BeingDebugged = 0, or patch to xor eax,eax; ret'),

    ('CheckRemoteDebuggerPresent', 'api', 'low', [
        b'CheckRemoteDebuggerPresent',
    ], 'hook to always set *pbDebuggerPresent = FALSE'),

    ('NtQueryInformationProcess (DebugPort)', 'api', 'medium', [
        b'NtQueryInformationProcess',
    ], 'hook NtQIP, return 0 for ProcessDebugPort (0x7)'),

    ('NtQueryInformationProcess (DebugFlags)', 'api', 'medium', [
        b'ProcessDebugFlags',
    ], 'hook NtQIP, return 1 for ProcessDebugFlags (0x1F)'),

    ('NtQueryInformationProcess (DebugObjectHandle)', 'api', 'medium', [
        b'ProcessDebugObjectHandle',
    ], 'hook NtQIP, return STATUS_PORT_NOT_SET for class 0x1E'),

    ('NtSetInformationThread (HideFromDebugger)', 'api', 'high', [
        b'NtSetInformationThread',
        b'ZwSetInformationThread',
    ], 'hook NtSIT, NOP when class = ThreadHideFromDebugger (0x11)'),

    ('NtQuerySystemInformation (KernelDebugger)', 'api', 'medium', [
        b'NtQuerySystemInformation',
        b'SystemKernelDebuggerInformation',
    ], 'hook NtQSI, return FALSE for class 0x23'),

    ('NtClose (invalid handle)', 'api', 'medium', [
        b'CloseHandle',
        b'NtClose',
    ], 'ScyllaHide handles this — NOP the exception handler'),

    ('OutputDebugString', 'api', 'low', [
        b'OutputDebugStringA',
        b'OutputDebugStringW',
    ], 'hook to always succeed (sets last error = 0)'),

    ('FindWindow (debugger)', 'api', 'low', [
        b'FindWindowA',
        b'FindWindowW',
    ], 'hook to return NULL, or rename debugger window class'),

    ('NtQueryObject (DebugObject)', 'api', 'medium', [
        b'NtQueryObject',
    ], 'hook NtQueryObject, filter DebugObject type from results'),

    # PEB-based
    ('PEB.BeingDebugged', 'peb', 'low', [
        b'\x64\xA1\x30\x00\x00\x00',  # mov eax, fs:[0x30] (x86)
        b'\x65\x48\x8B\x04\x25\x60\x00\x00\x00',  # mov rax, gs:[0x60] (x64)
    ], 'set PEB.BeingDebugged = 0'),

    ('PEB.NtGlobalFlag', 'peb', 'medium', [
        b'NtGlobalFlag',
        b'\x68\x00\x00\x00\x70',  # FLG_HEAP_ENABLE_TAIL_CHECK | etc (0x70)
    ], 'set PEB.NtGlobalFlag = 0 (offset 0x68 x86 / 0xBC x64)'),

    ('Heap Flags', 'peb', 'medium', [
        b'HeapFlags',
        b'ForceFlags',
    ], 'patch ProcessHeap.Flags and .ForceFlags to normal values'),

    # Timing
    ('RDTSC', 'timing', 'medium', [
        b'\x0F\x31',  # rdtsc
    ], 'NOP the rdtsc or patch the delta comparison'),

    ('QueryPerformanceCounter', 'timing', 'medium', [
        b'QueryPerformanceCounter',
    ], 'hook QPC to return consistent values'),

    ('GetTickCount', 'timing', 'low', [
        b'GetTickCount',
        b'GetTickCount64',
    ], 'hook to return consistent incrementing values'),

    ('timeGetTime', 'timing', 'low', [
        b'timeGetTime',
    ], 'hook to return controlled time'),

    # Hardware breakpoint detection
    ('GetThreadContext (DR regs)', 'hardware', 'high', [
        b'GetThreadContext',
        b'NtGetContextThread',
    ], 'hook GetThreadContext to zero DR0-DR7 in returned CONTEXT'),

    ('SetThreadContext (clear DRs)', 'hardware', 'medium', [
        b'SetThreadContext',
    ], 'hook SetThreadContext to prevent DR register clearing'),

    # Exception-based
    ('INT 2D', 'exception', 'medium', [
        b'\xCD\x2D',  # int 0x2d
    ], 'set exception handler to continue, debugger may not pass it'),

    ('INT 3 (0xCC)', 'exception', 'low', [
        b'\xCC',  # int3
    ], 'pass exception to application (Shift+F9 in x64dbg)'),

    ('ICE breakpoint (0xF1)', 'exception', 'medium', [
        b'\xF1',  # icebp / int1
    ], 'pass single-step exception to application'),

    ('TRAP flag', 'exception', 'medium', [
        b'\x9C\x58',  # pushfd; pop eax (reading FLAGS)
    ], 'clear TF in FLAGS before returning to app'),

    # Anti-dump
    ('VirtualProtect (header erase)', 'anti-dump', 'high', [
        b'VirtualProtect',
    ], 'Scylla can reconstruct headers from memory'),

    ('SizeOfImage manipulation', 'anti-dump', 'medium', [
        b'SizeOfImage',
    ], 'fix PEB.Ldr.SizeOfImage before dumping'),

    ('ErasePEHeader', 'anti-dump', 'high', [
        b'\x00\x00\x00\x00PE\x00\x00',
    ], 'dump before header erase, or reconstruct with PE-bear'),

    # Anti-VM
    ('CPUID (hypervisor)', 'anti-vm', 'medium', [
        b'\x0F\xA2',  # cpuid
    ], 'patch CPUID leaf 1 to clear hypervisor bit, or use TitanHide'),

    ('VMware backdoor (IN)', 'anti-vm', 'high', [
        b'\xED',  # in eax, dx (port 0x5658 = VMware)
        b'VMwareVMware',
        b'VMXh',
    ], 'patch IN instruction or spoof VMware port responses'),

    ('VirtualBox artifacts', 'anti-vm', 'medium', [
        b'VBoxGuest',
        b'VBoxMiniRdr',
        b'VBoxSF',
        b'vboxdisp',
        b'VirtualBox',
    ], 'remove VBox guest additions, rename device objects'),

    ('Hyper-V artifacts', 'anti-vm', 'medium', [
        b'HyperV',
        b'Hyper-V',
        b'vmicheartbeat',
        b'vmicshutdown',
    ], 'disable Hyper-V integration services'),

    ('SMBIOS/WMI VM strings', 'anti-vm', 'medium', [
        b'VIRTUAL',
        b'VMware',
        b'QEMU',
        b'VirtualBox',
        b'Xen',
        b'KVM',
    ], 'spoof SMBIOS tables and WMI Win32_ComputerSystem'),

    ('Registry VM keys', 'anti-vm', 'medium', [
        b'SYSTEM\\CurrentControlSet\\Services\\VBox',
        b'SYSTEM\\CurrentControlSet\\Services\\VMTools',
        b'SOFTWARE\\VMware',
        b'SOFTWARE\\Oracle\\VirtualBox',
    ], 'delete/redirect registry keys with CmRegisterCallback hook'),

    ('MAC address prefix', 'anti-vm', 'low', [
        b'GetAdaptersInfo',
        b'GetAdaptersAddresses',
    ], 'change VM NIC MAC address to non-VM OUI'),

    # Anti-sandbox
    ('Sleep acceleration', 'anti-sandbox', 'medium', [
        b'Sleep',
        b'WaitForSingleObject',
    ], 'sandbox-specific — let the Sleep execute normally'),

    ('Low memory check', 'anti-sandbox', 'low', [
        b'GlobalMemoryStatusEx',
    ], 'hook to report >= 4GB RAM'),

    ('CPU count check', 'anti-sandbox', 'low', [
        b'GetSystemInfo',
        b'GetNativeSystemInfo',
    ], 'hook to report >= 2 processors'),

    ('Disk size check', 'anti-sandbox', 'low', [
        b'GetDiskFreeSpaceExA',
        b'GetDiskFreeSpaceExW',
    ], 'hook to report >= 100GB disk'),

    ('Username/computer check', 'anti-sandbox', 'low', [
        b'GetUserNameA',
        b'GetComputerNameA',
        b'sandbox',
        b'malware',
        b'virus',
        b'sample',
    ], 'set realistic user/computer names in sandbox'),

    ('Process enumeration', 'anti-sandbox', 'medium', [
        b'CreateToolhelp32Snapshot',
        b'Process32First',
        b'EnumProcesses',
    ], 'hook to include normal user processes in enumeration'),

    ('Mouse movement check', 'anti-sandbox', 'low', [
        b'GetCursorPos',
        b'GetLastInputInfo',
    ], 'hook to simulate cursor movement'),

    ('Recent files check', 'anti-sandbox', 'low', [
        b'Recent',
        b'SHGetFolderPath',
    ], 'populate Recent folder with dummy files'),

    # Integrity checks
    ('CRC / checksum', 'integrity', 'high', [
        b'CheckSumMappedFile',
    ], 'find CRC calculation, NOP the comparison jump'),

    ('Code self-check', 'integrity', 'high', [
        b'\x8B\x06\x33\x07',  # lodsd; xor eax, [edi] pattern
    ], 'NOP the check or update checksum after patching'),
]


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


def scan_anti_debug(data, args):
    findings = []

    for name, category, severity, patterns, bypass in ANTI_DEBUG_CHECKS:
        hits = 0
        offsets = []
        for pat in patterns:
            start = 0
            while True:
                idx = data.find(pat, start)
                if idx == -1:
                    break
                hits += 1
                offsets.append(f'0x{idx:X}')
                start = idx + 1
                if not args.deep and hits >= 3:
                    break

        if hits > 0:
            findings.append({
                'name': name,
                'category': category,
                'severity': severity,
                'hits': hits,
                'offsets': offsets[:10],
                'bypass': bypass,
            })

    return findings


def scan_code_patterns(data, args):
    """Scan for suspicious code-level anti-debug patterns."""
    patterns = []

    # pushfd/popfd manipulation (trap flag)
    for m in re.finditer(rb'\x9C[\x00-\xFF]{0,8}\x9D', data):
        patterns.append({
            'name': 'PUSHFD/POPFD manipulation',
            'offset': f'0x{m.start():X}',
            'category': 'exception',
            'description': 'possible TRAP flag check or modification',
        })
        if len(patterns) > 50:
            break

    # NtQueryInformationProcess call pattern
    for m in re.finditer(rb'\x6A[\x07\x1E\x1F]', data):
        val = m.group()[1]
        class_name = {7: 'ProcessDebugPort', 0x1E: 'ProcessDebugObjectHandle',
                      0x1F: 'ProcessDebugFlags'}.get(val, '')
        if class_name:
            patterns.append({
                'name': f'push {class_name} (0x{val:X})',
                'offset': f'0x{m.start():X}',
                'category': 'api',
                'description': f'NtQueryInformationProcess class constant',
            })

    return patterns[:30]


def classify_protection(findings):
    """Classify overall protection level."""
    if not findings:
        return 'none', 'no anti-debug detected'

    categories = set(f['category'] for f in findings)
    severities = [f['severity'] for f in findings]

    if 'high' in severities and len(categories) >= 3:
        return 'heavy', 'multi-layer protection — ScyllaHide + TitanHide recommended'
    elif 'high' in severities:
        return 'moderate-heavy', 'significant protection — ScyllaHide should handle most checks'
    elif len(findings) > 10:
        return 'moderate', 'numerous checks — ScyllaHide recommended'
    elif 'medium' in severities:
        return 'light-moderate', 'basic protection — manual PEB patches may suffice'
    else:
        return 'light', 'minimal protection — basic patches sufficient'


def analyze(filepath, args):
    data = open(filepath, 'rb').read()

    r = {
        'filepath': filepath,
        'size': len(data),
        'md5': hashlib.md5(data).hexdigest(),
        'sha256': hashlib.sha256(data).hexdigest(),
        'entropy': entropy(data),
    }

    findings = scan_anti_debug(data, args)
    r['findings'] = findings

    by_category = {}
    for f in findings:
        cat = f['category']
        if cat not in by_category:
            by_category[cat] = []
        by_category[cat].append(f)
    r['by_category'] = {k: len(v) for k, v in by_category.items()}

    level, description = classify_protection(findings)
    r['protection_level'] = level
    r['protection_summary'] = description

    if args.deep:
        r['code_patterns'] = scan_code_patterns(data, args)

    # recommended tools
    tools = ['ScyllaHide (x64dbg plugin)']
    if any(f['category'] == 'anti-vm' for f in findings):
        tools.append('TitanHide (kernel driver)')
    if any(f['category'] == 'anti-dump' for f in findings):
        tools.append('Scylla (IAT reconstruction)')
    if any(f['category'] == 'timing' for f in findings):
        tools.append('CheatEngine speedhack or API hooks')
    r['recommended_tools'] = tools

    return r


def print_result(r, args):
    if args.json:
        print(json.dumps(r, indent=2))
        return

    print(f"\n  {'='*70}")
    print(f"  ANTI-DEBUG ANALYSIS: {os.path.basename(r['filepath'])}")
    print(f"  {'='*70}\n")
    print(f"  file:       {r['filepath']}")
    print(f"  size:       {r['size']:,} bytes")
    print(f"  entropy:    {r['entropy']}")
    print(f"  protection: {r['protection_level'].upper()}")
    print(f"  summary:    {r['protection_summary']}")

    if r.get('by_category'):
        print(f"\n  --- CATEGORIES ---\n")
        for cat, count in sorted(r['by_category'].items()):
            print(f"    {cat:<16s}  {count} check(s)")

    sev_order = {'high': 0, 'medium': 1, 'low': 2}
    sorted_findings = sorted(r['findings'],
        key=lambda f: sev_order.get(f['severity'], 3))

    if sorted_findings:
        print(f"\n  --- FINDINGS ({len(sorted_findings)}) ---\n")
        for f in sorted_findings:
            sev_icon = {'high': '[!!!]', 'medium': '[!!]', 'low': '[!]'}.get(
                f['severity'], '[?]')
            print(f"  {sev_icon} {f['name']}")
            print(f"      category: {f['category']}  |  severity: {f['severity']}  |  hits: {f['hits']}")
            if f['offsets']:
                print(f"      offsets:  {', '.join(f['offsets'][:5])}")
            print(f"      bypass:   {f['bypass']}")
            print()

    if r.get('code_patterns'):
        print(f"  --- CODE PATTERNS ({len(r['code_patterns'])}) ---\n")
        for cp in r['code_patterns']:
            print(f"    @ {cp['offset']}  {cp['name']}")
            print(f"      {cp['description']}")
        print()

    if r.get('recommended_tools'):
        print(f"  --- RECOMMENDED TOOLS ---\n")
        for tool in r['recommended_tools']:
            print(f"    - {tool}")

    print()


def main():
    ap = argparse.ArgumentParser(description='anti_debug_lab — protection profiler. Built by Olivia.')
    ap.add_argument('target', help='binary to analyze')
    ap.add_argument('--deep', action='store_true', help='deep scan code patterns')
    ap.add_argument('--json', action='store_true')
    args = ap.parse_args()

    if not os.path.isfile(args.target):
        print(f"  [!] file not found: {args.target}")
        sys.exit(1)

    result = analyze(args.target, args)
    print_result(result, args)


if __name__ == '__main__':
    main()
