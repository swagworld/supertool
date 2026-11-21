#!/usr/bin/env python3
"""
driver_analyze.py — Windows kernel driver analyzer for supertool.
Built by Olivia — https://discord.gg/ojailbreaks

Analyzes .sys driver files: IOCTL dispatch tables, IRP handlers,
kernel callbacks, pool tags, device names, suspicious imports.

Usage:
    python driver_analyze.py target.sys
    python driver_analyze.py target.sys --json
    python driver_analyze.py target.sys --ioctls
"""

import sys, os, struct, re, json, argparse, hashlib, math

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


SUSPICIOUS_DRIVER_IMPORTS = {
    'ZwMapViewOfSection': 'memory mapping — possible code injection',
    'MmMapIoSpace': 'physical memory mapping — rootkit technique',
    'MmMapLockedPagesSpecifyCache': 'MDL-based memory mapping',
    'IoCreateDevice': 'device creation — communication endpoint',
    'IoCreateSymbolicLink': 'symbolic link — usermode accessible device',
    'KeStackAttachProcess': 'attach to process context — injection',
    'KeUnstackDetachProcess': 'detach from process context',
    'PsSetCreateProcessNotifyRoutine': 'process creation callback',
    'PsSetCreateProcessNotifyRoutineEx': 'process creation callback (extended)',
    'PsSetCreateThreadNotifyRoutine': 'thread creation callback',
    'PsSetLoadImageNotifyRoutine': 'image load callback — monitor DLL loads',
    'CmRegisterCallback': 'registry callback — registry monitor/filter',
    'CmRegisterCallbackEx': 'registry callback (extended)',
    'ObRegisterCallbacks': 'object callbacks — handle stripping/blocking',
    'FltRegisterFilter': 'minifilter registration — filesystem filter',
    'PsLookupProcessByProcessId': 'process lookup by PID',
    'PsLookupThreadByThreadId': 'thread lookup by TID',
    'ZwOpenProcess': 'open process handle from kernel',
    'ZwTerminateProcess': 'terminate process from kernel',
    'ZwAllocateVirtualMemory': 'allocate memory in process',
    'ZwWriteVirtualMemory': 'write to process memory',
    'ZwProtectVirtualMemory': 'change memory protection',
    'ZwQuerySystemInformation': 'system info query — process/driver enumeration',
    'ZwQueryDirectoryFile': 'directory query — file hiding',
    'ZwSetInformationFile': 'file info manipulation',
    'ZwDeleteFile': 'file deletion from kernel',
    'ExAllocatePoolWithTag': 'pool allocation',
    'ExAllocatePool2': 'pool allocation (modern)',
    'MmCopyVirtualMemory': 'cross-process memory copy',
    'KeInsertQueueApc': 'APC injection',
    'IoCallDriver': 'call lower driver — filter/hook',
    'IoAttachDeviceToDeviceStack': 'device stack attachment — filter',
    'MmGetSystemRoutineAddress': 'dynamic import resolution',
    'RtlInitUnicodeString': 'string init (common, low severity)',
    'HalGetBusDataByOffset': 'hardware bus access',
    'READ_PORT_UCHAR': 'direct hardware I/O — rootkit/anti-cheat',
    'WRITE_PORT_UCHAR': 'direct hardware I/O write',
    'IoAllocateMdl': 'MDL allocation — memory manipulation',
    'MmBuildMdlForNonPagedPool': 'MDL build — kernel memory',
    'MmProbeAndLockPages': 'probe and lock pages — memory access',
    'KeInitializeDpc': 'DPC init — deferred procedure call',
    'IoCreateNotificationEvent': 'notification event — signaling',
}

KERNEL_CALLBACK_PATTERNS = [
    (b'PsSetCreateProcessNotifyRoutine', 'Process creation callback'),
    (b'PsSetCreateProcessNotifyRoutineEx', 'Process creation callback (Ex)'),
    (b'PsSetCreateThreadNotifyRoutine', 'Thread creation callback'),
    (b'PsSetLoadImageNotifyRoutine', 'Image load callback'),
    (b'CmRegisterCallback', 'Registry callback'),
    (b'ObRegisterCallbacks', 'Object operation callback'),
    (b'FltRegisterFilter', 'Minifilter registration'),
    (b'PsSetCreateProcessNotifyRoutineEx2', 'Process notify (Ex2)'),
    (b'IoRegisterShutdownNotification', 'Shutdown notification'),
    (b'KeRegisterBugCheckCallback', 'Bugcheck callback'),
    (b'KeRegisterBugCheckReasonCallback', 'Bugcheck reason callback'),
    (b'ExRegisterCallback', 'Executive callback'),
    (b'IoRegisterPlugPlayNotification', 'PnP notification'),
    (b'PoRegisterPowerSettingCallback', 'Power setting callback'),
]

IRP_NAMES = {
    0: 'IRP_MJ_CREATE', 1: 'IRP_MJ_CREATE_NAMED_PIPE', 2: 'IRP_MJ_CLOSE',
    3: 'IRP_MJ_READ', 4: 'IRP_MJ_WRITE', 5: 'IRP_MJ_QUERY_INFORMATION',
    6: 'IRP_MJ_SET_INFORMATION', 7: 'IRP_MJ_QUERY_EA', 8: 'IRP_MJ_SET_EA',
    9: 'IRP_MJ_FLUSH_BUFFERS', 10: 'IRP_MJ_QUERY_VOLUME_INFORMATION',
    11: 'IRP_MJ_SET_VOLUME_INFORMATION', 12: 'IRP_MJ_DIRECTORY_CONTROL',
    13: 'IRP_MJ_FILE_SYSTEM_CONTROL', 14: 'IRP_MJ_DEVICE_CONTROL',
    15: 'IRP_MJ_INTERNAL_DEVICE_CONTROL', 16: 'IRP_MJ_SHUTDOWN',
    17: 'IRP_MJ_LOCK_CONTROL', 18: 'IRP_MJ_CLEANUP',
    22: 'IRP_MJ_POWER', 23: 'IRP_MJ_SYSTEM_CONTROL',
    27: 'IRP_MJ_PNP',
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


def analyze(filepath, args):
    data = open(filepath, 'rb').read()

    r = {
        'filepath': filepath,
        'size': len(data),
        'md5': hashlib.md5(data).hexdigest(),
        'sha256': hashlib.sha256(data).hexdigest(),
        'entropy': entropy(data),
    }

    # verify PE
    if len(data) < 0x40 or data[:2] != b'MZ':
        r['error'] = 'Not a PE file'
        return r

    pe_off = struct.unpack_from('<I', data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off:pe_off+4] != b'PE\x00\x00':
        r['error'] = 'Invalid PE signature'
        return r

    # check subsystem
    opt_off = pe_off + 24
    machine = struct.unpack_from('<H', data, pe_off + 4)[0]
    is_64 = machine == 0x8664
    r['arch'] = 'x64' if is_64 else 'x86'

    if is_64:
        subsystem = struct.unpack_from('<H', data, opt_off + 68)[0]
    else:
        subsystem = struct.unpack_from('<H', data, opt_off + 68)[0]

    r['subsystem'] = {1: 'NATIVE', 2: 'GUI', 3: 'CUI'}.get(subsystem, f'0x{subsystem:x}')
    r['is_driver'] = subsystem == 1

    # scan for device names
    device_names = set()
    for m in re.finditer(rb'\\Device\\[\x00]?[\x20-\x7e\x00]+', data):
        name = m.group().replace(b'\x00', b'').decode('ascii', errors='replace')
        if len(name) > 8:
            device_names.add(name)
    for m in re.finditer(rb'\\DosDevices\\[\x00]?[\x20-\x7e\x00]+', data):
        name = m.group().replace(b'\x00', b'').decode('ascii', errors='replace')
        if len(name) > 12:
            device_names.add(name)
    # wide string device names
    for m in re.finditer(rb'\\(?:\x00)D(?:\x00)e(?:\x00)v(?:\x00)i(?:\x00)c(?:\x00)e(?:\x00)\\', data):
        start = m.start()
        end = min(start + 200, len(data))
        wide = data[start:end]
        try:
            name = wide.decode('utf-16-le', errors='replace').split('\x00')[0]
            if len(name) > 8:
                device_names.add(name)
        except Exception:
            pass
    r['device_names'] = sorted(device_names)

    # scan for pool tags
    pool_tags = set()
    for m in re.finditer(rb"ExAllocatePoolWithTag|ExAllocatePool2", data):
        # look for 4-byte tag near the import reference
        region = data[max(0, m.start()-64):m.start()+64]
        for t in re.finditer(rb"[\x20-\x7e]{4}", region):
            tag = t.group().decode('ascii')
            if tag.isalnum() or '_' in tag:
                pool_tags.add(tag)
    # also look for tag constants in code: push 'XXXX'
    for m in re.finditer(rb'\x68([\x20-\x7e]{4})', data):
        tag = m.group(1).decode('ascii', errors='replace')
        if any(c.isalpha() for c in tag):
            pool_tags.add(tag)
    r['pool_tags'] = sorted(pool_tags)

    # scan for IOCTL codes
    ioctl_codes = set()
    if args.ioctls:
        # IOCTL format: CTL_CODE(DeviceType, Function, Method, Access)
        # Common pattern: cmp dword ptr [reg+offset], IOCTL_CODE
        # or mov eax, IOCTL_CODE
        for m in re.finditer(rb'[\x3D\x81](.{4})', data):
            code = struct.unpack('<I', m.group(1))[0]
            device_type = (code >> 16) & 0xFFFF
            function = (code >> 2) & 0xFFF
            method = code & 0x3
            access = (code >> 14) & 0x3
            # filter for plausible IOCTLs
            if 0x22 <= device_type <= 0x8FFF and function > 0:
                ioctl_codes.add(code)

        r['ioctl_codes'] = []
        for code in sorted(ioctl_codes):
            device_type = (code >> 16) & 0xFFFF
            function = (code >> 2) & 0xFFF
            method = code & 0x3
            access = (code >> 14) & 0x3
            method_str = ['BUFFERED', 'IN_DIRECT', 'OUT_DIRECT', 'NEITHER'][method]
            access_str = ['ANY', 'READ', 'WRITE', 'READ|WRITE'][access]
            r['ioctl_codes'].append({
                'code': f'0x{code:08X}',
                'device_type': f'0x{device_type:04X}',
                'function': f'0x{function:03X}',
                'method': method_str,
                'access': access_str,
            })

    # scan for kernel callbacks
    callbacks = []
    for pattern, desc in KERNEL_CALLBACK_PATTERNS:
        if pattern in data:
            callbacks.append(desc)
    r['callbacks'] = callbacks

    # scan for suspicious imports
    suspicious = []
    for func_name, desc in SUSPICIOUS_DRIVER_IMPORTS.items():
        if func_name.encode() in data:
            suspicious.append({'function': func_name, 'description': desc})
    r['suspicious_imports'] = suspicious

    # scan for string references
    interesting_strings = []
    for m in re.finditer(rb'(\\Registry\\Machine\\[\x20-\x7e]+)', data):
        interesting_strings.append(('registry', m.group(1).decode('ascii', errors='replace')))
    for m in re.finditer(rb'(\\SystemRoot\\[\x20-\x7e]+)', data):
        interesting_strings.append(('path', m.group(1).decode('ascii', errors='replace')))
    for m in re.finditer(rb'(\\??\\[\x20-\x7e]+)', data):
        interesting_strings.append(('path', m.group(1).decode('ascii', errors='replace')))
    r['strings'] = interesting_strings[:50]

    # classification
    categories = []
    if any('callback' in c.lower() for c in callbacks):
        categories.append('callback-based monitor')
    if any('minifilter' in c.lower() for c in callbacks):
        categories.append('filesystem minifilter')
    if device_names:
        categories.append('device driver (usermode-accessible)')
    if any(f['function'] in ('MmMapIoSpace', 'READ_PORT_UCHAR', 'WRITE_PORT_UCHAR', 'HalGetBusDataByOffset') for f in suspicious):
        categories.append('hardware access')
    if any(f['function'] in ('KeStackAttachProcess', 'ZwWriteVirtualMemory', 'MmCopyVirtualMemory') for f in suspicious):
        categories.append('process manipulation')
    if any(f['function'] in ('ObRegisterCallbacks',) for f in suspicious):
        categories.append('handle filtering (anti-cheat/anti-debug)')
    r['categories'] = categories

    return r


def print_result(r, args):
    if args.json:
        print(json.dumps(r, indent=2))
        return

    print(f"\n  {'='*70}")
    print(f"  DRIVER ANALYSIS: {os.path.basename(r['filepath'])}")
    print(f"  {'='*70}\n")
    print(f"  file:      {r['filepath']}")
    print(f"  size:      {r['size']:,} bytes")
    print(f"  md5:       {r['md5']}")
    print(f"  sha256:    {r['sha256']}")
    print(f"  entropy:   {r['entropy']}")
    print(f"  arch:      {r.get('arch', '?')}")
    print(f"  subsystem: {r.get('subsystem', '?')}")
    print(f"  is_driver: {r.get('is_driver', False)}")

    if r.get('error'):
        print(f"\n  [!] {r['error']}")
        return

    if r.get('categories'):
        print(f"\n  --- CLASSIFICATION ---\n")
        for cat in r['categories']:
            print(f"    [{cat}]")

    if r.get('device_names'):
        print(f"\n  --- DEVICE NAMES ({len(r['device_names'])}) ---\n")
        for name in r['device_names']:
            print(f"    {name}")

    if r.get('callbacks'):
        print(f"\n  --- KERNEL CALLBACKS ({len(r['callbacks'])}) ---\n")
        for cb in r['callbacks']:
            print(f"    {cb}")

    if r.get('suspicious_imports'):
        print(f"\n  --- SUSPICIOUS IMPORTS ({len(r['suspicious_imports'])}) ---\n")
        for imp in r['suspicious_imports']:
            print(f"    {imp['function']:<40s}  {imp['description']}")

    if r.get('ioctl_codes'):
        print(f"\n  --- IOCTL CODES ({len(r['ioctl_codes'])}) ---\n")
        print(f"    {'CODE':>12s}  {'DEV_TYPE':>10s}  {'FUNC':>6s}  {'METHOD':<12s}  ACCESS")
        for ioc in r['ioctl_codes']:
            print(f"    {ioc['code']:>12s}  {ioc['device_type']:>10s}  {ioc['function']:>6s}  {ioc['method']:<12s}  {ioc['access']}")

    if r.get('pool_tags'):
        print(f"\n  --- POOL TAGS ({len(r['pool_tags'])}) ---\n")
        for tag in r['pool_tags']:
            print(f"    '{tag}'")

    if r.get('strings'):
        print(f"\n  --- STRINGS ({len(r['strings'])}) ---\n")
        for stype, sval in r['strings']:
            print(f"    [{stype}]  {sval}")

    print()


def main():
    ap = argparse.ArgumentParser(description='driver_analyze — kernel driver analyzer. Built by Olivia.')
    ap.add_argument('target', help='.sys driver to analyze')
    ap.add_argument('--ioctls', '-i', action='store_true', help='scan for IOCTL codes')
    ap.add_argument('--json', action='store_true')
    args = ap.parse_args()

    if not os.path.isfile(args.target):
        print(f"  [!] file not found: {args.target}")
        sys.exit(1)

    result = analyze(args.target, args)
    print_result(result, args)


if __name__ == '__main__':
    main()
