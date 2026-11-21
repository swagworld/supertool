#!/usr/bin/env python3
"""
syscall_map.py — Windows syscall number lookup by OS version.
Built by Olivia — https://discord.gg/ojailbreaks

Essential for analyzing direct syscall stubs (mov eax, SSN; syscall).

Usage:
    python syscall_map.py NtAllocateVirtualMemory
    python syscall_map.py 0x18 --version win10_22h2
    python syscall_map.py --list
    python syscall_map.py --search Nt*Query*
"""

import sys, os, json, argparse, re

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

SYSCALLS = {
    'NtAccessCheck': {'nt4': 0x01, 'win2k': 0x01, 'xp': 0x01, 'vista': 0x01, 'win7': 0x01, 'win8': 0x02, 'win10_1507': 0x02, 'win10_22h2': 0x02, 'win11': 0x02},
    'NtAllocateVirtualMemory': {'nt4': 0x11, 'win2k': 0x11, 'xp': 0x11, 'vista': 0x15, 'win7': 0x15, 'win8': 0x16, 'win10_1507': 0x18, 'win10_22h2': 0x18, 'win11': 0x18},
    'NtClose': {'nt4': 0x19, 'win2k': 0x19, 'xp': 0x19, 'vista': 0x0c, 'win7': 0x0c, 'win8': 0x0d, 'win10_1507': 0x0f, 'win10_22h2': 0x0f, 'win11': 0x0f},
    'NtCreateFile': {'nt4': 0x20, 'win2k': 0x25, 'xp': 0x25, 'vista': 0x52, 'win7': 0x52, 'win8': 0x53, 'win10_1507': 0x55, 'win10_22h2': 0x55, 'win11': 0x55},
    'NtCreateKey': {'nt4': 0x22, 'win2k': 0x29, 'xp': 0x1d, 'vista': 0x01, 'win7': 0x01, 'win8': 0x01, 'win10_1507': 0x01, 'win10_22h2': 0x01, 'win11': 0x01},
    'NtCreateProcess': {'nt4': 0x1f, 'win2k': 0x2f, 'xp': 0x2f, 'vista': 0x4f, 'win7': 0x4f, 'win8': 0x50, 'win10_1507': 0x52, 'win10_22h2': 0x52, 'win11': 0x52},
    'NtCreateSection': {'nt4': 0x32, 'win2k': 0x32, 'xp': 0x32, 'vista': 0x47, 'win7': 0x47, 'win8': 0x48, 'win10_1507': 0x4a, 'win10_22h2': 0x4a, 'win11': 0x4a},
    'NtCreateThread': {'nt4': 0x35, 'win2k': 0x35, 'xp': 0x35, 'vista': 0x4b, 'win7': 0x4b, 'win8': 0x4c, 'win10_1507': 0x4e, 'win10_22h2': 0x4e, 'win11': 0x4e},
    'NtCreateThreadEx': {'win7': 0xa5, 'win8': 0xaf, 'win10_1507': 0xb4, 'win10_22h2': 0xc1, 'win11': 0xc2},
    'NtDeviceIoControlFile': {'nt4': 0x38, 'win2k': 0x38, 'xp': 0x38, 'vista': 0x04, 'win7': 0x04, 'win8': 0x04, 'win10_1507': 0x04, 'win10_22h2': 0x04, 'win11': 0x04},
    'NtDuplicateObject': {'nt4': 0x39, 'win2k': 0x39, 'xp': 0x39, 'vista': 0x3c, 'win7': 0x3c, 'win8': 0x3d, 'win10_1507': 0x3c, 'win10_22h2': 0x3c, 'win11': 0x3c},
    'NtFreeVirtualMemory': {'nt4': 0x45, 'win2k': 0x45, 'xp': 0x45, 'vista': 0x1b, 'win7': 0x1b, 'win8': 0x1c, 'win10_1507': 0x1e, 'win10_22h2': 0x1e, 'win11': 0x1e},
    'NtMapViewOfSection': {'nt4': 0x6c, 'win2k': 0x6c, 'xp': 0x6c, 'vista': 0x25, 'win7': 0x25, 'win8': 0x26, 'win10_1507': 0x28, 'win10_22h2': 0x28, 'win11': 0x28},
    'NtOpenFile': {'nt4': 0x74, 'win2k': 0x74, 'xp': 0x74, 'vista': 0x30, 'win7': 0x30, 'win8': 0x31, 'win10_1507': 0x33, 'win10_22h2': 0x33, 'win11': 0x33},
    'NtOpenKey': {'nt4': 0x77, 'win2k': 0x77, 'xp': 0x77, 'vista': 0x12, 'win7': 0x12, 'win8': 0x12, 'win10_1507': 0x12, 'win10_22h2': 0x12, 'win11': 0x12},
    'NtOpenProcess': {'nt4': 0x7a, 'win2k': 0x7a, 'xp': 0x7a, 'vista': 0x23, 'win7': 0x23, 'win8': 0x24, 'win10_1507': 0x26, 'win10_22h2': 0x26, 'win11': 0x26},
    'NtOpenSection': {'nt4': 0x7d, 'win2k': 0x7d, 'xp': 0x34, 'vista': 0x34, 'win7': 0x34, 'win8': 0x35, 'win10_1507': 0x37, 'win10_22h2': 0x37, 'win11': 0x37},
    'NtOpenThread': {'nt4': 0x80, 'win2k': 0x80, 'xp': 0x80, 'vista': 0x0f, 'win7': 0x0f, 'win8': 0x0f, 'win10_1507': 0x0f, 'win10_22h2': 0x0f, 'win11': 0x0f},
    'NtProtectVirtualMemory': {'nt4': 0x89, 'win2k': 0x89, 'xp': 0x89, 'vista': 0x4d, 'win7': 0x4d, 'win8': 0x4e, 'win10_1507': 0x50, 'win10_22h2': 0x50, 'win11': 0x50},
    'NtQueryInformationProcess': {'nt4': 0x9a, 'win2k': 0x9a, 'xp': 0x9a, 'vista': 0x16, 'win7': 0x16, 'win8': 0x17, 'win10_1507': 0x19, 'win10_22h2': 0x19, 'win11': 0x19},
    'NtQueryInformationThread': {'nt4': 0x9b, 'win2k': 0x22, 'xp': 0x22, 'vista': 0x22, 'win7': 0x22, 'win8': 0x23, 'win10_1507': 0x25, 'win10_22h2': 0x25, 'win11': 0x25},
    'NtQuerySystemInformation': {'nt4': 0xad, 'win2k': 0xad, 'xp': 0xad, 'vista': 0x33, 'win7': 0x33, 'win8': 0x34, 'win10_1507': 0x36, 'win10_22h2': 0x36, 'win11': 0x36},
    'NtQueryValueKey': {'nt4': 0xb1, 'win2k': 0xb1, 'xp': 0x17, 'vista': 0x17, 'win7': 0x17, 'win8': 0x18, 'win10_1507': 0x1a, 'win10_22h2': 0x1a, 'win11': 0x1a},
    'NtQueryVirtualMemory': {'nt4': 0xb2, 'win2k': 0xb2, 'xp': 0xb2, 'vista': 0x20, 'win7': 0x20, 'win8': 0x21, 'win10_1507': 0x23, 'win10_22h2': 0x23, 'win11': 0x23},
    'NtReadFile': {'nt4': 0xb7, 'win2k': 0xb7, 'xp': 0xb7, 'vista': 0x03, 'win7': 0x03, 'win8': 0x03, 'win10_1507': 0x03, 'win10_22h2': 0x03, 'win11': 0x03},
    'NtReadVirtualMemory': {'nt4': 0xba, 'win2k': 0xba, 'xp': 0xba, 'vista': 0x3c, 'win7': 0x3c, 'win8': 0x3d, 'win10_1507': 0x3f, 'win10_22h2': 0x3f, 'win11': 0x3f},
    'NtResumeThread': {'nt4': 0xc2, 'win2k': 0xc2, 'xp': 0xc2, 'vista': 0x4f, 'win7': 0x4f, 'win8': 0x50, 'win10_1507': 0x52, 'win10_22h2': 0x52, 'win11': 0x52},
    'NtSetContextThread': {'nt4': 0xc4, 'win2k': 0xe5, 'xp': 0xe5, 'vista': 0x150, 'win7': 0x150, 'win8': 0x168, 'win10_1507': 0x18b, 'win10_22h2': 0x18b, 'win11': 0x18b},
    'NtSetInformationProcess': {'nt4': 0xcc, 'win2k': 0xec, 'xp': 0xec, 'vista': 0x1c, 'win7': 0x1c, 'win8': 0x1d, 'win10_1507': 0x1c, 'win10_22h2': 0x1c, 'win11': 0x1c},
    'NtSetInformationThread': {'nt4': 0xcd, 'win2k': 0x0a, 'xp': 0x0a, 'vista': 0x0a, 'win7': 0x0a, 'win8': 0x0b, 'win10_1507': 0x0d, 'win10_22h2': 0x0d, 'win11': 0x0d},
    'NtSuspendThread': {'nt4': 0xd8, 'win2k': 0xfc, 'xp': 0xfc, 'vista': 0x171, 'win7': 0x171, 'win8': 0x189, 'win10_1507': 0x1b2, 'win10_22h2': 0x1b2, 'win11': 0x1b2},
    'NtTerminateProcess': {'nt4': 0xda, 'win2k': 0x101, 'xp': 0x101, 'vista': 0x29, 'win7': 0x29, 'win8': 0x2a, 'win10_1507': 0x2c, 'win10_22h2': 0x2c, 'win11': 0x2c},
    'NtTerminateThread': {'nt4': 0xdb, 'win2k': 0x102, 'xp': 0x102, 'vista': 0x50, 'win7': 0x50, 'win8': 0x51, 'win10_1507': 0x53, 'win10_22h2': 0x53, 'win11': 0x53},
    'NtUnmapViewOfSection': {'nt4': 0xdf, 'win2k': 0x106, 'xp': 0x106, 'vista': 0x27, 'win7': 0x27, 'win8': 0x28, 'win10_1507': 0x2a, 'win10_22h2': 0x2a, 'win11': 0x2a},
    'NtWaitForSingleObject': {'nt4': 0xe2, 'win2k': 0x109, 'xp': 0x109, 'vista': 0x01, 'win7': 0x01, 'win8': 0x01, 'win10_1507': 0x04, 'win10_22h2': 0x04, 'win11': 0x04},
    'NtWriteFile': {'nt4': 0xe4, 'win2k': 0x10c, 'xp': 0x10c, 'vista': 0x05, 'win7': 0x05, 'win8': 0x06, 'win10_1507': 0x08, 'win10_22h2': 0x08, 'win11': 0x08},
    'NtWriteVirtualMemory': {'nt4': 0xe5, 'win2k': 0x10d, 'xp': 0x10d, 'vista': 0x37, 'win7': 0x37, 'win8': 0x38, 'win10_1507': 0x3a, 'win10_22h2': 0x3a, 'win11': 0x3a},
    'NtGetContextThread': {'nt4': 0x46, 'win2k': 0x55, 'xp': 0x55, 'vista': 0xca, 'win7': 0xca, 'win8': 0xdd, 'win10_1507': 0xf2, 'win10_22h2': 0xf2, 'win11': 0xf2},
    'NtQueueApcThread': {'nt4': 0xb4, 'win2k': 0xb4, 'xp': 0xb4, 'vista': 0x44, 'win7': 0x44, 'win8': 0x45, 'win10_1507': 0x47, 'win10_22h2': 0x47, 'win11': 0x47},
    'NtDelayExecution': {'nt4': 0x31, 'win2k': 0x31, 'xp': 0x31, 'vista': 0x31, 'win7': 0x31, 'win8': 0x32, 'win10_1507': 0x34, 'win10_22h2': 0x34, 'win11': 0x34},
}

VERSIONS = ['nt4', 'win2k', 'xp', 'vista', 'win7', 'win8', 'win10_1507', 'win10_22h2', 'win11']


def lookup_name(name, version=None):
    matches = {k: v for k, v in SYSCALLS.items() if k.lower() == name.lower()}
    if not matches:
        return None
    syscall_name = list(matches.keys())[0]
    data = matches[syscall_name]
    if version:
        if version in data:
            return {syscall_name: {version: data[version]}}
        return None
    return {syscall_name: data}


def lookup_number(num, version=None):
    results = {}
    versions_to_check = [version] if version else VERSIONS
    for name, data in SYSCALLS.items():
        for ver in versions_to_check:
            if ver in data and data[ver] == num:
                results.setdefault(name, {})[ver] = num
    return results


def search_pattern(pattern):
    pat = pattern.replace('*', '.*').replace('?', '.')
    regex = re.compile(pat, re.IGNORECASE)
    return {k: v for k, v in SYSCALLS.items() if regex.match(k)}


def print_syscall_table(data):
    for name, versions in sorted(data.items()):
        print(f"\n  {name}:")
        for ver in VERSIONS:
            if ver in versions:
                print(f"    {ver:<15s}  0x{versions[ver]:04X}  ({versions[ver]})")


def main():
    ap = argparse.ArgumentParser(description='syscall_map — Windows syscall lookup. Built by Olivia.')
    ap.add_argument('query', nargs='?', help='syscall name or number (0x prefix for hex)')
    ap.add_argument('--version', '-v', help='specific Windows version')
    ap.add_argument('--list', '-l', action='store_true', help='list all syscalls')
    ap.add_argument('--search', '-s', help='wildcard search (Nt*Query*)')
    ap.add_argument('--json', action='store_true')
    args = ap.parse_args()

    if args.list:
        print(f"\n  === ALL SYSCALLS ({len(SYSCALLS)}) ===")
        print_syscall_table(SYSCALLS)
        print()
        return

    if args.search:
        results = search_pattern(args.search)
        if not results:
            print(f"  no matches for: {args.search}")
            return
        print(f"\n  === SEARCH: {args.search} ({len(results)} matches) ===")
        print_syscall_table(results)
        print()
        return

    if not args.query:
        ap.print_help()
        return

    # number or name?
    query = args.query
    if query.startswith('0x') or query.startswith('0X'):
        num = int(query, 16)
        results = lookup_number(num, args.version)
        if not results:
            print(f"  no syscall with number 0x{num:X}" + (f" on {args.version}" if args.version else ""))
            return
        print(f"\n  === SYSCALL 0x{num:X} ===")
        print_syscall_table(results)
    elif query.isdigit():
        num = int(query)
        results = lookup_number(num, args.version)
        if not results:
            print(f"  no syscall with number {num}")
            return
        print(f"\n  === SYSCALL {num} (0x{num:X}) ===")
        print_syscall_table(results)
    else:
        results = lookup_name(query, args.version)
        if not results:
            results = search_pattern(f'*{query}*')
            if not results:
                print(f"  syscall not found: {query}")
                return
            print(f"\n  === SEARCH: *{query}* ({len(results)} matches) ===")
        print_syscall_table(results)

    if args.json:
        print(json.dumps(results, indent=2))
    print()


if __name__ == '__main__':
    main()
