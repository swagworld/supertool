#!/usr/bin/env python3
"""
shellcode_lab.py — shellcode disassembler + emulator for supertool.
Built by Olivia — https://discord.gg/ojailbreaks

Disassemble with capstone, emulate with unicorn, extract IOCs.

Usage:
    python shellcode_lab.py shellcode.bin
    python shellcode_lab.py shellcode.bin --arch x64
    python shellcode_lab.py shellcode.bin --emulate
    python shellcode_lab.py --hex "\\x31\\xc0\\x50\\x68"
    python shellcode_lab.py shellcode.bin --extract
    python shellcode_lab.py shellcode.bin --json
"""

import sys, os, struct, re, json, argparse, hashlib

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

try:
    import capstone
    HAS_CAPSTONE = True
except ImportError:
    HAS_CAPSTONE = False

try:
    import unicorn
    from unicorn import x86_const
    HAS_UNICORN = True
except ImportError:
    HAS_UNICORN = False

ARCH_MAP = {
    'x86': ('x86', 32),
    'x64': ('x86', 64),
    'arm': ('arm', 32),
    'arm64': ('arm', 64),
    'mips': ('mips', 32),
}

KNOWN_HASHES = {
    # kernel32.dll — core process/memory/file
    0x6A4ABC5B: 'ExitProcess', 0x56A2B5F0: 'ExitThread',
    0x0726774C: 'LoadLibraryA', 0xB7072FDB: 'LoadLibraryW',
    0x7C0DFCAA: 'GetProcAddress', 0xEC0E4E8E: 'LoadLibraryA (alt)',
    0x863FCC79: 'CreateProcessA', 0xE5A1BF69: 'CreateProcessW',
    0xE553A458: 'VirtualAlloc', 0x300F2F0B: 'VirtualFree',
    0xE80A791F: 'VirtualProtect', 0xF44E0E14: 'VirtualProtectEx',
    0x3F9287AE: 'VirtualAllocEx', 0xCAF3F498: 'VirtualFreeEx',
    0xBB5F9EAD: 'ReadFile', 0x4FDAF6DA: 'CreateFileA',
    0xE449F330: 'GetTempPathA', 0x528796C6: 'CloseHandle',
    0xE7BDD8C5: 'WriteFile', 0x72613FC4: 'WriteProcessMemory',
    0x7802F749: 'ReadProcessMemory', 0x160D6838: 'CreateRemoteThread',
    0xE454DFED: 'CreateThread', 0x0DF1B3DA: 'WaitForSingleObject',
    0x9DBD95A6: 'GetModuleHandleA', 0xCB50F40B: 'GetModuleHandleW',
    0xF4C0C4A0: 'GetModuleFileNameA', 0x2DE12B4B: 'OpenProcess',
    0x4D0D0C13: 'GetCurrentProcess', 0x18B74D07: 'GetCurrentProcessId',
    0xE170A3FC: 'GetCurrentThreadId', 0x2E057ACD: 'GetLastError',
    0x1E380A6A: 'SetLastError', 0x078B5A06: 'GetSystemDirectoryA',
    0x0FACE0D6: 'GetWindowsDirectoryA', 0x33AACC3F: 'GetSystemTime',
    0x7B8F17E6: 'GetTickCount', 0x0E2DFA08: 'Sleep',
    0xC0397EC8: 'WinExec', 0x0FFD97FB: 'TerminateProcess',
    0x2170D69D: 'GlobalAlloc', 0x2CB6F83C: 'GlobalFree',
    0xA779563A: 'GetEnvironmentVariableA', 0x31737B70: 'SetEnvironmentVariableA',
    0x3F2B8611: 'CreateFileMappingA', 0x0CCFB9FD: 'MapViewOfFile',
    0x24E2968D: 'UnmapViewOfFile', 0x4C0297FA: 'GetFileSize',
    0x07D22F5A: 'MoveFileA', 0xF1D207D0: 'DeleteFileA',
    0x54CAAF70: 'CopyFileA', 0x3C2FBA2F: 'FindFirstFileA',
    0x94A1B1DB: 'FindNextFileA', 0x0E55BE43: 'FindClose',
    0xE92CAFAA: 'GetVersionExA', 0x5B8ACA33: 'IsWow64Process',
    0xB16B4AB1: 'Wow64DisableWow64FsRedirection',
    0x4FDAF6DA: 'CreateFileW', 0x9E6FA842: 'GetSystemInfo',
    0xE035F044: 'HeapCreate', 0x4A3D890B: 'HeapAlloc',
    0x24DA3B0C: 'HeapFree', 0x1AA29E8F: 'HeapReAlloc',
    0x4B324264: 'GetProcAddress (CRC32)',
    0xD4540229: 'CreatePipe', 0x799AACC6: 'SetHandleInformation',
    0xC21C4B46: 'PeekNamedPipe', 0x7160E2DB: 'CreateNamedPipeA',
    0x61D66C70: 'ConnectNamedPipe', 0xD32B8F67: 'DisconnectNamedPipe',
    0x30633ADD: 'DeviceIoControl', 0x6F721347: 'FlushFileBuffers',
    0x86EF4F72: 'SetFilePointer', 0xC0B97B4A: 'GetComputerNameA',
    0x95D21096: 'GetUserDefaultLangID', 0xC6897A78: 'GetSystemDefaultLCID',
    0x35BCECC6: 'CreateToolhelp32Snapshot', 0x50BAB07D: 'Process32First',
    0x4D4F475D: 'Process32Next', 0x19C97B6: 'Thread32First',
    0x7139CB3F: 'Thread32Next', 0x3BC4108A: 'Module32First',
    0x431F403F: 'Module32Next', 0x5DE2C5AA: 'GetCurrentThread',
    0xC613C37A: 'ResumeThread', 0x656B3E5F: 'SuspendThread',
    0x8AD4D830: 'QueueUserAPC', 0x65E6A8D1: 'SetThreadContext',
    0x68A7C7D2: 'GetThreadContext', 0x7B8462C5: 'TerminateThread',
    0xBFCED7B3: 'OpenThread', 0x2F32A443: 'CreateMutexA',
    0x1C0C5672: 'OpenMutexA', 0xE2CA0D4A: 'ReleaseMutex',
    0x5BBD290F: 'CreateEventA', 0x9A0D3D8B: 'SetEvent',
    0x0BBB01BA: 'WaitForMultipleObjects',
    # ntdll.dll — native API
    0x1A1B5EC6: 'NtCreateThreadEx', 0x4BEB5846: 'NtAllocateVirtualMemory',
    0x0A2A1DE0: 'NtWriteVirtualMemory', 0x3CFF574A: 'NtQueryInformationProcess',
    0x0D1D6F9A: 'NtSetInformationThread', 0x8EF22B52: 'NtClose',
    0x1E436735: 'NtCreateSection', 0x0A80B5CA: 'NtMapViewOfSection',
    0x7AB2DE96: 'NtUnmapViewOfSection', 0x53D0D89E: 'RtlCreateUserThread',
    0xA70B0AB3: 'NtProtectVirtualMemory', 0x3F07C0A8: 'NtQueueApcThread',
    0x0EF13E17: 'NtReadVirtualMemory', 0xE461FAAB: 'NtOpenProcess',
    0x4E4FC3E3: 'NtQuerySystemInformation', 0x24ADBB6C: 'NtCreateFile',
    0xB281DD9F: 'NtOpenFile', 0x20D61C87: 'NtReadFile',
    0x1CF2ED10: 'NtWriteFile', 0x3E93149E: 'NtQueryVirtualMemory',
    0xC32E1877: 'NtFreeVirtualMemory', 0xD4E88B2A: 'NtDelayExecution',
    0x06EF7B37: 'NtSetContextThread', 0x42B3490B: 'NtGetContextThread',
    0xA5DE9AB2: 'NtSuspendThread', 0x74EB19EC: 'NtResumeThread',
    0x0B2C6913: 'NtTerminateProcess', 0x8CCEF05B: 'NtTerminateThread',
    0x5FEA2847: 'RtlInitUnicodeString', 0xB1FC8EC4: 'LdrLoadDll',
    0x5FEAE0C3: 'LdrGetProcedureAddress', 0x4F72A74C: 'RtlDecompressBuffer',
    0xADBC1D8F: 'NtCreateProcess', 0x8B6170CA: 'NtCreateProcessEx',
    # ws2_32.dll — network
    0x0E8AFE98: 'WSAStartup', 0x6174A599: 'WSASocketA',
    0x614D6E75: 'connect', 0xE71819B6: 'recv', 0xA4206F03: 'send',
    0x7B3210EB: 'closesocket', 0x6737DBC2: 'bind', 0xE92EADA4: 'listen',
    0x498649E5: 'accept', 0x6C2BCB7E: 'WSACleanup',
    0x00707044: 'inet_addr', 0x0625C1D9: 'htons',
    0xC7066528: 'socket', 0x0D5B86E9: 'select',
    0x02D7B470: 'gethostbyname', 0x49BA0A8E: 'getaddrinfo',
    0x3BFCEDCB: 'WSAConnect', 0xB32DBE1E: 'WSASend', 0xAF529D30: 'WSARecv',
    0xDB2D49B0: 'ioctlsocket', 0x3E01477A: 'setsockopt',
    0x5C2A51C8: 'shutdown', 0x6B8029A8: 'sendto', 0x707A9C17: 'recvfrom',
    0xA3D8BB28: 'inet_ntoa', 0x10E0DAAE: 'ntohs',
    # wininet.dll — HTTP C2
    0xB812A9CE: 'InternetOpenA', 0x5B0B8C7D: 'InternetOpenW',
    0x86850190: 'InternetConnectA', 0x7B18062D: 'HttpOpenRequestA',
    0x7B18062E: 'HttpSendRequestA', 0x84AFCD50: 'InternetReadFile',
    0xE2899612: 'InternetOpenUrlA', 0x380CC532: 'InternetCloseHandle',
    0x6D6F484F: 'HttpQueryInfoA', 0x62B36710: 'InternetSetOptionA',
    0x5BAB6258: 'HttpAddRequestHeadersA', 0x5E1B670C: 'InternetQueryOptionA',
    0xDB4F14C7: 'InternetWriteFile', 0x1C46C62B: 'FtpOpenFileA',
    0xBE1046A2: 'InternetConnectW', 0x31D5E2A2: 'HttpOpenRequestW',
    # winhttp.dll
    0x0F12E4E1: 'WinHttpOpen', 0xAA7BD7CB: 'WinHttpConnect',
    0x97C86F0F: 'WinHttpOpenRequest', 0xB0C5541C: 'WinHttpSendRequest',
    0x9A85E027: 'WinHttpReceiveResponse', 0x5DE0A6E9: 'WinHttpReadData',
    0x2B6D8B0D: 'WinHttpCloseHandle', 0xDB09C5F9: 'WinHttpQueryHeaders',
    # urlmon.dll
    0x702F1A36: 'URLDownloadToFileA', 0xE36291B7: 'URLDownloadToFileW',
    0x361A90B2: 'URLDownloadToCacheFileA',
    # user32.dll
    0xBC4DA2A8: 'MessageBoxA', 0x072BD04D: 'MessageBoxW',
    0x9EA5B3C1: 'FindWindowA', 0x5CC79C61: 'GetDesktopWindow',
    0x0C32B10E: 'SetWindowsHookExA', 0x7E79EEFB: 'GetWindowTextA',
    0x0E6B6945: 'ShowWindow', 0x074ACBCF: 'PostMessageA',
    0x076BCBA2: 'SendMessageA', 0xCBAA4D84: 'EnumWindows',
    0x4BA8EDB2: 'keybd_event', 0xE9675B67: 'GetAsyncKeyState',
    0x302A6E90: 'GetKeyState', 0xAE33187B: 'GetForegroundWindow',
    0x04CEFA88: 'SetForegroundWindow', 0x73D546CA: 'GetWindowThreadProcessId',
    0xB6D3F7BE: 'GetClipboardData', 0xCB2670A9: 'OpenClipboard',
    0x7E9C6B36: 'CloseClipboard', 0x2731554A: 'SetClipboardData',
    0x08CB6A2E: 'EmptyClipboard', 0xEB81D1B7: 'RegisterHotKey',
    # advapi32.dll — registry/crypto/services
    0xC9D51733: 'RegOpenKeyExA', 0x97F1BC91: 'RegSetValueExA',
    0x9A7DC42C: 'RegDeleteValueA', 0x7E2DE30E: 'RegCloseKey',
    0x2BC6B5EC: 'AdjustTokenPrivileges', 0x5B6E0C24: 'OpenProcessToken',
    0xD1928560: 'LookupPrivilegeValueA', 0xB74E1285: 'CreateServiceA',
    0xB2692E49: 'OpenSCManagerA', 0x5DA4B2C6: 'StartServiceA',
    0x70D903BD: 'CryptAcquireContextA', 0x4644D44C: 'CryptEncrypt',
    0x1FB27D63: 'CryptDecrypt', 0xFBDF3E60: 'CryptCreateHash',
    0xFC22625C: 'CryptHashData', 0xC8F01832: 'CryptDeriveKey',
    0xEF928C96: 'RegCreateKeyExA', 0xBF967EB5: 'RegQueryValueExA',
    0x612C7A2D: 'RegEnumKeyExA', 0x0EB22C2D: 'RegEnumValueA',
    0x06DF448E: 'RegDeleteKeyA', 0x5CA12EB7: 'OpenServiceA',
    0x1F98F5A1: 'ControlService', 0x8A70F3DA: 'DeleteService',
    0x5EAD12C6: 'ChangeServiceConfigA', 0xCE7B0B71: 'QueryServiceStatus',
    0x33E20C84: 'OpenThreadToken', 0x76D84BD1: 'ImpersonateLoggedOnUser',
    0xAF7D5C32: 'RevertToSelf', 0x452D7BE3: 'LogonUserA',
    0xCB17B8BA: 'GetUserNameA', 0x614ABB0D: 'GetSidSubAuthority',
    0xCBE03B2B: 'InitiateSystemShutdownExA',
    0x0A4FD8E0: 'CryptReleaseContext', 0x52A2E50B: 'CryptGenRandom',
    0x0A79C25C: 'CryptDestroyHash', 0x30168BBA: 'CryptDestroyKey',
    0xC32FD5DC: 'CryptExportKey', 0xD6C42E8E: 'CryptImportKey',
    # ole32.dll / COM
    0x1D93B46A: 'CoInitializeEx', 0x0B0A47D3: 'CoCreateInstance',
    0x7A1C2E9D: 'CoUninitialize',
    # shell32.dll
    0x8C5DA4C2: 'ShellExecuteA', 0x1A32F47E: 'ShellExecuteW',
    0x0D6F5F12: 'SHGetFolderPathA', 0xC04A47DC: 'SHGetSpecialFolderPathA',
    0x51A6F2CB: 'CommandLineToArgvW',
    # gdi32.dll — screenshot/capture
    0xBDD05E72: 'BitBlt', 0x279D14D8: 'CreateCompatibleDC',
    0x5FEFEBAC: 'CreateCompatibleBitmap', 0xA82A2B44: 'SelectObject',
    0x23C03A71: 'GetDIBits', 0x79A1C53A: 'DeleteDC', 0x89A03B52: 'DeleteObject',
    # msvcrt / misc
    0x00F4C0CC: 'system', 0xF47CAF22: '_popen',
    0x0A2B87CE: 'malloc', 0x044F058B: 'free',
    0x09E9E940: 'memcpy', 0x0B2C7E18: 'memset',
    0x0C5CF1C1: 'strlen', 0x0A684AB7: 'strcpy',
    0x0B36F9DE: 'strcmp', 0x0D4E5EB8: 'strcat',
    0x0BA1C3D3: 'sprintf', 0x0EAB5C3E: 'atoi',
}

WIN_API_HOOKS = {
    'LoadLibraryA':      {'ret': 0x7FFE0000, 'desc': 'returns fake HMODULE'},
    'GetProcAddress':    {'ret': 0x7FFE1000, 'desc': 'returns fake proc address'},
    'VirtualAlloc':      {'ret': 0x00400000, 'desc': 'returns fake allocated base'},
    'VirtualAllocEx':    {'ret': 0x00400000, 'desc': 'returns fake remote allocation'},
    'VirtualProtect':    {'ret': 1, 'desc': 'returns TRUE'},
    'CreateProcessA':    {'ret': 1, 'desc': 'returns TRUE'},
    'CreateProcessW':    {'ret': 1, 'desc': 'returns TRUE'},
    'OpenProcess':       {'ret': 0x1234, 'desc': 'returns fake handle'},
    'WriteProcessMemory':{'ret': 1, 'desc': 'returns TRUE'},
    'ReadProcessMemory': {'ret': 1, 'desc': 'returns TRUE'},
    'CreateRemoteThread':{'ret': 0x5678, 'desc': 'returns fake thread handle'},
    'CreateThread':      {'ret': 0x5678, 'desc': 'returns fake thread handle'},
    'CloseHandle':       {'ret': 1, 'desc': 'returns TRUE'},
    'WSAStartup':        {'ret': 0, 'desc': 'returns SUCCESS'},
    'WSASocketA':        {'ret': 0x100, 'desc': 'returns fake socket'},
    'socket':            {'ret': 0x100, 'desc': 'returns fake socket'},
    'connect':           {'ret': 0, 'desc': 'returns SUCCESS'},
    'send':              {'ret': 0x100, 'desc': 'returns bytes sent'},
    'recv':              {'ret': 0x100, 'desc': 'returns bytes received'},
    'InternetOpenA':     {'ret': 0x2000, 'desc': 'returns fake HINTERNET'},
    'InternetConnectA':  {'ret': 0x2001, 'desc': 'returns fake HINTERNET'},
    'HttpOpenRequestA':  {'ret': 0x2002, 'desc': 'returns fake HINTERNET'},
    'HttpSendRequestA':  {'ret': 1, 'desc': 'returns TRUE'},
    'InternetReadFile':  {'ret': 1, 'desc': 'returns TRUE'},
    'URLDownloadToFileA':{'ret': 0, 'desc': 'returns S_OK'},
    'WinExec':           {'ret': 32, 'desc': 'returns > 31 (success)'},
    'ShellExecuteA':     {'ret': 42, 'desc': 'returns > 32 (success)'},
    'RegOpenKeyExA':     {'ret': 0, 'desc': 'returns ERROR_SUCCESS'},
    'RegSetValueExA':    {'ret': 0, 'desc': 'returns ERROR_SUCCESS'},
    'GetModuleHandleA':  {'ret': 0x400000, 'desc': 'returns fake base address'},
    'Sleep':             {'ret': 0, 'desc': 'returns void (skipped)'},
    'ExitProcess':       {'ret': 0, 'desc': 'stops emulation', 'stop': True},
    'ExitThread':        {'ret': 0, 'desc': 'stops emulation', 'stop': True},
    'TerminateProcess':  {'ret': 1, 'desc': 'stops emulation', 'stop': True},
}


class _MiniX86:
    """Pure-Python x86-32 mini-emulator. Traces shellcode without unicorn."""
    _R = ('eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi')
    _M = 0xFFFFFFFF

    def __init__(self, code, base=0x10000, stack_base=0x200000, stack_size=0x10000):
        self.r = dict.fromkeys(self._R, 0)
        self.r['eip'] = base
        self.r['esp'] = stack_base + stack_size - 0x1000
        self.zf = self.sf = self.cf = self.of = 0
        self._pg = {}
        for i, b in enumerate(code):
            self._wb(base + i, b)
        for off in range(0, stack_size, 4096):
            p = (stack_base + off) >> 12
            if p not in self._pg:
                self._pg[p] = bytearray(4096)
        self.trace = []
        self.api_calls = []
        self.mem_log = []
        self.halted = False

    def _wb(self, a, v):
        p = a >> 12
        if p not in self._pg:
            self._pg[p] = bytearray(4096)
        self._pg[p][a & 0xFFF] = v & 0xFF

    def _rb(self, a):
        p = a >> 12
        return self._pg[p][a & 0xFFF] if p in self._pg else 0

    def _r32(self, a):
        return self._rb(a) | (self._rb(a+1) << 8) | (self._rb(a+2) << 16) | (self._rb(a+3) << 24)

    def _w32(self, a, v):
        v &= self._M
        for i in range(4):
            self._wb(a + i, (v >> (i * 8)) & 0xFF)
        self.mem_log.append({'address': a, 'size': 4, 'value': v})

    def _push(self, v):
        self.r['esp'] = (self.r['esp'] - 4) & self._M
        self._w32(self.r['esp'], v)

    def _pop(self):
        v = self._r32(self.r['esp'])
        self.r['esp'] = (self.r['esp'] + 4) & self._M
        return v

    def _fl(self, result, bits=32):
        mask = (1 << bits) - 1
        r = result & mask
        self.zf = int(r == 0)
        self.sf = int((r >> (bits - 1)) & 1)
        self.cf = int(result > mask or result < 0)

    def _f8(self):
        b = self._rb(self.r['eip'])
        self.r['eip'] = (self.r['eip'] + 1) & self._M
        return b

    def _f8s(self):
        b = self._f8()
        return b - 256 if b > 127 else b

    def _f16(self):
        lo = self._f8()
        return lo | (self._f8() << 8)

    def _f32(self):
        return self._f8() | (self._f8() << 8) | (self._f8() << 16) | (self._f8() << 24)

    def _f32s(self):
        v = self._f32()
        return v - 0x100000000 if v > 0x7FFFFFFF else v

    def _modrm(self):
        b = self._f8()
        mod, reg, rm = (b >> 6) & 3, (b >> 3) & 7, b & 7
        if mod == 3:
            return reg, rm, False
        if rm == 4:
            sib = self._f8()
            sc = 1 << ((sib >> 6) & 3)
            idx, base = (sib >> 3) & 7, sib & 7
            if base == 5 and mod == 0:
                a = self._f32s()
            else:
                a = self.r[self._R[base]]
            if idx != 4:
                a += self.r[self._R[idx]] * sc
        elif rm == 5 and mod == 0:
            a = self._f32()
        else:
            a = self.r[self._R[rm]]
        if mod == 1:
            a += self._f8s()
        elif mod == 2:
            a += self._f32s()
        return reg, a & self._M, True

    def _grm(self, rm, mem):
        return self._r32(rm) if mem else self.r[self._R[rm]]

    def _srm(self, rm, mem, v):
        v &= self._M
        if mem:
            self._w32(rm, v)
        else:
            self.r[self._R[rm]] = v

    def _cc(self, c):
        t = {0: self.of, 1: not self.of, 2: self.cf, 3: not self.cf,
             4: self.zf, 5: not self.zf, 6: self.cf or self.zf,
             7: not self.cf and not self.zf, 8: self.sf, 9: not self.sf,
             0xC: self.sf != self.of, 0xD: self.sf == self.of,
             0xE: self.zf or (self.sf != self.of),
             0xF: not self.zf and (self.sf == self.of)}
        return bool(t.get(c, False))

    def step(self, stubs=None):
        eip = self.r['eip']
        self.trace.append({'address': eip, 'size': 0})
        if stubs and eip in stubs:
            name, info = stubs[eip]
            self.api_calls.append({'address': f'0x{eip:x}', 'api': name, 'action': info['desc']})
            self.r['eax'] = info['ret'] & self._M
            if info.get('stop'):
                self.halted = True
                return False
            self.r['eip'] = self._pop()
            return True
        op = self._f8()
        if op == 0x90:
            return True
        if 0x50 <= op <= 0x57:
            self._push(self.r[self._R[op - 0x50]])
            return True
        if 0x58 <= op <= 0x5F:
            self.r[self._R[op - 0x58]] = self._pop()
            return True
        if op == 0x68:
            self._push(self._f32())
            return True
        if op == 0x6A:
            self._push(self._f8s() & self._M)
            return True
        if 0x40 <= op <= 0x47:
            rn = self._R[op - 0x40]
            self.r[rn] = (self.r[rn] + 1) & self._M
            self._fl(self.r[rn])
            return True
        if 0x48 <= op <= 0x4F:
            rn = self._R[op - 0x48]
            self.r[rn] = (self.r[rn] - 1) & self._M
            self._fl(self.r[rn])
            return True
        if 0xB8 <= op <= 0xBF:
            self.r[self._R[op - 0xB8]] = self._f32()
            return True
        if 0xB0 <= op <= 0xB7:
            i = op - 0xB0
            v = self._f8()
            if i < 4:
                rn = self._R[i]
                self.r[rn] = (self.r[rn] & 0xFFFFFF00) | v
            else:
                rn = self._R[i - 4]
                self.r[rn] = (self.r[rn] & 0xFFFF00FF) | (v << 8)
            return True
        _alu = {0x01: ('+', False), 0x03: ('+', True), 0x09: ('|', False),
                0x0B: ('|', True), 0x21: ('&', False), 0x23: ('&', True),
                0x29: ('-', False), 0x2B: ('-', True), 0x31: ('^', False),
                0x33: ('^', True), 0x39: ('c', False), 0x3B: ('c', True),
                0x85: ('t', False)}
        if op in _alu:
            fn, rd = _alu[op]
            reg, rm, mem = self._modrm()
            if rd:
                a, b = self.r[self._R[reg]], self._grm(rm, mem)
            else:
                a, b = self._grm(rm, mem), self.r[self._R[reg]]
            r = {'+': a + b, '-': a - b, '^': a ^ b, '&': a & b, '|': a | b,
                 'c': a - b, 't': a & b}[fn]
            if fn not in ('c', 't'):
                if rd:
                    self.r[self._R[reg]] = r & self._M
                else:
                    self._srm(rm, mem, r)
            self._fl(r)
            return True
        if op in (0x05, 0x2D, 0x3D):
            imm = self._f32()
            fn = {0x05: '+', 0x2D: '-', 0x3D: 'c'}[op]
            a = self.r['eax']
            r = a + imm if fn == '+' else a - imm
            if fn != 'c':
                self.r['eax'] = r & self._M
            self._fl(r)
            return True
        if op == 0x89:
            reg, rm, mem = self._modrm()
            self._srm(rm, mem, self.r[self._R[reg]])
            return True
        if op == 0x8B:
            reg, rm, mem = self._modrm()
            self.r[self._R[reg]] = self._grm(rm, mem)
            return True
        if op == 0x8D:
            reg, a, mem = self._modrm()
            self.r[self._R[reg]] = a if mem else self.r[self._R[a]]
            return True
        if op == 0xE8:
            rel = self._f32s()
            self._push(self.r['eip'])
            self.r['eip'] = (self.r['eip'] + rel) & self._M
            return True
        if op == 0xE9:
            self.r['eip'] = (self.r['eip'] + self._f32s()) & self._M
            return True
        if op == 0xEB:
            self.r['eip'] = (self.r['eip'] + self._f8s()) & self._M
            return True
        if 0x70 <= op <= 0x7F:
            rel = self._f8s()
            if self._cc(op & 0xF):
                self.r['eip'] = (self.r['eip'] + rel) & self._M
            return True
        if op == 0xC3:
            self.r['eip'] = self._pop()
            return True
        if op == 0xC2:
            imm = self._f16()
            self.r['eip'] = self._pop()
            self.r['esp'] = (self.r['esp'] + imm) & self._M
            return True
        if op == 0xCC:
            self.halted = True
            return False
        if op in (0x81, 0x83):
            reg, rm, mem = self._modrm()
            imm = (self._f8s() & self._M) if op == 0x83 else self._f32()
            v = self._grm(rm, mem)
            ops = {0: '+', 1: '|', 4: '&', 5: '-', 6: '^', 7: 'c'}
            if reg not in ops:
                self.halted = True
                return False
            fn = ops[reg]
            r = {'+': v + imm, '-': v - imm, '^': v ^ imm, '&': v & imm,
                 '|': v | imm, 'c': v - imm}[fn]
            if fn != 'c':
                self._srm(rm, mem, r & self._M)
            self._fl(r)
            return True
        if op == 0xFF:
            reg, rm, mem = self._modrm()
            v = self._grm(rm, mem)
            if reg == 0:
                self._srm(rm, mem, (v + 1) & self._M)
                self._fl(v + 1)
            elif reg == 1:
                self._srm(rm, mem, (v - 1) & self._M)
                self._fl(v - 1)
            elif reg == 2:
                self._push(self.r['eip'])
                self.r['eip'] = v
            elif reg == 4:
                self.r['eip'] = v
            elif reg == 6:
                self._push(v)
            else:
                self.halted = True
                return False
            return True
        if 0x91 <= op <= 0x97:
            rn = self._R[op - 0x90]
            self.r['eax'], self.r[rn] = self.r[rn], self.r['eax']
            return True
        if op == 0x99:
            self.r['edx'] = self._M if self.r['eax'] & 0x80000000 else 0
            return True
        if op == 0xE2:
            rel = self._f8s()
            self.r['ecx'] = (self.r['ecx'] - 1) & self._M
            if self.r['ecx']:
                self.r['eip'] = (self.r['eip'] + rel) & self._M
            return True
        if op == 0xF7:
            reg, rm, mem = self._modrm()
            v = self._grm(rm, mem)
            if reg == 0:
                self._fl(v & self._f32())
            elif reg == 2:
                self._srm(rm, mem, (~v) & self._M)
            elif reg == 3:
                r = (-v) & self._M
                self._srm(rm, mem, r)
                self._fl(r)
            elif reg == 4:
                r = self.r['eax'] * v
                self.r['eax'] = r & self._M
                self.r['edx'] = (r >> 32) & self._M
            elif reg == 6:
                if not v:
                    self.halted = True
                    return False
                dv = self.r['eax'] | (self.r['edx'] << 32)
                self.r['eax'] = (dv // v) & self._M
                self.r['edx'] = (dv % v) & self._M
            else:
                self.halted = True
                return False
            return True
        if op == 0x0F:
            op2 = self._f8()
            if 0x80 <= op2 <= 0x8F:
                rel = self._f32s()
                if self._cc(op2 & 0xF):
                    self.r['eip'] = (self.r['eip'] + rel) & self._M
                return True
            if op2 == 0xB6:
                reg, rm, mem = self._modrm()
                self.r[self._R[reg]] = self._rb(rm) if mem else (self.r[self._R[rm]] & 0xFF)
                return True
            if op2 == 0xB7:
                reg, rm, mem = self._modrm()
                self.r[self._R[reg]] = (self._rb(rm) | (self._rb(rm + 1) << 8)) if mem else (self.r[self._R[rm]] & 0xFFFF)
                return True
            if op2 == 0xBE:
                reg, rm, mem = self._modrm()
                v = self._rb(rm) if mem else (self.r[self._R[rm]] & 0xFF)
                self.r[self._R[reg]] = (v | 0xFFFFFF00) & self._M if v & 0x80 else v
                return True
            if op2 == 0xBF:
                reg, rm, mem = self._modrm()
                v = (self._rb(rm) | (self._rb(rm + 1) << 8)) if mem else (self.r[self._R[rm]] & 0xFFFF)
                self.r[self._R[reg]] = (v | 0xFFFF0000) & self._M if v & 0x8000 else v
                return True
            self.halted = True
            return False
        self.halted = True
        return False

    def run(self, max_insns=1000, stubs=None):
        for _ in range(max_insns):
            if self.halted:
                break
            if not self.step(stubs):
                break


def _mini_emulate(data, base_addr=0x10000, max_insns=1000, simulate=False):
    emu = _MiniX86(data, base=base_addr)
    stubs = {}
    if simulate:
        stub_base = 0x70000000
        for i, (api_name, info) in enumerate(WIN_API_HOOKS.items()):
            addr = stub_base + i * 0x10
            emu._wb(addr, 0xC3)
            stubs[addr] = (api_name, info)
    emu.run(max_insns, stubs)
    regs = {}
    for name in _MiniX86._R:
        regs[name] = f'0x{emu.r[name]:08x}'
    regs['eip'] = f'0x{emu.r["eip"]:08x}'
    result = {
        'emulator': 'mini-x86 (pure python fallback)',
        'instructions_executed': len(emu.trace),
        'final_registers': regs,
        'memory_writes': emu.mem_log[:50],
        'stopped_at': f'0x{emu.trace[-1]["address"]:x}' if emu.trace else '?',
    }
    if emu.api_calls:
        result['api_calls'] = emu.api_calls
    return result, None


def parse_hex_string(s):
    s = s.replace('\\x', '').replace('0x', '').replace(',', '').replace(' ', '')
    return bytes.fromhex(s)


def detect_arch(data):
    if len(data) < 4:
        return 'x86', 32

    if data[0] == 0x48 or data[0] == 0x4C or data[0] == 0x4D:
        return 'x86', 64

    if data[:2] == b'\xfc\xe8' or data[:2] == b'\xe8\x89':
        return 'x86', 32

    return 'x86', 32


def disassemble(data, arch='x86', bits=32, base_addr=0x10000, max_insns=500):
    if not HAS_CAPSTONE:
        return None, "capstone not installed. pip install capstone"

    if arch == 'x86' and bits == 32:
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    elif arch == 'x86' and bits == 64:
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    elif arch == 'arm' and bits == 32:
        md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    elif arch == 'arm' and bits == 64:
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    else:
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)

    md.detail = True
    instructions = []
    for i, insn in enumerate(md.disasm(data, base_addr)):
        if i >= max_insns:
            break
        instructions.append({
            'address': insn.address,
            'mnemonic': insn.mnemonic,
            'op_str': insn.op_str,
            'bytes': insn.bytes.hex(),
            'size': insn.size,
        })
    return instructions, None


def _build_api_stubs(uc, bits, simulate):
    stubs = {}
    if not simulate:
        return stubs, {}
    stub_base = 0x70000000
    ret_insn = b'\xc3'
    addr_map = {}
    for i, (api_name, info) in enumerate(WIN_API_HOOKS.items()):
        addr = stub_base + i * 0x10
        try:
            uc.mem_map(addr & ~0xFFF, 0x1000)
        except Exception:
            pass
        uc.mem_write(addr, ret_insn)
        stubs[addr] = (api_name, info)
        addr_map[api_name] = addr
    return stubs, addr_map


def emulate(data, arch='x86', bits=32, base_addr=0x10000, max_insns=1000, simulate=False):
    if not HAS_UNICORN:
        if arch == 'x86' and bits == 32:
            return _mini_emulate(data, base_addr, max_insns, simulate)
        return None, "unicorn not installed (mini-emulator: x86-32 only). pip install unicorn"

    if arch == 'x86' and bits == 32:
        uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_32)
        sp_reg = x86_const.UC_X86_REG_ESP
        ip_reg = x86_const.UC_X86_REG_EIP
        ax_reg = x86_const.UC_X86_REG_EAX
    elif arch == 'x86' and bits == 64:
        uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
        sp_reg = x86_const.UC_X86_REG_RSP
        ip_reg = x86_const.UC_X86_REG_RIP
        ax_reg = x86_const.UC_X86_REG_RAX
    else:
        return None, f"emulation not supported for {arch}/{bits}"

    code_size = max(0x10000, ((len(data) + 0xFFF) & ~0xFFF))
    stack_addr = 0x200000
    stack_size = 0x10000

    uc.mem_map(base_addr, code_size)
    uc.mem_write(base_addr, data)
    uc.mem_map(stack_addr, stack_size)
    uc.reg_write(sp_reg, stack_addr + stack_size - 0x1000)

    api_stubs, api_addr_map = _build_api_stubs(uc, bits, simulate)

    trace = []
    api_calls = []
    mem_writes = []

    def hook_code(uc, address, size, user_data):
        if len(trace) >= max_insns:
            uc.emu_stop()
            return
        trace.append({'address': address, 'size': size})
        if address in api_stubs:
            api_name, info = api_stubs[address]
            api_calls.append({'address': f'0x{address:x}', 'api': api_name, 'action': info['desc']})
            uc.reg_write(ax_reg, info['ret'])
            if info.get('stop'):
                uc.emu_stop()

    def hook_mem_write(uc, access, address, size, value, user_data):
        mem_writes.append({
            'address': address,
            'size': size,
            'value': value & ((1 << (size * 8)) - 1),
        })

    def hook_invalid(uc, access, address, size, value, user_data):
        uc.emu_stop()
        return False

    uc.hook_add(unicorn.UC_HOOK_CODE, hook_code)
    uc.hook_add(unicorn.UC_HOOK_MEM_WRITE, hook_mem_write)
    uc.hook_add(unicorn.UC_HOOK_MEM_READ_UNMAPPED | unicorn.UC_HOOK_MEM_WRITE_UNMAPPED, hook_invalid)

    try:
        uc.emu_start(base_addr, base_addr + len(data), timeout=5000000)
    except unicorn.UcError as e:
        pass

    regs = {}
    if bits == 32:
        for name, reg in [('eax', x86_const.UC_X86_REG_EAX), ('ebx', x86_const.UC_X86_REG_EBX),
                           ('ecx', x86_const.UC_X86_REG_ECX), ('edx', x86_const.UC_X86_REG_EDX),
                           ('esi', x86_const.UC_X86_REG_ESI), ('edi', x86_const.UC_X86_REG_EDI),
                           ('esp', x86_const.UC_X86_REG_ESP), ('ebp', x86_const.UC_X86_REG_EBP),
                           ('eip', x86_const.UC_X86_REG_EIP)]:
            regs[name] = f'0x{uc.reg_read(reg):08x}'
    else:
        for name, reg in [('rax', x86_const.UC_X86_REG_RAX), ('rbx', x86_const.UC_X86_REG_RBX),
                           ('rcx', x86_const.UC_X86_REG_RCX), ('rdx', x86_const.UC_X86_REG_RDX),
                           ('rsi', x86_const.UC_X86_REG_RSI), ('rdi', x86_const.UC_X86_REG_RDI),
                           ('rsp', x86_const.UC_X86_REG_RSP), ('rbp', x86_const.UC_X86_REG_RBP),
                           ('rip', x86_const.UC_X86_REG_RIP)]:
            regs[name] = f'0x{uc.reg_read(reg):016x}'

    result = {
        'instructions_executed': len(trace),
        'final_registers': regs,
        'memory_writes': mem_writes[:50],
        'stopped_at': f'0x{trace[-1]["address"]:x}' if trace else '?',
    }
    if api_calls:
        result['api_calls'] = api_calls
    return result, None


def extract_iocs(data):
    iocs = {'ips': [], 'urls': [], 'domains': [], 'api_hashes': [], 'strings': []}

    text = data.decode('ascii', errors='replace')
    iocs['ips'] = list(set(re.findall(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', text)))
    iocs['urls'] = list(set(re.findall(r'https?://[^\x00\s"\'<>]+', text)))

    domain_re = re.findall(r'[a-zA-Z0-9][-a-zA-Z0-9]*\.[a-zA-Z]{2,}', text)
    iocs['domains'] = list(set(d for d in domain_re if '.' in d and len(d) > 5))

    for i in range(len(data) - 3):
        val = struct.unpack_from('<I', data, i)[0]
        if val in KNOWN_HASHES:
            iocs['api_hashes'].append({
                'offset': i,
                'hash': f'0x{val:08X}',
                'resolved': KNOWN_HASHES[val],
            })

    strings = re.findall(rb'[\x20-\x7e]{4,}', data)
    iocs['strings'] = [s.decode('ascii') for s in strings[:50]]

    return iocs


def analyze(filepath_or_hex, args):
    if args.hex:
        data = parse_hex_string(args.hex)
        name = '<hex input>'
    elif os.path.isfile(filepath_or_hex):
        data = open(filepath_or_hex, 'rb').read()
        name = filepath_or_hex
    else:
        print(f"  [!] not found: {filepath_or_hex}")
        return

    r = {
        'name': name,
        'size': len(data),
        'md5': hashlib.md5(data).hexdigest(),
        'sha256': hashlib.sha256(data).hexdigest(),
    }

    if args.arch:
        arch, bits = ARCH_MAP.get(args.arch, ('x86', 32))
    else:
        arch, bits = detect_arch(data)
    r['arch'] = arch
    r['bits'] = bits

    # disassemble
    insns, err = disassemble(data, arch, bits)
    if err:
        print(f"  [!] disassembly: {err}")
    else:
        r['instructions'] = insns
        r['instruction_count'] = len(insns)

    # extract IOCs
    if args.extract or not args.emulate:
        iocs = extract_iocs(data)
        r['iocs'] = iocs

    # emulate
    if args.emulate:
        sim = getattr(args, 'simulate', False)
        emu_result, err = emulate(data, arch, bits, simulate=sim)
        if err:
            print(f"  [!] emulation: {err}")
        else:
            r['emulation'] = emu_result

    if args.json:
        print(json.dumps(r, indent=2))
        return

    # print
    print(f"\n  {'='*60}")
    print(f"  SHELLCODE ANALYSIS: {name}")
    print(f"  {'='*60}\n")
    print(f"  size:   {len(data):,} bytes")
    print(f"  arch:   {arch} {bits}-bit")
    print(f"  md5:    {r['md5']}")
    print(f"  sha256: {r['sha256']}")

    if r.get('instructions'):
        print(f"\n  --- disassembly ({len(r['instructions'])} instructions) ---\n")
        for insn in r['instructions'][:80]:
            print(f"  0x{insn['address']:08x}  {insn['bytes']:<20s}  {insn['mnemonic']:<8s} {insn['op_str']}")
        if len(r['instructions']) > 80:
            print(f"  ... ({len(r['instructions']) - 80} more)")

    if r.get('iocs'):
        iocs = r['iocs']
        if iocs['ips']:
            print(f"\n  --- IPs ({len(iocs['ips'])}) ---")
            for ip in iocs['ips']:
                print(f"    {ip}")
        if iocs['urls']:
            print(f"\n  --- URLs ({len(iocs['urls'])}) ---")
            for url in iocs['urls']:
                print(f"    {url}")
        if iocs['api_hashes']:
            print(f"\n  --- API hashes ({len(iocs['api_hashes'])}) ---")
            for h in iocs['api_hashes']:
                print(f"    offset 0x{h['offset']:x}  {h['hash']}  → {h['resolved']}")
        if iocs['strings']:
            print(f"\n  --- strings ({len(iocs['strings'])}) ---")
            for s in iocs['strings'][:20]:
                print(f"    {s}")

    if r.get('emulation'):
        emu = r['emulation']
        print(f"\n  --- emulation ---")
        print(f"  instructions: {emu['instructions_executed']}")
        print(f"  stopped at:   {emu['stopped_at']}")
        if emu.get('api_calls'):
            print(f"\n  simulated API calls ({len(emu['api_calls'])}):")
            for ac in emu['api_calls']:
                print(f"    {ac['address']}  {ac['api']:<30s}  {ac['action']}")
        print(f"\n  registers:")
        for reg, val in emu['final_registers'].items():
            print(f"    {reg}: {val}")
        if emu['memory_writes']:
            print(f"\n  memory writes ({len(emu['memory_writes'])}):")
            for mw in emu['memory_writes'][:20]:
                print(f"    0x{mw['address']:x} [{mw['size']}] = 0x{mw['value']:x}")

    print()


def main():
    ap = argparse.ArgumentParser(description='shellcode_lab — shellcode analyzer. Built by Olivia.')
    ap.add_argument('target', nargs='?', help='shellcode file')
    ap.add_argument('--hex', help='hex string input')
    ap.add_argument('--arch', choices=['x86', 'x64', 'arm', 'arm64'], help='architecture')
    ap.add_argument('--emulate', '-e', action='store_true', help='emulate with unicorn')
    ap.add_argument('--simulate', '-s', action='store_true', help='simulate Windows API calls during emulation (implies --emulate)')
    ap.add_argument('--extract', '-x', action='store_true', help='extract IOCs')
    ap.add_argument('--json', action='store_true')
    args = ap.parse_args()

    if args.simulate:
        args.emulate = True

    if not args.target and not args.hex:
        ap.print_help()
        return

    analyze(args.target or '', args)


if __name__ == '__main__':
    main()
