#!/usr/bin/env python3
"""hex_runtime_names — resolve Nuitka const-reader helpers from the LIVE process.

Const-reader thunks (`sub_XXXX`) return a module-level global looked up by name.
The name lives in the Nuitka constant blob, which is unpacked AT RUNTIME, so the
.data name-slot is null at file rest. This launches the app, lets startup unpack
the constants, then reads each helper's name-slot out of live process memory via
ReadProcessMemory and decodes the PyUnicode identifier. No guessing: the name is
whatever the running program actually stored.

Emits `sub_XXXX  name:<identifier>` lines for hex_submap.

Usage:
  python hex_runtime_names.py <app.exe> <sub_addr>... [--wait 5] [--out names.map]
  python hex_runtime_names.py <app.exe> --file subs.txt --out names.map
"""
import argparse
import ctypes as C
import ctypes.wintypes as W
import os
import subprocess
import sys
import time

import pefile
import capstone
from capstone import x86

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

k32 = C.WinDLL('kernel32', use_last_error=True)
PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
TH32CS_SNAPMODULE = 0x08
TH32CS_SNAPMODULE32 = 0x10


class MODULEENTRY32(C.Structure):
    _fields_ = [('dwSize', W.DWORD), ('th32ModuleID', W.DWORD),
                ('th32ProcessID', W.DWORD), ('GlblcntUsage', W.DWORD),
                ('ProccntUsage', W.DWORD), ('modBaseAddr', C.POINTER(W.BYTE)),
                ('modBaseSize', W.DWORD), ('hModule', W.HMODULE),
                ('szModule', C.c_char * 256), ('szExePath', C.c_char * 260)]


def main_module_base(pid, exe_name):
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)
    if snap == -1:
        return None
    me = MODULEENTRY32(); me.dwSize = C.sizeof(me)
    ok = k32.Module32First(snap, C.byref(me))
    base = None
    want = exe_name.lower()
    while ok:
        if me.szModule.decode('latin-1').lower() == want:
            base = C.cast(me.modBaseAddr, C.c_void_p).value
            break
        ok = k32.Module32Next(snap, C.byref(me))
    k32.CloseHandle(snap)
    return base


def slots_for(img, base, va, nbytes=160):
    """Return (name_slot, result_slot) for a const-reader thunk:
      name_slot   = rdx global (+0x18) fed to the constant loader (the lookup name)
      result_slot = the [rip+X] the call result is cached into (the RETURNED object)
    Either may be None."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    rdx_glob = None
    saw_call = False
    result_slot = None
    for insn in md.disasm(img[va - base:va - base + nbytes], va):
        if not saw_call:
            for op in insn.operands:
                if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP \
                        and insn.mnemonic == 'mov' \
                        and insn.operands[0].type == x86.X86_OP_REG \
                        and insn.reg_name(insn.operands[0].reg) == 'rdx':
                    rdx_glob = insn.address + insn.size + op.mem.disp
            if insn.mnemonic == 'call':
                saw_call = True
                continue
            if insn.mnemonic == 'ret':
                return (None, None)
        else:
            # first `mov [rip+X], rax` after the call caches the result
            if insn.mnemonic == 'mov' and len(insn.operands) == 2 \
                    and insn.operands[0].type == x86.X86_OP_MEM \
                    and insn.operands[0].mem.base == x86.X86_REG_RIP \
                    and insn.operands[1].type == x86.X86_OP_REG \
                    and insn.reg_name(insn.operands[1].reg) == 'rax':
                result_slot = insn.address + insn.size + insn.operands[0].mem.disp
                break
            if insn.mnemonic == 'ret':
                break
    name_slot = rdx_glob + 0x18 if rdx_glob is not None else None
    return (name_slot, result_slot)


def rpm(h, addr, n):
    buf = (C.c_char * n)()
    got = C.c_size_t(0)
    if not k32.ReadProcessMemory(h, C.c_void_p(addr), buf, n, C.byref(got)):
        return None
    return buf.raw[:got.value]


def read_pyident(h, obj_va):
    """Decode a CPython 3.12 str object's text (identifiers are compact-ASCII)."""
    hdr = rpm(h, obj_va, 48)
    if not hdr or len(hdr) < 40:
        return None
    length = int.from_bytes(hdr[16:24], 'little')
    state = hdr[32]
    ascii_ = (state >> 6) & 1
    if length <= 0 or length > 200:
        return None
    off = 40 if ascii_ else 56
    raw = rpm(h, obj_va + off, length)
    if raw is None:
        return None
    try:
        return raw.decode('ascii' if ascii_ else 'latin-1')
    except Exception:
        return None


def read_cstr(h, va, n=64):
    b = rpm(h, va, n)
    if not b:
        return None
    z = b.find(b'\x00')
    return b[:z if z >= 0 else n].decode('latin-1', 'replace')


def type_name(h, obj_va):
    """tp_name of obj's type (module/type/function/str/deque...)."""
    tp = rpm(h, obj_va + 8, 8)
    if not tp:
        return None
    tvp = int.from_bytes(tp, 'little')
    p = rpm(h, tvp + 24, 8)          # PyTypeObject.tp_name (char*) at +24
    if not p:
        return None
    return read_cstr(h, int.from_bytes(p, 'little'))


def describe_result(h, obj_va):
    """(category, name) for the object a helper returned.
    category in {class, str, module, other}; name is reliable for class/str."""
    tn = type_name(h, obj_va)
    if tn is None:
        return (None, None)
    if tn == 'type':                 # object IS a class -> its own tp_name is the name
        p = rpm(h, obj_va + 24, 8)
        return ('class', read_cstr(h, int.from_bytes(p, 'little')) if p else None)
    if tn == 'str':
        return ('str', read_pyident(h, obj_va))
    if tn == 'module':
        return ('module', None)
    return (tn, None)


_IDENT = __import__('re').compile(r'^[A-Za-z_][A-Za-z0-9_]*$')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('exe')
    ap.add_argument('subs', nargs='*')
    ap.add_argument('--file')
    ap.add_argument('--wait', type=float, default=5.0)
    ap.add_argument('--out')
    a = ap.parse_args()

    addrs = list(a.subs)
    if a.file:
        addrs += [ln.strip() for ln in open(a.file) if ln.strip()]
    addrs = [int(s.split('_')[-1], 16) if 'sub_' in s else int(s, 16)
             for s in addrs]

    pe = pefile.PE(a.exe, fast_load=True)
    file_base = pe.OPTIONAL_HEADER.ImageBase
    img = pe.get_memory_mapped_image()
    slots = {}
    for va in addrs:
        ns, rs = slots_for(img, file_base, va)
        if ns is not None or rs is not None:
            slots[va] = (ns, rs)
    print(f'{len(slots)}/{len(addrs)} helpers look like const-readers')

    exe_name = os.path.basename(a.exe)
    proc = subprocess.Popen([a.exe], cwd=os.path.dirname(a.exe))
    rows = {}
    try:
        time.sleep(a.wait)
        live_base = main_module_base(proc.pid, exe_name)
        if not live_base:
            print('could not find live module base (process exited?)')
            return
        print(f'live base = 0x{live_base:x}  (file base 0x{file_base:x})')
        h = k32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION,
                            False, proc.pid)
        if not h:
            print('OpenProcess failed:', C.get_last_error())
            return

        def deref(slot):
            if slot is None:
                return 0
            p = rpm(h, slot - file_base + live_base, 8)
            return int.from_bytes(p, 'little') if p else 0

        for va, (ns, rs) in sorted(slots.items()):
            name = read_pyident(h, deref(ns)) if ns else None
            cat, rname = describe_result(h, deref(rs)) if rs else (None, None)
            rows[va] = (name, cat, rname)
        k32.CloseHandle(h)
    finally:
        try:
            subprocess.run(['taskkill', '/F', '/T', '/PID', str(proc.pid)],
                           capture_output=True)
        except Exception:
            proc.kill()

    # Decide a rule per helper, HIGH-confidence only:
    #  - result is a class  -> name:<classname>   (direct, reliable)
    #  - name-slot is a valid identifier AND agrees with a module/other result
    #    -> name:<ident>
    # Everything else is reported, not emitted.
    lines, low = [], []
    for va, (name, cat, rname) in sorted(rows.items()):
        rule = None
        if cat == 'class' and rname and _IDENT.match(rname):
            rule = f'name:{rname}'
        elif name and _IDENT.match(name) and cat in ('module', 'function',
                                                      'builtin_function_or_method',
                                                      'type', 'other', None):
            rule = f'name:{name}'
        if rule:
            lines.append((va, rule, cat, name, rname))
        else:
            low.append((va, name, cat, rname))

    print(f'\nHIGH-confidence rules ({len(lines)}):')
    for va, rule, cat, name, rname in lines:
        print(f'  sub_{va:x}     {rule:<28} [result={cat} name-slot={name!r}]')
    if low:
        print(f'\nLOW/ambiguous ({len(low)}) — need review:')
        for va, name, cat, rname in low:
            print(f'  sub_{va:x}  name-slot={name!r} result={cat}/{rname!r}')
    if a.out and lines:
        with open(a.out, 'w', encoding='utf-8') as f:
            f.write('# hex_runtime_names: HIGH-confidence, from live process memory\n')
            f.write('\n'.join(f'sub_{va:x}     {rule}' for va, rule, *_ in lines) + '\n')
        print(f'\nwrote {a.out}')


if __name__ == '__main__':
    main()
