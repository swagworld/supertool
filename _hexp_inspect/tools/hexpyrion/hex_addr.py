#!/usr/bin/env python3
"""hex_addr — ground-truth evidence for a Nuitka `sub_XXXX` helper.

The recovered source names externalized helpers by their runtime virtual address
(`sub_141e08e40` == the C function at VA 0x141e08e40 in the app binary). When a
helper cannot be identified from call-site shape, disassemble the actual thunk in
the compiled binary and read what it does — no guessing.

This does NOT invent a mapping. It classifies the thunk and dumps the evidence:
  * the disassembly up to the first ret/tail-jmp,
  * every rip-relative data reference (the globals/constant slots it reads),
  * every call target (so you can spot the module-constant loader it delegates to),
  * a heuristic CLASS: 'accessor' (tiny mov+ret returning one global) vs
    'const-reader' (delegates to the constant/global loader) vs 'logic'.

You still confirm the meaning and write the map rule yourself — see
RESOLVE_HELPERS.md. Needs: pip install pefile capstone.

Usage:
  python hex_addr.py "<path to app .exe>" sub_141e08e40 [sub_XXXX ...]
  python hex_addr.py "<exe>" 0x141e08e40 --bytes 260
"""
import argparse
import re
import sys

try:  # keep unicode output alive when stdout is a pipe (cp1252 console)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

try:
    import pefile
    import capstone
    from capstone import x86
except ImportError:
    sys.exit('need: pip install pefile capstone')


def parse_addr(s):
    s = s.strip()
    m = re.search(r'([0-9a-fA-F]{6,})', s)
    if not m:
        raise ValueError(f'no hex address in {s!r}')
    return int(m.group(1), 16)


def analyze(pe, img, base, va, nbytes):
    rva = va - base
    if rva < 0 or rva >= len(img):
        print(f'  VA 0x{va:x} is outside the image (base 0x{base:x}) — wrong exe?')
        return
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    data_refs, call_targets, lines = [], [], []
    rdx_glob = None          # data global loaded into rdx just before the call
    stopped = False
    for insn in md.disasm(img[rva:rva + nbytes], va):
        ref = ''
        for op in insn.operands:
            if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP:
                eff = insn.address + insn.size + op.mem.disp
                data_refs.append(eff)
                ref = f'  ; -> 0x{eff:x} (rva 0x{eff - base:x})'
                if insn.mnemonic == 'mov' and insn.operands[0].type == x86.X86_OP_REG \
                        and insn.reg_name(insn.operands[0].reg) == 'rdx':
                    rdx_glob = eff
            if insn.mnemonic == 'call' and op.type == x86.X86_OP_IMM:
                call_targets.append(op.imm)
                ref = f'  => call sub_{op.imm:x}'
        lines.append(f'    0x{insn.address:x}: {insn.mnemonic:<7} {insn.op_str}{ref}')
        if insn.mnemonic == 'ret':
            stopped = True
            break
        if insn.mnemonic == 'jmp' and insn.operands and \
                insn.operands[0].type == x86.X86_OP_IMM:
            call_targets.append(insn.operands[0].imm)
            stopped = True
            break
    # classify
    ninsn = len(lines)
    if ninsn <= 4 and not call_targets:
        cls = 'accessor (tiny: likely returns one module/global; map name:/call:)'
    elif call_targets:
        cls = (f'const-reader/delegator (calls sub_{call_targets[0]:x}); returns a '
               f'module-level object looked up by NAME. The name lives in the '
               f'Nuitka constant blob, which is UNPACKED AT RUNTIME — the .data '
               f'slots are null at file rest, so it CANNOT be followed statically. '
               f'Resolve via HEXPYRION blob parsing (targeted --only re-run) or a '
               f'runtime debugger dump — see RESOLVE_HELPERS.md')
    else:
        cls = 'logic (real body; reconstruct behavior, not a one-line map rule)'
    print(f'\nsub_{va:x}   [{ninsn} insn{"" if stopped else ", truncated"}]')
    print(f'  CLASS: {cls}')
    print('\n'.join(lines))
    if data_refs:
        uniq = sorted(set(data_refs))
        print('  data refs: ' + '  '.join(f'0x{a:x}' for a in uniq[:12]))
    if call_targets:
        print('  calls:     ' + '  '.join(f'sub_{a:x}' for a in sorted(set(call_targets))))
    if call_targets and rdx_glob is not None:
        slot = rdx_glob + 0x18
        rest = int.from_bytes(img[rdx_glob - base:rdx_glob - base + 8], 'little') \
            if 0 <= rdx_glob - base < len(img) - 8 else -1
        print(f'  runtime: after the app finishes startup, read the PyObject* at '
              f'[0x{slot:x}] -> a PyUnicodeObject whose text is the global NAME '
              f'this helper returns (str at +40 compact-ASCII, len at +16).')
        print(f'           (at file rest [0x{rdx_glob:x}] = 0x{rest:x} — '
              f'{"null, as expected: populated at runtime" if rest == 0 else "non-null"})')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('exe')
    ap.add_argument('addrs', nargs='+', help='sub_XXXX or 0xADDR (repeatable)')
    ap.add_argument('--bytes', type=int, default=200)
    a = ap.parse_args()
    pe = pefile.PE(a.exe, fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    img = pe.get_memory_mapped_image()
    print(f'{a.exe}\nImageBase = 0x{base:x}')
    for s in a.addrs:
        analyze(pe, img, base, parse_addr(s), a.bytes)


if __name__ == '__main__':
    main()
