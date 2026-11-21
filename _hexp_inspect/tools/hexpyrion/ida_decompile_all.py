# IDAPython headless: decompile every function in the loaded binary to C.
# Run: ida64.exe -A -S"<this>.py" -L<logfile> <target.pyd>
# Output path comes from HEX_DECOMP_OUT (env), else <input>.decomp.c
import os
import ida_auto
import ida_funcs
import ida_hexrays
import ida_ida
import ida_idaapi
import ida_loader
import ida_name
import idautils
import idc


def out_path():
    env = os.environ.get("HEX_DECOMP_OUT")
    if env:
        return env
    ipath = ida_idaapi.get_input_file_path() or "input.bin"
    return ipath + ".decomp.c"


def main():
    ida_auto.auto_wait()
    if not ida_hexrays.init_hexrays_plugin():
        print("[HEXPYRION] hex-rays unavailable, falling back to disassembly")
        return disasm_only()

    path = out_path()
    funcs = [(ea, ida_funcs.get_func_name(ea)) for ea in idautils.Functions()]
    done = 0
    with open(path, "w") as fh:
        fh.write("/* HEXPYRION x IDA decompilation of %s (%d functions) */\n\n"
                 % (os.path.basename(ida_idaapi.get_input_file_path() or "?"),
                    len(funcs)))
        for ea, name in funcs:
            try:
                cfunc = ida_hexrays.decompile(ea)
                if cfunc is None:
                    fh.write("/* ---- %s @ 0x%x : decompile returned None ---- */\n\n"
                             % (name, ea))
                    continue
                fh.write("/* ---- %s @ 0x%x ---- */\n" % (name, ea))
                fh.write(str(cfunc))
                fh.write("\n\n")
                done += 1
            except ida_hexrays.DecompilationFailure as exc:
                fh.write("/* ---- %s @ 0x%x : FAILED %s ---- */\n\n"
                         % (name, ea, exc))
    print("[HEXPYRION] decompiled %d/%d functions -> %s" % (done, len(funcs), path))


def disasm_only():
    path = out_path()
    funcs = [(ea, ida_funcs.get_func_name(ea)) for ea in idautils.Functions()]
    with open(path, "w") as fh:
        fh.write("/* HEXPYRION disassembly of %s (%d functions) */\n\n"
                 % (os.path.basename(ida_idaapi.get_input_file_path() or "?"),
                    len(funcs)))
        for ea, name in funcs:
            fh.write("/* ---- %s @ 0x%x ---- */\n" % (name, ea))
            end = ida_funcs.get_func_attr(ea, ida_funcs.FUNCATTR_END)
            a = ea
            while a != ida_idaapi.BADADDR and a < end:
                fh.write("  0x%x: %s\n" % (a, idc.GetDisasm(a)))
                a = idc.next_head(a, end)
            fh.write("\n")
    print("[HEXPYRION] disassembled %d functions -> %s" % (len(funcs), path))


main()
idc.qexit(0)
