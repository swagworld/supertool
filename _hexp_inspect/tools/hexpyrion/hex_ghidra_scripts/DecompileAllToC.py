# HEXPYRION Ghidra headless script: decompile every function to C.
# Runs under Ghidra's Jython. Output path comes from HEX_DECOMP_OUT.
# @category HEXPYRION
import os
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor

out_path = os.environ.get("HEX_DECOMP_OUT", "decompiled.c")

dec = DecompInterface()
dec.toggleCCode(True)
dec.openProgram(currentProgram)          # noqa: F821  (Ghidra global)
monitor = ConsoleTaskMonitor()

fm = currentProgram.getFunctionManager()  # noqa: F821
funcs = [f for f in fm.getFunctions(True) if not f.isExternal()]

done = 0
with open(out_path, "w") as fh:
    fh.write("/* HEXPYRION x Ghidra decompilation of %s (%d functions) */\n\n"
             % (currentProgram.getName(), len(funcs)))       # noqa: F821
    for func in funcs:
        try:
            res = dec.decompileFunction(func, 120, monitor)
            if res and res.decompileCompleted():
                fh.write("/* ---- %s @ %s ---- */\n"
                         % (func.getName(), func.getEntryPoint()))
                fh.write(res.getDecompiledFunction().getC())
                fh.write("\n\n")
                done += 1
        except Exception as exc:            # noqa: BLE001
            fh.write("/* decompile failed for %s: %s */\n\n"
                     % (func.getName(), exc))

print("[HEXPYRION] decompiled %d/%d functions -> %s"
      % (done, len(funcs), out_path))
