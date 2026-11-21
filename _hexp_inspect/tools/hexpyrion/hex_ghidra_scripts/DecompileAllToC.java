// HEXPYRION Ghidra headless script: decompile every function to C.
// Java (works on all Ghidra versions; Jython was dropped in Ghidra 12).
// Output path comes from HEX_DECOMP_OUT.
// @category HEXPYRION
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.util.task.ConsoleTaskMonitor;
import java.io.FileWriter;
import java.io.PrintWriter;

public class DecompileAllToC extends GhidraScript {
    @Override
    public void run() throws Exception {
        String out = System.getenv("HEX_DECOMP_OUT");
        if (out == null || out.isEmpty()) {
            out = "decompiled.c";
        }
        DecompInterface dec = new DecompInterface();
        dec.toggleCCode(true);
        dec.openProgram(currentProgram);
        ConsoleTaskMonitor monitor = new ConsoleTaskMonitor();

        PrintWriter w = new PrintWriter(new FileWriter(out));
        w.println("/* HEXPYRION x Ghidra decompilation of "
                  + currentProgram.getName() + " */");
        w.println();

        int done = 0, total = 0;
        FunctionIterator fi =
            currentProgram.getFunctionManager().getFunctions(true);
        while (fi.hasNext()) {
            Function f = fi.next();
            if (f.isExternal()) {
                continue;
            }
            total++;
            try {
                DecompileResults r = dec.decompileFunction(f, 120, monitor);
                if (r != null && r.decompileCompleted()) {
                    w.println("/* ---- " + f.getName() + " @ "
                              + f.getEntryPoint() + " ---- */");
                    w.println(r.getDecompiledFunction().getC());
                    w.println();
                    done++;
                }
            } catch (Exception e) {
                w.println("/* decompile failed for " + f.getName()
                          + ": " + e.getMessage() + " */");
                w.println();
            }
        }
        w.close();
        println("[HEXPYRION] decompiled " + done + "/" + total + " -> " + out);
    }
}
