// Decompile target functions (located via string-xref scan) from iOS kernelcache
// Headless: -process kernelcache.macho -noanalysis -postScript DecompileTargets.java
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.io.*;
import java.util.*;

public class DecompileTargets extends GhidraScript {
    // name -> address (from find_necp.py)
    static final String[][] TARGETS = {
        {"necp_client_get_flow_statistics", "fffffe000a9a61b0"},
        {"necp_client_remove_flow",         "fffffe000a9a24b0"},
        {"necp_client_action",              "fffffe000a99ee58"},
        {"necp_destroy_client_flow_registration", "fffffe000a99ea04"},
        {"necp_client_copy_flow_stats",     "fffffe000a9a6698"},
        {"necp_open",                       "fffffe000a99d3dc"},
    };
    static final String OUTDIR = "C:\\Users\\Kharki\\Desktop\\iphone_re\\decomp";

    public void run() throws Exception {
        new File(OUTDIR).mkdirs();
        DecompInterface ifc = new DecompInterface();
        ifc.openProgram(currentProgram);
        AddressFactory af = currentProgram.getAddressFactory();
        Listing listing = currentProgram.getListing();

        for (String[] t : TARGETS) {
            String name = t[0];
            Address addr = af.getAddress(t[1]);
            println("=== " + name + " @ " + addr);
            try {
                if (listing.getInstructionAt(addr) == null) {
                    disassemble(addr);
                }
                Function fn = listing.getFunctionAt(addr);
                if (fn == null) {
                    fn = createFunction(addr, name);
                }
                if (fn == null) {
                    println("  !! could not create function");
                    continue;
                }
                fn.setName(name, SourceType.USER_DEFINED);
                DecompileResults res = ifc.decompileFunction(fn, 120, monitor);
                String c = res.decompileCompleted()
                    ? res.getDecompiledFunction().getC()
                    : "DECOMPILE FAILED: " + res.getErrorMessage();
                try (PrintWriter w = new PrintWriter(new File(OUTDIR + "\\" + name + ".c"))) {
                    w.println("// " + name + " @ " + addr + " (iOS 26.5.2 iPhone18,2 kernelcache)");
                    w.println(c);
                }
                println("  OK, decompiled " + c.length() + " chars");

                // also dump raw disassembly
                try (PrintWriter w = new PrintWriter(new File(OUTDIR + "\\" + name + ".asm"))) {
                    InstructionIterator it = listing.getInstructions(fn.getBody(), true);
                    while (it.hasNext()) {
                        Instruction ins = it.next();
                        w.println(ins.getAddress() + ":  " + ins);
                    }
                }
            } catch (Exception e) {
                println("  !! " + e);
            }
        }
        println("ALL DONE");
    }
}
