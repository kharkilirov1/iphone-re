// Decompile necp target functions from iOS 27 beta kernelcache (iPhone17,2).
// Addresses from ios27_beta/necp_funcs_27beta.json (find_necp_27beta.py this session).
// Headless: -process kernelcache.macho -noanalysis -postScript DecompileTargets27beta.java
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.io.*;
import java.util.*;

public class DecompileTargets27beta extends GhidraScript {
    // name -> address (from find_necp_27beta.py, iOS 27.0 beta 4 / 24A5390f)
    // 16 hex digits after 0x (Ghidra address parser requires canonical length).
    static final String[][] TARGETS = {
        {"necp_client_get_flow_statistics",      "fffffff00ae906f8"},
        {"necp_client_remove_flow",              "fffffff00ae8c94c"},
        {"necp_client_action",                   "fffffff00ae891b0"},
        {"necp_destroy_client_flow_registration","fffffff00ae88ce4"},
        {"necp_client_copy_flow_stats",          "fffffff00ae90c04"},
        {"necp_open",                            "fffffff00ae876a4"},
    };
    static final String OUTDIR = "C:\\Users\\Kharki\\Desktop\\iphone_re\\decomp_27beta";

    public void run() throws Exception {
        new File(OUTDIR).mkdirs();
        DecompInterface ifc = new DecompInterface();
        ifc.openProgram(currentProgram);
        AddressFactory af = currentProgram.getAddressFactory();
        Listing listing = currentProgram.getListing();

        for (String[] t : TARGETS) {
            String name = t[0];
            Address addr;
            try {
                addr = af.getAddress(t[1]);
            } catch (Exception e) {
                println("!! bad addr " + t[1] + " : " + e);
                continue;
            }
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
                    w.println("// " + name + " @ " + addr +
                              " (iOS 27.0 beta 4 / 24A5390f iPhone17,2 kernelcache)");
                    w.println(c);
                }
                println("  OK, decompiled " + c.length() + " chars");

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
