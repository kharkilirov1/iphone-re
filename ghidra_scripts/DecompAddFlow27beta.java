// Decompile the necp add_flow handler from iOS 27 beta to diagnose ENOENT.
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.io.*;

public class DecompAddFlow27beta extends GhidraScript {
    static final String[][] TARGETS = {
        {"necp_client_add_flow",       "fffffff00ae8b9c4"},   // case 0x11 in dispatch
        {"necp_client_action_gate",    "fffffff00b071480"},   // MACF-gate before switch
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
            Address addr = af.getAddress(t[1]);
            println("=== " + name + " @ " + addr);
            try {
                if (listing.getInstructionAt(addr) == null) {
                    disassemble(addr);
                }
                Function fn = listing.getFunctionAt(addr);
                if (fn == null) fn = createFunction(addr, name);
                if (fn == null) { println("  !! could not create function"); continue; }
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
            } catch (Exception e) {
                println("  !! " + e);
            }
        }
        println("ALL DONE");
    }
}
