// Find all store instructions with offset 0x2d8 (and loads for context) in analyzed AVE2
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import java.util.*;

public class FindFieldWrites extends GhidraScript {
    static final String OFF = "0x2d8";
    public void run() throws Exception {
        Listing listing = currentProgram.getListing();
        Memory mem = currentProgram.getMemory();
        InstructionIterator it = listing.getInstructions(mem, true);
        int stores = 0, loads = 0;
        while (it.hasNext()) {
            Instruction ins = it.next();
            String s = ins.toString();
            if (!s.contains(OFF)) continue;
            String mn = ins.getMnemonicString().toLowerCase();
            Function fn = listing.getFunctionContaining(ins.getAddress());
            String where = fn != null ? fn.getName() + " @ " + fn.getEntryPoint() : "?";
            if (mn.startsWith("str") || mn.startsWith("stp")) {
                stores++;
                println("STORE " + ins.getAddress() + "  " + s + "   in " + where);
            } else if (mn.startsWith("ldr") || mn.startsWith("ldp")) {
                loads++;
                if (loads <= 15) println("LOAD  " + ins.getAddress() + "  " + s + "   in " + where);
            }
        }
        println("TOTAL stores=" + stores + " loads=" + loads);
    }
}
