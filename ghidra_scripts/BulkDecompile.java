// Bulk decompile targets from queue file, incremental across runs.
// Headless: -process kernelcache.macho -noanalysis -postScript BulkDecompile.java
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.io.*;
import java.util.*;

public class BulkDecompile extends GhidraScript {
    static final String DIR = "C:\\Users\\Kharki\\Desktop\\iphone_re";
    static final long BUDGET_MS = 200000;
    static final int DECOMP_TIMEOUT = 30;

    public void run() throws Exception {
        File queueFile = new File(DIR + "\\targets_queue.txt");
        File doneFile = new File(DIR + "\\targets_done.txt");
        Set<String> done = new HashSet<>();
        if (doneFile.exists()) {
            done.addAll(java.nio.file.Files.readAllLines(doneFile.toPath()));
        }
        List<String[]> queue = new ArrayList<>();
        for (String line : java.nio.file.Files.readAllLines(queueFile.toPath())) {
            line = line.trim();
            if (line.isEmpty()) continue;
            String[] parts = line.split("\\t");
            if (parts.length >= 3 && !done.contains(parts[0])) queue.add(parts);
        }
        println("remaining in queue: " + queue.size());
        if (queue.isEmpty()) { println("QUEUE EMPTY"); return; }

        DecompInterface ifc = new DecompInterface();
        ifc.openProgram(currentProgram);
        AddressFactory af = currentProgram.getAddressFactory();
        Listing listing = currentProgram.getListing();
        long start = System.currentTimeMillis();
        int processed = 0, failed = 0;

        FileWriter dw = new FileWriter(doneFile, true);
        for (String[] t : queue) {
            if (System.currentTimeMillis() - start > BUDGET_MS) {
                println("TIME BUDGET REACHED"); break;
            }
            String addrStr = t[0], kext = t[1], name = t[2];
            try {
                Address addr = af.getAddress(addrStr.replace("0x", ""));
                if (listing.getInstructionAt(addr) == null) disassemble(addr);
                Function fn = listing.getFunctionAt(addr);
                if (fn == null) fn = createFunction(addr, name);
                if (fn == null) { failed++; dw.write(addrStr + "\n"); dw.flush(); continue; }
                if (!fn.getName().equals(name))
                    fn.setName(name, SourceType.USER_DEFINED);
                DecompileResults res = ifc.decompileFunction(fn, DECOMP_TIMEOUT, monitor);
                String c = res.decompileCompleted()
                    ? res.getDecompiledFunction().getC()
                    : "DECOMPILE FAILED: " + res.getErrorMessage();
                File outDir = new File(DIR + "\\decomp_bulk\\" + kext);
                outDir.mkdirs();
                String fname = name.replaceAll("[^A-Za-z0-9_.-]", "_") + "_" + addrStr + ".c";
                PrintWriter w = new PrintWriter(new File(outDir, fname));
                w.println("// " + name + " @ " + addrStr + " [" + kext + "]");
                w.println(c);
                w.close();
                processed++;
            } catch (Exception e) {
                failed++;
                println("ERR " + addrStr + ": " + e);
            }
            dw.write(addrStr + "\n"); dw.flush();
        }
        dw.close();
        println("PROCESSED " + processed + " FAILED " + failed);
    }
}
