import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Reanchor54 — v54.1.0a Foxy/state offset re-anchoring (Alpha-04 capture build).
 *
 * Scans initialized memory for the four anchor strings verified present in
 * v54.1.0a (CI run 51844103443), resolves xrefs to their containing functions,
 * and decompiles each so the real dispatch/cache entry points can be recovered
 * for libalucap.so hook placement.
 *
 * Anchors (file offsets from `strings -t x`, image base ram:00100000):
 *   foxy.request-mocked                                  @ 0x52629c9
 *   Unable to read cached offline user state and game db. @ 0x50e6b57
 *   Successfully loaded user state                        @ 0x518c81a
 *   gameoptions.gameloft.com                              @ 0x5105098
 *
 * Static observation only; missing items reported as unknown, not absent.
 */
public class Reanchor54 extends GhidraScript {

    private static final String DEFAULT_OUTPUT_DIRECTORY = "./reanchor54";
    private static final String REPORT_NAME = "reanchor54.txt";

    private static final int SCAN_CHUNK_SIZE = 1024 * 1024;
    private static final int MAX_SCAN_STRING_LENGTH = 4096;
    private static final int MAX_MATCHES_PER_PROBE = 8;
    private static final int MAX_REFERENCES_PER_PROBE = 24;
    private static final int MAX_INSTRUCTIONS_PER_FUNCTION = 200;
    private static final int MAX_DECOMPILE_CHARS = 60000;
    private static final int DECOMPILE_TIMEOUT_SECONDS = 120;

    // Anchor strings verified present in v54.1.0a. Matched by content.
    private static final String[] PROBE_STRINGS = {
        "foxy.request-mocked",
        "Unable to read cached offline user state and game db.",
        "Successfully loaded user state",
        "gameoptions.gameloft.com",
            // Foxy RPC registry + send-path helpers (discovery aids):
        "CareerStartRaceRequest",
        "BuyCarRequest",
        "UserStateRequest",
        "foxy.request",
        "foxy.init",
        "foxy.service",
        "MockManager.cpp",
        "ServiceRequestOperation.cpp",
        "RequestAdapter.cpp",
        "FoxyServiceManager",
        "JanusAuthorizationGateway.cpp",
    };

    private static final class StringMatch {
        final Address occurrence;
        final String text;
        StringMatch(Address occurrence, String text) {
            this.occurrence = occurrence;
            this.text = text;
        }
    }

    @Override
    public void run() throws Exception {
        if (currentProgram == null) {
            println("Reanchor54: no current program; nothing to analyze.");
            return;
        }
        String[] args = getScriptArgs();
        String outputPath = DEFAULT_OUTPUT_DIRECTORY;
        if (args != null && args.length > 0 && args[0] != null && !args[0].trim().isEmpty()) {
            outputPath = args[0].trim();
        }
        File outputDirectory = new File(outputPath);
        if (!outputDirectory.exists() && !outputDirectory.mkdirs() &&
                !outputDirectory.isDirectory()) {
            throw new IOException("Could not create output directory: " + outputPath);
        }
        File reportFile = new File(outputDirectory, REPORT_NAME);
        println("Reanchor54: scanning initialized memory for anchor strings.");
        LinkedHashMap<String, List<StringMatch>> matches = scanStrings();
        println("Reanchor54: writing report to " + reportFile.getAbsolutePath());
        writeReport(reportFile, matches);
        println("Reanchor54: report written.");
    }

    private LinkedHashMap<String, List<StringMatch>> scanStrings() {
        LinkedHashMap<String, List<StringMatch>> results = new LinkedHashMap<>();
        for (String target : PROBE_STRINGS) {
            results.put(target, new ArrayList<StringMatch>());
        }
        Memory memory = currentProgram.getMemory();
        for (MemoryBlock block : memory.getBlocks()) {
            if (monitor.isCancelled()) break;
            if (!block.isInitialized()) continue;
            byte[] buffer = new byte[SCAN_CHUNK_SIZE];
            long blockSize = block.getSize();
            long offset = 0;
            long candidateStart = -1;
            StringBuilder candidate = new StringBuilder();
            try {
                while (offset < blockSize) {
                    if (monitor.isCancelled()) break;
                    int requested = (int) Math.min((long) buffer.length, blockSize - offset);
                    int read = memory.getBytes(block.getStart().add(offset), buffer, 0, requested);
                    if (read <= 0) break;
                    for (int i = 0; i < read; i++) {
                        int value = buffer[i] & 0xff;
                        if (value >= 0x20 && value <= 0x7e) {
                            if (candidateStart < 0) candidateStart = offset + i;
                            if (candidate.length() < MAX_SCAN_STRING_LENGTH) {
                                candidate.append((char) value);
                            }
                        } else if (candidateStart >= 0) {
                            recordMatches(results, candidate.toString(),
                                safeAdd(block.getStart(), candidateStart));
                            candidate.setLength(0);
                            candidateStart = -1;
                        }
                    }
                    offset += read;
                }
                if (candidateStart >= 0 && !monitor.isCancelled()) {
                    recordMatches(results, candidate.toString(),
                        safeAdd(block.getStart(), candidateStart));
                }
            } catch (Exception e) {
                println("Reanchor54: scan error in block " + block.getName() + ": " + e);
            }
        }
        return results;
    }

    private void recordMatches(LinkedHashMap<String, List<StringMatch>> results,
            String text, Address start) {
        for (String target : PROBE_STRINGS) {
            int index = text.indexOf(target);
            if (index >= 0) {
                List<StringMatch> list = results.get(target);
                if (list.size() < MAX_MATCHES_PER_PROBE) {
                    list.add(new StringMatch(safeAdd(start, index), target));
                }
            }
        }
    }

    private void writeReport(File reportFile,
            LinkedHashMap<String, List<StringMatch>> matches) throws IOException {
        DecompInterface decompiler = new DecompInterface();
        try {
            decompiler.setOptions(new DecompileOptions());
            decompiler.setSimplificationStyle("decompile");
            decompiler.openProgram(currentProgram);
        } catch (RuntimeException e) {
            println("Reanchor54: decompiler init failed: " + e);
            decompiler = null;
        }
        try (PrintWriter out = new PrintWriter(new OutputStreamWriter(
                new FileOutputStream(reportFile), StandardCharsets.UTF_8))) {
            out.println("Reanchor54 — v54.1.0a Foxy/state re-anchoring");
            out.println("Generated: " + Instant.now());
            out.println("Program: " + currentProgram.getName());
            out.println("Image base: " + formatAddress(currentProgram.getImageBase()));
            out.println();

            Set<Address> seenFunctions = new LinkedHashSet<>();
            for (String target : PROBE_STRINGS) {
                List<StringMatch> list = matches.get(target);
                out.println("============================================================");
                out.println("ANCHOR: " + target);
                out.println("============================================================");
                if (list.isEmpty()) {
                    out.println("  NOT FOUND by content scan (runtime absence not implied).");
                    out.println();
                    continue;
                }
                out.println("  Occurrences: " + list.size());
                for (StringMatch m : list) {
                    out.println();
                    out.println("  Occurrence @ " + formatAddress(m.occurrence));
                    writeReferences(out, m.occurrence, seenFunctions, decompiler);
                }
                out.println();
            }

            out.println("============================================================");
            out.println("CONTAINING FUNCTION SUMMARY (hook placement candidates)");
            out.println("============================================================");
            int i = 0;
            for (Address entry : seenFunctions) {
                i++;
                Function f = currentProgram.getFunctionManager().getFunctionAt(entry);
                if (f == null) f = currentProgram.getFunctionManager().getFunctionContaining(entry);
                out.println("  " + i + ". " + (f == null ? "UNKNOWN" : f.getName()) +
                    " @ " + formatAddress(entry) +
                    (f == null ? "" : "  sig=" + safeSig(f)));
            }
            out.println();
            out.println("End of Reanchor54 report.");
        } finally {
            if (decompiler != null) decompiler.dispose();
        }
    }

    private void writeReferences(PrintWriter out, Address probe,
            Set<Address> seenFunctions, DecompInterface decompiler) {
        List<Reference> refs = new ArrayList<>();
        try {
            ReferenceIterator it = currentProgram.getReferenceManager().getReferencesTo(probe);
            while (it.hasNext()) refs.add(it.next());
        } catch (RuntimeException e) {
            out.println("    References UNKNOWN: " + e);
            return;
        }
        if (refs.isEmpty()) {
            out.println("    No references in current analysis.");
            return;
        }
        int limit = Math.min(refs.size(), MAX_REFERENCES_PER_PROBE);
        for (int k = 0; k < limit; k++) {
            Reference ref = refs.get(k);
            Address from = ref.getFromAddress();
            Function fn = containingFunction(from);
            out.println("    Ref from " + formatAddress(from) + " type=" + safeType(ref));
            if (fn != null) {
                Address entry = fn.getEntryPoint();
                out.println("      Function: " + fn.getName() + " @ " + formatAddress(entry) +
                    "  sig=" + safeSig(fn));
                if (seenFunctions.add(entry)) {
                    writeDisassembly(out, fn);
                    writeDecompile(out, fn, decompiler);
                }
            } else {
                out.println("      Containing function: UNKNOWN");
            }
        }
        if (refs.size() > limit) {
            out.println("    Additional references omitted: " + (refs.size() - limit));
        }
    }

    private void writeDisassembly(PrintWriter out, Function function) {
        out.println("      Disassembly (bounded):");
        try {
            InstructionIterator it = currentProgram.getListing()
                .getInstructions(function.getBody(), true);
            int count = 0;
            while (it.hasNext() && count < MAX_INSTRUCTIONS_PER_FUNCTION) {
                Instruction ins = it.next();
                out.println("        " + formatAddress(ins.getAddress()) + ": " + ins);
                count++;
            }
        } catch (RuntimeException e) {
            out.println("        Disassembly unavailable: " + e);
        }
    }

    private void writeDecompile(PrintWriter out, Function function, DecompInterface decompiler) {
        if (decompiler == null) {
            out.println("      Decompiler unavailable.");
            return;
        }
        try {
            DecompileResults results = decompiler.decompileFunction(function,
                DECOMPILE_TIMEOUT_SECONDS, monitor);
            String c = results != null && results.getDecompiledFunction() != null
                ? results.getDecompiledFunction().getC() : null;
            boolean done = results != null && results.decompileCompleted();
            out.println("      Decompilation completed: " + done);
            if (c != null && !c.isEmpty()) {
                String reported = c.length() > MAX_DECOMPILE_CHARS
                    ? c.substring(0, MAX_DECOMPILE_CHARS) + "\n... [truncated]" : c;
                out.println("      ----- Begin decompiler output -----");
                out.println(reported);
                out.println("      ----- End decompiler output -----");
            } else {
                out.println("      Decompiler C output: UNAVAILABLE");
            }
        } catch (RuntimeException e) {
            out.println("      Decompilation failed: " + e);
        }
    }

    private Function containingFunction(Address address) {
        if (address == null) return null;
        try {
            return currentProgram.getFunctionManager().getFunctionContaining(address);
        } catch (RuntimeException e) {
            return null;
        }
    }

    private Address safeAdd(Address address, long offset) {
        if (address == null) return null;
        try { return address.add(offset); } catch (RuntimeException e) { return null; }
    }

    private String safeSig(Function function) {
        try { return function.getPrototypeString(true, true); }
        catch (RuntimeException e) { return "UNKNOWN"; }
    }

    private String safeType(Reference reference) {
        try { return reference.getReferenceType().toString(); }
        catch (RuntimeException e) { return "UNKNOWN"; }
    }

    private String formatAddress(Address address) {
        if (address == null) return "UNKNOWN";
        try { return address.getAddressSpace().getName() + ":" + address; }
        catch (RuntimeException e) { return "UNKNOWN"; }
    }
}
