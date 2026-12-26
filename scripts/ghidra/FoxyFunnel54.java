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
 * FoxyFunnel54 — targeted v54.1.0a Foxy funnel + state-path recovery.
 *
 * Follow-up to Reanchor54. The first pass located the anchor strings but left
 * the actual request/response dispatch functions UNRESOLVED (Ghidra created no
 * function at the "foxy.request" log sites). This script:
 *
 *   1. Scans for the "foxy.request" / response-dispatch / state-cache strings.
 *   2. For every xref site, dumps a disassembly window (always) and decompiles
 *      the containing function when one exists; where Ghidra left a gap it
 *      scans backwards for an AArch64 prologue, creates a function there, and
 *      decompiles that (best effort, fully guarded).
 *
 * Static observation only; anything not recovered is reported as unknown.
 * The report is written incrementally so a partial failure never loses data.
 */
public class FoxyFunnel54 extends GhidraScript {

    private static final String DEFAULT_OUTPUT_DIRECTORY = "./foxyfunnel54";
    private static final String REPORT_NAME = "foxyfunnel54.txt";

    private static final int SCAN_CHUNK_SIZE = 1024 * 1024;
    private static final int MAX_MATCHES_PER_PROBE = 6;
    private static final int MAX_REFERENCES_PER_PROBE = 12;
    private static final int MAX_DECOMPILE_CHARS = 60000;
    private static final int DECOMPILE_TIMEOUT_SECONDS = 120;
    private static final int PROLOGUE_SCAN_BACK = 0x600;   // bytes to scan back for a prologue
    private static final int WINDOW_BACK = 0x180;          // disassembly window before site
    private static final int WINDOW_FORWARD = 0x180;       // disassembly window after site
    private static final int MAX_WINDOW_INSTRUCTIONS = 220;

    // Funnel + response + state-cache strings. "foxy.request" content-matches both
    // the bare request log (ram:0533629e -> xrefs 06dd9834/06dd9f78, the request
    // funnel Reanchor54 left UNKNOWN) and "foxy.request-mocked" (ram:053629c9 ->
    // xrefs 0be21138/0be218c0, the mock dispatcher), so one probe covers all four.
    private static final String[] PROBE_STRINGS = {
        "foxy.request",
        "onResponse",
        "Unexpected HTTP response code",
        "Invalid response type for response code 200",
        "Successfully loaded user state",
        "Unable to read cached offline user state and game db.",
        "Cached state is null",
        "CacheConfigJson",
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
            println("FoxyFunnel54: no current program; nothing to analyze.");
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
        println("FoxyFunnel54: scanning initialized memory for anchor strings.");
        LinkedHashMap<String, List<StringMatch>> matches = scanStrings();
        println("FoxyFunnel54: writing report to " + reportFile.getAbsolutePath());
        writeReport(reportFile, matches);
        println("FoxyFunnel54: report written.");
    }

    // ---- string scan (content match over initialized memory) ----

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
                            if (candidate.length() < 4096) candidate.append((char) value);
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
                println("FoxyFunnel54: scan error in block " + block.getName() + ": " + e);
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

    // ---- report ----

    private void writeReport(File reportFile,
            LinkedHashMap<String, List<StringMatch>> matches) throws IOException {
        DecompInterface decompiler = new DecompInterface();
        try {
            decompiler.setOptions(new DecompileOptions());
            decompiler.setSimplificationStyle("decompile");
            decompiler.openProgram(currentProgram);
        } catch (RuntimeException e) {
            println("FoxyFunnel54: decompiler init failed: " + e);
            decompiler = null;
        }
        PrintWriter out = new PrintWriter(new OutputStreamWriter(
                new FileOutputStream(reportFile), StandardCharsets.UTF_8));
        try {
            out.println("FoxyFunnel54 — v54.1.0a Foxy funnel + state-path recovery");
            out.println("Generated: " + Instant.now());
            out.println("Program: " + currentProgram.getName());
            out.println("Image base: " + formatAddress(currentProgram.getImageBase()));
            out.println();

            Set<Address> seenFunctions = new LinkedHashSet<>();

            out.println("============================================================");
            out.println("FUNNEL / RESPONSE / STATE STRING PROBES");
            out.println("============================================================");
            for (String target : PROBE_STRINGS) {
                List<StringMatch> list = matches.get(target);
                out.println("\n============================================================");
                out.println("ANCHOR: " + target);
                out.println("============================================================");
                if (list == null || list.isEmpty()) {
                    out.println("  NOT FOUND by content scan (runtime absence not implied).");
                    continue;
                }
                out.println("  Occurrences: " + list.size());
                for (StringMatch m : list) {
                    out.println("\n  Occurrence @ " + formatAddress(m.occurrence));
                    safeWriteReferences(out, m.occurrence, seenFunctions, decompiler);
                }
                out.flush();
            }

            out.println("\n============================================================");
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
            out.println("End of FoxyFunnel54 report.");
        } finally {
            out.flush();
            out.close();
            if (decompiler != null) decompiler.dispose();
        }
    }

    private void safeWriteReferences(PrintWriter out, Address probe,
            Set<Address> seenFunctions, DecompInterface decompiler) {
        try {
            writeReferences(out, probe, seenFunctions, decompiler);
        } catch (Exception e) {
            out.println("    [probe failed: " + e + "]");
        }
        out.flush();
    }

    // ---- references for one string occurrence ----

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
                    writeDecompile(out, fn, decompiler);
                }
            } else {
                out.println("      Containing function: UNKNOWN -> probing (window + best-effort create)");
                probeSite(out, from, seenFunctions, decompiler);
            }
            out.flush();
        }
        if (refs.size() > limit) {
            out.println("    Additional references omitted: " + (refs.size() - limit));
        }
    }

    // ---- probe a single xref site: window always; decompile if possible ----

    private void probeSite(PrintWriter out, Address site, Set<Address> seenFunctions,
            DecompInterface decompiler) {
        // 1) Always dump the disassembly window (function-independent).
        writeWindow(out, site);

        // 2) Best-effort: if there is no function, scan back for a prologue and
        //    create one, then decompile. Fully guarded — never throws.
        try {
            Function fn = containingFunction(site);
            if (fn == null) {
                Address prologue = findPrologue(site);
                Address createdAt = null;
                if (prologue != null) createdAt = tryCreateFunction(prologue);
                if (createdAt == null) createdAt = tryCreateFunction(site);
                if (createdAt != null) {
                    fn = currentProgram.getFunctionManager().getFunctionAt(createdAt);
                    if (fn == null) fn = containingFunction(createdAt);
                }
            }
            if (fn != null && seenFunctions.add(fn.getEntryPoint())) {
                out.println("      Probed function: " + fn.getName() + " @ " +
                    formatAddress(fn.getEntryPoint()) + "  sig=" + safeSig(fn));
                writeDecompile(out, fn, decompiler);
            }
        } catch (Exception e) {
            out.println("      [probe-site create/decompile failed: " + e + "]");
        }
        out.flush();
    }

    /** Create a function at `at` (default name). Returns its entry point or null. */
    private Address tryCreateFunction(Address at) {
        int txId = -1;
        try {
            txId = currentProgram.startTransaction("FoxyFunnel54 CreateFunction");
        } catch (Exception e) {
            return null;
        }
        try {
            createFunction(at, "FoxyF_" + Long.toHexString(at.getOffset()));
            currentProgram.endTransaction(txId, true);
        } catch (Exception e) {
            try { currentProgram.endTransaction(txId, false); } catch (Exception ignored) { }
            return null;
        }
        try {
            Function f = currentProgram.getFunctionManager().getFunctionAt(at);
            if (f == null) f = currentProgram.getFunctionManager().getFunctionContaining(at);
            return f == null ? null : f.getEntryPoint();
        } catch (Exception e) {
            return null;
        }
    }

    /** Scan backwards from `site` for a likely AArch64 function prologue. */
    private Address findPrologue(Address site) {
        try {
            Address base = currentProgram.getImageBase();
            long limit = PROLOGUE_SCAN_BACK / 4;
            Address a = site;
            for (int i = 0; i < limit; i++) {
                Address prev = a.subtract(4);
                if (prev.getOffset() < base.getOffset()) break;
                Instruction ins = instructionAt(prev);
                if (ins == null) break;
                if (isLikelyPrologue(ins)) return prev;
                a = prev;
            }
        } catch (Exception e) {
            // fall through: no prologue found
        }
        return null;
    }

    private boolean isLikelyPrologue(Instruction ins) {
        String m = ins.getMnemonicString();
        if (m == null) return false;
        if ("paciasp".equals(m) || "autiasp".equals(m)) return true;
        if ("stp".equals(m)) {
            String o0 = opRepr(ins, 0);
            String o1 = opRepr(ins, 1);
            if (("x29".equals(o0) && "x30".equals(o1)) ||
                ("x30".equals(o0) && "x29".equals(o1))) {
                return true;
            }
        }
        if ("sub".equals(m) && "sp".equals(opRepr(ins, 0))) return true;
        return false;
    }

    private String opRepr(Instruction ins, int idx) {
        try {
            if (idx >= 0 && idx < ins.getNumOperands()) {
                String s = ins.getDefaultOperandRepresentation(idx);
                return s == null ? "" : s;
            }
        } catch (RuntimeException ignored) { }
        return "";
    }

    private Instruction instructionAt(Address addr) {
        try {
            return currentProgram.getListing().getInstructionAt(addr);
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** Dump a bounded disassembly window around an address (function-independent). */
    private void writeWindow(PrintWriter out, Address site) {
        out.println("      Disassembly window (-" + Integer.toHexString(WINDOW_BACK) +
            "/+" + Integer.toHexString(WINDOW_FORWARD) + "):");
        Address start = site.subtract(WINDOW_BACK);
        Address end = site.add(WINDOW_FORWARD);
        if (start.getOffset() < currentProgram.getImageBase().getOffset()) {
            start = currentProgram.getImageBase();
        }
        try {
            InstructionIterator it = currentProgram.getListing()
                .getInstructions(start, true);
            int count = 0;
            while (it.hasNext() && count < MAX_WINDOW_INSTRUCTIONS) {
                Instruction ins = it.next();
                if (ins.getAddress().compareTo(end) > 0) break;
                String mark = ins.getAddress().equals(site) ? "   <== SITE" : "";
                out.println("        " + formatAddress(ins.getAddress()) + ": " + ins + mark);
                count++;
            }
        } catch (RuntimeException e) {
            out.println("        Disassembly unavailable: " + e);
        }
    }

    private void writeDecompile(PrintWriter out, Function function, DecompInterface decompiler) {
        if (decompiler == null) {
            out.println("        Decompiler unavailable.");
            return;
        }
        try {
            DecompileResults results = decompiler.decompileFunction(function,
                DECOMPILE_TIMEOUT_SECONDS, monitor);
            String c = results != null && results.getDecompiledFunction() != null
                ? results.getDecompiledFunction().getC() : null;
            boolean done = results != null && results.decompileCompleted();
            out.println("        Decompilation completed: " + done);
            if (c != null && !c.isEmpty()) {
                String reported = c.length() > MAX_DECOMPILE_CHARS
                    ? c.substring(0, MAX_DECOMPILE_CHARS) + "\n... [truncated]" : c;
                out.println("        ----- Begin decompiler output -----");
                out.println(reported);
                out.println("        ----- End decompiler output -----");
            } else {
                out.println("        Decompiler C output: UNAVAILABLE");
            }
        } catch (RuntimeException e) {
            out.println("        Decompilation failed: " + e);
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
