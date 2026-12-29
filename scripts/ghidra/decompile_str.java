import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;

import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Finds each given string in memory, then decompiles every function that references it.
 * Useful for jumping from a known log/identifier string to the code that uses it.
 *
 * Usage (via scripts/run-ghidra.sh):
 *   run-ghidra.sh <image> decompile_str.java "<substring>" ["<substring>" ...]
 */
public class decompile_str extends GhidraScript {

    private static final int DECOMPILE_TIMEOUT_SECONDS = 60;

    @Override
    public void run() throws Exception {
        String[] queries = getScriptArgs();
        if (queries.length == 0) {
            println("usage: decompile_str.java \"<substring>\" [\"<substring>\" ...]");
            return;
        }

        DecompInterface decompiler = new DecompInterface();
        decompiler.setOptions(new DecompileOptions());
        decompiler.openProgram(currentProgram);
        Set<Function> alreadyDone = new java.util.HashSet<>();
        try {
            for (String query : queries) {
                handleQuery(decompiler, query, alreadyDone);
            }
        } finally {
            decompiler.dispose();
        }
    }

    private void handleQuery(DecompInterface decompiler, String query, Set<Function> alreadyDone) {
        println("//// search: \"" + query + "\"");

        Address stringAddress = find(query);
        if (stringAddress == null) {
            println("//   not found in memory");
            return;
        }
        println("//   string @ " + stringAddress);

        Set<Function> referrers = new LinkedHashSet<>();
        Reference[] refs = getReferencesTo(stringAddress);
        for (Reference ref : refs) {
            Function function = getFunctionContaining(ref.getFromAddress());
            if (function != null) {
                referrers.add(function);
            } else {
                println("//   referenced from " + ref.getFromAddress() + " (no function there)");
            }
        }
        if (referrers.isEmpty()) {
            println("//   no code references resolved (only the string address is known)");
            return;
        }

        for (Function function : referrers) {
            if (!alreadyDone.add(function)) {
                println("// (" + function.getName() + " already shown above)");
                continue;
            }
            println("// ==== " + function.getName() + " @ " + function.getEntryPoint()
                + "   (uses \"" + query + "\") ====");
            DecompileResults results =
                decompiler.decompileFunction(function, DECOMPILE_TIMEOUT_SECONDS, monitor);
            if (results != null && results.decompileCompleted()) {
                println(results.getDecompiledFunction().getC());
            } else {
                String reason = (results == null) ? "no result" : results.getErrorMessage();
                println("// decompile failed: " + reason);
            }
        }
    }
}
