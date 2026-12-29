import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;

/**
 * Prints the decompiled C for one or more functions, using Ghidra's own
 * decompiler (the same engine as the GUI's "F5" view).
 *
 * Usage (via scripts/run-ghidra.sh):
 *   run-ghidra.sh <image> decompile.java <addr> [addr ...]
 * e.g.
 *   run-ghidra.sh images/s26-ultra-qtee/tz.mbn decompile.java d820c000
 *
 * An address may be given with or without a leading 0x. If the address is not
 * yet part of a function (common in stripped firmware), the script disassembles
 * and creates one first.
 */
public class decompile extends GhidraScript {

    private static final int DECOMPILE_TIMEOUT_SECONDS = 60;

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length == 0) {
            println("usage: decompile.java <addr> [addr ...]   (hex, e.g. d820c000)");
            return;
        }

        DecompInterface decompiler = new DecompInterface();
        decompiler.setOptions(new DecompileOptions());
        decompiler.openProgram(currentProgram);
        try {
            for (String arg : args) {
                decompileOne(decompiler, arg);
            }
        } finally {
            decompiler.dispose();
        }
    }

    private void decompileOne(DecompInterface decompiler, String arg) {
        Address address = parseHexAddress(arg);
        if (address == null) {
            println("// bad address: " + arg);
            return;
        }

        Function function = findOrCreateFunction(address);
        if (function == null) {
            println("// could not make a function at " + address);
            return;
        }

        println("// ==== " + function.getName() + " @ " + function.getEntryPoint() + " ====");
        printCallers(function);

        DecompileResults results =
            decompiler.decompileFunction(function, DECOMPILE_TIMEOUT_SECONDS, monitor);
        if (results != null && results.decompileCompleted()) {
            println(results.getDecompiledFunction().getC());
        } else {
            String reason = (results == null) ? "no result" : results.getErrorMessage();
            println("// decompile failed: " + reason);
        }
    }

    private Address parseHexAddress(String arg) {
        try {
            String hex = arg.toLowerCase().replaceFirst("^0x", "");
            return toAddr(Long.parseLong(hex, 16));
        } catch (NumberFormatException e) {
            return null;
        }
    }

    /** A given address is often mid-function or not yet code; resolve it to a function. */
    private Function findOrCreateFunction(Address address) {
        Function function = getFunctionContaining(address);
        if (function != null) {
            return function;
        }
        if (getInstructionAt(address) == null) {
            disassemble(address);
        }
        return createFunction(address, null);
    }

    private void printCallers(Function function) {
        StringBuilder callers = new StringBuilder();
        for (Reference reference : getReferencesTo(function.getEntryPoint())) {
            if (reference.getReferenceType().isCall()) {
                callers.append(' ').append(reference.getFromAddress());
            }
        }
        if (callers.length() > 0) {
            println("// called from:" + callers);
        }
    }
}
