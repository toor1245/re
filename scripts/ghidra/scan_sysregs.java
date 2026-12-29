import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Instruction;

import java.util.Map;
import java.util.TreeMap;

/** Enumerates every MSR/MRS target, including the sreg(...) encodings Ghidra has no name for. */
public class scan_sysregs extends GhidraScript {

    /** Only named registers containing one of these are listed; the rest are just counted. */
    private static final String[] NAMES_OF_INTEREST = {"ssbs", "sctlr", "pan", "uao"};

    @Override
    public void run() throws Exception {
        Map<String, Integer> named = new TreeMap<>();
        Map<String, Integer> unnamed = new TreeMap<>();
        Map<String, Integer> immediate = new TreeMap<>();

        for (Instruction ins : currentProgram.getListing().getInstructions(true)) {
            String mnemonic = ins.getMnemonicString().toLowerCase();
            boolean isMsr = mnemonic.equals("msr");
            if (!isMsr && !mnemonic.equals("mrs")) {
                continue;
            }

            String text = ins.toString().toLowerCase();
            String operands = text.substring(text.indexOf(' ') + 1).trim();

            // The system register is the first operand of MSR and the second operand of MRS.
            int comma = operands.indexOf(',');
            String register = isMsr
                ? operands.substring(0, comma).trim()
                : operands.substring(comma + 1).trim();

            if (register.startsWith("sreg(")) {
                increment(unnamed, register);
            } else if (isMsr && isImmediateForm(register, operands)) {
                increment(immediate, register);
            } else {
                increment(named, register);
            }
        }

        println("==== MSR immediate (PSTATE field) forms ====");
        immediate.forEach((name, count) -> println("  IMM  " + name + "  x" + count));

        println("==== unnamed sreg(...) encodings ====");
        unnamed.forEach((name, count) -> println("  SREG " + name + "  x" + count));

        println("==== named sysregs (count only, for sanity) : " + named.size() + " distinct ====");
        named.forEach((name, count) -> {
            if (isOfInterest(name)) {
                println("  NAMED " + name + "  x" + count);
            }
        });
    }

    /** Recognises "msr <pstatefield>, #imm". */
    private static boolean isImmediateForm(String register, String operands) {
        boolean looksLikePstateField = register.matches("[a-z]+")
            && !register.startsWith("x")
            && !register.startsWith("w");
        return operands.contains("#0x") || (operands.contains("#") && looksLikePstateField);
    }

    private static boolean isOfInterest(String name) {
        for (String fragment : NAMES_OF_INTEREST) {
            if (name.contains(fragment)) {
                return true;
            }
        }
        return false;
    }

    private static void increment(Map<String, Integer> counts, String key) {
        counts.merge(key, 1, Integer::sum);
    }
}
