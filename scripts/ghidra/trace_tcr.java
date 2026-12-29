import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Instruction;

import java.util.Set;

/** Finds each MSR TCR_EL1 and lists the earlier instructions that built the written value. */
public class trace_tcr extends GhidraScript {

    private static final int MAX_LOOKBACK = 60;

    /** Instructions that can build the value, besides anything starting with "mov". */
    private static final Set<String> VALUE_MNEMONICS = Set.of("orr", "and", "ldr", "bic", "eor");

    @Override
    public void run() throws Exception {
        for (Instruction ins : currentProgram.getListing().getInstructions(true)) {
            String mnemonic = ins.getMnemonicString().toLowerCase();
            String text = ins.toString().toLowerCase();
            if (!mnemonic.equals("msr") || !text.contains("tcr_el1")) {
                continue;
            }

            String sourceRegister = text.substring(text.indexOf(',') + 1).trim();
            println("=== msr tcr_el1 <= " + sourceRegister + "  @ " + ins.getAddress());
            if (sourceRegister.equals("xzr")) {
                println("    (writes 0)");
            } else {
                printValueSources(ins, sourceRegister);
            }
        }
    }

    /** Walks backwards from the MSR until the instruction that first loaded the register. */
    private void printValueSources(Instruction msr, String register) {
        Instruction previous = msr.getPrevious();
        for (int i = 0; i < MAX_LOOKBACK && previous != null; i++) {
            String mnemonic = previous.getMnemonicString().toLowerCase();
            boolean buildsValue = mnemonic.startsWith("mov") || VALUE_MNEMONICS.contains(mnemonic);

            if (buildsValue && firstOperand(previous).equals(register)) {
                println("    " + previous.getAddress() + "  " + previous);
                if (setsWholeRegister(mnemonic)) {
                    return;
                }
            }
            previous = previous.getPrevious();
        }
    }

    /** MOVK only patches 16 bits, so the trace has to continue past it. */
    private static boolean setsWholeRegister(String mnemonic) {
        return mnemonic.equals("ldr")
            || (mnemonic.startsWith("mov") && !mnemonic.equals("movk"));
    }

    /** Returns the first operand (normally the destination), or "" if there are no operands. */
    private static String firstOperand(Instruction ins) {
        String text = ins.toString().toLowerCase();
        int space = text.indexOf(' ');
        if (space < 0) {
            return "";
        }
        String operands = text.substring(space + 1);
        int comma = operands.indexOf(',');
        return (comma < 0 ? operands : operands.substring(0, comma)).trim();
    }
}
