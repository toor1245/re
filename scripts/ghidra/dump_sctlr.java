import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Instruction;

import java.util.ArrayDeque;
import java.util.Deque;

/** Dumps every MSR to SCTLR_EL1 or PAN, with the preceding instructions for value reconstruction. */
public class dump_sctlr extends GhidraScript {

    private static final int CONTEXT_INSTRUCTIONS = 20;

    @Override
    public void run() throws Exception {
        int siteCount = 0;

        for (Instruction ins : currentProgram.getListing().getInstructions(true)) {
            String mnemonic = ins.getMnemonicString().toLowerCase();
            String text = ins.toString().toLowerCase();

            if (mnemonic.equals("msr") && (text.contains("sctlr_el1") || text.contains("pan"))) {
                siteCount++;
                println("=== SITE " + siteCount + " @ " + ins.getAddress() + " : " + ins);
                printPrecedingInstructions(ins);
            }
        }
        println("=== TOTAL SITES " + siteCount);
    }

    private void printPrecedingInstructions(Instruction site) {
        // Walk backwards, but print in address order.
        Deque<String> context = new ArrayDeque<>();
        Instruction previous = site.getPrevious();
        for (int i = 0; i < CONTEXT_INSTRUCTIONS && previous != null; i++) {
            context.addFirst("    " + previous.getAddress() + "  " + previous);
            previous = previous.getPrevious();
        }
        context.forEach(this::println);
    }
}
