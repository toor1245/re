import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Instruction;

import java.util.Map;
import java.util.TreeMap;

/** Counts THE (RCW* / RCWS*) and RNG (RNDR) use, plus possible SCTLR2 / TCR2 accesses. */
public class scan_the extends GhidraScript {

    @Override
    public void run() throws Exception {
        long total = 0;
        int rcw = 0;
        int rcws = 0;
        int rndr = 0;
        Map<String, Integer> hits = new TreeMap<>();

        for (Instruction ins : currentProgram.getListing().getInstructions(true)) {
            total++;
            String mnemonic = ins.getMnemonicString().toLowerCase();
            String text = ins.toString().toLowerCase();

            if (mnemonic.startsWith("rcws")) {
                rcws++;
            } else if (mnemonic.startsWith("rcw")) {
                rcw++;
            }

            // Also matches RNDRRS.
            if (text.contains("rndr")) {
                rndr++;
            }

            // SCTLR2_EL1 = S3_0_C1_C0_3
            if (text.contains("sctlr2") || text.contains("c1, c0x0, 0x3")) {
                hits.merge("SCTLR2?", 1, Integer::sum);
            }
            // TCR2_EL1 = S3_0_C2_C0_3
            if (text.contains("tcr2") || text.contains("c0x2, c0x0, 0x3")) {
                hits.merge("TCR2?", 1, Integer::sum);
            }
        }

        println("RESULT TOTAL " + total + " RCW " + rcw + " RCWS " + rcws + " RNDR " + rndr);
        hits.forEach((name, count) -> println("  HIT " + name + " " + count));
    }
}
