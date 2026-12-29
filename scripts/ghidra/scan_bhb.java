import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Instruction;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/** Counts CLRBHB (branch history clearing), HINT-space, and IC / DC cache maintenance instructions. */
public class scan_bhb extends GhidraScript {

    private static final int MAX_CLRBHB_SITES = 8;

    @Override
    public void run() throws Exception {
        long total = 0;
        int clrbhbCount = 0;
        int hintCount = 0;
        int icCount = 0;
        int dcCount = 0;
        Map<String, Integer> hints = new TreeMap<>();
        List<String> clrbhbSites = new ArrayList<>();

        for (Instruction ins : currentProgram.getListing().getInstructions(true)) {
            total++;
            String mnemonic = ins.getMnemonicString().toLowerCase();
            String text = ins.toString().toLowerCase();

            // Match the full text: CLRBHB may also appear as an operand.
            if (text.contains("clrbhb")) {
                clrbhbCount++;
                if (clrbhbSites.size() < MAX_CLRBHB_SITES) {
                    clrbhbSites.add(ins.getAddress() + "  " + text);
                }
            }

            switch (mnemonic) {
                case "hint" -> {
                    hintCount++;
                    hints.merge(text, 1, Integer::sum);
                }
                case "ic" -> icCount++;
                case "dc" -> dcCount++;
                default -> { }
            }
        }

        println("RESULT TOTAL " + total + " CLRBHB " + clrbhbCount + " HINT " + hintCount
            + " IC " + icCount + " DC " + dcCount);
        hints.forEach((hint, count) -> println("  HINT " + hint + "  x" + count));
        for (String site : clrbhbSites) {
            println("  CLRBHB-SITE " + site);
        }
    }
}
