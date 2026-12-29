import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Instruction;

import java.util.Set;

/** Reports UAO sites and counts unprivileged loads/stores (LDTR* / STTR*) and MSR PAN. */
public class scan_uao extends GhidraScript {

    private static final Set<String> LDTR_MNEMONICS =
        Set.of("ldtr", "ldtrb", "ldtrh", "ldtrsw", "ldtrsb", "ldtrsh");

    private static final Set<String> STTR_MNEMONICS = Set.of("sttr", "sttrb", "sttrh");

    @Override
    public void run() throws Exception {
        long total = 0;
        int uao = 0;
        int ldtr = 0;
        int sttr = 0;
        int msrPan = 0;

        for (Instruction ins : currentProgram.getListing().getInstructions(true)) {
            total++;
            String mnemonic = ins.getMnemonicString().toLowerCase();
            String text = ins.toString().toLowerCase();

            if (text.contains("uao")) {
                uao++;
                println("UAO-SITE " + ins.getAddress() + "  " + ins);
            }
            if (LDTR_MNEMONICS.contains(mnemonic)) {
                ldtr++;
            }
            if (STTR_MNEMONICS.contains(mnemonic)) {
                sttr++;
            }
            if (mnemonic.equals("msr") && text.contains(",pan")) {
                msrPan++;
            }
        }

        println("RESULT TOTAL " + total + " UAO " + uao + " LDTR " + ldtr + " STTR " + sttr
            + " MSR_PAN " + msrPan);
    }
}
