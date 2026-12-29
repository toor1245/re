import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Instruction;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/** Counts accesses to selected ID registers, PAC key registers and SCTLR_EL1. */
public class scan_idregs extends GhidraScript {

    private static final String[] REGISTERS = {
        // Feature ID registers
        "id_aa64isar1_el1", "id_aa64isar2_el1", "id_aa64pfr1_el1", "id_aa64mmfr1_el1",
        // Pointer authentication keys
        "apiakeylo_el1", "apiakeyhi_el1", "apibkey", "apdakey", "apdbkey", "apgakey",
        // System control
        "sctlr_el1",
    };

    private static final int MAX_ID_SITES = 40;

    @Override
    public void run() throws Exception {
        Map<String, Integer> counts = new TreeMap<>();
        List<String> idSites = new ArrayList<>();

        for (Instruction ins : currentProgram.getListing().getInstructions(true)) {
            String mnemonic = ins.getMnemonicString().toLowerCase();
            if (!mnemonic.equals("mrs") && !mnemonic.equals("msr")) {
                continue;
            }

            String text = ins.toString().toLowerCase();
            for (String register : REGISTERS) {
                if (!text.contains(register)) {
                    continue;
                }
                counts.merge(mnemonic + ":" + register, 1, Integer::sum);
                if (register.startsWith("id_") && idSites.size() < MAX_ID_SITES) {
                    idSites.add(ins.getAddress() + "  " + ins);
                }
            }
        }

        counts.forEach((access, count) -> println("RESULT " + access + " " + count));
        println("---- ID-reg read sites ----");
        for (String site : idSites) {
            println("  IDSITE " + site);
        }
    }
}
