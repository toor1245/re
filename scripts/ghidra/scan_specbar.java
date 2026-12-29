import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Instruction;

import java.util.ArrayList;
import java.util.List;

/** Counts speculation controls (SB, SPECRES CFP/DVP/CPP, SSBS) and ordinary barriers. */
public class scan_specbar extends GhidraScript {

    /** Maximum number of sites listed per group. */
    private static final int MAX_SITES = 12;

    @Override
    public void run() throws Exception {
        long total = 0;
        int sb = 0;
        int cfp = 0;
        int dvp = 0;
        int cpp = 0;
        int sysRctx = 0;
        int isb = 0;
        int dsb = 0;
        int dmb = 0;
        int ssbs = 0;
        List<String> sbSites = new ArrayList<>();
        List<String> specresSites = new ArrayList<>();

        for (Instruction ins : currentProgram.getListing().getInstructions(true)) {
            total++;
            String mnemonic = ins.getMnemonicString().toLowerCase();
            String text = ins.toString().toLowerCase();
            String site = ins.getAddress() + "  " + text;

            switch (mnemonic) {
                case "sb" -> {
                    sb++;
                    addSite(sbSites, site);
                }
                case "cfp" -> {
                    cfp++;
                    addSite(specresSites, site);
                }
                case "dvp" -> {
                    dvp++;
                    addSite(specresSites, site);
                }
                case "cpp" -> {
                    cpp++;
                    addSite(specresSites, site);
                }
                case "sys" -> {
                    // The SPECRES instructions are aliases of SYS with an RCTX / c7,c3 operand.
                    if (text.contains("rctx") || text.contains("c7,c3")) {
                        sysRctx++;
                        addSite(specresSites, ins.getAddress() + "  SYS " + text);
                    }
                }
                case "isb" -> isb++;
                case "dsb" -> dsb++;
                case "dmb" -> dmb++;
                default -> { }
            }

            if (text.contains("ssbs")) {
                ssbs++;
            }
        }

        println("RESULT TOTAL " + total);
        println("RESULT SB " + sb + " CFP " + cfp + " DVP " + dvp + " CPP " + cpp
            + " SYS_RCTX " + sysRctx);
        println("RESULT ISB " + isb + " DSB " + dsb + " DMB " + dmb + " SSBS_refs " + ssbs);
        for (String site : sbSites) {
            println("  SB-SITE " + site);
        }
        for (String site : specresSites) {
            println("  SPEC-SITE " + site);
        }
    }

    private static void addSite(List<String> sites, String site) {
        if (sites.size() < MAX_SITES) {
            sites.add(site);
        }
    }
}
