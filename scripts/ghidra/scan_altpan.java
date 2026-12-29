import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Instruction;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Pattern;

/**
 * Looks for alternatives to PAN: TTBR0 switching, AT S1E0 permission checks and
 * IMPLEMENTATION DEFINED system registers.
 */
public class scan_altpan extends GhidraScript {

    private static final int MAX_TTBR0_SITES = 40;
    private static final int MAX_AT_S1E0_SITES = 40;
    private static final int MAX_IMPDEF_SITES = 60;

    /** Generic register names of the form s<op0>_<op1>_c<n>_c<m>_<op2>. */
    private static final Pattern GENERIC_SYSREG =
        Pattern.compile("\\bs[0-9]_[0-9]_c[0-9]+_c[0-9]+_[0-9]");

    @Override
    public void run() throws Exception {
        Map<String, Integer> counts = new TreeMap<>();
        List<String> ttbr0Sites = new ArrayList<>();
        List<String> atS1e0Sites = new ArrayList<>();
        List<String> impdefSites = new ArrayList<>();
        long total = 0;

        for (Instruction ins : currentProgram.getListing().getInstructions(true)) {
            total++;
            String mnemonic = ins.getMnemonicString().toLowerCase();
            String text = ins.toString().toLowerCase();

            if (mnemonic.equals("msr") || mnemonic.equals("mrs")) {
                String prefix = mnemonic.toUpperCase();
                if (text.contains("ttbr0_el1")) {
                    increment(counts, prefix + "_TTBR0_EL1");
                    addSite(ttbr0Sites, MAX_TTBR0_SITES, ins);
                }
                if (text.contains("ttbr1_el1")) {
                    increment(counts, prefix + "_TTBR1_EL1");
                }
                if (text.contains("pan")) {
                    increment(counts, prefix + "_PAN");
                }
                if (GENERIC_SYSREG.matcher(text).find()) {
                    increment(counts, "IMPDEF_SYSREG");
                    addSite(impdefSites, MAX_IMPDEF_SITES, ins);
                }
            }

            // Address translation instructions.
            if (mnemonic.equals("at")) {
                increment(counts, "AT_any");
                if (text.contains("s1e0")) {
                    increment(counts, "AT_S1E0");
                    addSite(atS1e0Sites, MAX_AT_S1E0_SITES, ins);
                }
            }
        }

        println("RESULT TOTAL_INSNS " + total);
        counts.forEach((name, count) -> println("RESULT " + name + " " + count));
        printSites("---- TTBR0_EL1 writes (first few) ----", "  TTBR0 ", ttbr0Sites);
        printSites("---- AT S1E0 sites ----", "  ATS1E0 ", atS1e0Sites);
        printSites("---- IMP-DEF sysreg access (first few) ----", "  IMPDEF ", impdefSites);
    }

    private static void increment(Map<String, Integer> counts, String key) {
        counts.merge(key, 1, Integer::sum);
    }

    private static void addSite(List<String> sites, int limit, Instruction ins) {
        if (sites.size() < limit) {
            sites.add(ins.getAddress() + "  " + ins);
        }
    }

    private void printSites(String heading, String prefix, List<String> sites) {
        println(heading);
        for (String site : sites) {
            println(prefix + site);
        }
    }
}
