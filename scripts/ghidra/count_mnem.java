import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Instruction;

import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/** Counts PAC / BTI / MTE / MOPS instructions, plus PAN-related accesses and SCTLR_EL1 use. */
public class count_mnem extends GhidraScript {

    private static final Set<String> PAC_MNEMONICS = Set.of(
        "paciasp", "pacibsp", "pacia", "pacib", "paciza", "pacizb",
        "autiasp", "autibsp", "autia", "autib",
        "retaa", "retab",
        "braa", "brab", "blraa", "blrab");

    private static final Set<String> MTE_MNEMONICS = Set.of(
        "irg", "gmi", "subp", "subps", "addg", "subg",
        "stg", "stzg", "st2g", "stz2g", "stgp",
        "ldg", "ldgm", "stgm", "stzgm");

    /** Unprivileged loads/stores, i.e. EL1 accessing memory with EL0 permissions. */
    private static final Set<String> UNPRIVILEGED_MNEMONICS = Set.of(
        "ldtr", "ldtrb", "ldtrh", "ldtrsw", "ldtrsb", "ldtrsh",
        "sttr", "sttrb", "sttrh");

    @Override
    public void run() throws Exception {
        Map<String, Integer> categories = new TreeMap<>();
        Map<String, Integer> mops = new TreeMap<>();
        Map<String, Integer> pan = new TreeMap<>();
        long total = 0;

        for (Instruction ins : currentProgram.getListing().getInstructions(true)) {
            total++;
            String mnemonic = ins.getMnemonicString().toLowerCase();
            String text = ins.toString().toLowerCase();

            if (PAC_MNEMONICS.contains(mnemonic)) {
                increment(categories, "PAC:" + mnemonic);
            } else if (mnemonic.equals("bti")) {
                increment(categories, "BTI");
            } else if (MTE_MNEMONICS.contains(mnemonic)) {
                increment(categories, "MTE:" + mnemonic);
            } else if (isMops(mnemonic)) {
                increment(mops, mnemonic);
            }

            boolean isMsr = mnemonic.equals("msr");
            boolean isMrs = mnemonic.equals("mrs");

            if (UNPRIVILEGED_MNEMONICS.contains(mnemonic)) {
                increment(pan, "LDTRSTTR");
            }
            if (isMsr && text.contains("pan")) {
                increment(pan, "MSR_PAN");
            }
            if ((isMsr || isMrs) && text.contains("sctlr_el1")) {
                increment(pan, mnemonic.toUpperCase() + "_SCTLR_EL1");
            }
        }

        int mopsTotal = mops.values().stream().mapToInt(Integer::intValue).sum();

        println("RESULT TOTAL_INSNS " + total);
        printCounts("RESULT CAT ", categories);
        println("RESULT MOPS_DISTINCT " + mops.size() + " MOPS_TOTAL " + mopsTotal);
        printCounts("RESULT MOPS ", mops);
        printCounts("RESULT PAN ", pan);
    }

    /** Memory copy/set instructions: CPY* and SET*, but not the SETF8/SETF16 flag instructions. */
    private static boolean isMops(String mnemonic) {
        return mnemonic.startsWith("cpy")
            || (mnemonic.startsWith("set") && !mnemonic.startsWith("setf"));
    }

    private static void increment(Map<String, Integer> counts, String key) {
        counts.merge(key, 1, Integer::sum);
    }

    private void printCounts(String prefix, Map<String, Integer> counts) {
        counts.forEach((name, count) -> println(prefix + name + " " + count));
    }
}
