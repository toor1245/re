import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Instruction;

import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Pattern;

/** Counts compute-extension use: crypto, LSE atomics, SVE/SME, FP, RNG, MOPS, BF16 and DotProd. */
public class scan_compute extends GhidraScript {

    private static final Set<String> LSE_CAS_MNEMONICS = Set.of("cas", "casp", "casa", "casal", "casl");

    private static final String[] LSE_PREFIXES = {
        "ldadd", "ldset", "ldclr", "ldeor", "ldsmax", "ldsmin", "ldumax", "ldumin",
        "swp", "stadd", "stset", "stclr",
    };

    private static final Pattern SVE_Z_REGISTER = Pattern.compile("\\bz[0-9]+\\b");

    private final Map<String, Integer> counts = new TreeMap<>();

    @Override
    public void run() throws Exception {
        long total = 0;

        for (Instruction ins : currentProgram.getListing().getInstructions(true)) {
            total++;
            String mnemonic = ins.getMnemonicString().toLowerCase();
            String text = ins.toString().toLowerCase();

            // The categories are independent: one instruction may count towards several.
            countIf(isLseAtomic(mnemonic), "LSE_atomic");
            countIf(startsWithAny(mnemonic, "aes"), "AES");
            countIf(startsWithAny(mnemonic, "sha1", "sha256", "sha512", "sha3"), "SHA");
            countIf(startsWithAny(mnemonic, "pmull"), "PMULL");
            countIf(startsWithAny(mnemonic, "sm3", "sm4"), "SM3_SM4");
            countIf(startsWithAny(mnemonic, "crc32"), "CRC32");
            countIf(usesSveRegister(mnemonic, text), "SVE_SME_zreg");
            countIf(isSme(mnemonic, text), "SME_za");
            countIf(startsWithAny(mnemonic, "fmla", "fadd", "fmul"), "FP_simd");
            countIf(text.contains("rndr"), "RNDR");
            countIf(startsWithAny(mnemonic, "cpy", "setp", "setm", "sete"), "MOPS");
            countIf(startsWithAny(mnemonic, "bfmmla", "bfdot", "bfcvt"), "BF16");
            countIf(startsWithAny(mnemonic, "udot", "sdot"), "DotProd");
        }

        println("RESULT_TOTAL " + total);
        counts.forEach((category, count) -> println("RESULT " + category + " " + count));
    }

    private static boolean isLseAtomic(String mnemonic) {
        return LSE_CAS_MNEMONICS.contains(mnemonic) || startsWithAny(mnemonic, LSE_PREFIXES);
    }

    private static boolean usesSveRegister(String mnemonic, String text) {
        return SVE_Z_REGISTER.matcher(text).find()
            || (mnemonic.startsWith("ld1") && text.contains("{z"));
    }

    private static boolean isSme(String mnemonic, String text) {
        return mnemonic.equals("smstart")
            || mnemonic.equals("smstop")
            || (mnemonic.startsWith("mova") && text.contains("za"));
    }

    private static boolean startsWithAny(String value, String... prefixes) {
        for (String prefix : prefixes) {
            if (value.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }

    private void countIf(boolean condition, String category) {
        if (condition) {
            counts.merge(category, 1, Integer::sum);
        }
    }
}
