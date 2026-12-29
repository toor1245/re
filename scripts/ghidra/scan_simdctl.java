import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Instruction;

import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Finds accesses to the SVE/SME control registers (CPTR / ZCR / SMCR / SVCR) and their region. */
public class scan_simdctl extends GhidraScript {

    /** Addresses at or above this are treated as the EL3 monitor. Specific to the analysed image. */
    private static final long EL3_REGION_START = 0xd8000000L;

    /** How Ghidra renders a system register it has no name for: sreg(op0, op1, CRn, CRm, op2). */
    private static final Pattern UNNAMED_SYSREG = Pattern.compile(
        "sreg\\(0x3, 0x([0-9a-f]), c0x([0-9a-f]+), c0x([0-9a-f]+), 0x([0-9a-f])\\)");

    /** Decimal "op1,CRn,CRm,op2" to register name; op0 is always 3. */
    private static final Map<String, String> REGISTER_NAMES = Map.ofEntries(
        Map.entry("0,1,0,2", "CPACR_EL1"),
        Map.entry("4,1,1,2", "CPTR_EL2"),
        Map.entry("6,1,1,2", "CPTR_EL3"),
        Map.entry("0,1,2,0", "ZCR_EL1"),
        Map.entry("4,1,2,0", "ZCR_EL2"),
        Map.entry("6,1,2,0", "ZCR_EL3"),
        Map.entry("0,1,2,6", "SMCR_EL1"),
        Map.entry("4,1,2,6", "SMCR_EL2"),
        Map.entry("6,1,2,6", "SMCR_EL3"),
        Map.entry("3,4,2,2", "SVCR"),
        Map.entry("1,0,0,0", "MIDR_EL1"));

    /** Name fragments to look for when Ghidra does know the register. */
    private static final String[] NAME_FRAGMENTS = {"cpacr", "cptr", "zcr", "smcr", "svcr"};

    @Override
    public void run() throws Exception {
        for (Instruction ins : currentProgram.getListing().getInstructions(true)) {
            String mnemonic = ins.getMnemonicString().toLowerCase();
            if (!mnemonic.equals("msr") && !mnemonic.equals("mrs")) {
                continue;
            }

            String text = ins.toString().toLowerCase();
            Matcher sysreg = UNNAMED_SYSREG.matcher(text);
            if (sysreg.find()) {
                String name = REGISTER_NAMES.get(encodingKey(sysreg));
                if (name != null) {
                    long address = ins.getAddress().getOffset();
                    String region = address >= EL3_REGION_START ? "EL3-region" : "other-region";
                    println("HIT " + name + "  " + mnemonic + "  @0x" + Long.toHexString(address)
                        + "  [" + region + "]");
                }
            }

            if (containsAny(text, NAME_FRAGMENTS)) {
                println("NAMED " + mnemonic + " " + text + "  @" + ins.getAddress());
            }
        }
    }

    /** Converts the matched hex fields to the decimal key used by REGISTER_NAMES. */
    private static String encodingKey(Matcher sysreg) {
        int op1 = Integer.parseInt(sysreg.group(1), 16);
        int crn = Integer.parseInt(sysreg.group(2), 16);
        int crm = Integer.parseInt(sysreg.group(3), 16);
        int op2 = Integer.parseInt(sysreg.group(4), 16);
        return op1 + "," + crn + "," + crm + "," + op2;
    }

    private static boolean containsAny(String text, String... fragments) {
        for (String fragment : fragments) {
            if (text.contains(fragment)) {
                return true;
            }
        }
        return false;
    }
}
