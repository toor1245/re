import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Instruction;

import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Prints every system register accessed by MSR/MRS, with counts split by EL3 region vs kernel. */
public class sysreg_inventory extends GhidraScript {

    /** Addresses at or above this are treated as the EL3 monitor. Specific to the analysed image. */
    private static final long EL3_REGION_START = 0xd8000000L;

    /** How Ghidra renders a system register it has no name for: sreg(op0, op1, CRn, CRm, op2). */
    private static final Pattern UNNAMED_SYSREG = Pattern.compile(
        "sreg\\(0x3, 0x([0-9a-f]), c0x([0-9a-f]+), c0x([0-9a-f]+), 0x([0-9a-f])\\)");

    /** Decimal "op1,CRn,CRm,op2" to register name; op0 is always 3. */
    private static final Map<String, String> REGISTER_NAMES = Map.ofEntries(
        Map.entry("0,0,4,5", "ID_AA64SMFR0_EL1"),
        Map.entry("0,0,4,4", "ID_AA64ZFR0_EL1"),
        Map.entry("0,0,6,2", "ID_AA64ISAR2_EL1"),
        Map.entry("0,0,7,2", "ID_AA64MMFR2_EL1"),
        Map.entry("0,2,1,0", "APIAKeyLo_EL1"),
        Map.entry("0,2,1,1", "APIAKeyHi_EL1"),
        Map.entry("0,2,1,2", "APIBKeyLo_EL1"),
        Map.entry("0,2,1,3", "APIBKeyHi_EL1"),
        Map.entry("0,2,2,0", "APDAKeyLo_EL1"),
        Map.entry("0,2,2,1", "APDAKeyHi_EL1"),
        Map.entry("0,2,2,2", "APDBKeyLo_EL1"),
        Map.entry("0,2,2,3", "APDBKeyHi_EL1"),
        Map.entry("0,2,3,0", "APGAKeyLo_EL1"),
        Map.entry("0,2,3,1", "APGAKeyHi_EL1"),
        Map.entry("0,4,6,0", "ALLINT"),
        Map.entry("0,5,3,0", "ERXFR_EL1(RAS)"),
        Map.entry("0,5,4,0", "ERXFR2?(RAS)"),
        Map.entry("0,5,4,1", "ERXCTLR_EL1(RAS)"),
        Map.entry("0,5,4,2", "ERXSTATUS_EL1(RAS)"),
        Map.entry("0,5,4,3", "ERXADDR_EL1(RAS)"),
        Map.entry("0,5,5,0", "ERXMISC0_EL1(RAS)"),
        Map.entry("0,12,8,3", "ICC_* (GICv3 CPUif)"),
        Map.entry("0,12,8,4", "ICC_* (GICv3 CPUif)"),
        Map.entry("0,12,9,0", "ICC_* (GICv3 CPUif)"),
        Map.entry("0,12,12,0", "ICC_SGI/CTLR (GIC)"),
        Map.entry("0,12,12,2", "ICC_* (GIC)"),
        Map.entry("0,12,12,3", "ICC_* (GIC)"),
        Map.entry("0,12,12,4", "ICC_CTLR_EL1 (GIC)"),
        Map.entry("0,12,12,5", "ICC_SRE_EL1 (GIC)"),
        Map.entry("0,12,12,6", "ICC_IGRPEN0_EL1 (GIC)"),
        Map.entry("0,12,12,7", "ICC_IGRPEN1_EL1 (GIC)"),
        Map.entry("3,4,2,2", "SVCR (SME streaming/ZA)"),
        Map.entry("3,13,2,0", "AMU? (S3_3_C13_C2_0)"),
        Map.entry("3,13,2,3", "AMU? (S3_3_C13_C2_3)"),
        Map.entry("3,13,14,0", "AMEVCNTR (AMU counter)"),
        Map.entry("3,13,14,1", "AMEVCNTR (AMU counter)"),
        Map.entry("3,13,14,2", "AMEVCNTR (AMU counter)"),
        Map.entry("3,13,14,3", "AMEVCNTR (AMU counter)"),
        Map.entry("3,13,14,4", "AMEVCNTR (AMU counter)"),
        Map.entry("3,13,14,5", "AMEVCNTR (AMU counter)"),
        Map.entry("3,13,14,6", "AMEVCNTR (AMU counter)"),
        Map.entry("3,13,14,7", "AMEVCNTR (AMU counter)"),
        Map.entry("4,1,2,0", "ZCR_EL2"),
        Map.entry("4,3,1,6", "S3_4_C3_C1_6?"),
        Map.entry("4,5,2,3", "VSESR_EL2 (virt SError syn)"),
        Map.entry("4,12,1,1", "VDISR_EL2 (virt deferred SError)"),
        Map.entry("4,14,3,1", "CNTHP_CTL_EL2 (timer)"),
        Map.entry("4,14,3,2", "CNTHP_CVAL_EL2 (timer)"),
        Map.entry("6,1,2,0", "ZCR_EL3"),
        Map.entry("6,1,2,6", "SMCR_EL3"),
        Map.entry("6,10,5,0", "MPAM3_EL3 (MPAM @EL3)"),
        Map.entry("6,12,12,4", "ICC_CTLR_EL3 (GIC)"),
        Map.entry("6,12,12,5", "ICC_SRE_EL3 (GIC)"),
        Map.entry("6,12,12,7", "ICC_IGRPEN1_EL3 (GIC)"));

    private static class AccessCount {
        int el3;
        int other;
    }

    @Override
    public void run() throws Exception {
        Map<String, AccessCount> counts = new TreeMap<>();

        for (Instruction ins : currentProgram.getListing().getInstructions(true)) {
            String mnemonic = ins.getMnemonicString().toLowerCase();
            if (!mnemonic.equals("msr") && !mnemonic.equals("mrs")) {
                continue;
            }

            String register = registerName(mnemonic, ins.toString().toLowerCase());
            AccessCount count = counts.computeIfAbsent(register, name -> new AccessCount());
            if (ins.getAddress().getOffset() >= EL3_REGION_START) {
                count.el3++;
            } else {
                count.other++;
            }
        }

        println("REG | EL3-region | kernel/other");
        counts.forEach((register, count) ->
            println(String.format("%-32s | %4d | %4d", register, count.el3, count.other)));
    }

    private static String registerName(String mnemonic, String text) {
        Matcher sysreg = UNNAMED_SYSREG.matcher(text);
        if (sysreg.find()) {
            String key = encodingKey(sysreg);
            return REGISTER_NAMES.getOrDefault(key, "sreg[" + key + "]");
        }

        // The system register is the first operand of MSR and the second operand of MRS.
        String operands = text.substring(text.indexOf(' ') + 1).trim();
        int comma = operands.indexOf(',');
        String register = mnemonic.equals("msr")
            ? operands.substring(0, comma).trim()
            : operands.substring(comma + 1).trim();

        boolean isSystemRegister = !register.startsWith("x")
            && !register.startsWith("w")
            && !register.startsWith("#");
        return isSystemRegister ? register : "(imm/other)";
    }

    /** Converts the matched hex fields to the decimal key used by REGISTER_NAMES. */
    private static String encodingKey(Matcher sysreg) {
        int op1 = Integer.parseInt(sysreg.group(1), 16);
        int crn = Integer.parseInt(sysreg.group(2), 16);
        int crm = Integer.parseInt(sysreg.group(3), 16);
        int op2 = Integer.parseInt(sysreg.group(4), 16);
        return op1 + "," + crn + "," + crm + "," + op2;
    }
}
