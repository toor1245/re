import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;

/**
 * Prints the address + containing function for every MSR/MRS whose system-register
 * operand text matches any of the args (case-insensitive substring).
 *
 * Usage: run-ghidra.sh <image> locate_sysreg.java smcr_el3 zcr_el3 svcr smfr0 cptr_el3
 */
public class locate_sysreg extends GhidraScript {

    @Override
    public void run() throws Exception {
        String[] needles = getScriptArgs();
        if (needles.length == 0) {
            println("usage: locate_sysreg.java <reg-substr> [reg-substr ...]");
            return;
        }
        for (int i = 0; i < needles.length; i++) {
            needles[i] = needles[i].toLowerCase();
        }

        for (Instruction ins : currentProgram.getListing().getInstructions(true)) {
            String mnem = ins.getMnemonicString().toLowerCase();
            if (!mnem.equals("msr") && !mnem.equals("mrs")) {
                continue;
            }
            String text = ins.toString().toLowerCase().replaceAll("\\s", "");
            for (String needle : needles) {
                if (text.contains(needle)) {
                    Function f = getFunctionContaining(ins.getAddress());
                    String fn = (f == null) ? "(no func)" : f.getName() + " @ " + f.getEntryPoint();
                    println("HIT " + ins.getAddress() + "  " + ins.toString() + "   in " + fn);
                    break;
                }
            }
        }
    }
}
