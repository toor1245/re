import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Instruction;

/** Dumps the ID-register feature-probe getters. The addresses are specific to one image. */
public class dump_isar extends GhidraScript {

    private static final long[] START_ADDRESSES = {0x1566c0dcL, 0xd820ffe0L};
    private static final int INSTRUCTIONS_TO_DUMP = 22;

    @Override
    public void run() throws Exception {
        for (long start : START_ADDRESSES) {
            println("==== context @ 0x" + Long.toHexString(start) + " ====");

            Instruction ins = getInstructionAt(toAddr(start));
            for (int i = 0; i < INSTRUCTIONS_TO_DUMP && ins != null; i++) {
                println("  " + ins.getAddress() + "  " + ins);
                ins = ins.getNext();
            }
        }
    }
}
