#!/usr/bin/env python3
# Decode an AArch64 SCTLR_EL1 value into the hardening-relevant bits.
# Usage: python3 decode_sctlr.py 0x18c0881005
import sys

BITS = [
    (63, "TIDCP",   "trap EL0 IMP-DEF regs (FEAT_TIDCP1)"),
    (62, "SPINTMASK",""),
    (61, "NMI",     "FEAT_NMI"),
    (57, "EPAN",    "Enhanced PAN (FEAT_PAN3); 1=on"),
    (44, "DSSBS",   "default PSTATE.SSBS on exc entry; 0=Spectre-v4 mitigated"),
    (43, "ATA",     "MTE EL1 tag access (FEAT_MTE); 1=on"),
    (42, "ATA0",    "MTE EL0 tag access"),
    (37, "ITFSB",   ""),
    (36, "BT1",     "BTI at EL1 (FEAT_BTI); 1=on"),
    (35, "BT0",     "BTI at EL0; 1=on"),
    (32, "CMOW",    "cache-maint perm (FEAT_CMOW); 1=on"),
    (31, "EnIA",    "PAC instr key A (FEAT_PAuth); 1=on"),
    (30, "EnIB",    "PAC instr key B; 1=on"),
    (27, "EnDA",    "PAC data key A; 1=on"),
    (23, "SPAN",    "1=PAN NOT auto-set on exc entry -> PAN effectively off"),
    (19, "WXN",     "writable => non-exec (W^X); 1=on"),
    (13, "EnDB",    "PAC data key B; 1=on"),
    (12, "I",       "instruction cache"),
    (2,  "C",       "data cache"),
    (0,  "M",       "MMU enable"),
]

def main():
    if len(sys.argv) != 2:
        print("usage: decode_sctlr.py <hexvalue>"); sys.exit(1)
    v = int(sys.argv[1], 0)
    print(f"SCTLR_EL1 = 0x{v:x}\n")
    for bit, name, desc in BITS:
        b = (v >> bit) & 1
        print(f"  bit{bit:<2} {name:<10} = {b}   {desc}")
    print("\nquick read:")
    pac = (v>>31)&1 and (v>>30)&1
    bti = (v>>36)&1 and (v>>35)&1
    print(f"  PAC={'on' if pac else 'off'}  BTI={'on' if bti else 'off'}  "
          f"WXN={'on' if (v>>19)&1 else 'off'}  "
          f"PAN={'off (SPAN=1)' if (v>>23)&1 else 'on'}  "
          f"EPAN={'on' if (v>>57)&1 else 'off'}  "
          f"MTE={'on' if (v>>43)&1 else 'off'}  "
          f"SpectreV4={'mitigated (DSSBS=0)' if not ((v>>44)&1) else 'DSSBS=1'}")

if __name__ == "__main__":
    main()
