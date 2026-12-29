#!/usr/bin/env python3
# Decode an AArch64 TCR_EL1 value (translation control).
# Usage: python3 decode_tcr.py 0x1bd9c3d1c
import sys

def bits(x, hi, lo):
    return (x >> lo) & ((1 << (hi - lo + 1)) - 1)

TG0 = {0: "4KB", 1: "64KB", 2: "16KB"}
TG1 = {1: "16KB", 2: "4KB", 3: "64KB"}
IPS = {0:"32b/4GB",1:"36b/64GB",2:"40b/1TB",3:"42b/4TB",4:"44b/16TB",5:"48b/256TB",6:"52b/4PB"}

def main():
    if len(sys.argv) != 2:
        print("usage: decode_tcr.py <hexvalue>"); sys.exit(1)
    v = int(sys.argv[1], 0)
    t0sz, t1sz = bits(v,5,0), bits(v,21,16)
    print(f"TCR_EL1 = 0x{v:x}\n")
    print(f"  T0SZ={t0sz:<2} -> TTBR0 VA = 2^{64-t0sz} ({64-t0sz}-bit low region)")
    print(f"  T1SZ={t1sz:<2} -> TTBR1 VA = 2^{64-t1sz} ({64-t1sz}-bit high region)")
    print(f"  TG0 ={bits(v,15,14)} {TG0.get(bits(v,15,14),'?')}   TG1={bits(v,31,30)} {TG1.get(bits(v,31,30),'?')}")
    print(f"  EPD0={bits(v,7,7)} (1=TTBR0 walks disabled)")
    print(f"  EPD1={bits(v,23,23)} (1=TTBR1 walks disabled)")
    print(f"  IPS ={bits(v,34,32)} {IPS.get(bits(v,34,32),'?')}")
    print(f"  E0PD0={bits(v,55,55)} E0PD1={bits(v,56,56)} (FEAT_E0PD; 1=EL0 access to that half faults)")
    print(f"  TBI0={bits(v,37,37)} TBI1={bits(v,38,38)}  HA={bits(v,39,39)} HD={bits(v,40,40)}")
    print("\nquick read:")
    e0, e1 = bits(v,7,7), bits(v,23,23)
    if e1 and not e0:
        print("  single-TTBR0 regime (TTBR1 disabled) -> kernel+TA share one translation base, swapped per context")
    elif not e1 and not e0:
        print("  classic split: TTBR0 (low/user) + TTBR1 (high/kernel) both active")
    print(f"  E0PD (Meltdown-style EL0 fence): {'off' if not bits(v,55,55) else 'on'}")

if __name__ == "__main__":
    main()
