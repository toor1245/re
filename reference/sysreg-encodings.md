# AArch64 system-register encodings — RE cheat sheet

Ghidra 12 does not know every newer system register, so `mrs`/`msr` to an unknown one
renders as the generic form:

```
mrs x0, sreg(0x3, 0x0, c0x0, c0x6, 0x2)
         └op0┘  └op1┘  └CRn┘  └CRm┘  └op2┘
```

Encoding is `S<op0>_<op1>_C<CRn>_C<CRm>_<op2>`. Look the tuple up below (op0 is always 3
for these). Authoritative source: ARM ARM (DDI 0487), "AArch64 System Register Encoding",
or `arch/arm64/include/asm/sysreg.h` in the Linux kernel.

## Hardening / world-switch registers seen in QTEE tz.mbn

| op1,CRn,CRm,op2 | Register | What it controls |
|---|---|---|
| 0,1,0,0 | SCTLR_EL1 | PAC/BTI enable, WXN, SPAN(PAN), EPAN, DSSBS, ATA(MTE), CMOW |
| 4,1,0,0 | SCTLR_EL2 | as above, EL2 |
| 6,1,0,0 | SCTLR_EL3 | as above, EL3 |
| 0,1,0,2 | CPACR_EL1 | FP/SVE enable for EL1/EL0 |
| 4,1,1,2 | CPTR_EL2 | trap FP/SVE/SME at EL2 |
| 6,1,1,2 | CPTR_EL3 | trap FP/SVE/SME at EL3 (EZ/ESM/TFP) |
| 6,1,1,0 | SCR_EL3 | master world-switch: NS, routing, SMD, PAC trap (APK/API) |
| 0,1,2,0 | ZCR_EL1 | SVE vector length, EL1 |
| 4,1,2,0 | ZCR_EL2 | SVE vector length, EL2 |
| 6,1,2,0 | ZCR_EL3 | SVE vector length, EL3 |
| 0,1,2,6 | SMCR_EL1 | SME control, EL1 |
| 4,1,2,6 | SMCR_EL2 | SME control, EL2 |
| 6,1,2,6 | SMCR_EL3 | SME control, EL3 |
| 3,4,2,2 | SVCR | SME PSTATE.SM (streaming) / ZA |
| 0,2,0,0 | TTBR0_EL1 | low-half / user translation base |
| 0,2,0,1 | TTBR1_EL1 | high-half / kernel translation base |
| 0,2,0,2 | TCR_EL1 | translation control (T0SZ/T1SZ/EPD/granule/IPS/E0PD) |
| 0,2,1,0..3 | APIAKeyLo/Hi, APIBKeyLo/Hi_EL1 | PAC instruction keys A/B |
| 0,2,2,0..3 | APDAKey, APDBKey_EL1 | PAC data keys A/B |
| 0,2,3,0..1 | APGAKeyLo/Hi_EL1 | PAC generic key |
| 0,5,6,0 | TFSR_EL1 | MTE tag-fault status |
| 0,5,6,1 | TFSRE0_EL1 | MTE tag-fault status (EL0) |
| 6,10,5,0 | MPAM3_EL3 | MPAM partition control at EL3 |
| 6,1,3,1 | MDCR_EL3 | debug control at EL3 (secure debug lockout) |
| x,12,12,x | ICC_*_EL1/EL3 | GICv3 CPU interface (SRE, CTLR, IGRPEN, IAR, EOIR) |
| 3,13,0,7 | SCXTNUM_EL0 | CSV2 context number (FEAT_CSV2_2); EL1/2/3 at op1 0/4/6 |

## ID registers (feature presence — the "silicon" axis)

| Register | Fields of interest |
|---|---|
| ID_AA64ISAR1_EL1 (0,0,6,1) | APA/API (PAC algo+level: QARMA5/IMP, EPAC/FPAC/FPACCOMBINE), GPA/GPI, SB, SPECRES |
| ID_AA64ISAR2_EL1 (0,0,6,2) | APA3/GPA3 (QARMA3), MOPS, CLRBHB, WFxT |
| ID_AA64PFR0_EL1 (0,0,4,0) | CSV2, CSV3, DIT, SVE, RAS |
| ID_AA64PFR1_EL1 (0,0,4,1) | MTE, BT, SSBS, SME, NMI |
| ID_AA64MMFR1_EL1 (0,0,7,1) | PAN, ECBHB, CMOW, TIDCP1, ETS |
| ID_AA64MMFR2_EL1 (0,0,7,2) | E0PD, UAO, AT(LSE2), CCIDX |
| ID_AA64MMFR3_EL1 (0,0,7,3) | SCTLRX(SCTLR2), TCRX(TCR2), Spec_FPACC, S1PIE/S1POE |
| ID_AA64SMFR0_EL1 (0,0,4,5) | SME sub-features |

## PAC level encoding (ID_AA64ISAR1_EL1.APA or .API, also ISAR2.APA3)

The field value is cumulative:
`1`=PAuth · `2`=+EPAC · `3`=+PAuth2 · `4`=+FPAC · `5`=+FPACCOMBINE.
Exactly one of APA (QARMA5) / API (IMP-DEF) / APA3 (QARMA3) is non-zero = the algorithm.
