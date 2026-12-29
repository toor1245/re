# reverse-engineering workspace
## Layout

```
scripts/
  run-ghidra.sh        headless Ghidra runner (import + run a Java script)
  decode_sctlr.py      decode an SCTLR_EL1 value -> PAC/BTI/WXN/PAN/EPAN/MTE/DSSBS
  decode_tcr.py        decode a TCR_EL1 value -> TTBR regime, E0PD, granule
  ghidra/*.java        GhidraScripts (see below)
reference/
  sysreg-encodings.md  S3_x_Cn_Cm_x -> register name cheat sheet + ID-reg field map
images/                drop firmware images here (NOT committed — see images/README)
projects/              Ghidra project dirs (throwaway; NOT committed)
notes/                 freeform findings per target
```

## Prerequisites

- Ghidra (tested 12.0.4). Point the runner at it:
  `export GHIDRA_HOME=/path/to/ghidra_x.y_PUBLIC`
- On this host, `objdump`/binutils has **no** aarch64 support — use Ghidra, not objdump.

## Quick start (headless)

```bash
# put an image in images/ first, e.g. images/tz.mbn
scripts/run-ghidra.sh images/tz.mbn count_mnem.java        # PAC/BTI/MTE/MOPS counts
scripts/run-ghidra.sh images/tz.mbn sysreg_inventory.java  # all msr/mrs, EL3 vs kernel
scripts/run-ghidra.sh images/tz.mbn scan_simdctl.java      # SVE/SME world-switch mgmt
scripts/run-ghidra.sh images/tz.mbn trace_sctlr.java       # find SCTLR_EL1 write + source
```

Then decode any literal values you recovered:

```bash
python3 scripts/decode_sctlr.py 0x18c0881005
python3 scripts/decode_tcr.py   0x1bd9c3d1c
```

## Quick start (GUI / CodeBrowser)

1. `File → Import File` → the image. Format **ELF**, Language **AARCH64:LE:64:v8A:default**.
   (MBN images load via program headers; missing section headers is fine.)
2. Analyze with defaults. Consider turning **Aggressive Instruction Finder** OFF — it
   disassembles data as code and produces phantom MOPS/MTE/`tpidrro` hits.
3. Find register use: `Search → Program Text`, field **Instructions**, e.g. `sctlr_el1`.
4. Read a literal pool value: double-click the `ldr`'s address operand, then
   right-click → `Data → qword`.
5. Strings / firmware identity: `Window → Defined Strings`, filter `qsee` / `tzbsp` /
   `Trusted Firmware`.
6. Run any `scripts/ghidra/*.java` via `Window → Script Manager` (set its script dir to
   `scripts/ghidra`), output goes to `Window → Console`.

## The scripts

| Script | Purpose |
|---|---|
| `count_mnem.java` | count PAC / BTI / MTE / MOPS / PAN (LDTR,STTR,MSR PAN) / SCTLR writes |
| `trace_sctlr.java` / `dump_sctlr.java` | locate `msr sctlr_el1` and trace the source literal |
| `trace_tcr.java` | locate `msr tcr_el1` and its literal |
| `dump_isar.java` | dump the ID-register feature-probe getters |
| `scan_idregs.java` | which ID regs (ISAR1/2, PFR1, MMFR1…) the firmware reads |
| `scan_altpan.java` | TTBR0 switching / `AT S1E0` / IMP-DEF sysregs (PAN alternatives) |
| `scan_uao.java` | UAO / LDTR / STTR / MSR PAN presence |
| `scan_specbar.java` | SB / SPECRES (CFP/DVP/CPP) / barriers / SSBS |
| `scan_bhb.java` | CLRBHB / hint-space / IC / DC |
| `scan_the.java` | THE (RCW*) / RNG (RNDR) + top SCTLR bits |
| `scan_compute.java` | crypto (AES/SHA/PMULL) / LSE / SVE-SME / FP / BF16 / DotProd |
| `scan_sysregs.java` | enumerate every msr/mrs incl. unnamed `sreg(...)` encodings |
| `scan_simdctl.java` | SVE/SME **control**-register use (CPTR/ZCR/SMCR/SVCR), with region |
| `sysreg_inventory.java` | full register inventory, split EL3-region vs kernel |

## Gotchas learned the hard way

- **Data ≠ code.** Linear disassembly misreads data blobs as instructions (false
  MOPS/MTE, `tpidrro_el0`×679). Trust function-aware counts; be suspicious of huge counts
  for an exotic instruction.
- **Java scripts only, headless.** PyGhidra python `-postScript` fails in plain headless
  (`Python is not available`). Rewrite in Java.
- **A feature not used ≠ silicon lacks it.** An absent instruction only proves the
  firmware doesn't use it; the ID register says what the core implements.
- **State mgmt lives at EL3.** The S-EL1 kernel may not *execute* SVE/SME, yet the EL3
  monitor still saves/restores/disables their state across world switch — look in the
  EL3 region (high VAs) for CPTR/ZCR/SMCR/SVCR.

## Don't commit vendor firmware

Extracted OEM images and trustlets are under vendor EULA — analyse locally, do not
redistribute. `images/` and `projects/` are git-ignored.
