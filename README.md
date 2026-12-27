# ml-dsa-87-rtl

`ml-dsa-87-rtl` implements a hardware cryptographic key-generation core for open-toolchain FPGAs and open-PDK ASICs. One core generates keys for seven algorithms: ML-DSA-44, ML-DSA-65, ML-DSA-87, Ed25519, P-256, P-384, and P-521. `rtl/upduino_v3_1.pcf` and `rtl/gowin_gw1n4_qn48.cst` isolate all board-specific pin assignments.

By default (`USE_RV32=0`), `rust-kernel` generates the CIRCT MLIR hardware core and 16-bit state tables at build time. CIRCT lowers that MLIR module to SystemVerilog with zero RISC-V logic or C firmware. When `USE_RV32=1`, an EBR-backed RV32IC processor runs freestanding C firmware (`fw/keygen_fw.c`) alongside the CIRCT multiply-accumulate unit (`rtl/crypto_alu.mlir`).

For ASIC physical implementation, `rtl/pqc_ecc_asic.sv` replaces FPGA primitives with standard-cell constant ROMs and uninitialized foundry SRAM macros. `rust-kernel` emits `pqc_ecc_data_rom.sv`, `pqc_ecc_ucode_rom.sv`, and `pqc_ecc_sram_tech.sv` at build time with zero reliance on `$readmemh`.

## Supported Algorithms

Before you pulse `start`, drive the target algorithm code on `algo_sel[2:0]`:

| `algo_sel` | Algorithm | Standard                                      | Output Format (`pk \|\| sk`)                 | Output Size |
| :--------- | :-------- | :-------------------------------------------- | :------------------------------------------- | ----------: |
| `3'd0`     | ML-DSA-44 | FIPS 204 (`libcrux-ml-dsa`)                   | `pk` (1,312 B) \|\| `sk` (2,560 B)           |     3,872 B |
| `3'd1`     | ML-DSA-65 | FIPS 204 (`libcrux-ml-dsa`)                   | `pk` (1,952 B) \|\| `sk` (4,032 B)           |     5,984 B |
| `3'd2`     | ML-DSA-87 | FIPS 204 (`libcrux-ml-dsa`)                   | `pk` (2,592 B) \|\| `sk` (4,896 B)           |     7,488 B |
| `3'd3`     | Ed25519   | RFC 8032 Section 5.1.5                        | `pk` (32 B) \|\| `seed \|\| pk` (64 B)       |        96 B |
| `3'd4`     | P-256     | FIPS 186-5 A.2.2 (`SHAKE256(seed \|\| 0x04)`) | `0x04 \|\| X \|\| Y` (65 B) \|\| `d` (32 B)  |        97 B |
| `3'd5`     | P-384     | FIPS 186-5 A.2.2 (`SHAKE256(seed \|\| 0x05)`) | `0x04 \|\| X \|\| Y` (97 B) \|\| `d` (48 B)  |       145 B |
| `3'd6`     | P-521     | FIPS 186-5 A.2.2 (`SHAKE256(seed \|\| 0x06)`) | `0x04 \|\| X \|\| Y` (133 B) \|\| `d` (66 B) |       199 B |

## Build-Time Parameterization and Hardening (`HARDEN_MASK`)

Three build-time parameters configure the core in `rtl/pqc_ecc_ice40.sv`, `rtl/pqc_ecc_asic.sv`, and `flake.nix`:

- `USE_RV32` (`0` default, `1` optional on FPGA) selects the CPU-free CIRCT engine (`0`) or the RV32IC softcore (`1`).
- `HARDEN_MASK` (`0x00` to `0x7F`, `0` default) enables orthogonal side-channel and fault protections by bit position.
- `MEM_WORDS` and `UCODE_WORDS` set the 32-bit data memory depth and 16-bit state-table depth.

| Bit | Mask   | Flag                  | Protection Mechanism                                                                                                    |
| --: | :----- | :-------------------- | :---------------------------------------------------------------------------------------------------------------------- |
| `0` | `0x01` | `HARDEN_CT_TIMING`    | Uses fixed-latency shifts and rotates, branchless modular reductions, and complete double-and-always-add scalar loops.  |
| `1` | `0x02` | `HARDEN_MAC_POWER`    | Drives a complementary 72-bit shadow MAC accumulator on zero multiplier bits to balance carry transitions.              |
| `2` | `0x04` | `HARDEN_ECC_BLIND`    | Applies Coron projective coordinate randomization (`(X*r, Y*r, Z*r)`) across all four elliptic curves.                  |
| `3` | `0x08` | `HARDEN_BOOL_MASK`    | Masks secret ML-DSA seeds, Keccak inputs, and ECC secret scalars in two XOR shares from a hardware Galois LFSR.         |
| `4` | `0x10` | `HARDEN_ARITH_MASK`   | Splits ML-DSA NTT polynomials (`(s1 - m) + m mod q`) and ECC secret scalars (`[d0]G + [d1]G`) into two additive shares. |
| `5` | `0x20` | `HARDEN_GLITCH_SENSE` | Instantiates a 16-stage delay-line canary, inverted dual-rail control latches, and protocol or illegal-op traps.        |
| `6` | `0x40` | `HARDEN_FAULT_CHECK`  | Verifies curve equations, non-identity points, loop counters, and dual-pass `t1` row digests before secret output.      |

## Post-Place-and-Route FPGA Utilization

| Flake Package            | Target Device             |       Logic Utilization | Block RAM Utilization | DSPs | IOs |    `Fmax` |
| :----------------------- | :------------------------ | ----------------------: | --------------------: | ---: | --: | --------: |
| `default`                | `iCE40UP5K-SG48`          |  1,279 / 5,280 LC (24%) |     14 / 30 EBR (47%) |    0 |  26 | 19.39 MHz |
| `hardened` (`0x7F`)      | `iCE40UP5K-SG48`          |  1,681 / 5,280 LC (32%) |     15 / 30 EBR (50%) |    0 |  26 | 18.19 MHz |
| `rv32-default`           | `iCE40UP5K-SG48`          |  1,356 / 5,280 LC (26%) |     16 / 30 EBR (53%) |    0 |  26 | 18.22 MHz |
| `rv32-hardened` (`0x7F`) | `iCE40UP5K-SG48`          |  1,786 / 5,280 LC (34%) |     20 / 30 EBR (67%) |    0 |  26 | 13.01 MHz |
| `fpga-ice5lp2k`          | `iCE5LP2K-SG48`           |  1,279 / 3,520 LC (36%) |     14 / 20 EBR (70%) |    0 |  26 | 19.28 MHz |
| `fpga-ice5lp2k-hardened` | `iCE5LP2K-SG48` (`0x7F`)  |  1,681 / 3,520 LC (48%) |     15 / 20 EBR (75%) |    0 |  26 | 17.80 MHz |
| `fpga-ice40lp1k`         | `iCE40LP1K-CM81`          | 1,279 / 1,280 LC (100%) |     14 / 16 EBR (88%) |    0 |  26 | 31.34 MHz |
| `fpga-ice40hx1k`         | `iCE40HX1K-VQ100`         | 1,279 / 1,280 LC (100%) |     14 / 16 EBR (88%) |    0 |  26 | 48.89 MHz |
| `fpga-gowin-gw1n4`       | `Gowin GW1N-LV4QN48C6/I5` | 1,464 / 4,608 LUT (32%) | 4 / 10 BSRAM18K (40%) |    0 |  26 | 55.75 MHz |

## Open-PDK ASIC GDSII Implementations (`USE_RV32=0`, `HARDEN_MASK=0x00`)

| Flake Package         | Open PDK (Node)             | Die Area (`mm²`) | Std Cells | Scratchpad Macro Configuration              | Typical `Fmax` |
| :-------------------- | :-------------------------- | ---------------: | --------: | :------------------------------------------ | -------------: |
| `asic-gf180mcu`       | `GF180MCUD` (180nm 5V)      |         `3.4225` |    37,721 | `4 × sram512x8m8wm1` + `68 × 32` DFFs       |    `24.16 MHz` |
| `asic-sky130`         | `SKY130A` (130nm HD)        |         `1.4375` |    35,294 | `1 × sram_2kbyte_32x512_8` + `68 × 32` DFFs |    `27.47 MHz` |
| `asic-ihp-sg13g2`     | `IHP SG13G2` (130nm BiCMOS) |         `0.6888` |    10,148 | `1 × RM_IHPSG13_1P_1024x32_c2_bm_bist`      |    `55.04 MHz` |
| `asic-ihp-sg13cmos5l` | `IHP SG13CMOS5L` (130nm 5M) |         `0.6888` |    10,206 | `1 × RM_IHPSG13_1P_1024x32_c2_bm_bist`      |    `58.64 MHz` |
| `asic-nangate45`      | `Nangate45` (45nm CMOS)     |         `0.1220` |    11,031 | `1 × fakeram45_1024x32`                     |   `491.91 MHz` |
| `asic-asap7`          | `ASAP7` (7nm FinFET)        |         `0.0144` |    20,635 | `4 × fakeram_512x8` + `68 × 32` DFFs        |   `713.02 MHz` |
| `asic-gt2n`           | `GT2N` (2nm GAA Nanosheet)  |         `0.0227` | 1,473,788 | Synthesized `580 × 32` DFF array (0 macros) |   `278.24 MHz` |

## Build and Verification

Run the synthesis, timing, algebraic key-validity, cycle-invariance, and fault-sensor checks from any directory:

```sh
nix flake check "git+file://$HOME/code/dev-worktrees/github.com/johnrichardrinehart/ml-dsa-87-rtl/main"
```

Build any FPGA bitstream package from any directory:

```sh
nix build --no-link "git+file://$HOME/code/dev-worktrees/github.com/johnrichardrinehart/ml-dsa-87-rtl/main#default"
nix build --no-link "git+file://$HOME/code/dev-worktrees/github.com/johnrichardrinehart/ml-dsa-87-rtl/main#hardened"
nix build --no-link "git+file://$HOME/code/dev-worktrees/github.com/johnrichardrinehart/ml-dsa-87-rtl/main#fpga-ice5lp2k"
nix build --no-link "git+file://$HOME/code/dev-worktrees/github.com/johnrichardrinehart/ml-dsa-87-rtl/main#fpga-ice5lp2k-hardened"
nix build --no-link "git+file://$HOME/code/dev-worktrees/github.com/johnrichardrinehart/ml-dsa-87-rtl/main#fpga-ice40lp1k"
nix build --no-link "git+file://$HOME/code/dev-worktrees/github.com/johnrichardrinehart/ml-dsa-87-rtl/main#fpga-ice40hx1k"
nix build --no-link "git+file://$HOME/code/dev-worktrees/github.com/johnrichardrinehart/ml-dsa-87-rtl/main#fpga-gowin-gw1n4"
```

Build any open-PDK ASIC GDSII package (`gds/pqc_ecc_asic.gds` and `metrics.json`) from any directory:

```sh
nix build --no-link "git+file://$HOME/code/dev-worktrees/github.com/johnrichardrinehart/ml-dsa-87-rtl/main#asic-sky130"
nix build --no-link "git+file://$HOME/code/dev-worktrees/github.com/johnrichardrinehart/ml-dsa-87-rtl/main#asic-gf180mcu"
nix build --no-link "git+file://$HOME/code/dev-worktrees/github.com/johnrichardrinehart/ml-dsa-87-rtl/main#asic-ihp-sg13g2"
nix build --no-link "git+file://$HOME/code/dev-worktrees/github.com/johnrichardrinehart/ml-dsa-87-rtl/main#asic-ihp-sg13cmos5l"
nix build --no-link "git+file://$HOME/code/dev-worktrees/github.com/johnrichardrinehart/ml-dsa-87-rtl/main#asic-nangate45"
nix build --no-link "git+file://$HOME/code/dev-worktrees/github.com/johnrichardrinehart/ml-dsa-87-rtl/main#asic-asap7"
nix build --no-link "git+file://$HOME/code/dev-worktrees/github.com/johnrichardrinehart/ml-dsa-87-rtl/main#asic-gt2n"
```

Open the development shell from any directory:

```sh
nix develop "git+file://$HOME/code/dev-worktrees/github.com/johnrichardrinehart/ml-dsa-87-rtl/main"
```

## Hardware Interface Contract

1. Supply a synchronous clock on `clk` (12 MHz on UPduino v3.1 pin 20, or up to the target `Fmax`).
2. Change all synchronous control inputs on `clk` rising edges.
3. Hold `rst` high for at least four `clk` cycles.
4. Drive `rst` low.
5. With `seed_we` high, drive 32 entropic seed bytes on `seed_byte[7:0]`, one byte per `clk` cycle.
6. Drive `algo_sel[2:0]` with the target algorithm code.
7. Pulse `start` high for one `clk` cycle.
8. While `done` and `fault` are low, capture `key_byte[7:0]` on every `clk` cycle where `key_valid` is high.
9. If `fault` goes high (UPduino v3.1 pin 9), discard all captured output bytes.
10. After a `fault` event, assert `rst` to clear the sticky lockout.
