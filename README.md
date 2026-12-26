# ml-dsa-87-rtl

`ml-dsa-87-rtl` implements a compact cryptographic key-generation core for the Lattice `iCE40UP5K-SG48` FPGA on the UPduino v3.1 board. One bitstream generates keys for seven post-quantum and elliptic-curve algorithms: ML-DSA-44, ML-DSA-65, ML-DSA-87, Ed25519, P-256, P-384, and P-521.

CIRCT lowers the `rtl/crypto_alu.mlir` multiply-accumulate datapath to SystemVerilog, and an EBR-backed RV32IC processor executes freestanding firmware from `rtl/fw_rom.hex`. `rtl/upduino_v3_1.pcf` holds all board-specific pin assignments and keeps the register-transfer-level modules portable.

## Supported Algorithms

Select the active algorithm on `algo_sel[2:0]` when pulsing `start`:

| `algo_sel` | Algorithm | Standard                                      | Output Format (`pk \|\| sk`)                 | Output Size |
| :--------- | :-------- | :-------------------------------------------- | :------------------------------------------- | ----------: |
| `3'd0`     | ML-DSA-44 | FIPS 204 (`libcrux-ml-dsa`)                   | `pk` (1,312 B) \|\| `sk` (2,560 B)           |     3,872 B |
| `3'd1`     | ML-DSA-65 | FIPS 204 (`libcrux-ml-dsa`)                   | `pk` (1,952 B) \|\| `sk` (4,032 B)           |     5,984 B |
| `3'd2`     | ML-DSA-87 | FIPS 204 (`libcrux-ml-dsa`)                   | `pk` (2,592 B) \|\| `sk` (4,896 B)           |     7,488 B |
| `3'd3`     | Ed25519   | RFC 8032 Section 5.1.5                        | `pk` (32 B) \|\| `seed \|\| pk` (64 B)       |        96 B |
| `3'd4`     | P-256     | FIPS 186-5 A.2.2 (`SHAKE256(seed \|\| 0x04)`) | `0x04 \|\| X \|\| Y` (65 B) \|\| `d` (32 B)  |        97 B |
| `3'd5`     | P-384     | FIPS 186-5 A.2.2 (`SHAKE256(seed \|\| 0x05)`) | `0x04 \|\| X \|\| Y` (97 B) \|\| `d` (48 B)  |       145 B |
| `3'd6`     | P-521     | FIPS 186-5 A.2.2 (`SHAKE256(seed \|\| 0x06)`) | `0x04 \|\| X \|\| Y` (133 B) \|\| `d` (66 B) |       199 B |

## Resource Utilization (`iCE40UP5K-SG48`)

| Resource                                         |  Used | Available | Utilization |
| :----------------------------------------------- | ----: | --------: | ----------: |
| `ICESTORM_LC` (4-input LUT + carry + FF)         | 1,355 |     5,280 |       25.7% |
| `SB_RAM40_4K` (4 Kbit EBR)                       |    16 |        30 |       53.3% |
| `SB_SPRAM256KA` (256 Kbit SPRAM)                 |     0 |         4 |        0.0% |
| `SB_MAC16` (16x16 DSP)                           |     0 |         8 |        0.0% |
| `SB_IO` (package pins in `rtl/upduino_v3_1.pcf`) |    25 |        39 |       64.1% |

## Build and Verification

Run the full build, synthesis, bitstream pack, and verification flow from any directory:

```sh
nix develop "git+file://$HOME/code/dev-worktrees/github.com/johnrichardrinehart/ml-dsa-87-rtl/feat-hls-setup" -c bash "$HOME/code/dev-worktrees/github.com/johnrichardrinehart/ml-dsa-87-rtl/feat-hls-setup/scripts/verify_all.sh"
```

Enter the interactive development shell from any directory:

```sh
nix develop "git+file://$HOME/code/dev-worktrees/github.com/johnrichardrinehart/ml-dsa-87-rtl/feat-hls-setup"
```

Flash `build/pqc_ecc_ice40.bin` to the UPduino v3.1 SPI flash with `iceprog build/pqc_ecc_ice40.bin`.

## Pin Protocol

1. Assert `rst` high for at least four `clk` cycles, then deassert `rst`.
2. Stream 32 seed bytes on `seed_byte[7:0]` with `seed_we` high for 32 `clk` cycles.
3. Drive `algo_sel[2:0]` and pulse `start` high for one `clk` cycle.
4. Capture each output byte on `key_byte[7:0]` on every cycle where `key_valid` is high until `done` pulses high.
