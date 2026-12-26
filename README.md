# ml-dsa-87-rtl

`ml-dsa-87-rtl` implements a compact cryptographic key-generation core for the Lattice `iCE40UP5K-SG48` FPGA on the UPduino v3.1 board. One bitstream generates keys for seven post-quantum and elliptic-curve algorithms: ML-DSA-44, ML-DSA-65, ML-DSA-87, Ed25519, P-256, P-384, and P-521.

CIRCT lowers the `rtl/crypto_alu.mlir` multiply-accumulate datapath to SystemVerilog, and an EBR-backed RV32IC processor executes freestanding firmware from `rtl/fw_rom.hex`. `rtl/upduino_v3_1.pcf` holds all board-specific pin assignments and keeps the register-transfer-level modules portable.

## Supported Algorithms

When you pulse `start`, drive the target algorithm code on `algo_sel[2:0]`:

| `algo_sel` | Algorithm | Standard                                      | Output Format (`pk \|\| sk`)                 | Output Size |
| :--------- | :-------- | :-------------------------------------------- | :------------------------------------------- | ----------: |
| `3'd0`     | ML-DSA-44 | FIPS 204 (`libcrux-ml-dsa`)                   | `pk` (1,312 B) \|\| `sk` (2,560 B)           |     3,872 B |
| `3'd1`     | ML-DSA-65 | FIPS 204 (`libcrux-ml-dsa`)                   | `pk` (1,952 B) \|\| `sk` (4,032 B)           |     5,984 B |
| `3'd2`     | ML-DSA-87 | FIPS 204 (`libcrux-ml-dsa`)                   | `pk` (2,592 B) \|\| `sk` (4,896 B)           |     7,488 B |
| `3'd3`     | Ed25519   | RFC 8032 Section 5.1.5                        | `pk` (32 B) \|\| `seed \|\| pk` (64 B)       |        96 B |
| `3'd4`     | P-256     | FIPS 186-5 A.2.2 (`SHAKE256(seed \|\| 0x04)`) | `0x04 \|\| X \|\| Y` (65 B) \|\| `d` (32 B)  |        97 B |
| `3'd5`     | P-384     | FIPS 186-5 A.2.2 (`SHAKE256(seed \|\| 0x05)`) | `0x04 \|\| X \|\| Y` (97 B) \|\| `d` (48 B)  |       145 B |
| `3'd6`     | P-521     | FIPS 186-5 A.2.2 (`SHAKE256(seed \|\| 0x06)`) | `0x04 \|\| X \|\| Y` (133 B) \|\| `d` (66 B) |       199 B |

## Build-Time Parameterization and Utilization (`iCE40UP5K-SG48`)

The design exposes two build-time parameters across RTL (`rtl/pqc_ecc_ice40.sv`), firmware (`fw/keygen_fw.c`), and Nix (`flake.nix`):

- `SC_HARDENED` (`0` default, `1` hardened) enables a shadow 72-bit MAC accumulator in `rtl/crypto_alu.mlir` and fixed 31-cycle constant-time shifts in `rtl/tiny_rv32.sv`. Firmware adds branchless modular reductions, projective coordinate blinding, and fixed-length complete scalar multiplication.
- `MEM_WORDS` (`2048` default = 16 EBRs, multiple of 32 words) sets the unified EBR memory depth with zero extra register-file logic.

| Configuration              | `ICESTORM_LC` (`/ 5,280`) | `SB_RAM40_4K` (`/ 30`) | `SB_SPRAM256KA` (`/ 4`) | `SB_MAC16` (`/ 8`) | `SB_IO` (`/ 39`) |    `Fmax` |
| :------------------------- | ------------------------: | ---------------------: | ----------------------: | -----------------: | ---------------: | --------: |
| Default (`SC_HARDENED=0`)  |             1,341 (25.4%) |             16 (53.3%) |                0 (0.0%) |           0 (0.0%) |       25 (64.1%) | 19.53 MHz |
| Hardened (`SC_HARDENED=1`) |             1,554 (29.4%) |             16 (53.3%) |                0 (0.0%) |           0 (0.0%) |       25 (64.1%) | 14.79 MHz |

## Build and Verification

Run the full synthesis, timing, algebraic key-validity, and cycle-invariance checks from any directory:

```sh
nix flake check "git+file://$HOME/code/dev-worktrees/github.com/johnrichardrinehart/ml-dsa-87-rtl/main"
```

Build the default or side-channel-hardened bitstream package:

```sh
nix build --no-link "git+file://$HOME/code/dev-worktrees/github.com/johnrichardrinehart/ml-dsa-87-rtl/main#default"
nix build --no-link "git+file://$HOME/code/dev-worktrees/github.com/johnrichardrinehart/ml-dsa-87-rtl/main#hardened"
```

Enter the interactive development shell from any directory:

```sh
nix develop "git+file://$HOME/code/dev-worktrees/github.com/johnrichardrinehart/ml-dsa-87-rtl/main"
```

## Hardware Interface Contract

1. Supply a 12 MHz clock on `clk` (UPduino v3.1 pin 20).
2. Drive all synchronous control inputs on `clk` rising edges.
3. Assert `rst` high for at least four `clk` cycles.
4. Deassert `rst`.
5. Stream 32 caller-supplied entropic seed bytes on `seed_byte[7:0]` with `seed_we` high for 32 `clk` cycles.
6. Set `algo_sel[2:0]` to the target algorithm code.
7. Pulse `start` high for one `clk` cycle.
8. While `done` is low, capture `key_byte[7:0]` on each `clk` cycle where `key_valid` is high.
