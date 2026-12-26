#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
SC_HARDENED="${SC_HARDENED:-0}"
MEM_WORDS="${MEM_WORDS:-2048}"
MEM_TOP=$((MEM_WORDS * 4))

mkdir -p build
echo "[1/6] Generate 7-algorithm golden vectors from libcrux-ml-dsa and FIPS/RFC reference"
(cd rust-kernel && cargo run --release)

echo "[2/6] Verify freestanding firmware on host and build 8 KB RV32IC EBR image"
clang -O2 -DHOST_TEST -DSC_HARDENED="$SC_HARDENED" fw/keygen_fw.c -o build/host_keygen_fw
./build/host_keygen_fw

NIX_HARDENING_ENABLE="" clang \
  --target=riscv32-unknown-elf -march=rv32ic -mabi=ilp32 -mcmodel=medlow \
  -Oz -ffreestanding -fno-builtin -fomit-frame-pointer -fno-pic -fno-pie -mrelax \
  -msave-restore -mllvm -enable-machine-outliner \
  -ffixed-x24 -ffixed-x25 -ffixed-x26 -ffixed-x27 \
  -ffixed-x28 -ffixed-x29 -ffixed-x30 -ffixed-x31 \
  -DMEM_TOP="${MEM_TOP}u" -DSC_HARDENED="$SC_HARDENED" \
  -c fw/keygen_fw.c -o build/keygen_fw.o

python3 fw/build_rom.py build/keygen_fw.o rtl/fw_rom.hex \
  --mem-top "$MEM_TOP" --pad-to-mem-top --seed-in-regs --fixed-ws-size 2128 --ws-base 0x0280

echo "[3/6] Lower CIRCT MLIR datapath to SystemVerilog"
circt-opt rtl/crypto_alu.mlir \
  --lower-seq-to-sv \
  --hw-cleanup \
  --test-apply-lowering-options="options=disallowLocalVariables" \
  --prettify-verilog \
  --export-verilog -o /dev/null >rtl/crypto_alu_circt.sv

echo "[4/6] Synthesize, place-and-route, pack bitstream, and decompile bitstream"
yosys -q -l build/yosys.log -p \
  "read_verilog -sv rtl/crypto_alu_circt.sv rtl/tiny_rv32.sv rtl/pqc_ecc_ice40.sv; chparam -set MEM_WORDS ${MEM_WORDS} -set SC_HARDENED ${SC_HARDENED} pqc_ecc_ice40; synth_ice40 -top pqc_ecc_ice40 -json build/pqc_ecc_ice40.json"
nextpnr-ice40 --up5k --package sg48 --pcf rtl/upduino_v3_1.pcf \
  --json build/pqc_ecc_ice40.json --asc build/pqc_ecc_ice40.asc >build/nextpnr.log 2>&1
grep -E "ICESTORM_LC|ICESTORM_RAM|SB_SPRAM|ICESTORM_DSP|SB_IO|Max frequency.*glb_clk" build/nextpnr.log

icepack build/pqc_ecc_ice40.asc build/pqc_ecc_ice40.bin
iceunpack build/pqc_ecc_ice40.bin build/pqc_ecc_unpacked.asc
icebox_vlog -d sg48 -p rtl/upduino_v3_1.pcf -c -n pqc_ecc_ice40 -s \
  build/pqc_ecc_unpacked.asc >build/pqc_ecc_post_pnr_raw.v
yosys -q -p "read_verilog build/pqc_ecc_post_pnr_raw.v; proc; write_verilog -noattr build/pqc_ecc_post_pnr.v"

echo "[5/6] Run 7-algorithm parallel Verilator RTL simulation (17,881 output bytes)"
verilator --cc --exe --build -j 8 -O3 -CFLAGS "-O3 -DMEM_WORDS_PARAM=${MEM_WORDS}" \
  --top-module pqc_ecc_ice40 \
  -GMEM_WORDS="${MEM_WORDS}" -GSC_HARDENED="1'b${SC_HARDENED}" \
  --Mdir build/obj_rtl -o Vsim_rtl \
  rtl/crypto_alu_circt.sv rtl/tiny_rv32.sv rtl/pqc_ecc_ice40.sv rtl/sim_main.cpp

pids=()
for a in 0 1 2 3 4 5 6; do
  ./build/obj_rtl/Vsim_rtl "$a" >"build/rtl_algo_${a}.log" 2>&1 &
  pids+=($!)
done
for i in 0 1 2 3 4 5 6; do
  wait "${pids[$i]}"
  cat "build/rtl_algo_${i}.log"
done

echo "[6/6] Run post-bitstream gate-level Verilator simulation from unpacked .bin"
CELLS_SIM="$(yosys-config --datdir)/ice40/cells_sim.v"
verilator --cc --exe --build -j 8 -O3 -Wno-fatal -CFLAGS "-O3 -DPOST_PNR" \
  --top-module pqc_ecc_ice40 \
  --Mdir build/obj_post_pnr -o Vsim_post_pnr \
  "$CELLS_SIM" build/pqc_ecc_post_pnr.v rtl/sim_main.cpp

ppids=()
for a in 3 4; do
  ./build/obj_post_pnr/Vsim_post_pnr "$a" >"build/post_pnr_algo_${a}.log" 2>&1 &
  ppids+=($!)
done
for idx in "${!ppids[@]}"; do
  wait "${ppids[$idx]}"
done
for a in 3 4; do
  cat "build/post_pnr_algo_${a}.log"
done
