#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
USE_RV32="${USE_RV32:-0}"
HARDEN_MASK_RAW="${HARDEN_MASK:-0}"
HM_INT=$((HARDEN_MASK_RAW))

if [[ -z "${MEM_WORDS:-}" ]]; then
  if [[ "$USE_RV32" == "0" ]]; then
    MEM_WORDS=1024
  elif ((HM_INT >= 8)); then
    MEM_WORDS=2560
  else
    MEM_WORDS=2048
  fi
fi
if [[ -z "${UCODE_WORDS:-}" ]]; then
  if (((HM_INT & 0x5C) == 0)); then
    UCODE_WORDS=1536
  else
    UCODE_WORDS=1792
  fi
fi
MEM_TOP=$((MEM_WORDS * 4))

mkdir -p build
echo "[1/6] Build Rust generator/kernel and generate 7-algorithm golden vectors"
(cd rust-kernel && cargo build --release)
KERNEL="$ROOT/rust-kernel/target/release/ml-dsa-87-kernel"
"$KERNEL" --gen-golden build/golden

if [[ "$USE_RV32" == "1" ]]; then
  echo "[2/6] Verify freestanding RV32IC firmware on host and build EBR image (HARDEN_MASK=${HM_INT})"
  clang -std=c23 -O2 -DHOST_TEST -DGOLDEN_DIR="\"build/golden\"" -DHARDEN_MASK="${HM_INT}" fw/keygen_fw.c -o build/host_keygen_fw
  ./build/host_keygen_fw

  NIX_HARDENING_ENABLE="" clang \
    --target=riscv32-unknown-elf -march=rv32ic -mabi=ilp32 -mcmodel=medlow \
    -std=c23 -Oz -ffreestanding -fno-builtin -fomit-frame-pointer -fno-pic -fno-pie -mrelax \
    -msave-restore -mllvm -enable-machine-outliner \
    -ffixed-x24 -ffixed-x25 -ffixed-x26 -ffixed-x27 \
    -ffixed-x28 -ffixed-x29 -ffixed-x30 -ffixed-x31 \
    -DMEM_TOP="${MEM_TOP}u" -DHARDEN_MASK="${HM_INT}" \
    -c fw/keygen_fw.c -o build/keygen_fw.o

  "$KERNEL" --build-rom build/keygen_fw.o build/fw_rom.hex \
    --mem-top "$MEM_TOP" --pad-to-mem-top --seed-in-regs --fixed-ws-size 2164 --ws-base 0x02b0
  "$KERNEL" --gen-circt-core \
    --out-data-rom build/circt_data_rom.hex \
    --out-ucode-rom build/circt_ucode_rom.hex \
    --out-mlir build/pqc_ecc_core.mlir >/dev/null
  ROM_PATH="build/fw_rom.hex"
  UCODE_PATH="build/circt_ucode_rom.hex"
  SIM_EXTRA_CFLAGS=""
else
  echo "[2/6] Generate CPU-free CIRCT MLIR hardware core and EBR tables (HARDEN_MASK=${HM_INT})"
  "$KERNEL" --gen-circt-core \
    --mem-words "$MEM_WORDS" \
    --ucode-words "$UCODE_WORDS" \
    --harden-mask "$HM_INT" \
    --out-data-rom build/circt_data_rom.hex \
    --out-ucode-rom build/circt_ucode_rom.hex \
    --out-mlir build/pqc_ecc_core.mlir
  ROM_PATH="build/circt_data_rom.hex"
  UCODE_PATH="build/circt_ucode_rom.hex"
  SIM_EXTRA_CFLAGS="-DSIM_CPU_FREE"
fi

echo "[3/6] Lower CIRCT MLIR modules to SystemVerilog"
circt-opt rtl/crypto_alu.mlir \
  --lower-seq-to-sv \
  --hw-cleanup \
  --test-apply-lowering-options="options=disallowLocalVariables" \
  --prettify-verilog \
  --export-verilog -o /dev/null >build/crypto_alu.sv

circt-opt build/pqc_ecc_core.mlir \
  --lower-seq-to-sv \
  --hw-cleanup \
  --test-apply-lowering-options="options=disallowLocalVariables" \
  --prettify-verilog \
  --export-verilog -o /dev/null >build/pqc_ecc_circt_core.sv

echo "[4/6] Synthesize, place-and-route, pack bitstream, and decompile bitstream"
yosys -q -l build/yosys.log -p \
  "read_verilog -lib +/ice40/cells_sim.v; \
   read_verilog -sv -DSYNTHESIS build/crypto_alu.sv build/pqc_ecc_circt_core.sv rtl/tiny_rv32.sv rtl/pqc_ecc_ice40.sv; \
   chparam -set USE_RV32 ${USE_RV32} -set MEM_WORDS ${MEM_WORDS} -set UCODE_WORDS ${UCODE_WORDS} -set HARDEN_MASK ${HM_INT} -set ROM_HEX \"${ROM_PATH}\" -set UCODE_HEX \"${UCODE_PATH}\" pqc_ecc_ice40; \
   synth_ice40 -top pqc_ecc_ice40 -json build/pqc_ecc_ice40.json"
nextpnr-ice40 --up5k --package sg48 --pcf rtl/upduino_v3_1.pcf \
  --json build/pqc_ecc_ice40.json --asc build/pqc_ecc_ice40.asc >build/nextpnr.log 2>&1
grep -E "ICESTORM_LC|ICESTORM_RAM|SB_SPRAM|ICESTORM_DSP|SB_IO|Max frequency.*glb_clk" build/nextpnr.log
grep -q "PASS at 12.00 MHz" build/nextpnr.log
grep -q "ICESTORM_DSP:[[:space:]]*0/" build/nextpnr.log

icepack build/pqc_ecc_ice40.asc build/pqc_ecc_ice40.bin
iceunpack build/pqc_ecc_ice40.bin build/pqc_ecc_unpacked.asc
mkdir -p build/post_pnr
icebox_vlog -d sg48 -p rtl/upduino_v3_1.pcf -c -n pqc_ecc_ice40 -s \
  build/pqc_ecc_unpacked.asc >build/post_pnr/pqc_ecc_ice40.v

VERILATOR_MAKEFLAGS="CXX=clang++ LINK=clang++ VM_PARALLEL_BUILDS=1"
VERILATOR_SV_FLAGS=(--language 1800-2023 -Wall -O3)
VERILATOR_CXX_BASE="-std=c++23 -O3 -Wno-unknown-warning-option"

echo "[5/6] Run 7-algorithm parallel Verilator RTL simulation (17,881 output bytes)"
rm -rf build/obj_rtl
verilator --cc --exe --build -j 8 -MAKEFLAGS "$VERILATOR_MAKEFLAGS" \
  "${VERILATOR_SV_FLAGS[@]}" \
  -CFLAGS "${VERILATOR_CXX_BASE} ${SIM_EXTRA_CFLAGS} -DMEM_WORDS_PARAM=${MEM_WORDS}" \
  --top-module pqc_ecc_ice40 \
  -GUSE_RV32="${USE_RV32}" -GMEM_WORDS="${MEM_WORDS}" -GUCODE_WORDS="${UCODE_WORDS}" \
  -GHARDEN_MASK="${HM_INT}" -GROM_HEX="\"${ROM_PATH}\"" -GUCODE_HEX="\"${UCODE_PATH}\"" \
  --Mdir build/obj_rtl -o Vsim_rtl \
  build/crypto_alu.sv build/pqc_ecc_circt_core.sv rtl/tiny_rv32.sv rtl/pqc_ecc_ice40.sv rtl/sim_main.cpp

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
rm -rf build/obj_post_pnr
CELLS_SIM="$(yosys-config --datdir)/ice40/cells_sim.v"
verilator --cc --exe --build -j 8 -MAKEFLAGS "$VERILATOR_MAKEFLAGS" \
  "${VERILATOR_SV_FLAGS[@]}" \
  -CFLAGS "${VERILATOR_CXX_BASE} -DPOST_PNR" \
  --top-module pqc_ecc_ice40 \
  --Mdir build/obj_post_pnr -o Vsim_post_pnr \
  "$CELLS_SIM" build/post_pnr/pqc_ecc_ice40.v rtl/sim_main.cpp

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
