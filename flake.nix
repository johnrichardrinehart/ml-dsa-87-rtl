{
  description = "Compact 7-algorithm PQC and ECC key-generation core (CPU-free CIRCT and RV32IC+CIRCT) for Lattice iCE40UP5K-SG48";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs =
    {
      self,
      nixpkgs,
      flake-utils,
    }:
    flake-utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
        clangUnwrapped = "${pkgs.llvmPackages.clang-unwrapped}/bin/clang";

        dprintMd = pkgs.writeShellScriptBin "dprint-md" ''
          set -euo pipefail
          DPRINT_CACHE_DIR="$(mktemp -d)"
          export DPRINT_CACHE_DIR
          trap 'rm -rf "$DPRINT_CACHE_DIR"' EXIT
          exec ${pkgs.dprint}/bin/dprint fmt \
            --config ./dprint.json \
            --plugins ${pkgs.dprint-plugins.dprint-plugin-markdown}/plugin.wasm \
            --incremental=false \
            "$@"
        '';

        treefmtBin = pkgs.writeShellApplication {
          name = "treefmt";
          runtimeInputs = [
            dprintMd
            pkgs.clang-tools
            pkgs.nixfmt
            pkgs.ruff
            pkgs.rustfmt
            pkgs.shfmt
            pkgs.taplo
            pkgs.verible
          ];
          text = ''
            exec ${pkgs.treefmt}/bin/treefmt "$@"
          '';
        };

        formattingCheck =
          pkgs.runCommand "ml-dsa-87-rtl-formatting-check"
            {
              nativeBuildInputs = [
                pkgs.git
                treefmtBin
              ];
            }
            ''
              cp -r "${self}" source
              chmod -R u+w source
              cd source
              HOME="$(mktemp -d)"
              export HOME
              git init -q
              treefmt --no-cache --fail-on-change
              mkdir -p "$out"
            '';

        cWarnFlags = "-Werror -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Wstrict-prototypes -Wundef -Wvla -fno-strict-overflow";
        cxxWarnFlags = "-std=c++17 -Werror -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Wundef";
        tidyChecks = "bugprone-*,cert-*,clang-analyzer-*,misc-*,performance-*,portability-*,-bugprone-easily-swappable-parameters,-misc-no-recursion,-cert-err34-c";

        lintCheck = pkgs.stdenv.mkDerivation {
          name = "ml-dsa-87-rtl-lint-check";
          src = self;
          hardeningDisable = [ "all" ];
          nativeBuildInputs = [
            pkgs.circt
            pkgs.clang-tools
            pkgs.clang
            pkgs.deadnix
            pkgs.llvm
            pkgs.python3
            pkgs.ruff
            pkgs.shellcheck
            pkgs.statix
            pkgs.taplo
            pkgs.typos
            pkgs.verible
            pkgs.verilator
            pkgs.yosys
          ];
          buildPhase = ''
            runHook preBuild
            HOME="$(mktemp -d)"
            export HOME
            TMP_LINT="$(mktemp -d)"

            statix check .
            deadnix --fail .

            shopt -s globstar nullglob
            toml_files=( **/*.toml )
            if (( ''${#toml_files[@]} > 0 )); then
              taplo check "''${toml_files[@]}"
            fi
            typos --config _typos.toml .

            py_files=( **/*.py )
            if (( ''${#py_files[@]} > 0 )); then
              ruff check --select E,F,W,B,I,UP,SIM,C4,PIE,RUF,S --ignore E501,S101 "''${py_files[@]}"
              python3 -m py_compile "''${py_files[@]}"
            fi

            sh_files=( scripts/*.sh )
            if (( ''${#sh_files[@]} > 0 )); then
              shellcheck "''${sh_files[@]}"
            fi

            pcf_files=( rtl/*.pcf )
            for pcf in "''${pcf_files[@]}"; do
              if grep -Pq '\t|[ \t]+$' "$pcf"; then
                echo "Tab or trailing whitespace in $pcf" >&2
                exit 1
              fi
              if grep -Evq '^(#|$|set_io )' "$pcf"; then
                echo "Unexpected PCF directive in $pcf" >&2
                exit 1
              fi
            done

            for cm in "-DHARDEN_MASK=0 -DMEM_TOP=8192u" "-DHARDEN_MASK=127 -DMEM_TOP=10240u"; do
              # shellcheck disable=SC2086
              ${clangUnwrapped} \
                --target=riscv32-unknown-elf -march=rv32ic -mabi=ilp32 -mcmodel=medlow \
                -nostdinc -isystem "$(${clangUnwrapped} -print-resource-dir)/include" \
                -Oz -ffreestanding -fno-builtin -fomit-frame-pointer -fno-pic -fno-pie -mrelax \
                -msave-restore -mllvm -enable-machine-outliner \
                -ffixed-x24 -ffixed-x25 -ffixed-x26 -ffixed-x27 \
                -ffixed-x28 -ffixed-x29 -ffixed-x30 -ffixed-x31 \
                ${cWarnFlags} $cm -c fw/keygen_fw.c -o "$TMP_LINT/fw.o"

              # shellcheck disable=SC2086
              clang -O2 -DHOST_TEST ${cWarnFlags} \
                -fsanitize=address,undefined -fno-sanitize-recover=all \
                $cm fw/keygen_fw.c -o "$TMP_LINT/host_fw"
              "$TMP_LINT/host_fw"

              # shellcheck disable=SC2086
              ${pkgs.clang-tools}/bin/clang-tidy --warnings-as-errors='*' -checks='${tidyChecks}' \
                fw/keygen_fw.c -- -DHOST_TEST ${cWarnFlags} $cm
            done

            for mlir in rtl/*.mlir; do
              if grep -Pq '\t|[ \t]+$' "$mlir"; then
                echo "Tab or trailing whitespace in $mlir" >&2
                exit 1
              fi
            done
            circt-opt rtl/crypto_alu.mlir \
              --verify-diagnostics \
              --lower-seq-to-sv \
              --hw-cleanup \
              --test-apply-lowering-options="options=disallowLocalVariables" \
              --prettify-verilog \
              --export-verilog -o /dev/null > "$TMP_LINT/crypto_alu.sv"
            circt-opt rtl/pqc_ecc_core.mlir \
              --verify-diagnostics \
              --lower-seq-to-sv \
              --hw-cleanup \
              --test-apply-lowering-options="options=disallowLocalVariables" \
              --prettify-verilog \
              --export-verilog -o /dev/null > "$TMP_LINT/pqc_ecc_circt_core.sv"

            sv_hand=()
            for sv in rtl/*.sv; do
              if [[ "$sv" != *_circt.sv ]]; then
                sv_hand+=( "$sv" )
              fi
            done
            verible-verilog-lint --rules_config=.rules.verible_lint "''${sv_hand[@]}"

            for vflags in \
              "-GUSE_RV32=0 -GMEM_WORDS=1024 -GUCODE_WORDS=1536 -GHARDEN_MASK=0" \
              "-GUSE_RV32=0 -GMEM_WORDS=1024 -GUCODE_WORDS=1792 -GHARDEN_MASK=127" \
              "-GUSE_RV32=1 -GMEM_WORDS=2048 -GHARDEN_MASK=0" \
              "-GUSE_RV32=1 -GMEM_WORDS=2560 -GHARDEN_MASK=127"; do
              # shellcheck disable=SC2086
              verilator --lint-only -Wall --top-module pqc_ecc_ice40 $vflags \
                "$TMP_LINT/crypto_alu.sv" "$TMP_LINT/pqc_ecc_circt_core.sv" rtl/tiny_rv32.sv rtl/pqc_ecc_ice40.sv
            done
            yosys -q -p \
              "read_verilog -lib +/ice40/cells_sim.v; \
               read_verilog -sv -DSYNTHESIS $TMP_LINT/crypto_alu.sv $TMP_LINT/pqc_ecc_circt_core.sv rtl/tiny_rv32.sv rtl/pqc_ecc_ice40.sv; \
               chparam -set USE_RV32 0 -set HARDEN_MASK 127 pqc_ecc_ice40; \
               hierarchy -check -top pqc_ecc_ice40; proc; check -assert; scc -expect 0"
            yosys -q -p \
              "read_verilog -lib +/ice40/cells_sim.v; \
               read_verilog -sv -DSYNTHESIS $TMP_LINT/crypto_alu.sv $TMP_LINT/pqc_ecc_circt_core.sv rtl/tiny_rv32.sv rtl/pqc_ecc_ice40.sv; \
               chparam -set USE_RV32 1 -set MEM_WORDS 2048 -set HARDEN_MASK 127 pqc_ecc_ice40; \
               hierarchy -check -top pqc_ecc_ice40; proc; check -assert; scc -expect 0"

            verilator --cc --top-module pqc_ecc_ice40 --Mdir "$TMP_LINT/vobj" \
              "$TMP_LINT/crypto_alu.sv" "$TMP_LINT/pqc_ecc_circt_core.sv" rtl/tiny_rv32.sv rtl/pqc_ecc_ice40.sv
            VROOT="$(verilator --getenv VERILATOR_ROOT)"
            for cxm in "" "-DPOST_PNR" "-DSIM_CPU_FREE"; do
              # shellcheck disable=SC2086
              clang++ -c ${cxxWarnFlags} $cxm \
                -I"$VROOT/include" -I"$VROOT/include/vltstd" -I"$TMP_LINT/vobj" \
                rtl/sim_main.cpp -o "$TMP_LINT/sim_main.o"
              # shellcheck disable=SC2086
              ${pkgs.clang-tools}/bin/clang-tidy --warnings-as-errors='*' -checks='${tidyChecks}' \
                rtl/sim_main.cpp -- ${cxxWarnFlags} $cxm \
                -isystem "$VROOT/include" -isystem "$VROOT/include/vltstd" -isystem "$TMP_LINT/vobj"
            done
            runHook postBuild
          '';
          installPhase = ''
            mkdir -p "$out"
          '';
        };

        rustKernel = pkgs.rustPlatform.buildRustPackage {
          pname = "ml-dsa-87-kernel";
          version = "0.1.0";
          src = ./rust-kernel;
          cargoLock.lockFile = ./rust-kernel/Cargo.lock;
        };

        rustLintCheck = pkgs.stdenv.mkDerivation {
          name = "ml-dsa-87-rtl-rust-lint-check";
          src = ./rust-kernel;
          inherit (rustKernel) cargoDeps;
          nativeBuildInputs = [
            pkgs.cargo
            pkgs.cargo-deny
            pkgs.clippy
            pkgs.rustPlatform.cargoSetupHook
            pkgs.rustc
          ];
          buildPhase = ''
            runHook preBuild
            cargo clippy --offline --all-targets -- -D warnings
            cargo deny --offline check bans licenses sources
            runHook postBuild
          '';
          installPhase = ''
            mkdir -p "$out"
          '';
        };

        mkBitstream =
          {
            useRv32 ? false,
            hardenMask ? 0,
            memWords ? (
              if !useRv32 then
                1024
              else if hardenMask >= 8 then
                2560
              else
                2048
            ),
            ucodeWords ? (if (builtins.bitAnd hardenMask 92) == 0 then 1536 else 1792),
          }:
          let
            rv32Bit = if useRv32 then "1" else "0";
            memTop = memWords * 4;
            archPrefix = if useRv32 then "rv32-" else "";
            maskSuffix =
              if hardenMask == 0 then
                "default"
              else if hardenMask == 127 then
                "hardened"
              else
                "mask-${toString hardenMask}";
            variant = "${archPrefix}${maskSuffix}";
            expectedCirctEbrs = (memWords / 128) + (ucodeWords / 256);
          in
          pkgs.stdenv.mkDerivation {
            pname = "pqc-ecc-ice40-${variant}";
            version = "0.2.0";
            src = self;
            hardeningDisable = [ "all" ];
            nativeBuildInputs = [
              pkgs.circt
              pkgs.icestorm
              pkgs.llvm
              pkgs.nextpnr
              pkgs.python3
              pkgs.yosys
            ];

            buildPhase = ''
              runHook preBuild
              mkdir -p build

              circt-opt rtl/crypto_alu.mlir \
                --lower-seq-to-sv \
                --hw-cleanup \
                --test-apply-lowering-options="options=disallowLocalVariables" \
                --prettify-verilog \
                --export-verilog -o /dev/null > build/crypto_alu.sv

              ${
                if useRv32 then
                  ''
                    ${clangUnwrapped} \
                      --target=riscv32-unknown-elf -march=rv32ic -mabi=ilp32 -mcmodel=medlow \
                      -nostdinc -isystem "$(${clangUnwrapped} -print-resource-dir)/include" \
                      -Oz -ffreestanding -fno-builtin -fomit-frame-pointer -fno-pic -fno-pie -mrelax \
                      -msave-restore -mllvm -enable-machine-outliner \
                      -ffixed-x24 -ffixed-x25 -ffixed-x26 -ffixed-x27 \
                      -ffixed-x28 -ffixed-x29 -ffixed-x30 -ffixed-x31 \
                      -DMEM_TOP=${toString memTop}u -DHARDEN_MASK=${toString hardenMask} \
                      -c fw/keygen_fw.c -o build/keygen_fw.o

                    python3 fw/build_rom.py build/keygen_fw.o build/fw_rom.hex \
                      --mem-top ${toString memTop} --pad-to-mem-top --seed-in-regs \
                      --fixed-ws-size 2164 --ws-base 0x02b0 > build/rom_stats.txt
                    cat build/rom_stats.txt

                    circt-opt rtl/pqc_ecc_core.mlir \
                      --lower-seq-to-sv \
                      --hw-cleanup \
                      --test-apply-lowering-options="options=disallowLocalVariables" \
                      --prettify-verilog \
                      --export-verilog -o /dev/null > build/pqc_ecc_circt_core.sv

                    yosys -q -l build/yosys.log -p \
                      "read_verilog -lib +/ice40/cells_sim.v; \
                       read_verilog -sv -DSYNTHESIS build/crypto_alu.sv build/pqc_ecc_circt_core.sv rtl/tiny_rv32.sv rtl/pqc_ecc_ice40.sv; \
                       chparam -set USE_RV32 ${rv32Bit} -set MEM_WORDS ${toString memWords} -set HARDEN_MASK ${toString hardenMask} -set ROM_HEX \"build/fw_rom.hex\" pqc_ecc_ice40; \
                       synth_ice40 -top pqc_ecc_ice40 -json build/pqc_ecc_ice40.json"
                  ''
                else
                  ''
                    PYTHONPATH=rtl python3 rtl/gen_circt_core.py \
                      --mem-words ${toString memWords} \
                      --ucode-words ${toString ucodeWords} \
                      --harden-mask ${toString hardenMask} \
                      --out-data-rom build/circt_data_rom.hex \
                      --out-ucode-rom build/circt_ucode_rom.hex \
                      --out-mlir build/pqc_ecc_core.mlir > build/rom_stats.txt
                    cat build/rom_stats.txt

                    circt-opt build/pqc_ecc_core.mlir \
                      --lower-seq-to-sv \
                      --hw-cleanup \
                      --test-apply-lowering-options="options=disallowLocalVariables" \
                      --prettify-verilog \
                      --export-verilog -o /dev/null > build/pqc_ecc_circt_core.sv

                    yosys -q -l build/yosys.log -p \
                      "read_verilog -lib +/ice40/cells_sim.v; \
                       read_verilog -sv -DSYNTHESIS build/crypto_alu.sv build/pqc_ecc_circt_core.sv rtl/tiny_rv32.sv rtl/pqc_ecc_ice40.sv; \
                       chparam -set USE_RV32 ${rv32Bit} -set MEM_WORDS ${toString memWords} -set UCODE_WORDS ${toString ucodeWords} -set HARDEN_MASK ${toString hardenMask} -set ROM_HEX \"build/circt_data_rom.hex\" -set UCODE_HEX \"build/circt_ucode_rom.hex\" pqc_ecc_ice40; \
                       synth_ice40 -top pqc_ecc_ice40 -json build/pqc_ecc_ice40.json"
                  ''
              }

              nextpnr-ice40 --up5k --package sg48 --pcf rtl/upduino_v3_1.pcf \
                --json build/pqc_ecc_ice40.json --asc build/pqc_ecc_ice40.asc > build/nextpnr.log 2>&1

              grep -q "PASS at 12.00 MHz" build/nextpnr.log
              grep -q "ICESTORM_DSP:[[:space:]]*0/" build/nextpnr.log
              ${
                if !useRv32 then
                  ''
                    grep -q "ICESTORM_RAM:[[:space:]]*${toString expectedCirctEbrs}/" build/nextpnr.log
                  ''
                else
                  ""
              }

              icepack build/pqc_ecc_ice40.asc build/pqc_ecc_ice40.bin
              test -s build/pqc_ecc_ice40.bin
              runHook postBuild
            '';

            installPhase = ''
              runHook preInstall
              mkdir -p "$out"
              cp build/pqc_ecc_ice40.bin "$out/"
              cp build/pqc_ecc_ice40.asc "$out/"
              cp build/crypto_alu.sv "$out/"
              cp build/pqc_ecc_circt_core.sv "$out/"
              cp build/rom_stats.txt "$out/"
              cp build/yosys.log "$out/"
              cp build/nextpnr.log "$out/"
              ${
                if useRv32 then
                  ''
                    cp build/fw_rom.hex "$out/"
                  ''
                else
                  ''
                    cp build/circt_data_rom.hex "$out/"
                    cp build/circt_ucode_rom.hex "$out/"
                  ''
              }
              runHook postInstall
            '';
          };

        bitstreamDefault = mkBitstream {
          useRv32 = false;
          hardenMask = 0;
        };
        bitstreamHardened = mkBitstream {
          useRv32 = false;
          hardenMask = 127;
        };
        bitstreamRv32Default = mkBitstream {
          useRv32 = true;
          hardenMask = 0;
        };
        bitstreamRv32Hardened = mkBitstream {
          useRv32 = true;
          hardenMask = 127;
        };

        keyValidityCheck = pkgs.stdenv.mkDerivation {
          name = "pqc-ecc-ice40-key-validity-check";
          src = self;
          hardeningDisable = [ "all" ];
          nativeBuildInputs = [
            pkgs.python3
            rustKernel
            pkgs.verilator
          ];

          buildPhase = ''
            runHook preBuild
            JOBS="''${NIX_BUILD_CORES:-4}"
            mkdir -p work/c00 work/c7f

            echo "=== Post-P&R Area Superiority Assertions (CPU-Free CIRCT vs RV32IC) ==="
            python3 - \
              "${bitstreamDefault}/nextpnr.log" \
              "${bitstreamHardened}/nextpnr.log" \
              "${bitstreamRv32Default}/nextpnr.log" \
              "${bitstreamRv32Hardened}/nextpnr.log" <<'PY'
            import re
            import sys

            def parse_util(path):
                txt = open(path).read()
                lc  = int(re.search(r"ICESTORM_LC:\s+(\d+)/", txt).group(1))
                ram = int(re.search(r"ICESTORM_RAM:\s+(\d+)/", txt).group(1))
                return lc, ram

            c0_lc, c0_ram = parse_util(sys.argv[1])
            ch_lc, ch_ram = parse_util(sys.argv[2])
            r0_lc, r0_ram = parse_util(sys.argv[3])
            rh_lc, rh_ram = parse_util(sys.argv[4])
            print(f"Default  (0x00): CIRCT={c0_lc} LC / {c0_ram} EBR vs RV32IC={r0_lc} LC / {r0_ram} EBR")
            print(f"Hardened (0x7F): CIRCT={ch_lc} LC / {ch_ram} EBR vs RV32IC={rh_lc} LC / {rh_ram} EBR")
            assert c0_lc < r0_lc and c0_ram < r0_ram, "CPU-free CIRCT default must use strictly fewer LCs and EBRs than RV32IC"
            assert ch_lc < rh_lc and ch_ram < rh_ram, "CPU-free CIRCT hardened must use strictly fewer LCs and EBRs than RV32IC"
            PY

            cp "${bitstreamDefault}/crypto_alu.sv" work/crypto_alu.sv
            cp "${bitstreamDefault}/pqc_ecc_circt_core.sv" work/c00/pqc_ecc_circt_core.sv
            cp "${bitstreamDefault}/circt_data_rom.hex" work/circt_data_00.hex
            cp "${bitstreamDefault}/circt_ucode_rom.hex" work/circt_ucode_00.hex

            cp "${bitstreamHardened}/pqc_ecc_circt_core.sv" work/c7f/pqc_ecc_circt_core.sv
            cp "${bitstreamHardened}/circt_data_rom.hex" work/circt_data_7f.hex
            cp "${bitstreamHardened}/circt_ucode_rom.hex" work/circt_ucode_7f.hex

            cp "${bitstreamRv32Default}/fw_rom.hex" work/rv32_fw_00.hex
            cp "${bitstreamRv32Hardened}/fw_rom.hex" work/rv32_fw_7f.hex

            verilator --cc --exe --build -j "$JOBS" -Wall -O3 \
              -CFLAGS "-O3 -DSIM_CPU_FREE -DMEM_WORDS_PARAM=1024" \
              --top-module pqc_ecc_ice40 \
              -GUSE_RV32=0 -GMEM_WORDS=1024 -GUCODE_WORDS=1536 -GHARDEN_MASK=0 \
              -GROM_HEX="\"work/circt_data_00.hex\"" -GUCODE_HEX="\"work/circt_ucode_00.hex\"" \
              --Mdir work/obj_c00 -o Vsim_c00 \
              work/crypto_alu.sv work/c00/pqc_ecc_circt_core.sv rtl/tiny_rv32.sv rtl/pqc_ecc_ice40.sv rtl/sim_main.cpp

            verilator --cc --exe --build -j "$JOBS" -Wall -O3 \
              -CFLAGS "-O3 -DSIM_CPU_FREE -DMEM_WORDS_PARAM=1024" \
              --top-module pqc_ecc_ice40 \
              -GUSE_RV32=0 -GMEM_WORDS=1024 -GUCODE_WORDS=1792 -GHARDEN_MASK=127 \
              -GROM_HEX="\"work/circt_data_7f.hex\"" -GUCODE_HEX="\"work/circt_ucode_7f.hex\"" \
              --Mdir work/obj_c7f -o Vsim_c7f \
              work/crypto_alu.sv work/c7f/pqc_ecc_circt_core.sv rtl/tiny_rv32.sv rtl/pqc_ecc_ice40.sv rtl/sim_main.cpp

            verilator --cc --exe --build -j "$JOBS" -Wall -O3 \
              -CFLAGS "-O3 -DMEM_WORDS_PARAM=2048" \
              --top-module pqc_ecc_ice40 \
              -GUSE_RV32=1 -GMEM_WORDS=2048 -GHARDEN_MASK=0 \
              -GROM_HEX="\"work/rv32_fw_00.hex\"" \
              --Mdir work/obj_r00 -o Vsim_r00 \
              work/crypto_alu.sv work/c00/pqc_ecc_circt_core.sv rtl/tiny_rv32.sv rtl/pqc_ecc_ice40.sv rtl/sim_main.cpp

            verilator --cc --exe --build -j "$JOBS" -Wall -O3 \
              -CFLAGS "-O3 -DMEM_WORDS_PARAM=2560" \
              --top-module pqc_ecc_ice40 \
              -GUSE_RV32=1 -GMEM_WORDS=2560 -GHARDEN_MASK=127 \
              -GROM_HEX="\"work/rv32_fw_7f.hex\"" \
              --Mdir work/obj_r7f -o Vsim_r7f \
              work/crypto_alu.sv work/c00/pqc_ecc_circt_core.sv rtl/tiny_rv32.sv rtl/pqc_ecc_ice40.sv rtl/sim_main.cpp

            IV0="$(tr -d '\n ' < rtl/golden/seed.hex)"
            IV1="9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
            IV2="4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"

            pids=()
            for a in 0 1 2 3 4 5 6; do
              ./work/obj_c00/Vsim_c00 --algo "$a" --seed-hex "$IV0" \
                --dump-key "work/c00_iv0_a''${a}.hex" > "work/c00_iv0_a''${a}.log" 2>&1 &
              pids+=($!)
              ./work/obj_c00/Vsim_c00 --algo "$a" --seed-hex "$IV1" \
                --dump-key "work/c00_iv1_a''${a}.hex" > "work/c00_iv1_a''${a}.log" 2>&1 &
              pids+=($!)
            done
            for a in 0 3 4 5 6; do
              ./work/obj_c00/Vsim_c00 --algo "$a" --seed-hex "$IV2" \
                --dump-key "work/c00_iv2_a''${a}.hex" > "work/c00_iv2_a''${a}.log" 2>&1 &
              pids+=($!)
            done

            for a in 0 1 2 3 4 5 6; do
              ./work/obj_c7f/Vsim_c7f --algo "$a" --seed-hex "$IV0" \
                --dump-key "work/c7f_iv0_a''${a}.hex" --cycles-out "work/c7f_iv0_a''${a}.cyc" \
                > "work/c7f_iv0_a''${a}.log" 2>&1 &
              pids+=($!)
            done
            for a in 3 4 5 6; do
              ./work/obj_c7f/Vsim_c7f --algo "$a" --seed-hex "$IV1" \
                --dump-key "work/c7f_iv1_a''${a}.hex" --cycles-out "work/c7f_iv1_a''${a}.cyc" \
                > "work/c7f_iv1_a''${a}.log" 2>&1 &
              pids+=($!)
              ./work/obj_c7f/Vsim_c7f --algo "$a" --seed-hex "$IV2" \
                --dump-key "work/c7f_iv2_a''${a}.hex" --cycles-out "work/c7f_iv2_a''${a}.cyc" \
                > "work/c7f_iv2_a''${a}.log" 2>&1 &
              pids+=($!)
            done

            for a in 0 1 2 3 4 5 6; do
              ./work/obj_r00/Vsim_r00 --algo "$a" --seed-hex "$IV0" \
                --dump-key "work/r00_iv0_a''${a}.hex" > "work/r00_iv0_a''${a}.log" 2>&1 &
              pids+=($!)
              ./work/obj_r7f/Vsim_r7f --algo "$a" --seed-hex "$IV0" \
                --dump-key "work/r7f_iv0_a''${a}.hex" --cycles-out "work/r7f_iv0_a''${a}.cyc" \
                > "work/r7f_iv0_a''${a}.log" 2>&1 &
              pids+=($!)
            done
            for a in 3 4; do
              ./work/obj_r7f/Vsim_r7f --algo "$a" --seed-hex "$IV1" \
                --dump-key "work/r7f_iv1_a''${a}.hex" --cycles-out "work/r7f_iv1_a''${a}.cyc" \
                > "work/r7f_iv1_a''${a}.log" 2>&1 &
              pids+=($!)
              ./work/obj_r7f/Vsim_r7f --algo "$a" --seed-hex "$IV2" \
                --dump-key "work/r7f_iv2_a''${a}.hex" --cycles-out "work/r7f_iv2_a''${a}.cyc" \
                > "work/r7f_iv2_a''${a}.log" 2>&1 &
              pids+=($!)
            done

            ./work/obj_c7f/Vsim_c7f --algo 3 --inject-glitch > work/fault_circt_glitch.log 2>&1 &
            pids+=($!)
            ./work/obj_c7f/Vsim_c7f --algo 4 --inject-math-fault 20000000 816 > work/fault_circt_ecc.log 2>&1 &
            pids+=($!)
            ./work/obj_c7f/Vsim_c7f --algo 0 --inject-math-fault 180000000 631 > work/fault_circt_dsa.log 2>&1 &
            pids+=($!)
            ./work/obj_r7f/Vsim_r7f --algo 3 --inject-glitch > work/fault_rv32_glitch.log 2>&1 &
            pids+=($!)
            ./work/obj_r7f/Vsim_r7f --algo 4 --inject-math-fault 25000000 455 > work/fault_rv32_ecc.log 2>&1 &
            pids+=($!)

            for pid in "''${pids[@]}"; do
              wait "$pid"
            done

            echo "=== Algebraic & Curve-Point Key Validity Assertions ==="
            for a in 0 1 2 3 4 5 6; do
              cat "work/c00_iv0_a''${a}.log"
              ml-dsa-87-kernel --validate "$a" "$IV0" "work/c00_iv0_a''${a}.hex"
              cat "work/c00_iv1_a''${a}.log"
              ml-dsa-87-kernel --validate "$a" "$IV1" "work/c00_iv1_a''${a}.hex"
            done
            for a in 0 3 4 5 6; do
              cat "work/c00_iv2_a''${a}.log"
              ml-dsa-87-kernel --validate "$a" "$IV2" "work/c00_iv2_a''${a}.hex"
            done

            TV1_GOT="$(head -n 32 work/c00_iv1_a3.hex | tr -d '\n ')"
            TV2_GOT="$(head -n 32 work/c00_iv2_a3.hex | tr -d '\n ')"
            test "$TV1_GOT" = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
            test "$TV2_GOT" = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"

            echo "=== Cross-Architecture & HARDEN_MASK=0x7F Bit-Exact Equivalence & CT Cycle Invariance ==="
            for a in 0 1 2 3 4 5 6; do
              cat "work/c7f_iv0_a''${a}.log"
              cat "work/r00_iv0_a''${a}.log"
              cat "work/r7f_iv0_a''${a}.log"
              cmp -s "work/c00_iv0_a''${a}.hex" "work/c7f_iv0_a''${a}.hex"
              cmp -s "work/c00_iv0_a''${a}.hex" "work/r00_iv0_a''${a}.hex"
              cmp -s "work/c00_iv0_a''${a}.hex" "work/r7f_iv0_a''${a}.hex"
            done
            for a in 3 4 5 6; do
              cmp -s "work/c00_iv1_a''${a}.hex" "work/c7f_iv1_a''${a}.hex"
              cmp -s "work/c00_iv2_a''${a}.hex" "work/c7f_iv2_a''${a}.hex"
              c0="$(cat "work/c7f_iv0_a''${a}.cyc")"
              c1="$(cat "work/c7f_iv1_a''${a}.cyc")"
              c2="$(cat "work/c7f_iv2_a''${a}.cyc")"
              echo "CIRCT HARDEN_MASK=0x7F algo ''${a} cycles across 3 IVs: ''${c0}, ''${c1}, ''${c2}"
              test "$c0" = "$c1"
              test "$c0" = "$c2"
            done
            for a in 3 4; do
              cmp -s "work/c00_iv1_a''${a}.hex" "work/r7f_iv1_a''${a}.hex"
              cmp -s "work/c00_iv2_a''${a}.hex" "work/r7f_iv2_a''${a}.hex"
              r0="$(cat "work/r7f_iv0_a''${a}.cyc")"
              r1="$(cat "work/r7f_iv1_a''${a}.cyc")"
              r2="$(cat "work/r7f_iv2_a''${a}.cyc")"
              echo "RV32IC HARDEN_MASK=0x7F algo ''${a} cycles across 3 IVs: ''${r0}, ''${r1}, ''${r2}"
              test "$r0" = "$r1"
              test "$r0" = "$r2"
            done

            echo "=== Glitch & Computational Fault-Sensor Lockout Assertions ==="
            for flog in work/fault_*.log; do
              cat "$flog"
              grep -q "FAULT SENSOR PASS" "$flog"
            done

            echo "=== RV32IC Stack Headroom Assertions (min_sp > image_end) ==="
            python3 - "${bitstreamRv32Default}/rom_stats.txt" "${bitstreamRv32Hardened}/rom_stats.txt" <<'PY'
            import glob
            import re
            import sys

            def get_end(path):
                text = open(path).read()
                return int(re.search(r"end=0x([0-9a-f]+)", text).group(1), 16)

            end_r00 = get_end(sys.argv[1])
            end_r7f = get_end(sys.argv[2])
            min_r00 = 0xFFFF
            min_r7f = 0xFFFF

            for p in sorted(glob.glob("work/r00_*.log")):
                sp = int(re.search(r"min_sp=0x([0-9a-f]+)", open(p).read()).group(1), 16)
                assert sp > end_r00, f"{p}: stack 0x{sp:x} <= end 0x{end_r00:x}"
                min_r00 = min(min_r00, sp)

            for p in sorted(glob.glob("work/r7f_*.log")):
                sp = int(re.search(r"min_sp=0x([0-9a-f]+)", open(p).read()).group(1), 16)
                assert sp > end_r7f, f"{p}: stack 0x{sp:x} <= end 0x{end_r7f:x}"
                min_r7f = min(min_r7f, sp)

            print(
                f"RV32IC stack headroom OK: default margin={min_r00 - end_r00} B "
                f"(min_sp=0x{min_r00:04x} > end=0x{end_r00:04x}), "
                f"hardened margin={min_r7f - end_r7f} B "
                f"(min_sp=0x{min_r7f:04x} > end=0x{end_r7f:04x})"
            )
            PY
            runHook postBuild
          '';

          installPhase = ''
            mkdir -p "$out"
            cp work/*.log "$out/"
          '';
        };
      in
      {
        formatter = treefmtBin;
        lib = { inherit mkBitstream; };

        packages = {
          default = bitstreamDefault;
          hardened = bitstreamHardened;
          rv32-default = bitstreamRv32Default;
          rv32-hardened = bitstreamRv32Hardened;
          rust-kernel = rustKernel;
        };

        checks = {
          bitstream-default = bitstreamDefault;
          bitstream-hardened = bitstreamHardened;
          bitstream-rv32-default = bitstreamRv32Default;
          bitstream-rv32-hardened = bitstreamRv32Hardened;
          formatting = formattingCheck;
          key-validity = keyValidityCheck;
          lint = lintCheck;
          rust-lint = rustLintCheck;
        };

        devShells.default = pkgs.mkShell {
          packages = [
            pkgs.cargo
            pkgs.cargo-deny
            pkgs.circt
            pkgs.clang-tools
            pkgs.clang
            pkgs.clippy
            pkgs.deadnix
            pkgs.dprint
            pkgs.icestorm
            pkgs.iverilog
            pkgs.llvm
            pkgs.nextpnr
            pkgs.nixfmt
            pkgs.python3
            pkgs.ruff
            pkgs.rustc
            pkgs.rustfmt
            pkgs.shellcheck
            pkgs.shfmt
            pkgs.statix
            pkgs.taplo
            treefmtBin
            pkgs.typos
            pkgs.verible
            pkgs.verilator
            pkgs.yosys
          ];
        };
      }
    );
}
