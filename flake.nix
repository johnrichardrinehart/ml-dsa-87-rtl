{
  description = "Compact 7-algorithm PQC and ECC key-generation core (CIRCT + RV32IC) for Lattice iCE40UP5K-SG48";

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

            c_modes=( "-DSC_HARDENED=0" "-DSC_HARDENED=1" )
            if grep -q "HARDEN_MASK" fw/keygen_fw.c; then
              c_modes=( "-DHARDEN_MASK=0 -DMEM_TOP=8192u" "-DHARDEN_MASK=127 -DMEM_TOP=10240u" )
            fi
            for cm in "''${c_modes[@]}"; do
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

            sv_gen=( "$TMP_LINT/crypto_alu.sv" )
            if [[ -f rtl/pqc_ecc_core.mlir ]]; then
              circt-opt rtl/pqc_ecc_core.mlir \
                --verify-diagnostics \
                --lower-seq-to-sv \
                --hw-cleanup \
                --test-apply-lowering-options="options=disallowLocalVariables" \
                --prettify-verilog \
                --export-verilog -o /dev/null > "$TMP_LINT/pqc_ecc_circt_core.sv"
              sv_gen+=( "$TMP_LINT/pqc_ecc_circt_core.sv" )
            fi

            sv_hand=()
            for sv in rtl/*.sv; do
              if [[ "$sv" != *_circt.sv ]]; then
                sv_hand+=( "$sv" )
              fi
            done
            verible-verilog-lint --rules_config=.rules.verible_lint "''${sv_hand[@]}"

            if grep -q "USE_RV32" rtl/pqc_ecc_ice40.sv; then
              for vflags in \
                "-GUSE_RV32=0 -GMEM_WORDS=1024 -GUCODE_WORDS=1536 -GHARDEN_MASK=0" \
                "-GUSE_RV32=0 -GMEM_WORDS=1024 -GUCODE_WORDS=1792 -GHARDEN_MASK=127" \
                "-GUSE_RV32=1 -GMEM_WORDS=2048 -GHARDEN_MASK=0" \
                "-GUSE_RV32=1 -GMEM_WORDS=2560 -GHARDEN_MASK=127"; do
                # shellcheck disable=SC2086
                verilator --lint-only -Wall --top-module pqc_ecc_ice40 $vflags \
                  "''${sv_gen[@]}" rtl/tiny_rv32.sv rtl/pqc_ecc_ice40.sv
              done
              yosys -q -p \
                "read_verilog -lib +/ice40/cells_sim.v; \
                 read_verilog -sv -DSYNTHESIS ''${sv_gen[*]} rtl/tiny_rv32.sv rtl/pqc_ecc_ice40.sv; \
                 chparam -set USE_RV32 0 -set HARDEN_MASK 127 pqc_ecc_ice40; \
                 hierarchy -check -top pqc_ecc_ice40; proc; check -assert; scc -expect 0"
              yosys -q -p \
                "read_verilog -lib +/ice40/cells_sim.v; \
                 read_verilog -sv -DSYNTHESIS ''${sv_gen[*]} rtl/tiny_rv32.sv rtl/pqc_ecc_ice40.sv; \
                 chparam -set USE_RV32 1 -set MEM_WORDS 2048 -set HARDEN_MASK 127 pqc_ecc_ice40; \
                 hierarchy -check -top pqc_ecc_ice40; proc; check -assert; scc -expect 0"
            else
              for sc in "1'b0" "1'b1"; do
                verilator --lint-only -Wall --top-module pqc_ecc_ice40 -GSC_HARDENED="$sc" \
                  "''${sv_gen[@]}" rtl/tiny_rv32.sv rtl/pqc_ecc_ice40.sv
              done
              yosys -q -p \
                "read_verilog -lib +/ice40/cells_sim.v; \
                 read_verilog -sv -DSYNTHESIS ''${sv_gen[*]} rtl/tiny_rv32.sv rtl/pqc_ecc_ice40.sv; \
                 chparam -set SC_HARDENED 1 pqc_ecc_ice40; \
                 hierarchy -check -top pqc_ecc_ice40; proc; check -assert; scc -expect 0"
            fi

            verilator --cc --top-module pqc_ecc_ice40 --Mdir "$TMP_LINT/vobj" \
              "''${sv_gen[@]}" rtl/tiny_rv32.sv rtl/pqc_ecc_ice40.sv
            VROOT="$(verilator --getenv VERILATOR_ROOT)"
            cxx_modes=( "" "-DPOST_PNR" )
            if grep -q "SIM_CPU_FREE" rtl/sim_main.cpp; then
              cxx_modes+=( "-DSIM_CPU_FREE" )
            fi
            for cxm in "''${cxx_modes[@]}"; do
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
            scHardened ? false,
            memWords ? 2048,
          }:
          let
            scFlag = if scHardened then "1" else "0";
            memTop = memWords * 4;
            variant = if scHardened then "hardened" else "default";
          in
          pkgs.stdenv.mkDerivation {
            pname = "pqc-ecc-ice40-${variant}";
            version = "0.1.0";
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

              ${clangUnwrapped} \
                --target=riscv32-unknown-elf -march=rv32ic -mabi=ilp32 -mcmodel=medlow \
                -nostdinc -isystem "$(${clangUnwrapped} -print-resource-dir)/include" \
                -Oz -ffreestanding -fno-builtin -fomit-frame-pointer -fno-pic -fno-pie -mrelax \
                -msave-restore -mllvm -enable-machine-outliner \
                -ffixed-x24 -ffixed-x25 -ffixed-x26 -ffixed-x27 \
                -ffixed-x28 -ffixed-x29 -ffixed-x30 -ffixed-x31 \
                -DMEM_TOP=${toString memTop}u -DSC_HARDENED=${scFlag} \
                -c fw/keygen_fw.c -o build/keygen_fw.o

              python3 fw/build_rom.py build/keygen_fw.o build/fw_rom.hex \
                --mem-top ${toString memTop} --pad-to-mem-top --seed-in-regs \
                --fixed-ws-size 2128 --ws-base 0x0280 > build/rom_stats.txt
              cat build/rom_stats.txt

              circt-opt rtl/crypto_alu.mlir \
                --lower-seq-to-sv \
                --hw-cleanup \
                --test-apply-lowering-options="options=disallowLocalVariables" \
                --prettify-verilog \
                --export-verilog -o /dev/null > build/crypto_alu.sv

              yosys -q -l build/yosys.log -p \
                "read_verilog -sv build/crypto_alu.sv rtl/tiny_rv32.sv rtl/pqc_ecc_ice40.sv; \
                 chparam -set MEM_WORDS ${toString memWords} -set SC_HARDENED ${scFlag} -set ROM_HEX \"build/fw_rom.hex\" pqc_ecc_ice40; \
                 synth_ice40 -top pqc_ecc_ice40 -json build/pqc_ecc_ice40.json"

              nextpnr-ice40 --up5k --package sg48 --pcf rtl/upduino_v3_1.pcf \
                --json build/pqc_ecc_ice40.json --asc build/pqc_ecc_ice40.asc > build/nextpnr.log 2>&1

              grep -q "PASS at 12.00 MHz" build/nextpnr.log
              grep -q "ICESTORM_DSP:[[:space:]]*0/" build/nextpnr.log

              icepack build/pqc_ecc_ice40.asc build/pqc_ecc_ice40.bin
              test -s build/pqc_ecc_ice40.bin
              runHook postBuild
            '';

            installPhase = ''
              runHook preInstall
              mkdir -p "$out"
              cp build/pqc_ecc_ice40.bin "$out/"
              cp build/pqc_ecc_ice40.asc "$out/"
              cp build/fw_rom.hex "$out/"
              cp build/crypto_alu.sv "$out/"
              cp build/rom_stats.txt "$out/"
              cp build/yosys.log "$out/"
              cp build/nextpnr.log "$out/"
              runHook postInstall
            '';
          };

        bitstreamDefault = mkBitstream {
          scHardened = false;
          memWords = 2048;
        };
        bitstreamHardened = mkBitstream {
          scHardened = true;
          memWords = 2048;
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
            mkdir -p work

            cp "${bitstreamDefault}/fw_rom.hex" work/fw_default.hex
            cp "${bitstreamHardened}/fw_rom.hex" work/fw_hardened.hex
            cp "${bitstreamDefault}/crypto_alu.sv" work/crypto_alu.sv

            verilator --cc --exe --build -j "$JOBS" -Wall -O3 -CFLAGS "-O3 -DMEM_WORDS_PARAM=2048" \
              --top-module pqc_ecc_ice40 \
              -GSC_HARDENED=1\'b0 -GROM_HEX="\"work/fw_default.hex\"" \
              --Mdir work/obj_default -o Vsim_default \
              work/crypto_alu.sv rtl/tiny_rv32.sv rtl/pqc_ecc_ice40.sv rtl/sim_main.cpp

            verilator --cc --exe --build -j "$JOBS" -Wall -O3 -CFLAGS "-O3 -DMEM_WORDS_PARAM=2048" \
              --top-module pqc_ecc_ice40 \
              -GSC_HARDENED=1\'b1 -GROM_HEX="\"work/fw_hardened.hex\"" \
              --Mdir work/obj_hardened -o Vsim_hardened \
              work/crypto_alu.sv rtl/tiny_rv32.sv rtl/pqc_ecc_ice40.sv rtl/sim_main.cpp

            IV0="$(tr -d '\n ' < rtl/golden/seed.hex)"
            IV1="9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
            IV2="4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"

            pids=()
            for a in 0 1 2 3 4 5 6; do
              ./work/obj_default/Vsim_default --algo "$a" --seed-hex "$IV0" \
                --dump-key "work/def_iv0_a''${a}.hex" > "work/def_iv0_a''${a}.log" 2>&1 &
              pids+=($!)
              ./work/obj_default/Vsim_default --algo "$a" --seed-hex "$IV1" \
                --dump-key "work/def_iv1_a''${a}.hex" > "work/def_iv1_a''${a}.log" 2>&1 &
              pids+=($!)
            done

            for a in 0 3 4 5 6; do
              ./work/obj_default/Vsim_default --algo "$a" --seed-hex "$IV2" \
                --dump-key "work/def_iv2_a''${a}.hex" > "work/def_iv2_a''${a}.log" 2>&1 &
              pids+=($!)
            done

            for a in 0 1 2 3 4 5 6; do
              ./work/obj_hardened/Vsim_hardened --algo "$a" --seed-hex "$IV0" \
                --dump-key "work/sc1_iv0_a''${a}.hex" --cycles-out "work/sc1_iv0_a''${a}.cyc" \
                > "work/sc1_iv0_a''${a}.log" 2>&1 &
              pids+=($!)
            done
            for a in 3 4 5 6; do
              ./work/obj_hardened/Vsim_hardened --algo "$a" --seed-hex "$IV1" \
                --dump-key "work/sc1_iv1_a''${a}.hex" --cycles-out "work/sc1_iv1_a''${a}.cyc" \
                > "work/sc1_iv1_a''${a}.log" 2>&1 &
              pids+=($!)
              ./work/obj_hardened/Vsim_hardened --algo "$a" --seed-hex "$IV2" \
                --dump-key "work/sc1_iv2_a''${a}.hex" --cycles-out "work/sc1_iv2_a''${a}.cyc" \
                > "work/sc1_iv2_a''${a}.log" 2>&1 &
              pids+=($!)
            done

            for pid in "''${pids[@]}"; do
              wait "$pid"
            done

            echo "=== Algebraic & Curve-Point Key Validity Assertions ==="
            for a in 0 1 2 3 4 5 6; do
              cat "work/def_iv0_a''${a}.log"
              ml-dsa-87-kernel --validate "$a" "$IV0" "work/def_iv0_a''${a}.hex"
              cat "work/def_iv1_a''${a}.log"
              ml-dsa-87-kernel --validate "$a" "$IV1" "work/def_iv1_a''${a}.hex"
            done
            for a in 0 3 4 5 6; do
              cat "work/def_iv2_a''${a}.log"
              ml-dsa-87-kernel --validate "$a" "$IV2" "work/def_iv2_a''${a}.hex"
            done

            TV1_GOT="$(head -n 32 work/def_iv1_a3.hex | tr -d '\n ')"
            TV2_GOT="$(head -n 32 work/def_iv2_a3.hex | tr -d '\n ')"
            test "$TV1_GOT" = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
            test "$TV2_GOT" = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"

            echo "=== Side-Channel Hardened Equivalence & Cycle-Invariance Assertions ==="
            for a in 0 1 2 3 4 5 6; do
              cat "work/sc1_iv0_a''${a}.log"
              cmp -s "work/def_iv0_a''${a}.hex" "work/sc1_iv0_a''${a}.hex"
              ml-dsa-87-kernel --validate "$a" "$IV0" "work/sc1_iv0_a''${a}.hex"
            done
            for a in 3 4 5 6; do
              cmp -s "work/def_iv1_a''${a}.hex" "work/sc1_iv1_a''${a}.hex"
              cmp -s "work/def_iv2_a''${a}.hex" "work/sc1_iv2_a''${a}.hex"
              c0="$(cat "work/sc1_iv0_a''${a}.cyc")"
              c1="$(cat "work/sc1_iv1_a''${a}.cyc")"
              c2="$(cat "work/sc1_iv2_a''${a}.cyc")"
              echo "SC_HARDENED=1 algo ''${a} cycles across 3 distinct secret IVs: ''${c0}, ''${c1}, ''${c2}"
              test "$c0" = "$c1"
              test "$c0" = "$c2"
            done

            echo "=== Stack Headroom Assertions (min_sp > image_end) ==="
            python3 - "${bitstreamDefault}/rom_stats.txt" "${bitstreamHardened}/rom_stats.txt" <<'PY'
            import glob
            import re
            import sys

            def get_end(path):
                text = open(path).read()
                return int(re.search(r"end=0x([0-9a-f]+)", text).group(1), 16)

            end_def = get_end(sys.argv[1])
            end_sc1 = get_end(sys.argv[2])
            min_def = 0xFFFF
            min_sc1 = 0xFFFF

            for p in sorted(glob.glob("work/def_*.log")):
                sp = int(re.search(r"min_sp=0x([0-9a-f]+)", open(p).read()).group(1), 16)
                assert sp > end_def, f"{p}: stack 0x{sp:x} <= end 0x{end_def:x}"
                min_def = min(min_def, sp)

            for p in sorted(glob.glob("work/sc1_*.log")):
                sp = int(re.search(r"min_sp=0x([0-9a-f]+)", open(p).read()).group(1), 16)
                assert sp > end_sc1, f"{p}: stack 0x{sp:x} <= end 0x{end_sc1:x}"
                min_sc1 = min(min_sc1, sp)

            print(
                f"Stack headroom OK: default margin={min_def - end_def} B "
                f"(min_sp=0x{min_def:04x} > end=0x{end_def:04x}), "
                f"hardened margin={min_sc1 - end_sc1} B "
                f"(min_sp=0x{min_sc1:04x} > end=0x{end_sc1:04x})"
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
          rust-kernel = rustKernel;
        };

        checks = {
          bitstream-default = bitstreamDefault;
          bitstream-hardened = bitstreamHardened;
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
