{
  description = "ML-DSA-87 (FIPS 204) to RTL synthesis";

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
        hasRustKernel = builtins.pathExists ./rust-kernel/Cargo.toml;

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

            if [[ -f fw/keygen_fw.c ]]; then
              c_modes=( "" )
              if grep -q "HARDEN_MASK" fw/keygen_fw.c; then
                c_modes=( "-DHARDEN_MASK=0 -DMEM_TOP=8192u" "-DHARDEN_MASK=127 -DMEM_TOP=10240u" )
              elif grep -q "SC_HARDENED" fw/keygen_fw.c; then
                c_modes=( "-DSC_HARDENED=0" "-DSC_HARDENED=1" )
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
            fi

            if [[ -f rtl/crypto_alu.mlir && -f rtl/pqc_ecc_ice40.sv ]]; then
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
              elif grep -q "SC_HARDENED" rtl/pqc_ecc_ice40.sv; then
                for sc in "1'b0" "1'b1"; do
                  verilator --lint-only -Wall --top-module pqc_ecc_ice40 -GSC_HARDENED="$sc" \
                    "''${sv_gen[@]}" rtl/tiny_rv32.sv rtl/pqc_ecc_ice40.sv
                done
                yosys -q -p \
                  "read_verilog -lib +/ice40/cells_sim.v; \
                   read_verilog -sv -DSYNTHESIS ''${sv_gen[*]} rtl/tiny_rv32.sv rtl/pqc_ecc_ice40.sv; \
                   chparam -set SC_HARDENED 1 pqc_ecc_ice40; \
                   hierarchy -check -top pqc_ecc_ice40; proc; check -assert; scc -expect 0"
              else
                verilator --lint-only -Wall --top-module pqc_ecc_ice40 \
                  "''${sv_gen[@]}" rtl/tiny_rv32.sv rtl/pqc_ecc_ice40.sv
                yosys -q -p \
                  "read_verilog -lib +/ice40/cells_sim.v; \
                   read_verilog -sv -DSYNTHESIS ''${sv_gen[*]} rtl/tiny_rv32.sv rtl/pqc_ecc_ice40.sv; \
                   hierarchy -check -top pqc_ecc_ice40; proc; check -assert; scc -expect 0"
              fi

              if [[ -f rtl/sim_main.cpp ]]; then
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
              fi
            fi
            runHook postBuild
          '';
          installPhase = ''
            mkdir -p "$out"
          '';
        };

        rustKernel =
          if hasRustKernel then
            pkgs.rustPlatform.buildRustPackage {
              pname = "ml-dsa-87-kernel";
              version = "0.1.0";
              src = ./rust-kernel;
              cargoLock.lockFile = ./rust-kernel/Cargo.lock;
            }
          else
            null;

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
      in
      {
        formatter = treefmtBin;

        checks = {
          formatting = formattingCheck;
          lint = lintCheck;
        }
        // pkgs.lib.optionalAttrs hasRustKernel {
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
