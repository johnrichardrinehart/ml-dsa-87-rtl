{
  description = "Compact 7-algorithm PQC and ECC key-generation core (CPU-free CIRCT and RV32IC+CIRCT) for Lattice iCE40UP5K-SG48";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      flake-utils,
      rust-overlay,
    }:
    flake-utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = import nixpkgs {
          inherit system;
          overlays = [ rust-overlay.overlays.default ];
        };
        llvmPkgs = pkgs.llvmPackages_latest;
        clangUnwrapped = "${llvmPkgs.clang-unwrapped}/bin/clang";

        rustToolchain = pkgs.rust-bin.stable.latest.default.override {
          extensions = [
            "clippy"
            "rust-src"
            "rustfmt"
          ];
        };
        rustPlatform = pkgs.makeRustPlatform {
          cargo = rustToolchain;
          rustc = rustToolchain;
        };

        verilator = (pkgs.verilator.override { inherit (llvmPkgs) stdenv; }).overrideAttrs {
          doCheck = false;
        };

        yosys = pkgs.yosys.overrideAttrs (old: {
          patches = (old.patches or [ ]) ++ [
            (pkgs.fetchpatch {
              name = "yosys-ice40-cells-sim-wall.patch";
              url = "https://github.com/johnrichardrinehart/yosys/commit/27326f5e575a4f670cb0b9621dbe20249b5a00ca.patch";
              hash = "sha256-y0wcxX51dYLIbsAs+GfXolrGepbaHVV4pBtoHKVuM5o=";
            })
          ];
          doCheck = false;
        });

        icestorm = pkgs.icestorm.overrideAttrs {
          version = "0-unstable-2026-12-27";
          src = pkgs.fetchFromGitHub {
            owner = "johnrichardrinehart";
            repo = "icestorm";
            rev = "3e976e5fe9deb5ca8bacdc3a05f498dc89ba8641";
            hash = "sha256-L81aiwGMYX41L8hD8PMbANFnQIzf3nzHNGsPPr76NJ8=";
          };
        };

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
            llvmPkgs.clang-tools
            pkgs.nixfmt
            pkgs.shfmt
            pkgs.taplo
            pkgs.verible
            rustToolchain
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

        rustKernel = rustPlatform.buildRustPackage {
          pname = "ml-dsa-87-kernel";
          version = "0.1.0";
          src = ./rust-kernel;
          cargoLock.lockFile = ./rust-kernel/Cargo.lock;
        };

        rustLintCheck = llvmPkgs.stdenv.mkDerivation {
          name = "ml-dsa-87-rtl-rust-lint-check";
          src = ./rust-kernel;
          inherit (rustKernel) cargoDeps;
          nativeBuildInputs = [
            pkgs.cargo-deny
            rustPlatform.cargoSetupHook
            rustToolchain
          ];
          buildPhase = ''
            runHook preBuild
            cargo clippy --offline --all-targets -- -D warnings
            cargo deny --offline check -D warnings bans licenses sources
            runHook postBuild
          '';
          installPhase = ''
            mkdir -p "$out"
          '';
        };

        cWarnFlags = pkgs.lib.escapeShellArgs [
          "-std=c23"
          "-Werror"
          "-Wall"
          "-Wextra"
          "-Wpedantic"
          "-Wconversion"
          "-Wsign-conversion"
          "-Wshadow"
          "-Wstrict-prototypes"
          "-Wundef"
          "-Wvla"
          "-fno-strict-overflow"
        ];
        cxxWarnFlags = pkgs.lib.escapeShellArgs [
          "-std=c++23"
          "-Werror"
          "-Wall"
          "-Wextra"
          "-Wpedantic"
          "-Wconversion"
          "-Wsign-conversion"
          "-Wshadow"
          "-Wundef"
        ];
        tidyChecks = "bugprone-*,cert-*,clang-analyzer-*,misc-*,performance-*,portability-*";
        verilatorMakeFlags = "CXX=clang++ LINK=clang++ VM_PARALLEL_BUILDS=1";
        verilatorSvFlags = pkgs.lib.escapeShellArgs [
          "--language"
          "1800-2023"
          "-Wall"
        ];
        verilatorCxxFlags = "-std=c++23 -O3";

        lintCheck = llvmPkgs.stdenv.mkDerivation {
          name = "ml-dsa-87-rtl-lint-check";
          src = self;
          hardeningDisable = [ "all" ];
          nativeBuildInputs = [
            llvmPkgs.clang-tools
            llvmPkgs.clang
            llvmPkgs.llvm
            pkgs.circt
            pkgs.deadnix
            pkgs.iverilog
            pkgs.shellcheck
            pkgs.statix
            pkgs.taplo
            pkgs.typos
            pkgs.verible
            rustKernel
            verilator
            yosys
          ];
          buildPhase = ''
            runHook preBuild
            HOME="$(mktemp -d)"
            export HOME
            TMP_LINT="$(mktemp -d)"

            forbidden_configs=(
              _typos.toml typos.toml .typos.toml
              .rules.verible_lint .verible.filelist
              .clang-tidy
              statix.toml .statix.toml
              .shellcheckrc
              clippy.toml .clippy.toml
            )
            for cfg in "''${forbidden_configs[@]}"; do
              if [[ -n "$(find . -name "$cfg" -print -quit)" ]]; then
                echo "Global linter config file is forbidden (use inline waivers): $cfg" >&2
                exit 1
              fi
            done
            if grep -nPq '^\s*"?[e]xcludes?"?\s*[:=]' treefmt.toml dprint.json; then
              echo "Global formatter/linter file exclusions are forbidden" >&2
              exit 1
            fi
            if grep -nPq '=\s*"([a]llow|[w]arn)"' rust-kernel/Cargo.toml; then
              echo "Global Cargo allow/warn lint overrides are forbidden (use inline attributes)" >&2
              exit 1
            fi
            if grep -nPq '^\s*([s]kip|[s]kip-tree|[i]gnore)\s*=' rust-kernel/deny.toml; then
              echo "Global cargo-deny skips or ignores are forbidden" >&2
              exit 1
            fi
            if grep -nPq '[-]Wno-|[-]-exclude|[e]xtend-exclude|[-]-rules|[-]-waiver_files|[t]idyChecks\s*=\s*"[^"]*,-|[s]hellcheck\s+disable' flake.nix scripts/*.sh; then
              echo "Global CLI linter exceptions or disabled rules are forbidden (use inline waivers)" >&2
              exit 1
            fi

            statix check .
            deadnix --fail .

            shopt -s globstar nullglob
            toml_files=( **/*.toml )
            if (( ''${#toml_files[@]} > 0 )); then
              taplo check "''${toml_files[@]}"
            fi
            typos --isolated .

            shellcheck --shell=bash scripts/*.sh

            for pcf in rtl/*.pcf; do
              if grep -Pq '\t|[ \t]+$' "$pcf"; then
                echo "Tab or trailing whitespace in $pcf" >&2
                exit 1
              fi
              if grep -Evq '^(#|$|set_io )' "$pcf"; then
                echo "Unexpected PCF directive in $pcf" >&2
                exit 1
              fi
            done

            ml-dsa-87-kernel --gen-golden "$TMP_LINT/golden"

            for cm in "-DHARDEN_MASK=0 -DMEM_TOP=8192u" "-DHARDEN_MASK=127 -DMEM_TOP=10240u"; do
              read -ra cm_args <<< "$cm"
              ${clangUnwrapped} \
                --target=riscv32-unknown-elf -march=rv32ic -mabi=ilp32 -mcmodel=medlow \
                -nostdinc -isystem "$(${clangUnwrapped} -print-resource-dir)/include" \
                -Oz -ffreestanding -fno-builtin -fomit-frame-pointer -fno-pic -fno-pie -mrelax \
                -msave-restore -mllvm -enable-machine-outliner \
                -ffixed-x24 -ffixed-x25 -ffixed-x26 -ffixed-x27 \
                -ffixed-x28 -ffixed-x29 -ffixed-x30 -ffixed-x31 \
                ${cWarnFlags} "''${cm_args[@]}" -c fw/keygen_fw.c -o "$TMP_LINT/fw.o"

              clang -O2 -DHOST_TEST -DGOLDEN_DIR="\"$TMP_LINT/golden\"" ${cWarnFlags} \
                -fsanitize=address,undefined -fno-sanitize-recover=all \
                "''${cm_args[@]}" fw/keygen_fw.c -o "$TMP_LINT/host_fw"
              "$TMP_LINT/host_fw"

              ${llvmPkgs.clang-tools}/bin/clang-tidy --warnings-as-errors='*' -checks='${tidyChecks}' \
                fw/keygen_fw.c -- -DHOST_TEST -DGOLDEN_DIR="\"$TMP_LINT/golden\"" ${cWarnFlags} "''${cm_args[@]}"
            done

            mkdir -p build
            ml-dsa-87-kernel --build-rom "$TMP_LINT/fw.o" build/fw_rom.hex \
              --mem-top 10240 --pad-to-mem-top --seed-in-regs \
              --fixed-ws-size 2164 --ws-base 0x02b0 > /dev/null

            for mlir in rtl/*.mlir; do
              if grep -Pq '\t|[ \t]+$' "$mlir"; then
                echo "Tab or trailing whitespace in $mlir" >&2
                exit 1
              fi
            done
            ml-dsa-87-kernel --gen-circt-core \
              --mem-words 1024 --ucode-words 1792 --harden-mask 127 \
              --out-data-rom build/circt_data_rom.hex \
              --out-ucode-rom build/circt_ucode_rom.hex \
              --out-mlir "$TMP_LINT/pqc_ecc_core.mlir" > /dev/null

            circt-opt rtl/crypto_alu.mlir \
              --verify-diagnostics \
              --lower-seq-to-sv \
              --hw-cleanup \
              --test-apply-lowering-options="options=disallowLocalVariables" \
              --prettify-verilog \
              --export-verilog -o /dev/null > "$TMP_LINT/crypto_alu.sv"
            circt-opt "$TMP_LINT/pqc_ecc_core.mlir" \
              --verify-diagnostics \
              --lower-seq-to-sv \
              --hw-cleanup \
              --test-apply-lowering-options="options=disallowLocalVariables" \
              --prettify-verilog \
              --export-verilog -o /dev/null > "$TMP_LINT/pqc_ecc_circt_core.sv"

            verible-verilog-lint rtl/*.sv

            JOBS="''${NIX_BUILD_CORES:-4}"
            CELLS_SIM="$(yosys-config --datdir)/ice40/cells_sim.v"
            iverilog -g2012 -t null "$CELLS_SIM"
            verilator --cc --build -j "$JOBS" -MAKEFLAGS "${verilatorMakeFlags}" \
              ${verilatorSvFlags} -O3 -CFLAGS "${verilatorCxxFlags}" \
              --Mdir "$TMP_LINT/vcells" "$CELLS_SIM"

            for vflags in \
              "-GUSE_RV32=0 -GMEM_WORDS=1024 -GUCODE_WORDS=1536 -GHARDEN_MASK=0" \
              "-GUSE_RV32=0 -GMEM_WORDS=1024 -GUCODE_WORDS=1792 -GHARDEN_MASK=127" \
              "-GUSE_RV32=1 -GMEM_WORDS=2048 -GHARDEN_MASK=0" \
              "-GUSE_RV32=1 -GMEM_WORDS=2560 -GHARDEN_MASK=127"; do
              read -ra vf_args <<< "$vflags"
              verilator --lint-only ${verilatorSvFlags} --top-module pqc_ecc_ice40 "''${vf_args[@]}" \
                "$TMP_LINT/crypto_alu.sv" "$TMP_LINT/pqc_ecc_circt_core.sv" rtl/tiny_rv32.sv rtl/pqc_ecc_ice40.sv
            done
            yosys -q -p \
              "read_verilog -lib +/ice40/cells_sim.v; \
               read_verilog -sv -DSYNTHESIS $TMP_LINT/crypto_alu.sv $TMP_LINT/pqc_ecc_circt_core.sv rtl/tiny_rv32.sv rtl/pqc_ecc_ice40.sv; \
               chparam -set USE_RV32 0 -set UCODE_WORDS 1792 -set HARDEN_MASK 127 pqc_ecc_ice40; \
               hierarchy -check -top pqc_ecc_ice40; proc; check -assert; scc -expect 0"
            yosys -q -p \
              "read_verilog -lib +/ice40/cells_sim.v; \
               read_verilog -sv -DSYNTHESIS $TMP_LINT/crypto_alu.sv $TMP_LINT/pqc_ecc_circt_core.sv rtl/tiny_rv32.sv rtl/pqc_ecc_ice40.sv; \
               chparam -set USE_RV32 1 -set MEM_WORDS 2560 -set HARDEN_MASK 127 -set ROM_HEX \"build/fw_rom.hex\" pqc_ecc_ice40; \
               hierarchy -check -top pqc_ecc_ice40; proc; check -assert; scc -expect 0"

            verilator --cc ${verilatorSvFlags} --top-module pqc_ecc_ice40 --Mdir "$TMP_LINT/vobj" \
              "$TMP_LINT/crypto_alu.sv" "$TMP_LINT/pqc_ecc_circt_core.sv" rtl/tiny_rv32.sv rtl/pqc_ecc_ice40.sv
            VROOT="$(verilator --getenv VERILATOR_ROOT)"
            for cxm in "" "-DPOST_PNR" "-DSIM_CPU_FREE"; do
              cxm_args=()
              if [[ -n "$cxm" ]]; then
                cxm_args=("$cxm")
              fi
              clang++ -c ${cxxWarnFlags} "''${cxm_args[@]}" \
                -isystem "$VROOT/include" -isystem "$VROOT/include/vltstd" -isystem "$TMP_LINT/vobj" \
                rtl/sim_main.cpp -o "$TMP_LINT/sim_main.o"
              ${llvmPkgs.clang-tools}/bin/clang-tidy --warnings-as-errors='*' -checks='${tidyChecks}' \
                rtl/sim_main.cpp -- ${cxxWarnFlags} "''${cxm_args[@]}" \
                -isystem "$VROOT/include" -isystem "$VROOT/include/vltstd" -isystem "$TMP_LINT/vobj"
            done
            runHook postBuild
          '';
          installPhase = ''
            mkdir -p "$out"
          '';
        };

        hdlSrc = pkgs.lib.fileset.toSource {
          root = ./.;
          fileset = pkgs.lib.fileset.unions [
            ./fw
            ./rtl
          ];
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
          llvmPkgs.stdenv.mkDerivation {
            pname = "pqc-ecc-ice40-${variant}";
            version = "0.2.0";
            src = hdlSrc;
            hardeningDisable = [ "all" ];
            nativeBuildInputs = [
              icestorm
              llvmPkgs.llvm
              pkgs.circt
              pkgs.nextpnr
              rustKernel
              yosys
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
                      -std=c23 -Oz -ffreestanding -fno-builtin -fomit-frame-pointer -fno-pic -fno-pie -mrelax \
                      -msave-restore -mllvm -enable-machine-outliner \
                      -ffixed-x24 -ffixed-x25 -ffixed-x26 -ffixed-x27 \
                      -ffixed-x28 -ffixed-x29 -ffixed-x30 -ffixed-x31 \
                      -DMEM_TOP=${toString memTop}u -DHARDEN_MASK=${toString hardenMask} \
                      -c fw/keygen_fw.c -o build/keygen_fw.o

                    ml-dsa-87-kernel --build-rom build/keygen_fw.o build/fw_rom.hex \
                      --mem-top ${toString memTop} --pad-to-mem-top --seed-in-regs \
                      --fixed-ws-size 2164 --ws-base 0x02b0 > build/rom_stats.txt
                    cat build/rom_stats.txt

                    ml-dsa-87-kernel --gen-circt-core \
                      --out-data-rom build/circt_data_rom.hex \
                      --out-ucode-rom build/circt_ucode_rom.hex \
                      --out-mlir build/pqc_ecc_core.mlir > /dev/null

                    circt-opt build/pqc_ecc_core.mlir \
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
                    ml-dsa-87-kernel --gen-circt-core \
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

        keyValidityCheck = llvmPkgs.stdenv.mkDerivation {
          name = "pqc-ecc-ice40-key-validity-check";
          src = hdlSrc;
          hardeningDisable = [ "all" ];
          nativeBuildInputs = [
            icestorm
            rustKernel
            verilator
            yosys
          ];

          buildPhase = ''
            runHook preBuild
            JOBS="''${NIX_BUILD_CORES:-4}"
            mkdir -p work/c00 work/c7f work/post_pnr

            echo "=== Post-P&R Area Superiority Assertions (CPU-Free CIRCT vs RV32IC) ==="
            ml-dsa-87-kernel --check-pnr \
              "${bitstreamDefault}/nextpnr.log" \
              "${bitstreamHardened}/nextpnr.log" \
              "${bitstreamRv32Default}/nextpnr.log" \
              "${bitstreamRv32Hardened}/nextpnr.log"

            cp "${bitstreamDefault}/crypto_alu.sv" work/crypto_alu.sv
            cp "${bitstreamDefault}/pqc_ecc_circt_core.sv" work/c00/pqc_ecc_circt_core.sv
            cp "${bitstreamDefault}/circt_data_rom.hex" work/circt_data_00.hex
            cp "${bitstreamDefault}/circt_ucode_rom.hex" work/circt_ucode_00.hex

            cp "${bitstreamHardened}/pqc_ecc_circt_core.sv" work/c7f/pqc_ecc_circt_core.sv
            cp "${bitstreamHardened}/circt_data_rom.hex" work/circt_data_7f.hex
            cp "${bitstreamHardened}/circt_ucode_rom.hex" work/circt_ucode_7f.hex

            cp "${bitstreamRv32Default}/fw_rom.hex" work/rv32_fw_00.hex
            cp "${bitstreamRv32Hardened}/fw_rom.hex" work/rv32_fw_7f.hex

            iceunpack "${bitstreamDefault}/pqc_ecc_ice40.bin" work/unpacked.asc
            icebox_vlog -d sg48 -p rtl/upduino_v3_1.pcf -c -n pqc_ecc_ice40 -s \
              work/unpacked.asc > work/post_pnr/pqc_ecc_ice40.v
            CELLS_SIM="$(yosys-config --datdir)/ice40/cells_sim.v"

            verilator --cc --exe --build -j "$JOBS" -MAKEFLAGS "${verilatorMakeFlags}" \
              ${verilatorSvFlags} -O3 \
              -CFLAGS "${verilatorCxxFlags} -DSIM_CPU_FREE -DMEM_WORDS_PARAM=1024" \
              --top-module pqc_ecc_ice40 \
              -GUSE_RV32=0 -GMEM_WORDS=1024 -GUCODE_WORDS=1536 -GHARDEN_MASK=0 \
              -GROM_HEX="\"work/circt_data_00.hex\"" -GUCODE_HEX="\"work/circt_ucode_00.hex\"" \
              --Mdir work/obj_c00 -o Vsim_c00 \
              work/crypto_alu.sv work/c00/pqc_ecc_circt_core.sv rtl/tiny_rv32.sv rtl/pqc_ecc_ice40.sv rtl/sim_main.cpp

            verilator --cc --exe --build -j "$JOBS" -MAKEFLAGS "${verilatorMakeFlags}" \
              ${verilatorSvFlags} -O3 \
              -CFLAGS "${verilatorCxxFlags} -DSIM_CPU_FREE -DMEM_WORDS_PARAM=1024" \
              --top-module pqc_ecc_ice40 \
              -GUSE_RV32=0 -GMEM_WORDS=1024 -GUCODE_WORDS=1792 -GHARDEN_MASK=127 \
              -GROM_HEX="\"work/circt_data_7f.hex\"" -GUCODE_HEX="\"work/circt_ucode_7f.hex\"" \
              --Mdir work/obj_c7f -o Vsim_c7f \
              work/crypto_alu.sv work/c7f/pqc_ecc_circt_core.sv rtl/tiny_rv32.sv rtl/pqc_ecc_ice40.sv rtl/sim_main.cpp

            verilator --cc --exe --build -j "$JOBS" -MAKEFLAGS "${verilatorMakeFlags}" \
              ${verilatorSvFlags} -O3 \
              -CFLAGS "${verilatorCxxFlags} -DMEM_WORDS_PARAM=2048" \
              --top-module pqc_ecc_ice40 \
              -GUSE_RV32=1 -GMEM_WORDS=2048 -GHARDEN_MASK=0 \
              -GROM_HEX="\"work/rv32_fw_00.hex\"" \
              --Mdir work/obj_r00 -o Vsim_r00 \
              work/crypto_alu.sv work/c00/pqc_ecc_circt_core.sv rtl/tiny_rv32.sv rtl/pqc_ecc_ice40.sv rtl/sim_main.cpp

            verilator --cc --exe --build -j "$JOBS" -MAKEFLAGS "${verilatorMakeFlags}" \
              ${verilatorSvFlags} -O3 \
              -CFLAGS "${verilatorCxxFlags} -DMEM_WORDS_PARAM=2560" \
              --top-module pqc_ecc_ice40 \
              -GUSE_RV32=1 -GMEM_WORDS=2560 -GHARDEN_MASK=127 \
              -GROM_HEX="\"work/rv32_fw_7f.hex\"" \
              --Mdir work/obj_r7f -o Vsim_r7f \
              work/crypto_alu.sv work/c00/pqc_ecc_circt_core.sv rtl/tiny_rv32.sv rtl/pqc_ecc_ice40.sv rtl/sim_main.cpp

            verilator --cc --exe --build -j "$JOBS" -MAKEFLAGS "${verilatorMakeFlags}" \
              ${verilatorSvFlags} -O3 \
              -CFLAGS "${verilatorCxxFlags} -DPOST_PNR" \
              --top-module pqc_ecc_ice40 \
              --Mdir work/obj_post_pnr -o Vsim_post_pnr \
              "$CELLS_SIM" work/post_pnr/pqc_ecc_ice40.v rtl/sim_main.cpp

            ml-dsa-87-kernel --gen-golden work/golden
            IV0="$(tr -d '\n ' < work/golden/seed.hex)"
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

            ./work/obj_c7f/Vsim_c7f --golden-dir work/golden --algo 3 --inject-glitch > work/fault_circt_glitch.log 2>&1 &
            pids+=($!)
            ./work/obj_c7f/Vsim_c7f --golden-dir work/golden --algo 4 --inject-math-fault 20000000 816 > work/fault_circt_ecc.log 2>&1 &
            pids+=($!)
            ./work/obj_c7f/Vsim_c7f --golden-dir work/golden --algo 0 --inject-math-fault 180000000 631 > work/fault_circt_dsa.log 2>&1 &
            pids+=($!)
            ./work/obj_r7f/Vsim_r7f --golden-dir work/golden --algo 3 --inject-glitch > work/fault_rv32_glitch.log 2>&1 &
            pids+=($!)
            ./work/obj_r7f/Vsim_r7f --golden-dir work/golden --algo 4 --inject-math-fault 25000000 455 > work/fault_rv32_ecc.log 2>&1 &
            pids+=($!)

            for a in 3 4; do
              ./work/obj_post_pnr/Vsim_post_pnr --algo "$a" --seed-hex "$IV0" \
                --dump-key "work/pnr_iv0_a''${a}.hex" > "work/pnr_iv0_a''${a}.log" 2>&1 &
              pids+=($!)
            done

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

            echo "=== Post-Bitstream Gate-Level (-Wall cells_sim.v) Key Equivalence ==="
            for a in 3 4; do
              cat "work/pnr_iv0_a''${a}.log"
              cmp -s "work/c00_iv0_a''${a}.hex" "work/pnr_iv0_a''${a}.hex"
            done

            echo "=== Glitch & Computational Fault-Sensor Lockout Assertions ==="
            for flog in work/fault_*.log; do
              cat "$flog"
              grep -q "FAULT SENSOR PASS" "$flog"
            done

            echo "=== RV32IC Stack Headroom Assertions (min_sp > image_end) ==="
            ml-dsa-87-kernel --check-stack \
              "${bitstreamRv32Default}/rom_stats.txt" \
              "${bitstreamRv32Hardened}/rom_stats.txt" \
              work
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

        devShells.default = pkgs.mkShell.override { inherit (llvmPkgs) stdenv; } {
          packages = [
            icestorm
            llvmPkgs.clang-tools
            llvmPkgs.clang
            llvmPkgs.llvm
            pkgs.cargo-deny
            pkgs.circt
            pkgs.deadnix
            pkgs.dprint
            pkgs.iverilog
            pkgs.nextpnr
            pkgs.nixfmt
            pkgs.shellcheck
            pkgs.shfmt
            pkgs.statix
            pkgs.taplo
            pkgs.typos
            pkgs.verible
            rustToolchain
            treefmtBin
            verilator
            yosys
          ];
        };
      }
    );
}
