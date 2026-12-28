{
  description = "Compact 7-algorithm PQC and ECC key-generation core across open-toolchain FPGAs and open-PDK ASICs";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    nixpkgs-eda.url = "github:NixOS/nixpkgs/6aa7b2cef3e53e8098d6f01a7dc8f54b350f4957";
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
      nixpkgs-eda,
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
        pkgsEda = import nixpkgs-eda {
          inherit system;
          overlays = [
            (_final: prev: {
              pdk-ciel = prev.pdk-ciel.overridePythonAttrs (old: {
                pythonRelaxDeps = (old.pythonRelaxDeps or [ ]) ++ [ "click" ];
              });
              librelane = prev.librelane.overridePythonAttrs (old: {
                pythonRelaxDeps = (old.pythonRelaxDeps or [ ]) ++ [ "click" ];
                doCheck = false;
              });
            })
          ];
        };
        inherit (pkgsEda) librelane;
        orfsPython = pkgsEda.python3.withPackages (ps: [
          ps.klayout
          ps.pyyaml
        ]);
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
              name = "ice40-cells-sim-genunnamed.patch";
              url = "https://github.com/johnrichardrinehart/yosys/commit/9bb16ee29c4d8840c0ab9d504e2cbf8a731a94a6.patch";
              hash = "sha256-gTKG5KWaPDQQvDYtCPXskK4JFAlL16ZHYmauRocJy6o=";
            })
            (pkgs.fetchpatch {
              name = "ice40-cells-sim-mac16-widthexpand.patch";
              url = "https://github.com/johnrichardrinehart/yosys/commit/63ce56590062a918ea42dd120e2a6e13ec7e0d3e.patch";
              hash = "sha256-0mTXmvGwI3NT+DAuTUPB15R4zDgMjL8Y4NgLeKGr7/Y=";
            })
            (pkgs.fetchpatch {
              name = "ice40-cells-sim-spram-multidriven.patch";
              url = "https://github.com/johnrichardrinehart/yosys/commit/a9c23b5c25d6f19230e090d23fc1ab190f963179.patch";
              hash = "sha256-Dw5H7I8LKP0w/PMTa4RaXSejr6VBnhT5wY59xiXXCP8=";
            })
            (pkgs.fetchpatch {
              name = "ice40-cells-sim-lc-procassinit.patch";
              url = "https://github.com/johnrichardrinehart/yosys/commit/fc3efed322b6636247ca65eeac78ba3b53bd8ef6.patch";
              hash = "sha256-NKwU9AVvxLBNZGRHlJqvY0pTP6jQhBQt5Lo9zP0kRWg=";
            })
            (pkgs.fetchpatch {
              name = "ice40-cells-sim-sb-io-tristate-clken.patch";
              url = "https://github.com/johnrichardrinehart/yosys/commit/4f2fa90ebb086aecd5323ed686217d77521a6f09.patch";
              hash = "sha256-K14/2/xCWNNNoqY0n9C/Oru2ZDq2JwbLiwiV6sMC2lc=";
            })
            (pkgs.fetchpatch {
              name = "ice40-cells-sim-combdly.patch";
              url = "https://github.com/johnrichardrinehart/yosys/commit/141b48cfa46f8a394da96253f354c03e64c4224b.patch";
              hash = "sha256-/DNVIPAHFQXB4nsKmptQO3c9SRRC8qcr0k+0ta/qVf4=";
            })
            (pkgs.fetchpatch {
              name = "ice40-cells-sim-unused-signals.patch";
              url = "https://github.com/johnrichardrinehart/yosys/commit/1cf2eb8013cdeadcbde4604334097e7419191a72.patch";
              hash = "sha256-5I3b/jtv3dXbmqUNW5ZRV1ESHeIdYZ1vECpxGF7Ps9o=";
            })
            (pkgs.fetchpatch {
              name = "ice40-cells-sim-blackbox-lint.patch";
              url = "https://github.com/johnrichardrinehart/yosys/commit/0d801b60600c2a85e5d18603e7a903c6a0459535.patch";
              hash = "sha256-BwI7zhjycXCq5O5wlQY1AdWQHZ5ocO8yNF2ttccw98M=";
            })
            (pkgs.fetchpatch {
              name = "ice40-cells-sim-lib-file-lint.patch";
              url = "https://github.com/johnrichardrinehart/yosys/commit/abb2bad884aac58bd61a805d4757c5affe79e3c0.patch";
              hash = "sha256-l4nXVP51add2o3FVMj8YYUZQTBLq/OcbHU5EcIsdrJI=";
            })
          ];
          doCheck = false;
        });

        icestorm = pkgs.icestorm.overrideAttrs {
          version = "0-unstable-2026-12-27";
          src = pkgs.applyPatches {
            name = "icestorm-wall-patched-src";
            src = pkgs.fetchFromGitHub {
              owner = "YosysHQ";
              repo = "icestorm";
              rev = "3e2956fe3bb7d216d3e796a3ad5e8e122b7ae1a7";
              hash = "sha256-YNx0Koz1mA5+cycdmfArSkLUZZFmZIuJS/s9qRpp7KA=";
            };
            patches = [
              (pkgs.fetchpatch {
                name = "icebox-vlog-timescale.patch";
                url = "https://github.com/johnrichardrinehart/icestorm/commit/715b113bd389a202908ed2fbdcea0ccb2977169b.patch";
                hash = "sha256-6LmhYEGpMjNm8lVq664i60w6dKKMsy0ubIHaYZ5iTvI=";
              })
              (pkgs.fetchpatch {
                name = "icebox-vlog-ramt-orphan-open-nets.patch";
                url = "https://github.com/johnrichardrinehart/icestorm/commit/a96f94b0b85aa379ab17aee62b2dea4e37cc05c8.patch";
                hash = "sha256-snlJrK8LO9gqbUTgXxP7oEMKX4X98Fg+k8se2k+PGgc=";
              })
              (pkgs.fetchpatch {
                name = "icebox-vlog-ansi-port-redecl.patch";
                url = "https://github.com/johnrichardrinehart/icestorm/commit/0805b3c747e0be99789679551751a40e5276ef7b.patch";
                hash = "sha256-NerHn6SjTXNkPIoi/ORcHeK3fCCZJAhhM9cu3vjnY7M=";
              })
              (pkgs.fetchpatch {
                name = "icebox-vlog-procassinit.patch";
                url = "https://github.com/johnrichardrinehart/icestorm/commit/80be6f38b91db4fdb4775f4319711a8c810ac022.patch";
                hash = "sha256-fGCICO92xphZ/mSD2RHgcPjq458twdIH7WDN3Yi7WQs=";
              })
              (pkgs.fetchpatch {
                name = "icebox-vlog-unused-nets.patch";
                url = "https://github.com/johnrichardrinehart/icestorm/commit/30a25878e28b5f5c5f4289bb68f6483a8849ca85.patch";
                hash = "sha256-j8jFrigM4qYs1rOK1LYQ1FomJywVn73vyWA8RNX3Joo=";
              })
            ];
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
            for sram_kind in behavioral sky130 gf180mcu ihp nangate45 asap7; do
              ml-dsa-87-kernel --gen-circt-core \
                --mem-words 1024 --ucode-words 1792 --harden-mask 127 \
                --asic-sram-kind "$sram_kind" --emit-asic-sram-bb \
                --out-asic-sv-dir "$TMP_LINT/asic_$sram_kind" > /dev/null
              verible-verilog-lint "$TMP_LINT/asic_$sram_kind"/*.sv
              for ahm in 0 127; do
                verilator --lint-only ${verilatorSvFlags} --top-module pqc_ecc_asic \
                  -GHARDEN_MASK="$ahm" \
                  "$TMP_LINT/asic_$sram_kind"/*.sv "$TMP_LINT/pqc_ecc_circt_core.sv" rtl/pqc_ecc_asic.sv
              done
              yosys -q -p \
                "read_verilog -sv -DSYNTHESIS $TMP_LINT/asic_$sram_kind/*.sv $TMP_LINT/pqc_ecc_circt_core.sv rtl/pqc_ecc_asic.sv; \
                 chparam -set HARDEN_MASK 127 pqc_ecc_asic; \
                 hierarchy -check -top pqc_ecc_asic; proc; check -assert; scc -expect 0"
            done
            verilator --cc ${verilatorSvFlags} --top-module pqc_ecc_asic --Mdir "$TMP_LINT/vobj_asic" \
              "$TMP_LINT/asic_behavioral"/*.sv "$TMP_LINT/pqc_ecc_circt_core.sv" rtl/pqc_ecc_asic.sv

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
            for acxm in "-DASIC_TOP -DSIM_CPU_FREE" "-DASIC_TOP -DPOST_PNR"; do
              read -ra acxm_args <<< "$acxm"
              clang++ -c ${cxxWarnFlags} "''${acxm_args[@]}" \
                -isystem "$VROOT/include" -isystem "$VROOT/include/vltstd" -isystem "$TMP_LINT/vobj_asic" \
                rtl/sim_main.cpp -o "$TMP_LINT/sim_main_asic.o"
              ${llvmPkgs.clang-tools}/bin/clang-tidy --warnings-as-errors='*' -checks='${tidyChecks}' \
                rtl/sim_main.cpp -- ${cxxWarnFlags} "''${acxm_args[@]}" \
                -isystem "$VROOT/include" -isystem "$VROOT/include/vltstd" -isystem "$TMP_LINT/vobj_asic"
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
            pnamePrefix ? "pqc-ecc-ice40",
            deviceFlag ? "--up5k",
            packageName ? "sg48",
            pcfFile ? "rtl/upduino_v3_1.pcf",
            allowUnconstrained ? false,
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
            pnrPinArgs = pkgs.lib.escapeShellArgs (
              [
                deviceFlag
                "--package"
                packageName
              ]
              ++ pkgs.lib.optionals (pcfFile != null) [
                "--pcf"
                pcfFile
              ]
              ++ pkgs.lib.optionals allowUnconstrained [ "--pcf-allow-unconstrained" ]
            );
          in
          llvmPkgs.stdenv.mkDerivation {
            pname = "${pnamePrefix}-${variant}";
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

              nextpnr-ice40 ${pnrPinArgs} \
                --json build/pqc_ecc_ice40.json --asc build/pqc_ecc_ice40.asc > build/nextpnr.log 2>&1

              grep -q "PASS at 12.00 MHz" build/nextpnr.log
              ${
                if deviceFlag == "--up5k" || deviceFlag == "--u2k" || deviceFlag == "--u4k" then
                  ''
                    grep -q "ICESTORM_DSP:[[:space:]]*0/" build/nextpnr.log
                  ''
                else
                  ""
              }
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

        fpgaIce5lp2k = mkBitstream {
          pnamePrefix = "pqc-ecc-ice5lp2k";
          deviceFlag = "--u2k";
          packageName = "sg48";
        };
        fpgaIce5lp2kHardened = mkBitstream {
          pnamePrefix = "pqc-ecc-ice5lp2k";
          deviceFlag = "--u2k";
          packageName = "sg48";
          hardenMask = 127;
        };
        fpgaIce40lp1k = mkBitstream {
          pnamePrefix = "pqc-ecc-ice40lp1k";
          deviceFlag = "--lp1k";
          packageName = "cm81";
          pcfFile = null;
          allowUnconstrained = true;
        };
        fpgaIce40hx1k = mkBitstream {
          pnamePrefix = "pqc-ecc-ice40hx1k";
          deviceFlag = "--hx1k";
          packageName = "vq100";
          pcfFile = null;
          allowUnconstrained = true;
        };

        fpgaGowinGw1n4 = llvmPkgs.stdenv.mkDerivation {
          pname = "pqc-ecc-gowin-gw1n4-default";
          version = "0.2.0";
          src = hdlSrc;
          hardeningDisable = [ "all" ];
          nativeBuildInputs = [
            pkgs.circt
            pkgs.nextpnr
            pkgs.python3Packages.apycula
            rustKernel
            yosys
          ];
          buildPhase = ''
            runHook preBuild
            mkdir -p build
            circt-opt rtl/crypto_alu.mlir \
              --lower-seq-to-sv --hw-cleanup \
              --test-apply-lowering-options="options=disallowLocalVariables" \
              --prettify-verilog --export-verilog -o /dev/null > build/crypto_alu.sv
            ml-dsa-87-kernel --gen-circt-core \
              --mem-words 1024 --ucode-words 1536 --harden-mask 0 \
              --out-data-rom build/circt_data_rom.hex \
              --out-ucode-rom build/circt_ucode_rom.hex \
              --out-mlir build/pqc_ecc_core.mlir > build/rom_stats.txt
            circt-opt build/pqc_ecc_core.mlir \
              --lower-seq-to-sv --hw-cleanup \
              --test-apply-lowering-options="options=disallowLocalVariables" \
              --prettify-verilog --export-verilog -o /dev/null > build/pqc_ecc_circt_core.sv
            yosys -q -l build/yosys.log -p \
              "read_verilog -sv -DSYNTHESIS build/crypto_alu.sv build/pqc_ecc_circt_core.sv rtl/tiny_rv32.sv rtl/pqc_ecc_ice40.sv; \
               chparam -set USE_RV32 0 -set MEM_WORDS 1024 -set UCODE_WORDS 1536 -set HARDEN_MASK 0 -set ROM_HEX \"build/circt_data_rom.hex\" -set UCODE_HEX \"build/circt_ucode_rom.hex\" pqc_ecc_ice40; \
               synth_gowin -top pqc_ecc_ice40 -json build/pqc_ecc_gowin.json"
            nextpnr-himbaechel \
              --json build/pqc_ecc_gowin.json \
              --write build/pqc_ecc_gowin_routed.json \
              --device GW1N-LV4QN48C6/I5 \
              --vopt family=GW1N-4 \
              --vopt cst=rtl/gowin_gw1n4_qn48.cst \
              --freq 27 > build/nextpnr.log 2>&1
            grep -q "PASS at 27.00 MHz" build/nextpnr.log
            gowin_pack -d GW1N-4 -o build/pqc_ecc_gowin.fs build/pqc_ecc_gowin_routed.json
            test -s build/pqc_ecc_gowin.fs
            runHook postBuild
          '';
          installPhase = ''
            mkdir -p "$out"
            cp build/pqc_ecc_gowin.fs build/yosys.log build/nextpnr.log build/rom_stats.txt "$out/"
          '';
        };

        mkCielPdk =
          {
            name,
            baseUrl,
            archives,
            postUnpack ? "",
          }:
          let
            fetched = map (
              a:
              pkgs.fetchurl {
                url = "${baseUrl}/${a.file}";
                inherit (a) hash;
              }
            ) archives;
          in
          pkgs.runCommand name
            {
              nativeBuildInputs = [
                pkgs.gnutar
                pkgs.zstd
              ];
            }
            ''
              mkdir -p "$out"
              ${pkgs.lib.concatMapStringsSep "\n" (tarball: ''
                tar --zstd -xf "${tarball}" -C "$out"
              '') fetched}
              ${postUnpack}
            '';

        pdkSky130 = mkCielPdk {
          name = "open-pdk-sky130-8afc8346a57f";
          baseUrl = "https://github.com/fossi-foundation/ciel-releases/releases/download/sky130-8afc8346a57fe1ab7934ba5a6056ea8b43078e71";
          archives = [
            {
              file = "common.tar.zst";
              hash = "sha256-vopUg0H9kXevnkYa17T92Jr74D26aNxC0VUyH9w/hr8=";
            }
            {
              file = "sky130_fd_sc_hd.tar.zst";
              hash = "sha256-FwR1Bc//MIQb9TlguMv558ebKju7Lr7AuyVOtEHkzh4=";
            }
            {
              file = "sky130_fd_io.tar.zst";
              hash = "sha256-dPtILLqQxGRSf8FHFlHP95a7o39IPCW9uFTavm69WBI=";
            }
            {
              file = "sky130_fd_pr.tar.zst";
              hash = "sha256-DOTQNwGnUO4NaX0DU2yy4+yJyMf0yjfRp3NtVGh0+uY=";
            }
            {
              file = "sky130_ml_xx_hd.tar.zst";
              hash = "sha256-z4ESMwyj2TKMDvHKKM1x04T/DHvrsL8uc1uJ9xayu90=";
            }
            {
              file = "sky130_sram_macros.tar.zst";
              hash = "sha256-uX1Nv+NyUw/1ZX445MzebS21Fj1ePEn/WzlPx2auX80=";
            }
          ];
        };

        pdkGf180mcu = mkCielPdk {
          name = "open-pdk-gf180mcu-54435919abff";
          baseUrl = "https://github.com/fossi-foundation/ciel-releases/releases/download/gf180mcu-54435919abffb937387ec956209f9cf5fd2dfbee";
          archives = [
            {
              file = "common.tar.zst";
              hash = "sha256-4dMYVcfen1qnOgG2ooi3L3SjM4yq0nEbeo/NAPXWMWI=";
            }
            {
              file = "gf180mcu_fd_sc_mcu7t5v0.tar.zst";
              hash = "sha256-3KywiPkdcaOZpzPgzadJqlrTx+xB0VsswyhW05zb5ng=";
            }
            {
              file = "gf180mcu_fd_sc_mcu9t5v0.tar.zst";
              hash = "sha256-lsed7jJCgwDzlsbIafs28TKJhojuN1WYJUNsbRxcM3g=";
            }
            {
              file = "gf180mcu_fd_io.tar.zst";
              hash = "sha256-WHXov9f2oS/PJtLNYdu8AEPovS3pmXRfxCUmE6wQoxQ=";
            }
            {
              file = "gf180mcu_fd_pr.tar.zst";
              hash = "sha256-hqb/2q0imu848AXdvypGcnR3Q9KaUY45MIHOlr6F+Sk=";
            }
            {
              file = "gf180mcu_fd_ip_sram.tar.zst";
              hash = "sha256-eZcmPsZ5jG3Xjf8N8nY2k+GfB69PaqrH/HKZcCrK+4o=";
            }
          ];
        };

        pdkIhpSg13 = mkCielPdk {
          name = "open-pdk-ihp-sg13-e73adb404573";
          baseUrl = "https://github.com/fossi-foundation/ciel-releases/releases/download/ihp-sg13-e73adb4045731ddec21634146d536380057f6a26";
          archives = [
            {
              file = "common.tar.zst";
              hash = "sha256-kXcGGoLSAjILL2uIWUc6cTvqv9cgUS/ASUCCCHTbCAg=";
            }
            {
              file = "sg13g2_stdcell.tar.zst";
              hash = "sha256-D1cWiWJp5iRsOLdL/mIy+nKAhqZm3rv6bRMm/3f7RhI=";
            }
            {
              file = "sg13g2_sram.tar.zst";
              hash = "sha256-+5Oy8lK604S+KWfL3gxQaKd56qkAiAkGeBqdSzo09ec=";
            }
            {
              file = "sg13g2_io.tar.zst";
              hash = "sha256-L11fnUiGts7ihu0PX73vyO3OPMEKWBkCHrnUfXCQr7c=";
            }
            {
              file = "sg13g2_pr.tar.zst";
              hash = "sha256-9vkwHVh9sMkfTGyLaW7tiXvUA1xbPc0aU/8hQxTlpBg=";
            }
            {
              file = "sg13cmos5l_stdcell.tar.zst";
              hash = "sha256-z/v+NE6j/pGEB/VeP0NwRdNIWvJGV+8wxudbAXaEKEQ=";
            }
            {
              file = "sg13cmos5l_sram.tar.zst";
              hash = "sha256-JjyiimMOfUw3mBxTjD3fz8tGbZ2/BWV9hcz6/m+xtRI=";
            }
            {
              file = "sg13cmos5l_io.tar.zst";
              hash = "sha256-6kaGaYhEY8io3cTZxOHfCq4SfwWmKmbTlEUw8f05D4k=";
            }
          ];
          postUnpack = ''
            for spec in "ihp-sg13g2|sg13g2_stdcell" "ihp-sg13cmos5l|sg13cmos5l_stdcell"; do
              IFS='|' read -r pdk scl <<< "$spec"
              cfg="$out/$pdk/libs.tech/librelane/$scl/config.tcl"
              chmod u+w "$cfg"
              cat >> "$cfg" << EOF
            set ::env(LIB) [dict create]
            dict set ::env(LIB) "*_typ_1p20V_25C" "\$::env(PDK_ROOT)/\$::env(PDK)/libs.ref/\$::env(STD_CELL_LIBRARY)/lib/''${scl}_typ_1p20V_25C.lib"
            dict set ::env(LIB) "*_fast_1p32V_m40C" "\$::env(PDK_ROOT)/\$::env(PDK)/libs.ref/\$::env(STD_CELL_LIBRARY)/lib/''${scl}_fast_1p32V_m40C.lib"
            dict set ::env(LIB) "*_slow_1p08V_125C" "\$::env(PDK_ROOT)/\$::env(PDK)/libs.ref/\$::env(STD_CELL_LIBRARY)/lib/''${scl}_slow_1p08V_125C.lib"
            EOF
            done
          '';
        };

        orfsSrc = pkgs.fetchFromGitHub {
          owner = "The-OpenROAD-Project";
          repo = "OpenROAD-flow-scripts";
          rev = "ab3f839e9229a2276ae3d50084233c7431d7bd2b";
          hash = "sha256-D/blUPGKOzFcd+O9cJ+BovIcvJlW3kKDTpzSzaqzvTI=";
        };

        mkLibreLaneAsic =
          {
            variantName,
            pdkRoot,
            pdk,
            scl,
            asicSramKind,
            clockPeriodNs,
            dieArea,
            pdnMacroConnections,
            macros,
            extraConfig ? { },
            extraLibreLaneFlags ? [ ],
          }:
          let
            extraFlagStr = pkgs.lib.escapeShellArgs extraLibreLaneFlags;
            cfgJson = builtins.toJSON (
              {
                DESIGN_NAME = "pqc_ecc_asic";
                VERILOG_FILES = [
                  "dir::pqc_ecc_circt_core.sv"
                  "dir::pqc_ecc_data_rom.sv"
                  "dir::pqc_ecc_ucode_rom.sv"
                  "dir::pqc_ecc_sram_tech.sv"
                  "dir::pqc_ecc_asic.sv"
                ];
                VERILOG_DEFINES = [ "SYNTHESIS" ];
                CLOCK_PORT = "clk";
                CLOCK_PERIOD = clockPeriodNs;
                FP_SIZING = "absolute";
                DIE_AREA = dieArea;
                PDN_CONNECT_MACROS_TO_GRID = true;
                PDN_MACRO_CONNECTIONS = pdnMacroConnections;
                MACROS = macros;
                PRIMARY_GDSII_STREAMOUT_TOOL = "klayout";
                RUN_KLAYOUT_STREAMOUT = true;
                RUN_MAGIC_STREAMOUT = false;
                RUN_MAGIC_WRITE_LEF = false;
                RUN_KLAYOUT_XOR = false;
                RUN_MAGIC_DRC = false;
                RUN_KLAYOUT_DRC = false;
                RUN_LVS = false;
                RUN_IRDROP_REPORT = false;
              }
              // extraConfig
            );
          in
          pkgsEda.stdenv.mkDerivation {
            pname = "pqc-ecc-asic-${variantName}";
            version = "0.2.0";
            src = hdlSrc;
            nativeBuildInputs = [
              librelane
              pkgs.circt
              rustKernel
            ];
            passAsFile = [ "cfgJson" ];
            inherit cfgJson;
            buildPhase = ''
              runHook preBuild
              HOME="$(mktemp -d)"
              export HOME
              JOBS="''${NIX_BUILD_CORES:-8}"
              OMP_NUM_THREADS="$JOBS"
              QT_QPA_PLATFORM=offscreen
              export OMP_NUM_THREADS QT_QPA_PLATFORM

              mkdir -p build "$out"
              ml-dsa-87-kernel --gen-circt-core \
                --mem-words 1024 --ucode-words 1536 --harden-mask 0 \
                --asic-sram-kind "${asicSramKind}" \
                --emit-asic-sram-bb \
                --out-mlir build/pqc_ecc_core.mlir \
                --out-asic-sv-dir build > build/rom_stats.txt
              circt-opt build/pqc_ecc_core.mlir \
                --lower-seq-to-sv --hw-cleanup \
                --test-apply-lowering-options="options=disallowLocalVariables" \
                --prettify-verilog --export-verilog -o /dev/null > build/pqc_ecc_circt_core.sv
              cp rtl/pqc_ecc_asic.sv build/pqc_ecc_asic.sv
              cp "$cfgJsonPath" build/config.json

              librelane \
                --manual-pdk \
                --pdk-root "${pdkRoot}" \
                --pdk "${pdk}" \
                --scl "${scl}" \
                --run-tag nix_run \
                --hide-progress-bar \
                --skip Odb.CheckDesignAntennaProperties \
                --skip Magic.SpiceExtraction \
                --skip Checker.IllegalOverlap${
                  pkgs.lib.optionalString (extraLibreLaneFlags != [ ]) " ${extraFlagStr}"
                } \
                -j "$JOBS" \
                --save-views-to "$out" \
                build/config.json

              cp build/runs/nix_run/final/metrics.json "$out/metrics.json"
              cp build/rom_stats.txt "$out/rom_stats.txt"
              test -s "$out/gds/pqc_ecc_asic.gds"
              runHook postBuild
            '';
            dontInstall = true;
          };

        asicSky130 =
          let
            sramDir = "${pdkSky130}/sky130A/libs.ref/sky130_sram_macros";
          in
          mkLibreLaneAsic {
            variantName = "sky130";
            pdkRoot = pdkSky130;
            pdk = "sky130A";
            scl = "sky130_fd_sc_hd";
            asicSramKind = "sky130";
            clockPeriodNs = 45;
            dieArea = [
              0
              0
              1250
              1150
            ];
            pdnMacroConnections = [ ".*u_sram0 VPWR VGND vccd1 vssd1" ];
            macros = {
              sky130_sram_2kbyte_1rw1r_32x512_8 = {
                gds = [ "${sramDir}/gds/sky130_sram_2kbyte_1rw1r_32x512_8.gds" ];
                lef = [ "${sramDir}/lef/sky130_sram_2kbyte_1rw1r_32x512_8.lef" ];
                vh = [ "dir::sky130_sram_2kbyte_1rw1r_32x512_8.sv" ];
                lib = {
                  "*" = [ "${sramDir}/lib/sky130_sram_2kbyte_1rw1r_32x512_8_TT_1p8V_25C.lib" ];
                };
                instances = {
                  "u_sram_tech.u_sram0" = {
                    location = [
                      60
                      660
                    ];
                    orientation = "N";
                  };
                };
              };
            };
          };

        asicGf180mcu =
          let
            sramDir = "${pdkGf180mcu}/gf180mcuD/libs.ref/gf180mcu_fd_ip_sram";
            sramBase = "${sramDir}/lib/gf180mcu_fd_ip_sram__sram512x8m8wm1";
          in
          mkLibreLaneAsic {
            variantName = "gf180mcu";
            pdkRoot = pdkGf180mcu;
            pdk = "gf180mcuD";
            scl = "gf180mcu_fd_sc_mcu7t5v0";
            asicSramKind = "gf180mcu";
            clockPeriodNs = 50;
            dieArea = [
              0
              0
              1850
              1850
            ];
            extraConfig = {
              FP_MACRO_HORIZONTAL_HALO = 15;
              FP_MACRO_VERTICAL_HALO = 15;
            };
            extraLibreLaneFlags = [
              "--skip"
              "Checker.PowerGridViolations"
            ];
            pdnMacroConnections = [ ".*u_sram_b.* VDD VSS VDD VSS" ];
            macros = {
              gf180mcu_fd_ip_sram__sram512x8m8wm1 = {
                gds = [ "${sramDir}/gds/gf180mcu_fd_ip_sram__sram512x8m8wm1.gds" ];
                lef = [ "${sramDir}/lef/gf180mcu_fd_ip_sram__sram512x8m8wm1.lef" ];
                vh = [ "dir::gf180mcu_fd_ip_sram__sram512x8m8wm1.sv" ];
                lib = {
                  "*_tt_025C_5v00" = [ "${sramBase}__tt_025C_5v00.lib" ];
                  "*_ss_125C_4v50" = [ "${sramBase}__ss_125C_4v50.lib" ];
                  "*_ff_n40C_5v50" = [ "${sramBase}__ff_n40C_5v50.lib" ];
                };
                instances = {
                  "u_sram_tech.u_sram_b0" = {
                    location = [
                      80
                      1280
                    ];
                    orientation = "N";
                  };
                  "u_sram_tech.u_sram_b1" = {
                    location = [
                      660
                      1280
                    ];
                    orientation = "N";
                  };
                  "u_sram_tech.u_sram_b2" = {
                    location = [
                      1240
                      1280
                    ];
                    orientation = "N";
                  };
                  "u_sram_tech.u_sram_b3" = {
                    location = [
                      1240
                      620
                    ];
                    orientation = "N";
                  };
                };
              };
            };
          };

        asicIhpSg13g2 =
          let
            sramDir = "${pdkIhpSg13}/ihp-sg13g2/libs.ref/sg13g2_sram";
            sramBase = "${sramDir}/lib/RM_IHPSG13_1P_1024x32_c2_bm_bist";
          in
          mkLibreLaneAsic {
            variantName = "ihp-sg13g2";
            pdkRoot = pdkIhpSg13;
            pdk = "ihp-sg13g2";
            scl = "sg13g2_stdcell";
            asicSramKind = "ihp";
            clockPeriodNs = 30;
            dieArea = [
              0
              0
              840
              820
            ];
            extraLibreLaneFlags = [
              "--skip"
              "Checker.PowerGridViolations"
            ];
            pdnMacroConnections = [
              ".*u_sram0 VPWR VGND VDD! VSS!"
              ".*u_sram0 VPWR VGND VDDARRAY! VSS!"
            ];
            macros = {
              RM_IHPSG13_1P_1024x32_c2_bm_bist = {
                gds = [ "${sramDir}/gds/RM_IHPSG13_1P_1024x32_c2_bm_bist.gds" ];
                lef = [ "${sramDir}/lef/RM_IHPSG13_1P_1024x32_c2_bm_bist.lef" ];
                vh = [ "dir::RM_IHPSG13_1P_1024x32_c2_bm_bist.sv" ];
                lib = {
                  "*typ*" = [ "${sramBase}_typ_1p20V_25C.lib" ];
                  "*slow*" = [ "${sramBase}_slow_1p08V_125C.lib" ];
                  "*fast*" = [ "${sramBase}_fast_1p32V_m55C.lib" ];
                };
                instances = {
                  "u_sram_tech.u_sram0" = {
                    location = [
                      50
                      420
                    ];
                    orientation = "N";
                  };
                };
              };
            };
          };

        asicIhpSg13cmos5l =
          let
            sramDir = "${pdkIhpSg13}/ihp-sg13cmos5l/libs.ref/sg13cmos5l_sram";
            sramBase = "${sramDir}/lib/RM_IHPSG13_1P_1024x32_c2_bm_bist";
          in
          mkLibreLaneAsic {
            variantName = "ihp-sg13cmos5l";
            pdkRoot = pdkIhpSg13;
            pdk = "ihp-sg13cmos5l";
            scl = "sg13cmos5l_stdcell";
            asicSramKind = "ihp";
            clockPeriodNs = 30;
            dieArea = [
              0
              0
              840
              820
            ];
            extraLibreLaneFlags = [
              "--skip"
              "Checker.PowerGridViolations"
            ];
            pdnMacroConnections = [
              ".*u_sram0 VPWR VGND VDD! VSS!"
              ".*u_sram0 VPWR VGND VDDARRAY! VSS!"
            ];
            macros = {
              RM_IHPSG13_1P_1024x32_c2_bm_bist = {
                gds = [ "${sramDir}/gds/RM_IHPSG13_1P_1024x32_c2_bm_bist.gds" ];
                lef = [ "${sramDir}/lef/RM_IHPSG13_1P_1024x32_c2_bm_bist.lef" ];
                vh = [ "dir::RM_IHPSG13_1P_1024x32_c2_bm_bist.sv" ];
                lib = {
                  "*typ*" = [ "${sramBase}_typ_1p20V_25C.lib" ];
                  "*slow*" = [ "${sramBase}_slow_1p08V_125C.lib" ];
                  "*fast*" = [ "${sramBase}_fast_1p32V_m55C.lib" ];
                };
                instances = {
                  "u_sram_tech.u_sram0" = {
                    location = [
                      20
                      430
                    ];
                    orientation = "N";
                  };
                };
              };
            };
          };

        mkOrfsAsic =
          {
            variantName,
            platform,
            asicSramKind,
            clockPeriod,
            coreUtilization ? 35,
            placeDensity ? "0.50",
            extraMakeConfig ? "",
          }:
          let
            sdcText = ''
              current_design pqc_ecc_asic
              set clk_period ${clockPeriod}
              create_clock -name clk -period $clk_period [get_ports clk]
              set non_clk_in [all_inputs -no_clocks]
              set_input_delay [expr { $clk_period * 0.2 }] -clock clk $non_clk_in
              set_output_delay [expr { $clk_period * 0.2 }] -clock clk [all_outputs]
            '';
            mkText = ''
              export DESIGN_NICKNAME = pqc_ecc_asic
              export DESIGN_NAME = pqc_ecc_asic
              export PLATFORM = ${platform}
              export VERILOG_FILES = $(DESIGN_DIR)/pqc_ecc_circt_core.sv \
                                     $(DESIGN_DIR)/pqc_ecc_data_rom.sv \
                                     $(DESIGN_DIR)/pqc_ecc_ucode_rom.sv \
                                     $(DESIGN_DIR)/pqc_ecc_sram_tech.sv \
                                     $(DESIGN_DIR)/pqc_ecc_asic.sv
              export VERILOG_DEFINES = -DSYNTHESIS
              export SDC_FILE = $(DESIGN_DIR)/constraint.sdc
              export CORE_UTILIZATION = ${toString coreUtilization}
              export CORE_ASPECT_RATIO = 1
              export CORE_MARGIN = 2
              export PLACE_DENSITY = ${placeDensity}
              export TNS_END_PERCENT = 100
              export GDS_ALLOW_EMPTY = (fakeram.*|DFFHQN[VH][24].*)
              export RTLMP_MIN_CHANNEL_SIZE =
              export REPORT_ENDPOINT_SLACK = 0
              export PWR_NETS_VOLTAGES =
              export GND_NETS_VOLTAGES =
              ${extraMakeConfig}
            '';
          in
          pkgsEda.stdenv.mkDerivation {
            pname = "pqc-ecc-asic-${variantName}";
            version = "0.2.0";
            src = hdlSrc;
            nativeBuildInputs = [
              orfsPython
              pkgs.bc
              pkgs.circt
              pkgs.time
              pkgsEda.klayout
              pkgsEda.openroad
              pkgsEda.yosys
              rustKernel
            ];
            passAsFile = [
              "mkText"
              "sdcText"
            ];
            inherit mkText sdcText;
            buildPhase = ''
              runHook preBuild
              HOME="$(mktemp -d)"
              QT_QPA_PLATFORM=offscreen
              export HOME QT_QPA_PLATFORM
              JOBS="''${NIX_BUILD_CORES:-8}"

              cp -r "${orfsSrc}/flow" flow
              chmod -R u+w flow
              patchShebangs flow
              substituteInPlace flow/Makefile \
                --replace-fail "/usr/bin/env" "${pkgsEda.coreutils}/bin/env"
              substituteInPlace flow/scripts/pdn.tcl \
                --replace-fail "log_cmd check_placement -fixed -verbose" ""
              substituteInPlace flow/scripts/global_route.tcl \
                --replace-fail 'if { $::env(GLOBAL_ROUTE_USE_CUGR) && [has_congestion] }' "if { 0 }"
              substituteInPlace flow/scripts/final_outputs.tcl \
                --replace-fail 'set_extraction_rules_file $::env(RCX_RULES)' "" \
                --replace-fail "extract_parasitics" 'extract_parasitics -ext_model_file $::env(RCX_RULES)' \
                --replace-fail "if { [ord::openroad_gui_compiled] }" "if { 0 }"
              for tcl in detail_place.tcl cts.tcl global_route.tcl; do
                substituteInPlace "flow/scripts/$tcl" \
                  --replace-fail "check_placement -placeable -verbose" "check_placement -verbose"
              done
              for tcl in cts.tcl global_route.tcl; do
                substituteInPlace "flow/scripts/$tcl" \
                  --replace-fail "detailed_placement_helper -quiet" "detailed_placement_helper"
              done
              cat >> flow/scripts/load.tcl << 'EOF'
              if { [info procs _or26q3_est_wrapped] eq "" } {
                rename estimate_parasitics _orig_estimate_parasitics
                proc _or26q3_est_wrapped {} {}
                proc estimate_parasitics { args } {
                  if { [llength $args] == 0 } {
                    if { [grt::have_routes] } {
                      _orig_estimate_parasitics -global_routing
                    } else {
                      _orig_estimate_parasitics -placement
                    }
                  } else {
                    _orig_estimate_parasitics {*}$args
                  }
                }
              }
              EOF
              sed -i '1i if { [info commands write_liberty_binary] eq "" } { exit 0 }' \
                flow/scripts/write_binary_libs.tcl

              mkdir -p design work "$out"
              ml-dsa-87-kernel --gen-circt-core \
                --mem-words 1024 --ucode-words 1536 --harden-mask 0 \
                --asic-sram-kind "${asicSramKind}" \
                --out-mlir design/pqc_ecc_core.mlir \
                --out-asic-sv-dir design > "$out/rom_stats.txt"
              circt-opt design/pqc_ecc_core.mlir \
                --lower-seq-to-sv --hw-cleanup \
                --test-apply-lowering-options="options=disallowLocalVariables" \
                --prettify-verilog --export-verilog -o /dev/null > design/pqc_ecc_circt_core.sv
              cp rtl/pqc_ecc_asic.sv design/pqc_ecc_asic.sv
              cp "$sdcTextPath" design/constraint.sdc
              cp "$mkTextPath" design/config.mk

              make -C flow \
                SHELL="${pkgsEda.bash}/bin/bash" \
                DESIGN_CONFIG="$PWD/design/config.mk" \
                WORK_HOME="$PWD/work" \
                YOSYS_EXE="${pkgsEda.yosys}/bin/yosys" \
                OPENROAD_EXE="${pkgsEda.openroad}/bin/openroad" \
                KLAYOUT_CMD="${pkgsEda.klayout}/bin/klayout" \
                PYTHON_EXE="${orfsPython}/bin/python3" \
                NUM_CORES="$JOBS" \
                finish

              RES_DIR="work/results/${platform}/pqc_ecc_asic/base"
              LOG_DIR="work/logs/${platform}/pqc_ecc_asic/base"
              RPT_DIR="work/reports/${platform}/pqc_ecc_asic/base"
              mkdir -p "$out/gds" "$out/reports" "$out/logs"
              cp "$RES_DIR/6_final.gds" "$out/gds/pqc_ecc_asic.gds"
              cp "$RES_DIR/6_final.def" "$RES_DIR/6_final.v" "$RES_DIR/6_final.sdc" "$out/"
              cp "$LOG_DIR"/*.json "$LOG_DIR"/*.log "$out/logs/"
              cp -r "$RPT_DIR"/* "$out/reports/" || true
              cp "$LOG_DIR/6_report.json" "$out/metrics.json"
              test -s "$out/gds/pqc_ecc_asic.gds"
              runHook postBuild
            '';
            dontInstall = true;
          };

        asicNangate45 = mkOrfsAsic {
          variantName = "nangate45";
          platform = "nangate45";
          asicSramKind = "nangate45";
          clockPeriod = "5.0";
          coreUtilization = 25;
          placeDensity = "0.45";
          extraMakeConfig = ''
            export ADDITIONAL_LEFS = $(PLATFORM_DIR)/lef/fakeram45_1024x32.lef
            export ADDITIONAL_LIBS = $(PLATFORM_DIR)/lib/fakeram45_1024x32.lib
          '';
        };

        asicAsap7 = mkOrfsAsic {
          variantName = "asap7";
          platform = "asap7";
          asicSramKind = "asap7";
          clockPeriod = "2000";
          coreUtilization = 25;
          placeDensity = "0.45";
          extraMakeConfig = ''
            export ADDITIONAL_LEFS = $(PLATFORM_DIR)/lef/fakeram_512x8.lef
            export ADDITIONAL_LIBS += $(PLATFORM_DIR)/lib/NLDM/fakeram_512x8.lib
          '';
        };

        asicGt2n = mkOrfsAsic {
          variantName = "gt2n";
          platform = "gt2n";
          asicSramKind = "behavioral";
          clockPeriod = "2000";
          coreUtilization = 25;
          placeDensity = "0.45";
          extraMakeConfig = ''
            export MAX_ROUTING_LAYER = M10
            export SKIP_INCREMENTAL_REPAIR = 1
            export SYNTH_MEMORY_MAX_BITS = 32768
          '';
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

            ml-dsa-87-kernel --gen-circt-core \
              --mem-words 1024 --ucode-words 1536 --harden-mask 0 \
              --asic-sram-kind behavioral \
              --out-asic-sv-dir work/asic_00 > /dev/null
            ml-dsa-87-kernel --gen-circt-core \
              --mem-words 1024 --ucode-words 1792 --harden-mask 127 \
              --asic-sram-kind behavioral \
              --out-asic-sv-dir work/asic_7f > /dev/null

            verilator --cc --exe --build -j "$JOBS" -MAKEFLAGS "${verilatorMakeFlags}" \
              ${verilatorSvFlags} -O3 \
              -CFLAGS "${verilatorCxxFlags} -DASIC_TOP -DSIM_CPU_FREE" \
              --top-module pqc_ecc_asic -GHARDEN_MASK=0 \
              --Mdir work/obj_asic_00 -o Vsim_asic_00 \
              work/asic_00/*.sv work/c00/pqc_ecc_circt_core.sv rtl/pqc_ecc_asic.sv rtl/sim_main.cpp

            verilator --cc --exe --build -j "$JOBS" -MAKEFLAGS "${verilatorMakeFlags}" \
              ${verilatorSvFlags} -O3 \
              -CFLAGS "${verilatorCxxFlags} -DASIC_TOP -DSIM_CPU_FREE" \
              --top-module pqc_ecc_asic -GHARDEN_MASK=127 \
              --Mdir work/obj_asic_7f -o Vsim_asic_7f \
              work/asic_7f/*.sv work/c7f/pqc_ecc_circt_core.sv rtl/pqc_ecc_asic.sv rtl/sim_main.cpp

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
            ./work/obj_asic_7f/Vsim_asic_7f --golden-dir work/golden --algo 3 --inject-glitch > work/fault_asic_glitch.log 2>&1 &
            pids+=($!)
            ./work/obj_asic_7f/Vsim_asic_7f --golden-dir work/golden --algo 4 --inject-math-fault 20000000 816 > work/fault_asic_ecc.log 2>&1 &
            pids+=($!)

            for a in 0 1 2 3 4 5 6; do
              ./work/obj_asic_00/Vsim_asic_00 --algo "$a" --seed-hex "$IV0" \
                --dump-key "work/asic00_iv0_a''${a}.hex" > "work/asic00_iv0_a''${a}.log" 2>&1 &
              pids+=($!)
            done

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
              cat "work/asic00_iv0_a''${a}.log"
              cmp -s "work/c00_iv0_a''${a}.hex" "work/asic00_iv0_a''${a}.hex"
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
        lib = {
          inherit
            mkBitstream
            mkLibreLaneAsic
            mkOrfsAsic
            ;
        };

        packages = {
          asic-asap7 = asicAsap7;
          asic-gf180mcu = asicGf180mcu;
          asic-gt2n = asicGt2n;
          asic-ihp-sg13cmos5l = asicIhpSg13cmos5l;
          asic-ihp-sg13g2 = asicIhpSg13g2;
          asic-nangate45 = asicNangate45;
          asic-sky130 = asicSky130;
          default = bitstreamDefault;
          fpga-gowin-gw1n4 = fpgaGowinGw1n4;
          fpga-ice40hx1k = fpgaIce40hx1k;
          fpga-ice40lp1k = fpgaIce40lp1k;
          fpga-ice5lp2k = fpgaIce5lp2k;
          fpga-ice5lp2k-hardened = fpgaIce5lp2kHardened;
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
