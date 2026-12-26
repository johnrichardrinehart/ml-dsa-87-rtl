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
            pkgs.nixfmt
            pkgs.rustfmt
            pkgs.taplo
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

        lintCheck =
          pkgs.runCommand "ml-dsa-87-rtl-lint-check"
            {
              nativeBuildInputs = [
                pkgs.deadnix
                pkgs.statix
                pkgs.taplo
                pkgs.typos
              ];
            }
            ''
              cd "${self}"
              HOME="$(mktemp -d)"
              export HOME
              statix check .
              deadnix --fail .
              shopt -s globstar nullglob
              toml_files=( **/*.toml )
              if (( ''${#toml_files[@]} > 0 )); then
                taplo check "''${toml_files[@]}"
              fi
              typos --config _typos.toml .
              mkdir -p "$out"
            '';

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
            pkgs.rustc
            pkgs.rustfmt
            pkgs.statix
            pkgs.taplo
            treefmtBin
            pkgs.typos
            pkgs.verilator
            pkgs.yosys
          ];
        };
      }
    );
}
