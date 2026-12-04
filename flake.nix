{
  inputs = {
    nixpkgs = {
      url = "github:nixos/nixpkgs/nixos-26.05";
    };
    nixpkgs-unstable = {
      url = "github:nixos/nixpkgs/nixos-unstable";
    };
    flake-utils.url = "github:numtide/flake-utils";
    fenix = {
      # pined due to https://github.com/nix-community/fenix/issues/235
      url = "github:nix-community/fenix?rev=6b5325a017a9a9fe7e6252ccac3680cc7181cd63";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    flakebox = {
      url = "github:rustshop/flakebox?rev=efb0147943e0f3f6d3bc7b4366116b8544355d93";
      inputs.nixpkgs.follows = "nixpkgs-unstable";
      inputs.fenix.follows = "fenix";
    };
    linked-specs-skills = {
      url = "git+https://radicle.dpc.pw/z2HR882B4c4mTdAgdt4SozpdeTuMf.git";
      inputs.nixpkgs.follows = "nixpkgs";
      inputs.flakebox.follows = "flakebox";
    };
    wild = {
      url = "github:davidlattimore/wild/0.9.0";
      inputs.nixpkgs.follows = "nixpkgs-unstable";
    };
    cargo-deluxe = {
      url = "github:rustshop/cargo-deluxe?rev=3e9bb6051a6461dd841d5e415de9c3f315c3be81";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    bundlers = {
      url = "github:NixOS/bundlers?rev=6280d8d15df60a63548a057130ac7fb5b5106c8b";
    };
    advisory-db = {
      url = "github:rustsec/advisory-db";
      flake = false;
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      nixpkgs-unstable,
      flake-utils,
      flakebox,
      linked-specs-skills,
      cargo-deluxe,
      advisory-db,
      bundlers,
      ...
    }@inputs:
    let
      # overlay combining all overlays we use
      overlayAll = nixpkgs.lib.composeManyExtensions [
        (import ./nix/overlays/wasm-bindgen.nix)
        (import ./nix/overlays/cargo-nextest.nix)
        (import ./nix/overlays/lnd.nix)
        (import ./nix/overlays/esplora-electrs.nix)
        (import ./nix/overlays/darwin-compile-fixes.nix)
        (import ./nix/overlays/cargo-honggfuzz.nix)
        (import ./nix/overlays/trustedcoin.nix)
        (import ./nix/overlays/sqlcipher-static.nix)
      ];
    in
    {
      overlays = {
        all = overlayAll;
        wasm-bindgen = import ./nix/overlays/wasm-bindgen.nix;
        darwin-compile-fixes = import ./nix/overlays/darwin-compile-fixes.nix;
        cargo-honggfuzz = import ./nix/overlays/cargo-honggfuzz.nix;
      };

      bundlers = bundlers.bundlers;

      nixosModules = {
        # Note: since it conflicts with the module in nixpkgs, you're going
        # to need to disable the upstream one with:
        #
        # disabledModules = [ "services/networking/fedimintd.nix" ];
        fedimintd = import ./nix/modules/fedimintd.nix;
      };
    }
    // flake-utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = import nixpkgs {
          inherit system;
          overlays = [
            overlayAll

            (
              final: prev:
              let
                unstableWildPkgs = import nixpkgs-unstable {
                  inherit system;
                  overlays = [ (import inputs.wild) ];
                };
              in
              {
                inherit (unstableWildPkgs) wild wild-unwrapped;

                cargo-deluxe = cargo-deluxe.packages.${system}.default;
                cargo-audit = nixpkgs-unstable.legacyPackages.${system}.cargo-audit;
              }
            )
          ];
        };

        lib = pkgs.lib;

        stdenv = pkgs.stdenv;

        cargoCrap = flakebox.packages.${system}.cargo-crap;

        projectSkillNames = [
          "linked-specs"
          "linked-specs-updating"
          "linked-specs-review"
        ];

        linkProjectSkills = pkgs.writeShellScriptBin "link-project-skills" ''
          set -eu

          root=$1
          skills_dir="$root/.agents/skills"
          source_dir="${linked-specs-skills.packages.${system}.skills}/share/agents/skills"
          ${pkgs.coreutils}/bin/mkdir -p "$skills_dir"

          for name in ${pkgs.lib.escapeShellArgs projectSkillNames}; do
            target="$skills_dir/$name"
            if [ -e "$target" ] && [ ! -L "$target" ]; then
              printf 'refusing to replace non-symlink: %s\n' "$target" >&2
              exit 1
            fi

            tmp="$(${pkgs.coreutils}/bin/mktemp "$skills_dir/.link-project-skill.XXXXXX")"
            trap '${pkgs.coreutils}/bin/rm -f "$tmp"' EXIT HUP INT TERM
            ${pkgs.coreutils}/bin/rm -f "$tmp"
            ${pkgs.coreutils}/bin/ln -s "$source_dir/$name" "$tmp"
            ${pkgs.coreutils}/bin/mv -Tf "$tmp" "$target"
            trap - EXIT HUP INT TERM
          done

          if exclude_file="$(${pkgs.git}/bin/git -C "$root" rev-parse --path-format=absolute --git-path info/exclude 2>/dev/null)"; then
            ${pkgs.coreutils}/bin/mkdir -p "$(${pkgs.coreutils}/bin/dirname "$exclude_file")"
            ${pkgs.coreutils}/bin/touch "$exclude_file"

            for name in ${pkgs.lib.escapeShellArgs projectSkillNames}; do
              pattern="/.agents/skills/$name"
              if ! ${pkgs.gnugrep}/bin/grep -Fxq "$pattern" "$exclude_file"; then
                printf '%s\n' "$pattern" >>"$exclude_file"
              fi
            done
          fi
        '';

        flakeboxLib = flakebox.lib.mkLib pkgs {
          # customizations will go here in the future
          config = {
            # Keep the project-specific complexity policy in .cargo-crap.toml.
            cargo-crap.config.enable = false;
            direnv.enable = false;
            github.ci = {
              workflows.flakebox-flakehub-publish.enable = false;
            };
            linker.wild.enable = true;
            vale.enable = false;

            toolchain.channel = "stable";
            rust.rustfmt.content = ''
              group_imports = "StdExternalCrate"
              wrap_comments = true
              format_code_in_doc_comments = true
              imports_granularity = "Module"
              edition = "2024"
              style_edition = "2024"
            '';

            toolchain.components = [
              "rustc"
              "cargo"
              "clippy"
              "rust-analyzer"
              "rust-src"
              "llvm-tools"
            ];

            just.rules.clippy = {
              content = lib.mkForce ''
                # run `cargo clippy` on everything
                clippy *ARGS="--locked --offline --workspace --all-targets -- -D warnings":
                  cargo clippy {{ARGS}}

                # run `cargo clippy --fix` on everything
                clippy-fix *ARGS="--locked --offline --workspace --all-targets":
                  cargo clippy {{ARGS}} --fix
              '';
            };

            just.rules.lint.content = lib.mkForce ''
              # run lints without requiring Git hooks to be installed
              lint:
                #!/usr/bin/env bash
                set -euo pipefail
                NO_STASH=true ./misc/git-hooks/pre-commit
            '';

            motd = {
              enable = true;
              command = ''
                >&2 echo "🚧 In an enfort to improve documentation, we now require all structs and"
                >&2 echo "🚧 and public methods to be documented with a docstring."
                >&2 echo "🚧 See https://github.com/fedimint/fedimint/issues/3807"
              '';
            };
            # we have our own weird CI workflows
            github.ci.enable = false;
            just.importPaths = [ "justfile.fedimint.just" ];
            # we have a custom final check
            just.rules.final-check.enable = false;
            git.pre-commit.trailing_newline = false;
            git.pre-commit.hooks = {
              check_forbidden_dependencies = builtins.readFile ./nix/check-forbidden-deps.sh;
              cargo-sort = builtins.readFile ./nix/check-cargo-sort.sh;
              repository_yaml = ''
                git ls-files -z -- '*.yml' '*.yaml' \
                  | xargs -0 yamllint -d '{rules: {key-duplicates: enable}}' --
                actionlint
                docker-compose -f docker/fedimintd/docker-compose.yaml config --quiet
                docker-compose -f docker/gatewayd/docker-compose.yaml config --quiet
              '';
            };
          };
        };

        toolchainArgs = lib.optionalAttrs stdenv.isLinux {
          # TODO: we seem to be hitting some miscompilation(?) with
          # the newer (clang 18, clang 19) toolchains, which causes
          # fedimint-cli segfault randomly, but only in Nix sandbox (?!).
          # Supper weird.
          stdenv = p: p.llvmPackages_20.stdenv;
          clang = pkgs.llvmPackages_20.clang;
          libclang = pkgs.llvmPackages_20.libclang.lib;
          clang-unwrapped = pkgs.llvmPackages_20.clang-unwrapped;
        };

        stdTargets = flakeboxLib.mkStdTargets { };
        stdToolchains = flakeboxLib.mkStdToolchains toolchainArgs;

        # toolchains for the native build (default shell)
        mkNativeToolchain =
          nativeTarget:
          flakeboxLib.mkFenixToolchain (
            toolchainArgs
            // {
              targets = {
                default = nativeTarget;
                inherit (stdTargets) wasm32-unknown;
              };
            }
          );

        toolchainNative = mkNativeToolchain stdTargets.default;

        # toolchains for the native + wasm build
        toolchainWasm = flakeboxLib.mkFenixToolchain (
          toolchainArgs
          // {
            defaultTarget = "wasm32-unknown-unknown";
            targets = (
              pkgs.lib.getAttrs [
                "default"
                "wasm32-unknown"
              ] stdTargets
            );

            args = {
              nativeBuildInputs = [
                pkgs.wasm-bindgen-cli
                pkgs.geckodriver
                pkgs.wasm-pack
              ]
              ++ lib.optionals (stdenv.isLinux) [ pkgs.firefox ];
            };
          }
        );

        # toolchains for the native + wasm build
        toolchainAll = flakeboxLib.mkFenixToolchain (
          toolchainArgs
          // {
            targets = (
              pkgs.lib.getAttrs (
                [
                  "default"
                  "aarch64-android"
                  "x86_64-android"
                  "arm-android"
                  "armv7-android"
                  "wasm32-unknown"
                ]
                ++ lib.optionals pkgs.stdenv.isDarwin [
                  "aarch64-ios"
                  "aarch64-ios-sim"
                  "x86_64-ios"
                ]
              ) stdTargets
            );
          }
        );
        # Replace placeholder git hash in a binary
        #
        # To avoid impurity, we use a git hash placeholder when building binaries
        # and then replace them with the real git hash in the binaries themselves.
        replaceGitHash =
          let
            # the hash we will set if the tree is dirty;
            dirtyHashPrefix = builtins.substring 0 16 self.dirtyRev;
            dirtyHashSuffix = builtins.substring (40 - 16) 16 self.dirtyRev;
            # the string needs to be 40 characters, like the original,
            # so to denote `-dirty` we replace the middle with zeros
            dirtyHash = "${dirtyHashPrefix}00000000${dirtyHashSuffix}";
          in
          {
            package,
            name,
            placeholder,
            gitHash ? if (self ? rev) then self.rev else dirtyHash,
          }:
          stdenv.mkDerivation {
            inherit system;
            inherit name;

            # some bundlers want `pname` here, instead of `name`
            pname = name;
            version = package.version;

            dontUnpack = true;
            dontStrip = !pkgs.stdenv.isDarwin;

            installPhase = ''
              cp -a ${package} $out
              for path in `find $out -type f -executable`; do
                # need to use a temporary file not to overwrite source as we are reading it
                bbe -e 's/${placeholder}/${gitHash}/' $path -o ./tmp || exit 1
                chmod +w $path
                # use cat to keep all the original permissions etc as they were
                cat ./tmp > "$path"
                chmod -w $path
              done
            '';

            buildInputs = [ pkgs.bbe ];
          };

        craneMultiBuild = import nix/flakebox.nix {
          inherit
            pkgs
            flakeboxLib
            advisory-db
            replaceGitHash
            cargoCrap
            ;

          # Yes, you're seeing right. We're passing result of this call as an argument
          # to it.
          inherit craneMultiBuild;

          toolchains = stdToolchains // {
            "wasm32-unknown" = toolchainWasm;
          };
          profiles = [
            "dev"
            "ci"
            "test"
            "release"
          ];
        };

        devShells =

          let
            mkLinkerShell =
              name:
              let
                linkerLib = flakebox.lib.mkLib pkgs {
                  config.linker = {
                    bald.enable = name == "bald";
                    mold.enable = name == "mold";
                    wild.enable = false;
                  };
                };
              in
              flakeboxLib.mkDevShell (
                commonShellArgs
                // {
                  toolchain = mkNativeToolchain (linkerLib.mkStdTargets { }).default;
                }
              );

            commonShellArgs =
              craneMultiBuild.commonEnvsShell
              // craneMultiBuild.commonArgs
              // {
                toolchain = toolchainNative;
                buildInputs = craneMultiBuild.commonArgs.buildInputs;
                nativeBuildInputs =
                  craneMultiBuild.commonArgs.nativeBuildInputs
                  ++ [
                    pkgs.cargo-audit
                    pkgs.cargo-deny
                    pkgs.cargo-sort
                    pkgs.parallel
                    pkgs.nixfmt
                    pkgs.just
                    pkgs.time
                    pkgs.gawk
                    pkgs.taplo

                    (pkgs.writeShellScriptBin "git-recommit" "exec git commit --edit -F <(cat \"$(git rev-parse --git-path COMMIT_EDITMSG)\" | grep -v -E '^#.*') \"$@\"")

                    # This is required to prevent a mangled bash shell in nix develop
                    # see: https://discourse.nixos.org/t/interactive-bash-with-nix-develop-flake/15486
                    (pkgs.lib.hiPrio pkgs.bashInteractive)
                    pkgs.mprocs
                    pkgs.docker-compose
                    pkgs.tokio-console
                    pkgs.git

                    # Nix
                    pkgs.nixfmt
                    pkgs.shellcheck
                    pkgs.actionlint
                    pkgs.yamllint
                    pkgs.nil
                    pkgs.convco
                    pkgs.bash-language-server
                  ]
                  ++ lib.optionals (!stdenv.isAarch64 && !stdenv.isDarwin) [ pkgs.semgrep ]
                  ++ lib.optionals (!stdenv.isDarwin) [
                    # broken on MacOS?
                    pkgs.cargo-workspaces

                    # marked as broken on MacOS
                    pkgs.cargo-llvm-cov
                  ];

                shellHook = ''
                  export REPO_ROOT="$(git rev-parse --show-toplevel)"
                  export PATH="$REPO_ROOT/bin:$PATH"

                  ${linkProjectSkills}/bin/link-project-skills "$REPO_ROOT" || exit $?

                  # workaround https://github.com/rust-lang/cargo/issues/11020
                  cargo_cmd_bins=( $(ls $HOME/.cargo/bin/cargo-{clippy,llvm-cov} 2>/dev/null) )
                  if (( ''${#cargo_cmd_bins[@]} != 0 )); then
                    >&2 echo "⚠️  Detected binaries that might conflict with reproducible environment: ''${cargo_cmd_bins[@]}" 1>&2
                    >&2 echo "   Considering deleting them. See https://github.com/rust-lang/cargo/issues/11020 for details" 1>&2
                  fi

                  # librocksdb-sys 0.17+ no longer links stdc++ when using a prebuilt library via ROCKSDB_LIB_DIR
                  export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="$CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS -C link-arg=-lstdc++"

                  export CARGO_BUILD_TARGET_DIR="''${CARGO_BUILD_TARGET_DIR:-''${REPO_ROOT}/target-nix}"
                  export FM_DISCOVER_API_VERSION_TIMEOUT=10

                  export FLAKEBOX_GIT_LS_IGNORE=fedimint-ui-common/assets/
                  export FLAKEBOX_GIT_LS_TEXT_IGNORE=fedimint-ui-common/assets/
                  [ -f "$REPO_ROOT/.shrc.local" ] && source "$REPO_ROOT/.shrc.local"

                  if [ ''${#TMPDIR} -ge 40 ]; then
                      >&2 echo "⚠️  TMPDIR too long. This might lead to problems running tests and regtest fed. Will try to use /tmp/ instead"
                      # Note: this seems to work fine in `nix develop`, but doesn't work on some `direnv` implementations (doesn't work for dpc at least)
                      export TMPDIR="/tmp"
                  fi

                  if [ "$(ulimit -Sn)" -lt "1024" ]; then
                      >&2 echo "⚠️  ulimit too small. Run 'ulimit -Sn 1024' to avoid problems running tests"
                  fi

                  if [ -z "$(git config --global merge.ours.driver)" ]; then
                      >&2 echo "⚠️  Recommended to run 'git config --global merge.ours.driver true' to enable better lock file handling. See https://blog.aspect.dev/easier-merges-on-lockfiles for more info"
                  fi
                '';
              };
          in
          {
            # The default shell - meant to developers working on the project,
            # so notably not building any project binaries, but including all
            # the settings and tools necessary to build and work with the codebase.
            default = flakeboxLib.mkDevShell (commonShellArgs // { });

            fuzz = flakeboxLib.mkDevShell (
              commonShellArgs
              // {
                nativeBuildInputs =
                  with pkgs;
                  commonShellArgs.nativeBuildInputs
                  ++ [
                    lldb
                    clang
                  ];

                buildInputs =
                  with pkgs;
                  commonShellArgs.buildInputs
                  ++ [
                    libbfd_2_38
                    libunwind.dev
                    libopcodes_2_38
                    pkgsStatic.libblocksruntime
                  ];
                packages =
                  with pkgs;
                  commonShellArgs.packages
                  ++ [
                    cargo-honggfuzz
                  ];

                shellHook = ''
                  export UNSCREW_WERROR_ORIG=$(which clang)
                  export PATH="$(pwd)/scripts/dev/unscrew-werror/:$PATH"
                '';
              }
            );

            lint = flakeboxLib.mkLintShell {
              nativeBuildInputs = [
                pkgs.actionlint
                pkgs.cargo-sort
                pkgs.docker-compose
                pkgs.taplo
                pkgs.yamllint
              ];
              env = {
                FLAKEBOX_GIT_LS_IGNORE = "fedimint-ui-common/assets/";
                FLAKEBOX_GIT_LS_TEXT_IGNORE = "fedimint-ui-common/assets/";
              };
            };

            linkcheck = flakeboxLib.mkDevShell {
              nativeBuildInputs = [ nixpkgs-unstable.legacyPackages.${system}.lychee ];
            };

            # Like `cross` but only with wasm
            crossWasm = flakeboxLib.mkDevShell (
              commonShellArgs
              // {
                toolchain = toolchainWasm;

                nativeBuildInputs =
                  commonShellArgs.nativeBuildInputs or [ ]
                  ++ [
                    pkgs.wasm-pack
                    pkgs.wasm-bindgen-cli
                    pkgs.geckodriver
                  ]
                  ++ lib.optionals (stdenv.isLinux) [ pkgs.firefox ];
              }
            );

            replit = pkgs.mkShell {
              nativeBuildInputs = with pkgs; [
                pkg-config
                openssl
              ];
            };

            bootstrap = pkgs.mkShell { nativeBuildInputs = with pkgs; [ cachix ]; };
          }
          //
            lib.optionalAttrs
              (lib.elem system [
                "x86_64-linux"
                "aarch64-linux"
              ])
              {
                bald = mkLinkerShell "bald";
                mold = mkLinkerShell "mold";
              }
          //
            lib.attrsets.optionalAttrs
              (lib.lists.elem system [
                "x86_64-linux"
                "x86_64-darwin"
                "aarch64-darwin"
              ])
              {
                # Shell with extra stuff to support cross-compilation with `cargo build --target <target>`
                #
                # This will pull extra stuff so to save time and download time to most common developers,
                # was moved into another shell.
                cross = flakeboxLib.mkDevShell (
                  commonShellArgs
                  // craneMultiBuild.commonEnvsCrossShell
                  // {
                    toolchain = toolchainAll;
                    shellHook = ''
                      export REPO_ROOT="$(git rev-parse --show-toplevel)"
                      export PATH="$REPO_ROOT/bin:$PATH"
                    '';
                  }
                );
              };
      in
      {
        inherit devShells;

        # Technically nested sets are not allowed in `packages`, so we can
        # dump the nested things here. They'll work the same way for most
        # purposes (like `nix build`).
        legacyPackages = craneMultiBuild;

        packages = {
          inherit (craneMultiBuild)
            gatewayd
            fedimint-dbtool
            gateway-cli
            fedimint-cli
            fedimintd
            fedimint-load-test-tool
            fedimint-recurringd
            fedimint-recurringdv2
            ;
          inherit (craneMultiBuild)
            client-pkgs
            gateway-pkgs
            fedimint-pkgs
            devimint
            ;

          wasmBundle = craneMultiBuild.wasm32-unknown.release.wasmBundle;
        };

        lib = {
          inherit replaceGitHash devShells;
        };
      }
    );

  nixConfig = {
    extra-substituters = [ "https://fedimint.cachix.org" ];
    extra-trusted-public-keys = [
      "fedimint.cachix.org-1:FpJJjy1iPVlvyv4OMiN5y9+/arFLPcnZhZVVCHCDYTs="
    ];
  };
}
