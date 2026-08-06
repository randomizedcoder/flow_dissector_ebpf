#
# flow_dissector_ebpf — loadable high-performance flow-dissector eBPF objects.
#
# Quick start (Nix):
#
#   # Apply a dissector in ONE command — no build step, no file paths:
#   sudo nix run .#apply-vxlan      # attach the VXLAN inner-flow dissector
#   sudo nix run .#apply-eth-ip     # attach the basic eth+IP+TCP/UDP fast path
#   sudo nix run .#apply -- gtpu    # generic form: pick the shape at runtime
#   # (each holds the dissector attached until Ctrl-C, then detaches cleanly;
#   #  add loader flags after --, e.g. ... .#apply-vxlan -- --netns /var/run/netns/blue)
#
#   nix build .#objects        # the 12 fast_flow_<encap>.bpf.o (result/)
#   nix build .#bench          # benchmark_bpf + parity_test + bench_menu.sh
#   nix build .#loader         # the flow-dissector-loader binary
#   nix develop                # dev shell: clang, libbpf, cargo, scapy, bpftools…
#
#   sudo nix run .#gold-gate   # build corpus+objects+bench, run ns/pkt + Gold gate
#                              # (needs root: BPF_PROG_TEST_RUN)
#
#   nix flake check            # hermetic: regenerated gold CSVs == committed ones
#
# Cross-compile the harness for the ARM / RISC-V boards (on x86, no qemu):
#   nix build .#bench-aarch64
#   nix build .#bench-riscv64
#
{
  description = "Loadable high-performance flow-dissector eBPF objects";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    # Linux only: flow_dissector is a Linux kernel feature, so there are no
    # meaningful Darwin outputs (and nixpkgs has dropped x86_64-darwin).
    flake-utils.lib.eachSystem [ "x86_64-linux" "aarch64-linux" "riscv64-linux" ] (system:
      let
        pkgs = import nixpkgs { inherit system; };
        lib = pkgs.lib;

        shapes = [ "eth_ip" "vlan" "qinq" "mpls" "ipip" "gre" "pppoe"
                   "vxlan" "geneve" "gtpu" "gue" "fou" ];

        pyScapy = pkgs.python3.withPackages (ps: [ ps.scapy ]);

        # ── The 12 loadable BPF objects ──────────────────────────────
        # BPF bytecode is architecture-neutral (JITed at load), so one build
        # serves x86, arm64 and riscv. clang -target bpf; libbpf supplies
        # <bpf/bpf_helpers.h> (added to the search path via buildInputs).
        objects = pkgs.stdenv.mkDerivation {
          pname = "flow-dissector-objects";
          version = "0.1.0";
          src = ./bpf;
          nativeBuildInputs = [ pkgs.clang pkgs.llvm ];
          buildInputs = [ pkgs.libbpf pkgs.linuxHeaders ];
          hardeningDisable = [ "all" ];
          NIX_HARDENING_ENABLE = "";
          buildPhase = ''
            runHook preBuild
            make XCC=clang all
            for s in ${lib.concatStringsSep " " shapes}; do
              test -s "fast_flow_$s.bpf.o" || { echo "empty: fast_flow_$s.bpf.o"; exit 1; }
            done
            runHook postBuild
          '';
          installPhase = ''
            runHook preInstall
            mkdir -p $out
            cp fast_flow_*.bpf.o $out/
            runHook postInstall
          '';
          meta.description = "12 loadable flow-dissector eBPF objects";
        };

        # ── Corpus: the full corpus/ tree with generated pcaps added ──
        # Committed inputs (gold CSVs, samples/broad-coverage.pcap, gen/*.py)
        # plus the per-shape pcaps GEN.py regenerates. Output mirrors ./corpus
        # so both bench_menu.sh (<shape>.pcap + gold/) and run-pcaps
        # (samples/broad-coverage.pcap + gen/oracle.py) find what they need.
        corpus = pkgs.runCommand "flow-dissector-corpus"
          { nativeBuildInputs = [ pyScapy ]; } ''
          cp -r ${./corpus} $out && chmod -R u+w $out
          ( cd $out && python3 gen/GEN.py )
        '';

        # ── Native benchmark + parity harness ────────────────────────
        mkBench = targetPkgs: targetPkgs.stdenv.mkDerivation {
          pname = "flow-dissector-bench";
          version = "0.1.0";
          src = ./bench;
          buildInputs = [
            targetPkgs.libpcap targetPkgs.libbpf targetPkgs.elfutils
            targetPkgs.zlib targetPkgs.linuxHeaders
          ];
          hardeningDisable = [ "all" ];
          NIX_HARDENING_ENABLE = "";
          # Bound the up-front calloc(MAX_PACKETS, 64 KiB). 8192 covers the
          # broad-coverage corpus (5200 pkts) at ~512 MiB — fine on the 8 GB
          # ARM/RISC-V boards too.
          NIX_CFLAGS_COMPILE = "-DMAX_PACKETS=8192";
          buildPhase = ''
            runHook preBuild
            $CC -std=gnu11 -O2 -g -o benchmark_bpf benchmark_bpf.c -lpcap -lbpf -lelf -lz
            $CC -std=gnu11 -O2 -g -o parity_test  parity_test.c  -lpcap -lbpf -lelf -lz
            runHook postBuild
          '';
          installPhase = ''
            runHook preInstall
            mkdir -p $out/bin
            install -m755 benchmark_bpf parity_test $out/bin/
            install -m755 bench_menu.sh $out/bin/bench_menu.sh
            patchShebangs $out/bin/bench_menu.sh
            runHook postInstall
          '';
          meta.description = "flow-dissector benchmark + Gold-gate harness";
        };
        bench = mkBench pkgs;

        # ── Userspace loader (Rust; links system libbpf) ─────────────
        loader = pkgs.rustPlatform.buildRustPackage {
          pname = "flow-dissector-loader";
          version = "0.1.0";
          src = ./loader;
          cargoLock.lockFile = ./loader/Cargo.lock;
          nativeBuildInputs = [ pkgs.pkg-config ];
          buildInputs = [ pkgs.libbpf pkgs.elfutils pkgs.zlib ];
          meta.description = "Loader that attaches a fast_flow_<encap>.bpf.o to flow_dissector";
        };

        # ── gold-gate: build corpus+objects+bench, run bench_menu.sh ──
        # Needs root/CAP_BPF (BPF_PROG_TEST_RUN), so it is an app, not a
        # sandboxed check:  sudo nix run .#gold-gate
        gold-gate = pkgs.writeShellApplication {
          name = "flow-dissector-gold-gate";
          runtimeInputs = [ pkgs.coreutils pkgs.gnugrep pkgs.bash bench ];
          text = ''
            export BENCHMARK_BPF="${bench}/bin/benchmark_bpf"
            export PARITY_TEST="${bench}/bin/parity_test"
            export OBJDIR="${objects}"
            export CORPUS="${corpus}"
            export BPF_REPEAT="''${BPF_REPEAT:-1000}"
            exec bash ${bench}/bin/bench_menu.sh "$@"
          '';
        };

        # ── run-pcaps: feed real generated traffic through the objects ──
        # Reports per (pcap, object): hits, correct-vs-scapy-oracle, and
        # fallbacks. Needs root (BPF_PROG_TEST_RUN): sudo nix run .#run-pcaps
        run-pcaps = pkgs.writeShellApplication {
          name = "flow-dissector-run-pcaps";
          runtimeInputs = [
            pkgs.coreutils pkgs.gnugrep pkgs.gawk pkgs.bash pyScapy bench
          ];
          text = ''
            export OBJDIR="${objects}"
            export PARITY_TEST="${bench}/bin/parity_test"
            export CORPUS="${corpus}"
            export ORACLE_PY="${corpus}/gen/oracle.py"
            export PYTHON="${pyScapy}/bin/python3"
            export BROAD="${corpus}/samples/broad-coverage.pcap"
            exec bash ${./examples/run-pcaps/run.sh} "$@"
          '';
        };

        # ── One-command apply ────────────────────────────────────────
        # Bake the built object's store path + the loader into a single
        # runnable, so a fresh clone needs exactly one command (no build
        # step, no file paths) to attach a dissector. Holds it attached
        # until Ctrl-C, then detaches. Needs root.
        #   sudo nix run .#apply-vxlan
        #   sudo nix run .#apply-eth-ip -- --netns /var/run/netns/blue
        appName = shape: "apply-${lib.replaceStrings ["_"] ["-"] shape}";
        mkApply = shape: pkgs.writeShellApplication {
          name = appName shape;
          runtimeInputs = [ loader ];
          text = ''
            exec ${loader}/bin/flow-dissector-loader \
              --bpf ${objects}/fast_flow_${shape}.bpf.o --hold "$@"
          '';
        };
        applyPkgs = builtins.listToAttrs
          (map (s: { name = appName s; value = mkApply s; }) shapes);

        # Generic form: pick the shape at runtime.
        #   sudo nix run .#apply -- vxlan
        apply = pkgs.writeShellApplication {
          name = "apply";
          runtimeInputs = [ loader ];
          text = ''
            if [ "$#" -lt 1 ]; then
              echo "usage: sudo nix run .#apply -- <shape> [loader args...]" >&2
              echo "shapes: ${lib.concatStringsSep " " shapes}" >&2
              exit 2
            fi
            shape="$1"; shift
            obj="${objects}/fast_flow_$shape.bpf.o"
            if [ ! -f "$obj" ]; then
              echo "unknown shape: $shape" >&2
              echo "shapes: ${lib.concatStringsSep " " shapes}" >&2
              exit 2
            fi
            exec ${loader}/bin/flow-dissector-loader --bpf "$obj" --hold "$@"
          '';
        };

        # Emit a ready-to-install systemd unit for a shape, with the loader
        # binary and object baked in as /nix/store paths. Prints to stdout:
        #   nix run .#gen-systemd-unit -- eth_ip \
        #     | sudo tee /etc/systemd/system/flow-dissector-eth-ip.service
        #   sudo systemctl enable --now flow-dissector-eth-ip
        # Extra args (e.g. --netns /var/run/netns/blue) are appended to
        # ExecStart. NOTE: the baked store paths are not GC-rooted by the unit
        # alone — `nix profile install .#loader .#objects` (or keep the build
        # results) so they aren't garbage-collected from under the service.
        gen-systemd-unit = pkgs.writeShellApplication {
          name = "gen-systemd-unit";
          runtimeInputs = [ pkgs.coreutils ];
          text = ''
            if [ "$#" -lt 1 ]; then
              echo "usage: nix run .#gen-systemd-unit -- <shape> [loader args...]" >&2
              echo "shapes: ${lib.concatStringsSep " " shapes}" >&2
              exit 2
            fi
            shape="$1"; shift
            obj="${objects}/fast_flow_$shape.bpf.o"
            if [ ! -f "$obj" ]; then
              echo "unknown shape: $shape" >&2
              echo "shapes: ${lib.concatStringsSep " " shapes}" >&2
              exit 2
            fi
            extra=""
            if [ "$#" -gt 0 ]; then extra=" $*"; fi
            cat <<EOF
            [Unit]
            Description=eBPF flow dissector ($shape)
            Documentation=https://github.com/randomizedcoder/flow_dissector_ebpf
            After=network-pre.target
            Wants=network-pre.target

            [Service]
            Type=simple
            ExecStart=${loader}/bin/flow-dissector-loader --bpf $obj --hold$extra
            Restart=on-failure
            RestartSec=2

            [Install]
            WantedBy=multi-user.target
            EOF
          '';
        };

        # Cross harness for the ARM / RISC-V boards (built on x86_64, no qemu).
        crossOutputs =
          if system == "x86_64-linux" then
            let
              mkCross = crossSystem: import nixpkgs {
                localSystem = "x86_64-linux";
                inherit crossSystem;
              };
            in {
              bench-aarch64 = mkBench (mkCross "aarch64-linux");
              bench-riscv64 = mkBench (mkCross "riscv64-linux");
            }
          else { };
      in
      {
        packages = {
          default = objects;
          inherit objects bench loader corpus gold-gate run-pcaps apply
            gen-systemd-unit;
        } // applyPkgs // crossOutputs;

        apps = {
          gold-gate = {
            type = "app";
            program = "${gold-gate}/bin/flow-dissector-gold-gate";
            meta.description = "Build corpus+objects+bench and run the ns/pkt + Gold gate (needs root)";
          };
          run-pcaps = {
            type = "app";
            program = "${run-pcaps}/bin/flow-dissector-run-pcaps";
            meta.description = "Feed real generated pcaps through the objects; hits/correctness/fallback (needs root)";
          };
          loader = {
            type = "app";
            program = "${loader}/bin/flow-dissector-loader";
            meta.description = "Attach a fast_flow_<encap>.bpf.o to the flow_dissector hook";
          };
          apply = {
            type = "app";
            program = "${apply}/bin/apply";
            meta.description = "sudo nix run .#apply -- <shape>: attach that shape's dissector (needs root)";
          };
          gen-systemd-unit = {
            type = "app";
            program = "${gen-systemd-unit}/bin/gen-systemd-unit";
            meta.description = "Print a systemd unit for a shape (baked store paths) to stdout";
          };
          default = {
            type = "app";
            program = "${loader}/bin/flow-dissector-loader";
            meta.description = "Attach a fast_flow_<encap>.bpf.o to the flow_dissector hook";
          };
        } // builtins.listToAttrs (map (s: {
          name = appName s;
          value = {
            type = "app";
            program = "${applyPkgs.${appName s}}/bin/${appName s}";
            meta.description = "Attach fast_flow_${s} and hold until Ctrl-C (needs root)";
          };
        }) shapes);

        # Hermetic check: regenerating the gold CSVs must reproduce the
        # committed ones (catches generator / scapy drift). No privileges.
        checks.gold-csv-stable = pkgs.runCommand "gold-csv-stable"
          { nativeBuildInputs = [ pyScapy pkgs.diffutils ]; } ''
          cp -r ${./corpus} c && chmod -R u+w c
          ( cd c && python3 gen/GEN.py >/dev/null )
          for f in ${./corpus/gold}/*.csv; do
            diff -u "$f" "c/gold/$(basename "$f")"
          done
          touch $out
        '';

        # Hermetic (no root): the systemd unit generator renders a well-formed
        # unit with the loader ExecStart and the right object baked in.
        checks.systemd-unit-renders = pkgs.runCommand "systemd-unit-renders" { } ''
          unit="$(${gen-systemd-unit}/bin/gen-systemd-unit eth_ip)"
          echo "$unit"
          echo "$unit" | grep -q '^\[Service\]'
          echo "$unit" | grep -q 'ExecStart=.*/bin/flow-dissector-loader'
          echo "$unit" | grep -q 'fast_flow_eth_ip.bpf.o'
          echo "$unit" | grep -q -- '--hold'
          echo "$unit" | grep -q '^WantedBy=multi-user.target'
          touch $out
        '';

        devShells.default = pkgs.mkShell {
          packages = [
            pkgs.clang pkgs.llvm pkgs.gnumake
            pkgs.libpcap pkgs.libbpf pkgs.elfutils pkgs.zlib pkgs.linuxHeaders
            pkgs.pkg-config
            pkgs.cargo pkgs.rustc
            pyScapy
            pkgs.bpftools pkgs.iproute2
          ];
        };
      })
    # System-agnostic outputs live outside eachSystem.
    // {
      # NixOS module: declaratively load dissectors as systemd services.
      #   imports = [ inputs.flow-dissector-ebpf.nixosModules.default ];
      #   services.flow-dissector-ebpf.enable = true;
      #   services.flow-dissector-ebpf.shapes = [ "eth_ip" "vxlan" ];
      nixosModules.default = import ./nix/nixos-module.nix self;
    };
}
