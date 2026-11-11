# nix/nixos-module.nix — NixOS module for loading flow dissectors persistently.
#
# Imported by flake.nix as `nixosModules.default = import ./nix/nixos-module.nix self;`
# (a function of the flake `self`, so it can reference the flake's own built
# `loader` and `objects` packages — which the system profile GC-roots, so no
# store paths get collected out from under a running service).
#
# Usage in configuration.nix:
#
#   {
#     imports = [ inputs.flow-dissector-ebpf.nixosModules.default ];
#     services.flow-dissector-ebpf = {
#       enable = true;
#       shapes = [ "eth_ip" "vxlan" ];   # one systemd service per shape
#     };
#   }
#
# Each shape becomes a long-running `flow-dissector-<shape>.service`
# (Type=simple; the loader holds the attach with --hold and detaches on stop).
self:
{ config, lib, pkgs, ... }:
let
  cfg = config.services.flow-dissector-ebpf;

  # The 12 known shapes (matches bpf/ and the flake's `shapes`).
  shapes = [ "eth_ip" "vlan" "qinq" "mpls" "ipip" "gre" "pppoe"
             "vxlan" "geneve" "gtpu" "gue" "fou" ];

  # The flake's own builds for this system. GC-rooted via the system profile.
  pkgsFor = self.packages.${pkgs.stdenv.hostPlatform.system};
  loader = cfg.loaderPackage;
  objects = cfg.objectsPackage;

  mkService = shape: {
    name = "flow-dissector-${shape}";
    value = {
      description = "eBPF flow dissector (${shape})";
      wantedBy = [ "multi-user.target" ];
      after = [ "network-pre.target" ];
      wants = [ "network-pre.target" ];
      serviceConfig = {
        Type = "simple";
        ExecStart = lib.concatStringsSep " " (
          [ "${loader}/bin/flow-dissector-loader"
            "--bpf" "${objects}/fast_flow_${shape}.bpf.o" ]
          ++ lib.optionals (cfg.slowPath != null) [ "--slow-path" "${cfg.slowPath}" ]
          ++ lib.optionals (cfg.netns != null) [ "--netns" cfg.netns ]
          ++ [ "--hold" ]
        );
        Restart = "on-failure";
        RestartSec = 2;
      };
    };
  };
in
{
  options.services.flow-dissector-ebpf = {
    enable = lib.mkEnableOption "persistent eBPF flow dissectors";

    shapes = lib.mkOption {
      type = lib.types.listOf (lib.types.enum shapes);
      default = [ "eth_ip" ];
      example = [ "eth_ip" "vxlan" ];
      description = ''
        Which per-encapsulation dissectors to load. Each becomes its own
        `flow-dissector-<shape>.service`. Load the one matching the
        encapsulation your traffic uses (see the repo README menu).
      '';
    };

    netns = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "/var/run/netns/blue";
      description = ''
        Network namespace to attach in (passed to the loader as --netns).
        Null attaches in the host's default netns.
      '';
    };

    slowPath = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = ''
        Optional slow-path BPF object a fast-path miss tail-calls into before
        falling back to the kernel dissector (loader --slow-path).
      '';
    };

    loaderPackage = lib.mkOption {
      type = lib.types.package;
      default = pkgsFor.loader;
      defaultText = lib.literalExpression "flow-dissector-ebpf.packages.\${system}.loader";
      description = "The flow-dissector-loader package to run.";
    };

    objectsPackage = lib.mkOption {
      type = lib.types.package;
      default = pkgsFor.objects;
      defaultText = lib.literalExpression "flow-dissector-ebpf.packages.\${system}.objects";
      description = "The derivation providing the fast_flow_<shape>.bpf.o objects.";
    };
  };

  config = lib.mkIf cfg.enable {
    systemd.services = builtins.listToAttrs (map mkService cfg.shapes);
  };
}
