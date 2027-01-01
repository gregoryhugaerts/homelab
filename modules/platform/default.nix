{ config, lib, ... }:
let
  cfg = config.lab;
  prefixLength = lib.toInt (lib.last (lib.splitString "/" cfg.subnet));
in
{
  imports = [ ./attacker.nix ./tailscale.nix ./shipper.nix ./siem.nix ./replay.nix ./ctl.nix ./brief.nix ./practice.nix ./sensor.nix ];

  options.lab = {
    scenario = lib.mkOption {
      type = lib.types.str;
      description = "Active scenario name (set by the flake from scenarios/<name>).";
    };

    stateRoot = lib.mkOption {
      type = lib.types.path;
      default = "/persist/lab/state";
      description = "Per-scenario state lives in <stateRoot>/<scenario>. Teardown deletes it.";
    };

    statePath = lib.mkOption {
      type = lib.types.str;
      readOnly = true;
      default = "${cfg.stateRoot}/${cfg.scenario}";
      defaultText = lib.literalExpression ''"''${config.lab.stateRoot}/''${config.lab.scenario}"'';
      description = "State directory of the active scenario. Set from stateRoot and scenario.";
    };

    # One place for the lab addresses, so modules and scenarios do not repeat them.
    subnet = lib.mkOption {
      type = lib.types.str;
      default = "10.77.0.0/24";
      description = "Address block of br-lab, the bridge all lab containers are on.";
    };

    hostAddress = lib.mkOption {
      type = lib.types.str;
      default = "10.77.0.1";
      description = "The host's address on br-lab; the containers' default gateway.";
    };

    isolation = lib.mkOption {
      type = lib.types.enum [ "full" "nat" "lan" ];
      default = "full";
      description = ''
        full: lab has no route out. nat: internet via NAT, home LAN ranges blocked.
        lan: internet via NAT and home LAN reachable. Scenarios may raise this with mkForce.
      '';
    };

    forwardRules = lib.mkOption {
      type = lib.types.lines;
      default = "";
      description = "Extra nftables rules for the forward chain (used by attacker.nix).";
    };

    uplink = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "eno1";
      description = "Host NIC facing the home network. Required unless isolation = full.";
    };
  };

  config = {
    assertions = [{
      assertion = cfg.isolation == "full" || cfg.uplink != null;
      message = "lab.uplink must be set when lab.isolation is not \"full\".";
    }];

    # Internal bridge for all lab containers. The host owns lab.hostAddress.
    networking.bridges.br-lab.interfaces = [ ];
    networking.interfaces.br-lab = {
      useDHCP = false;
      ipv4.addresses = [{ address = cfg.hostAddress; inherit prefixLength; }];
    };

    # Single definition: attacker.nix and tailscale.nix must not set this themselves.
    boot.kernel.sysctl."net.ipv4.ip_forward" =
      cfg.isolation != "full"
      || cfg.attacker.enable
      || (cfg.tailscale.enable && cfg.tailscale.advertiseLab);

    networking.nftables.enable = true;
    networking.firewall.enable = true;
    networking.nat.enable = false; # NAT is handled in the table below.

    networking.nftables.tables.lab = {
      family = "inet";
      content = ''
        chain forward {
          type filter hook forward priority 0; policy drop;
          ct state established,related accept
          iifname "br-lab" oifname "br-lab" accept
          ${cfg.forwardRules}
          ${lib.optionalString (cfg.isolation != "full") ''
            iifname "br-lab" oifname "${cfg.uplink}" ${
              lib.optionalString (cfg.isolation == "nat")
                "ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } drop comment \"block home LAN\""
            }
            iifname "br-lab" oifname "${cfg.uplink}" accept
          ''}
        }
        ${lib.optionalString (cfg.isolation != "full") ''
          chain postrouting {
            type nat hook postrouting priority srcnat; policy accept;
            oifname "${cfg.uplink}" ip saddr ${cfg.subnet} masquerade
          }
        ''}
      '';
    };

    # Container root filesystems for the active scenario live under its own state root,
    # so `lab teardown` can delete them without touching host state.
    environment.persistence.${cfg.statePath} = {
      hideMounts = true;
      directories = [ "/var/lib/nixos-containers" ];
    };
    systemd.services."container@".unitConfig.RequiresMountsFor = [ "/var/lib/nixos-containers" ];
  };
}
