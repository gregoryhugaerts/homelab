{ config, lib, ... }:
let
  cfg = config.lab.attacker;
  top = config.lab;
in
{
  # Exception to isolation: ONE external attack machine (e.g. a laptop on home wifi)
  # reaches the lab through a WireGuard tunnel. The lab stays isolated from the LAN
  # and from the internet; only this peer can enter, and nothing is NATed, so lab
  # logs show the attacker's real tunnel address (10.77.1.2).
  options.lab.attacker = {
    enable = lib.mkEnableOption "WireGuard access for an external attack machine";

    publicKey = lib.mkOption {
      type = lib.types.str;
      description = "The attack laptop's WireGuard public key (public, safe to commit).";
    };

    address = lib.mkOption {
      type = lib.types.str;
      default = "10.77.1.2";
      description = "Tunnel address assigned to the attack laptop.";
    };

    listenPort = lib.mkOption {
      type = lib.types.port;
      default = 51820;
    };

    allowCallbacks = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Let lab hosts open NEW connections to the attack laptop (needed for reverse
        shells). Off by default: a compromised target could then reach your real laptop.
        Safer alternative: run listeners in an in-lab attacker container.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [{
      assertion = top.uplink != null;
      message = "lab.uplink must name the host's LAN NIC when lab.attacker.enable is set.";
    }];

    networking.wireguard.interfaces.wg-lab = {
      ips = [ "10.77.1.1/24" ];
      listenPort = cfg.listenPort;
      # Generated on first boot, stays on /persist. Never leaves the host.
      privateKeyFile = "/persist/etc/wireguard/wg-lab.key";
      generatePrivateKeyFile = true;
      peers = [{
        publicKey = cfg.publicKey;
        allowedIPs = [ "${cfg.address}/32" ];
      }];
    };

    # WireGuard port is open on the LAN-facing NIC only.
    networking.firewall.interfaces.${top.uplink}.allowedUDPPorts = [ cfg.listenPort ];

    lab.forwardRules = ''
      iifname "wg-lab" oifname "br-lab" ip saddr ${cfg.address} accept
      ${lib.optionalString cfg.allowCallbacks ''
        iifname "br-lab" oifname "wg-lab" ip daddr ${cfg.address} accept
      ''}
    '';
  };
}
