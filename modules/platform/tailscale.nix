{ config, lib, ... }:
let
  cfg = config.lab.tailscale;
in
{
  # Tailscale on the host: SSH to the host from anywhere, and (optionally) reach the
  # lab subnet 10.77.0.0/24 through the host as a subnet router. WireGuard
  # (lab.attacker) stays as the LAN-only fallback.
  options.lab.tailscale = {
    enable = lib.mkEnableOption "Tailscale on the lab host";

    advertiseLab = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Forward tailnet traffic into br-lab. The route must still be approved in the
        Tailscale admin console, and an ACL should limit it to your attack laptop.
        Nothing is NATed, so lab hosts log the real tailnet source address.
      '';
    };

    authKeyFromSops = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Join the tailnet on first boot with the sops secret "tailscale/authkey"
        (use a one-off, tagged, pre-approved key). When false, join once by hand;
        see INSTALL.org section 11.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    services.tailscale = {
      enable = true;
      openFirewall = true; # UDP 41641, for direct connections
      useRoutingFeatures = if cfg.advertiseLab then "server" else "client";
      authKeyFile =
        if cfg.authKeyFromSops then config.sops.secrets."tailscale/authkey".path else null;
      extraUpFlags = lib.optionals cfg.advertiseLab [
        "--advertise-routes=${config.lab.subnet}"
        "--snat-subnet-routes=false"
      ];
    };

    # Host SSH over the tailnet. Who may use it is decided by the Tailscale ACL.
    networking.firewall.interfaces.tailscale0.allowedTCPPorts = [ 22 ];

    # Tailscale state (node key) must survive the root wipe.
    environment.persistence."/persist".directories = [ "/var/lib/tailscale" ];

    # The platform firewall is nftables-based.
    systemd.services.tailscaled.environment.TS_DEBUG_FIREWALL_MODE = "nftables";

    lab.forwardRules = lib.mkIf cfg.advertiseLab ''
      iifname "tailscale0" oifname "br-lab" accept
    '';
  };
}
