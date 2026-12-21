{ config, lib, pkgs, ... }:
let
  cfg = config.lab.guest;
  guests = import ../guests.nix; # name -> { passwordFile ? null; keys ? [ ]; }
  names = lib.attrNames guests;
  pwFile = n: guests.${n}.passwordFile or null;
  pwNames = lib.filter (n: pwFile n != null) names;
  csv = lib.concatStringsSep ",";
in
{
  # Remote colleagues, one plain host account each (see guests.nix). No sudo, no
  # nix daemon, no SSH forwarding, and their processes can only talk to the lab bridge,
  # so the host cannot be a stepping stone to the home LAN or the internet.
  # Password login is allowed only from Tailscale addresses; keys work from anywhere.
  # Inside the lab they ssh from the host into containers that import
  # modules/container-guest.nix.
  options.lab.guest = {
    enable = lib.mkEnableOption "unprivileged guest accounts on the host";
    containers = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "web01" ];
      description = ''
        Containers that guests may log in to with their password. Their hash files are
        bind-mounted read-only so the same password works there.
      '';
    };
    forwardPorts = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "10.77.0.40:5000" ];
      description = ''
        host:port destinations guests may reach with `ssh -L`. Nothing else may be
        forwarded (no remote, dynamic or socket forwarding). Empty means no forwarding.
      '';
    };
    outputRules = lib.mkOption {
      type = lib.types.lines;
      default = "";
      description = "Extra nftables rules for traffic the guests' processes originate.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = names != [ ];
        message = "lab.guest.enable needs at least one entry in guests.nix.";
      }
      {
        assertion = lib.all (n: (guests.${n}.keys or [ ]) != [ ] || pwFile n != null) names;
        message = "every entry in guests.nix needs keys or a passwordFile.";
      }
    ];

    # Fixed gid so the nftables rule needs no name lookup (the ruleset is checked in a
    # sandbox where lab-guests does not exist).
    users.groups.lab-guests.gid = 5000;
    users.users = lib.genAttrs names (n: {
      isNormalUser = true; # no wheel, no sudo
      group = "lab-guests";
      openssh.authorizedKeys.keys = guests.${n}.keys or [ ];
      hashedPasswordFile = pwFile n;
    });

    # NixOS ties sshd's PAM password check to the global PasswordAuthentication (off),
    # so the Match override below would otherwise always fail. Keyboard-interactive
    # also reaches PAM and ignores the Address match, so it must stay off.
    security.pam.services.sshd.unixAuth = lib.mkForce true;
    services.openssh.settings.KbdInteractiveAuthentication = false;

    # Only admins may use the nix daemon (guests could otherwise build and fetch).
    nix.settings.allowed-users = [ "@wheel" ];

    # Keep this block last in sshd_config: Match applies until the next Match.
    services.openssh.extraConfig = ''
      Match User ${csv names}
        AllowTcpForwarding ${if cfg.forwardPorts == [ ] then "no" else "local"}
        ${lib.optionalString (cfg.forwardPorts != [ ]) "PermitOpen ${lib.concatStringsSep " " cfg.forwardPorts}"}
        AllowStreamLocalForwarding no
        AllowAgentForwarding no
        X11Forwarding no
        PermitTunnel no
    '' + lib.optionalString (pwNames != [ ]) ''
      Match User ${csv pwNames} Address 100.64.0.0/10
        PasswordAuthentication yes
    '';

    # Egress limit by gid: loopback and the lab bridge only. Replies on the incoming
    # ssh session are allowed as established traffic.
    networking.nftables.tables.lab-guest = {
      family = "inet";
      content = ''
        chain output {
          type filter hook output priority 0; policy accept;
          ct state established,related accept
          meta skgid 5000 oifname != { "lo", "br-lab" } drop
          ${cfg.outputRules}
        }
      '';
    };

    # Password hashes live here, outside the repo. Create one file per user, see INSTALL.org.
    systemd.tmpfiles.rules = [ "d /persist/guests 0700 root root -" ];
    environment.systemPackages = [ pkgs.mkpasswd ];

    containers = lib.genAttrs cfg.containers (_: {
      bindMounts."/persist/guests" = {
        hostPath = "/persist/guests";
        isReadOnly = true;
      };
    });
  };
}
