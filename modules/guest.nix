{ config, lib, pkgs, ... }:
let
  cfg = config.lab.guest;
  guests = import ../guests.nix; # name -> { passwordFile ? null; keys ? [ ]; }
  names = lib.attrNames guests;
  pwFile = n: guests.${n}.passwordFile or null;
  pwNames = lib.filter (n: pwFile n != null) names;
  csv = lib.concatStringsSep ",";

  address = n: lib.head (lib.splitString "/" config.containers.${n}.localAddress);

  # sshd runs this instead of a shell on the host, and instead of sftp, scp or a given
  # command. It passes them on to the lab machine. Escapes are off: they could start a shell here.
  login = pkgs.writeShellScript "lab-guest-login" (''
    enter() {
      host=$1; shift
      [ -t 0 ] && set -- -t "$host" "$@" || set -- "$host" "$@"
      exec ${config.programs.ssh.package}/bin/ssh -F /dev/null -e none -o LogLevel=ERROR \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "$@"
    }
    cmd=''${SSH_ORIGINAL_COMMAND-}
  '' + (if cfg.containers == [ ] then ''
    echo "This lab has no machines to log in to. Use the lab page in your browser."
    exit 1
  '' else if lib.length cfg.containers == 1 then ''
    enter ${address (lib.head cfg.containers)} ''${cmd:+"$cmd"}
  '' else ''
    case $cmd in
      ${lib.concatMapStrings (n: "${n}) enter ${address n} ;;\n  ") cfg.containers}
    esac
    echo "Add the machine you want to the command: ssh -t <you>@<this host> <machine>"
    echo "Machines: ${toString cfg.containers}"
    exit 1
  ''));

  # Goes before the container's own start script. nixos-containers gives every container the
  # whole nix store of the host, and with it the log generators and answers of all scenarios.
  # In a mount namespace of its own, this puts a store in its place with only what the
  # container needs. The nix database and daemon are hidden too: the daemon hands out any path.
  storeView = ''
    if [ -z "''${LAB_STORE_VIEW-}" ]; then
      LAB_STORE_VIEW=1 exec ${pkgs.util-linux}/bin/unshare --mount "$0"
    fi
    unset LAB_STORE_VIEW
    paths=$(${config.nix.package}/bin/nix-store --query --requisites "$0" "$SYSTEM_PATH")
    view=/run/lab-store
    ${pkgs.coreutils}/bin/mkdir -p $view
    ${pkgs.util-linux}/bin/mount -t tmpfs -o mode=0755 lab-store $view
    for p in $paths; do
      if [ -L "$p" ]; then
        ${pkgs.coreutils}/bin/cp -P "$p" $view/
        continue
      elif [ -d "$p" ]; then
        ${pkgs.coreutils}/bin/mkdir "$view/''${p##*/}"
      else
        : > "$view/''${p##*/}"
      fi
      ${pkgs.util-linux}/bin/mount --bind "$p" "$view/''${p##*/}"
    done
    ${pkgs.util-linux}/bin/mount -o remount,ro $view
    for d in /nix/var/nix/db /nix/var/nix/daemon-socket; do
      ${pkgs.util-linux}/bin/mount -t tmpfs -o ro,mode=0755 lab-store $d
    done
    # systemd-nspawn shows the container the host's os-release, which is a link into the store.
    ${pkgs.coreutils}/bin/mkdir -p /usr/lib
    ${pkgs.util-linux}/bin/mount -t tmpfs -o mode=0755 lab-store /usr/lib
    ${pkgs.coreutils}/bin/cp -L /etc/os-release /usr/lib/os-release
    ${pkgs.util-linux}/bin/mount --rbind $view /nix/store
  '';
in
{
  # Remote colleagues, one plain host account each (see guests.nix). No sudo, no
  # nix daemon, no SSH forwarding, and their processes can only talk to the lab bridge,
  # so the host cannot be a stepping stone to the home LAN or the internet.
  # They never get a shell on the host: every account there can read the nix store, which
  # holds the log generators and the answers. A login ends up in the lab container instead,
  # and that container only sees its own part of the store.
  # Password login is allowed only from Tailscale addresses; keys work from anywhere.
  # Inside the lab they ssh from the host into containers that import
  # modules/container-guest.nix.
  options.lab.guest = {
    enable = lib.mkEnableOption "unprivileged guest accounts on the host";
    # Fixed gid so the nftables rules need no name lookup (the ruleset is checked in a
    # sandbox where lab-guests does not exist). modules/container-guest.nix repeats it.
    gid = lib.mkOption {
      type = lib.types.int;
      readOnly = true;
      default = 5000;
      description = "gid of the lab-guests group.";
    };
    containers = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "web01" ];
      description = ''
        Containers that guests may log in to with their password. Their hash files are
        bind-mounted read-only so the same password works there. A login on the host
        goes on to the container; with several, `ssh -t host <name>` picks one. Empty
        means guests have nowhere to log in; `ssh -N -L` to forwardPorts still works.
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

    users.groups.lab-guests.gid = cfg.gid;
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
        PermitUserRC no
        ForceCommand ${login}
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
          meta skgid ${toString cfg.gid} oifname != { "lo", "br-lab" } drop
          ${cfg.outputRules}
        }
      '';
    };

    # Password hashes live here, outside the repo. Create one file per user, see INSTALL.org.
    systemd.tmpfiles.rules = [ "d /persist/guests 0700 root root -" ];
    environment.systemPackages = [ pkgs.mkpasswd ];

    # `ssh -J <host> <container>`, for guests who log in with a key: it can't be passed on.
    lab.guest.forwardPorts = map (n: "${address n}:22") cfg.containers;

    systemd.services = lib.listToAttrs (map
      (n: lib.nameValuePair "container@${n}" { script = lib.mkBefore storeView; })
      cfg.containers);

    containers = lib.genAttrs cfg.containers (_: {
      bindMounts."/persist/guests" = {
        hostPath = "/persist/guests";
        isReadOnly = true;
      };
    });
  };
}
