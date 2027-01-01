{ config, lib, pkgs, ... }:
let
  cfg = config.lab.ctl;

  # Units the web interface may start, stop and restart: this scenario's containers
  # and the replay. Written to a root-owned file; lab-ctl-root refuses anything else.
  units =
    map (n: "container@${n}.service") (lib.attrNames config.containers)
    ++ lib.optional config.lab.replay.enable "lab-replay.service";

  # Exists while this lab is stopped from the web interface. Outside the scenario's state, so
  # a wipe does not remove it.
  stoppedDir = "/persist/lab/stopped";
  notStopped.unitConfig.ConditionPathExists = "!${stoppedDir}/${config.lab.scenario}";

  confFile = pkgs.writeText "lab-ctl.json" (builtins.toJSON {
    inherit units stoppedDir;
    scenario = config.lab.scenario;
    host = config.networking.hostName;
    flakeDir = cfg.flakeDir;
    stateRoot = toString config.lab.stateRoot;
    # Bind-mounted from the scenario's state; a wipe empties these but keeps them.
    stateDirs = map (d: d.dirPath) config.environment.persistence.${config.lab.statePath}.directories;
    replayState = "/var/lib/lab-replay/state.json";
    systemctl = "${config.systemd.package}/bin/systemctl";
    systemdRun = "${config.systemd.package}/bin/systemd-run";
    journalctl = "${config.systemd.package}/bin/journalctl";
    chattr = "${pkgs.e2fsprogs}/bin/chattr";
    rebuild = "/run/current-system/sw/bin/nixos-rebuild";
    path = "/run/current-system/sw/bin";
  });

  pkg = pkgs.runCommand "lab-ctl" { nativeBuildInputs = [ pkgs.python3 ]; } ''
    install -Dm755 ${../../tools/lab_ctl.py} $out/bin/lab-ctl
    install -Dm755 ${../../tools/lab_ctl_root.py} $out/bin/lab-ctl-root
    patchShebangs $out/bin
  '';

  passfile = "/var/lib/lab-ctl/admin";

  # Set or change the admin password. Prompts on the terminal; nothing is stored in the repo.
  passwd = pkgs.writeShellScriptBin "lab-ctl-passwd" ''
    [ "$(id -u)" = 0 ] || exec sudo "$0" "$@"
    exec ${pkgs.util-linux}/bin/runuser -u labctl -- ${pkg}/bin/lab-ctl \
      --passfile ${passfile} --set-password
  '';
in
{
  options.lab.ctl = {
    enable = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Web interface to start, stop, restart and switch labs (admin only).";
    };
    port = lib.mkOption {
      type = lib.types.port;
      default = 8080;
      description = "TCP port. Opened on the Tailscale interface only.";
    };
    flakeDir = lib.mkOption {
      type = lib.types.str;
      default = "/persist/homelab";
      description = "Where the lab flake lives on the host; scenarios are read from here.";
    };
  };

  config = lib.mkIf cfg.enable {
    users.users.labctl = {
      isSystemUser = true;
      group = "labctl";
      description = "lab-ctl web service";
    };
    users.groups.labctl = { };

    environment.etc."lab-ctl/conf.json".source = confFile;

    # The web user may run exactly these forms of the helper as root, nothing else.
    security.sudo.extraRules = [{
      users = [ "labctl" ];
      commands = map
        (args: { command = "${pkg}/bin/lab-ctl-root ${args}"; options = [ "NOPASSWD" ]; })
        [ "status" "log" "unit *" "lab *" "switch *" "wipe *" ];
    }];

    # A condition instead of not starting them: it also holds at boot, after a rebuild, and
    # when another unit pulls one in (lab-replay wants the SIEM).
    systemd.services = lib.mkMerge [
      (lib.genAttrs (map (lib.removeSuffix ".service") units) (_: notStopped))
      {
        lab-ctl = {
          description = "Lab control web interface";
          wantedBy = [ "multi-user.target" ];
          after = [ "network.target" ];
          serviceConfig = {
            ExecStart = "${pkg}/bin/lab-ctl --helper ${pkg}/bin/lab-ctl-root --passfile ${passfile} --port ${toString cfg.port}";
            User = "labctl";
            Group = "labctl";
            StateDirectory = "lab-ctl";
            StateDirectoryMode = "0700";
            Restart = "on-failure";
            # NoNewPrivileges stays off on purpose: the service uses sudo for the helper.
            PrivateTmp = true;
            ProtectHome = true;
          };
        };
      }
    ];

    # Reachable over Tailscale (and on loopback through an ssh tunnel). Not on the LAN,
    # not on br-lab, so lab containers and guests cannot reach it.
    networking.firewall.interfaces.tailscale0.allowedTCPPorts = [ cfg.port ];

    environment.systemPackages = [ passwd ];

    # The password hash survives the root wipe.
    environment.persistence."/persist".directories = [
      { directory = "/var/lib/lab-ctl"; user = "labctl"; group = "labctl"; mode = "0700"; }
    ];
  };
}
