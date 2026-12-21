{ config, lib, pkgs, ... }:
let
  cfg = config.lab.shipper;
  statePath = "${config.lab.stateRoot}/${config.lab.scenario}";

  sourceType = lib.types.submodule {
    options = {
      name = lib.mkOption { type = lib.types.str; description = "Source name in mini-siem."; };
      type = lib.mkOption { type = lib.types.str; default = "log"; };
      description = lib.mkOption { type = lib.types.nullOr lib.types.str; default = null; };
      container = lib.mkOption { type = lib.types.str; description = "Container the log lives in."; };
      path = lib.mkOption {
        type = lib.types.str;
        example = "/var/log/nginx/access.json";
        description = "Path inside the container of a JSON-lines file.";
      };
    };
  };

  conf = pkgs.writeText "lab-shipper.json" (builtins.toJSON {
    inherit (cfg) url;
    stateFile = "/var/lib/lab-shipper/state.json";
    sources = map
      (s: {
        inherit (s) name type description container;
        path = "/var/lib/nixos-containers/${s.container}${s.path}";
      })
      cfg.sources;
  });

  shipper = pkgs.runCommand "lab-shipper" { nativeBuildInputs = [ pkgs.python3 ]; } ''
    install -Dm755 ${../../tools/shipper.py} $out/bin/lab-shipper
    install -Dm644 ${../../tools/siemclient.py} $out/bin/siemclient.py
    patchShebangs $out/bin
  '';
in
{
  # Feeds container logs to mini-siem. The host reads the files straight from the
  # containers' root filesystems, so nothing runs inside the (possibly hostile) lab hosts.
  options.lab.shipper = {
    enable = lib.mkEnableOption "shipping container logs to mini-siem";
    url = lib.mkOption {
      type = lib.types.str;
      default = "http://127.0.0.1:8000";
      description = "mini-siem backend URL, as reachable from the host.";
    };
    interval = lib.mkOption {
      type = lib.types.str;
      default = "30s";
      description = "How often to ship.";
    };
    sources = lib.mkOption {
      type = lib.types.listOf sourceType;
      default = [ ];
    };
  };

  config = lib.mkIf cfg.enable {
    systemd.services.lab-shipper = {
      description = "Ship lab logs to mini-siem";
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${shipper}/bin/lab-shipper ${conf}";
        StateDirectory = "lab-shipper";
      };
    };
    systemd.timers.lab-shipper = {
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnBootSec = "1min";
        # Active, not Inactive: a failed run (SIEM still starting) must not stop the timer.
        OnUnitActiveSec = cfg.interval;
      };
    };
    # Offsets live with the scenario's logs, so tearing the scenario down resets both.
    environment.persistence.${statePath}.directories = [ "/var/lib/lab-shipper" ];
  };
}
