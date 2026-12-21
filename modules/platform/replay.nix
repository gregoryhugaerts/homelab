{ config, lib, pkgs, ... }:
let
  cfg = config.lab.replay;
  statePath = "${config.lab.stateRoot}/${config.lab.scenario}";

  conf = pkgs.writeText "lab-replay.json" (builtins.toJSON {
    inherit (cfg) url mode speed seed historyMinutes liveMinutes;
    generator = "${cfg.generator}";
    stateFile = "/var/lib/lab-replay/state.json";
    keyFile = "/var/lib/lab-replay/answer-key.json";
  });

  replay = pkgs.runCommand "lab-replay" { nativeBuildInputs = [ pkgs.python3 ]; } ''
    install -Dm755 ${../../tools/replay.py} $out/bin/lab-replay
    install -Dm644 ${../../tools/siemclient.py} $out/bin/siemclient.py
    patchShebangs $out/bin
  '';

  # The key is root-only, so guests cannot read it even with a shell on the host.
  showKey = pkgs.writeShellScriptBin "lab-replay-key" ''
    [ "$(id -u)" = 0 ] || exec sudo "$0" "$@"
    exec ${pkgs.python3}/bin/python3 -m json.tool /var/lib/lab-replay/answer-key.json
  '';
in
{
  # Scenarios made of generated logs: no victim containers, only the SIEM.
  # The generator is a Python file (see tools/replay.py for the contract).
  options.lab.replay = {
    enable = lib.mkEnableOption "replaying generated logs into mini-siem";
    generator = lib.mkOption {
      type = lib.types.path;
      description = "Python file defining generate(rng, history_s, live_s) -> (events, key).";
    };
    mode = lib.mkOption {
      type = lib.types.enum [ "hybrid" "bulk" "live" ];
      default = "hybrid";
      description = ''
        hybrid: the history is loaded at once, the scenario itself plays out in real time.
        bulk: everything at once. live: everything streamed from the moment the lab starts.
      '';
    };
    speed = lib.mkOption {
      type = lib.types.int;
      default = 1;
      description = "Live-phase speed-up. 2 plays the scenario twice as fast.";
    };
    seed = lib.mkOption { type = lib.types.int; default = 1; };
    historyMinutes = lib.mkOption { type = lib.types.int; default = 480; };
    liveMinutes = lib.mkOption {
      type = lib.types.int;
      default = 50;
      description = "Length of the live phase at speed 1.";
    };
    url = lib.mkOption {
      type = lib.types.str;
      default = "http://10.77.0.40:8000"; # the SIEM container, see siem.nix
      description = "mini-siem backend URL, as reachable from the host.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [{
      assertion = config.lab.siem.enable;
      message = "lab.replay needs lab.siem.enable.";
    }];

    systemd.services.lab-replay = {
      description = "Replay generated logs into mini-siem";
      wantedBy = [ "multi-user.target" ];
      wants = [ "container@siem.service" ];
      after = [ "container@siem.service" "lab-siem-secrets.service" ];
      requires = [ "lab-siem-secrets.service" ];
      serviceConfig = {
        # Stays up for the live phase. Progress is saved, so a restart carries on.
        ExecStart = "${replay}/bin/lab-replay ${conf}";
        StateDirectory = "lab-replay";
        Restart = "on-failure";
        RestartSec = "15s";
      };
    };

    environment.systemPackages = [ showKey ];

    # Progress and answer key live with the scenario, so teardown resets both.
    environment.persistence.${statePath}.directories = [ "/var/lib/lab-replay" ];
  };
}
