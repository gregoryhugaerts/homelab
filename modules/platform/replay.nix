{ config, lib, pkgs, ... }:
let
  cfg = config.lab.replay;
  statePath = config.lab.statePath;

  conf = pkgs.writeText "lab-replay.json" (builtins.toJSON {
    inherit (cfg) url mode speed seed historyMinutes liveMinutes answersFile answersGroup;
    generator = "${cfg.generator}";
    stateFile = "/var/lib/lab-replay/state.json";
    keyFile = "/var/lib/lab-replay/answer-key.json";
  });

  replay = pkgs.runCommand "lab-replay" { nativeBuildInputs = [ pkgs.python3 ]; } ''
    install -Dm755 ${../../tools/replay.py} $out/bin/lab-replay
    install -Dm644 ${../../tools/lab_run.py} $out/bin/lab_run.py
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
  # The generator is a Python file (see tools/lab_run.py for the contract).
  options.lab.replay = {
    enable = lib.mkEnableOption "replaying generated logs into mini-siem";
    generator = lib.mkOption {
      type = lib.types.path;
      description = "The scenario's gen.py, see tools/lab_run.py.";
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
    seed = lib.mkOption {
      type = lib.types.nullOr lib.types.int;
      default = null;
      description = ''
        Seed for a new run. null: the host picks a random one, so every run after a wipe is
        different and nobody can look the answers up. Set one to play a run again, for a test
        or a write-up. A run keeps its seed until the lab is wiped. A seed set here is in the
        Nix store, which every account on the host can read.
      '';
    };
    historyMinutes = lib.mkOption { type = lib.types.int; default = 480; };
    liveMinutes = lib.mkOption {
      type = lib.types.int;
      default = 50;
      description = "Length of the live phase at speed 1.";
    };
    url = lib.mkOption {
      type = lib.types.str;
      default = config.lab.siem.url;
      defaultText = lib.literalExpression "config.lab.siem.url";
      description = "mini-siem backend URL, as reachable from the host.";
    };
    answersFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      readOnly = true;
      default = if cfg.enable && config.lab.brief.answers != null then "/var/lib/lab-replay/answers.json" else null;
      defaultText = lib.literalMD "a file next to the answer key, if the brief has a form";
      description = "Where the run's answers go, if the generator has them. Read by lab-answers.";
    };
    answersGroup = lib.mkOption {
      type = lib.types.str;
      readOnly = true;
      default = "lab-run-answers"; # not lab-answers: that service's dynamic user has that name
      description = "The only group that may read answersFile.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [{
      assertion = config.lab.siem.enable;
      message = "lab.replay needs lab.siem.enable.";
    }];

    # No members: the service that checks the answers gets it from systemd (brief.nix).
    users.groups = lib.mkIf (cfg.answersFile != null) { ${cfg.answersGroup} = { }; };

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
