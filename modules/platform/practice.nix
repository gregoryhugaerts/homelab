{ config, lib, pkgs, self, ... }:
let
  cfg = config.lab.practice;
  replay = config.lab.replay;

  # The SIEM's own code, so a rule behaves here as it does there.
  inherit (import ../../pkgs/mini-siem.nix {
    inherit pkgs;
    backendSrc = self.inputs.mini-siem;
    frontendSrc = self.inputs.mini-siem-frontend;
  }) backend;
  python = pkgs.python3.withPackages (py: [ (py.toPythonModule backend) ]);

  conf = pkgs.writeText "lab-practice.json" (builtins.toJSON {
    inherit (cfg) labs ruleSeconds seconds names;
    inherit (replay) historyMinutes liveMinutes;
    generator = "${replay.generator}";
  });

  tools = pkgs.runCommand "lab-practice" { } ''
    install -Dm644 ${../../tools/practice.py} $out/practice.py
    install -Dm644 ${../../tools/lab_run.py} $out/lab_run.py
  '';
in
{
  # Test a detection rule under the brief, on runs of the scenario with other seeds. Separate
  # from the SIEM and from the run players work in (tools/practice.py).
  options.lab.practice = {
    enable = lib.mkEnableOption "the form under the brief that tests rules. The generator has to label the attack's events (tools/lab_run.py)";
    names = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = { };
      example = { tier1 = "Implant 1"; };
      description = ''
        Names on the page for the "attack" labels in the generator's events. Players see them
        at once, so no spoilers. An attack without a name here stays "Attack 1" until a rule
        catches it or the player asks what it was.
      '';
    };
    labs = lib.mkOption {
      type = lib.types.ints.between 1 9;
      default = 3;
      description = "How many practice labs a rule is tested on.";
    };
    seconds = lib.mkOption {
      type = lib.types.ints.positive;
      default = 100;
      description = "Time for one test of all rules together. What is left then is not tested.";
    };
    ruleSeconds = lib.mkOption {
      type = lib.types.ints.positive;
      default = 40;
      description = "A rule that takes longer is stopped.";
    };
    socket = lib.mkOption {
      type = lib.types.str;
      readOnly = true;
      default = "/run/lab-practice.sock";
      description = "Where the service listens. Only nginx may open it.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [{
      assertion = replay.enable && config.lab.brief.file != null;
      message = "lab.practice needs lab.replay.enable and lab.brief.file.";
    }];

    systemd.sockets.lab-practice = {
      wantedBy = [ "sockets.target" ];
      listenStreams = [ cfg.socket ];
      socketConfig = { SocketUser = "root"; SocketGroup = config.services.nginx.group; SocketMode = "0660"; };
    };
    # Started by the first test. Anyone who can open the brief can run a query here, so it gets
    # as little as possible, and the lab itself goes first.
    systemd.services.lab-practice = {
      description = "Test detection rules on practice labs";
      serviceConfig = {
        ExecStart = "${python}/bin/python3 ${tools}/practice.py serve ${conf}";
        DynamicUser = true;
        # Not kept over a reboot: the labs are made again when somebody needs them.
        CacheDirectory = "lab-practice";
        CacheDirectoryMode = "0700";
        PrivateNetwork = true;
        ProtectHome = true;
        PrivateDevices = true;
        CapabilityBoundingSet = "";
        SystemCallArchitectures = "native";
        MemoryMax = "400M";
        MemorySwapMax = 0;
        OOMPolicy = "continue"; # a rule that needs too much is killed, the service stays
        TasksMax = 32;
        CPUQuota = "100%";
        CPUWeight = 20;
        IOWeight = 20;
      };
    };
  };
}
