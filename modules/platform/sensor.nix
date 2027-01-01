{ config, lib, pkgs, ... }:
let
  cfg = config.lab.sensor;
  secrets = config.lab.siem.secretsDir;

  receiver = pkgs.runCommand "lab-sensor-receiver" { } ''
    install -Dm644 ${./sensor_receiver.py} $out/sensor_receiver.py
    install -Dm644 ${../../tools/siemclient.py} $out/siemclient.py
  '';
in
{
  # Takes Suricata alerts from the firewall in front of the lab (modules/gateway) and puts
  # them in mini-siem. A small service in between, instead of opening the SIEM's API to the
  # firewall: the firewall then holds no SIEM key, can only add events to its own source,
  # and need not know that each scenario has a SIEM database of its own.
  options.lab.sensor = {
    enable = lib.mkEnableOption "receiving alerts from the lab firewall";
    address = lib.mkOption {
      type = lib.types.str;
      default = "10.78.0.1";
      description = "The only address alerts are accepted from.";
    };
    port = lib.mkOption { type = lib.types.port; default = 8010; };
    source = lib.mkOption {
      type = lib.types.str;
      default = "net-fw1-suricata";
      description = "Source name in mini-siem.";
    };
    url = lib.mkOption {
      type = lib.types.str;
      default = config.lab.siem.url;
      defaultText = lib.literalExpression "config.lab.siem.url";
      description = "mini-siem backend URL, as reachable from the host.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = config.lab.siem.enable;
        message = "lab.sensor needs lab.siem.enable.";
      }
      {
        assertion = config.lab.uplink != null;
        message = "lab.sensor needs lab.uplink, the interface the firewall is on.";
      }
    ];

    systemd.services.lab-sensor = {
      description = "Receive firewall alerts for mini-siem";
      wantedBy = [ "multi-user.target" ];
      after = [ "network.target" "lab-siem-secrets.service" ];
      requires = [ "lab-siem-secrets.service" ];
      environment.LAB_SIEM_SECRETS = "%d";
      serviceConfig = {
        ExecStart = "${pkgs.python3}/bin/python3 ${receiver}/sensor_receiver.py ${toString cfg.port} ${cfg.address} ${cfg.url} ${cfg.source}";
        LoadCredential = [ "api-key:${secrets}/api-key" "users:${secrets}/users" ];
        DynamicUser = true;
        ProtectHome = true;
        PrivateDevices = true;
        CapabilityBoundingSet = "";
        RestrictAddressFamilies = [ "AF_INET" ];
        MemoryMax = "128M";
        Restart = "always";
        RestartSec = "10s";
      };
    };

    # The service checks the address too, for guests with a shell on this host.
    networking.firewall.extraInputRules = ''
      iifname "${config.lab.uplink}" ip saddr ${cfg.address} tcp dport ${toString cfg.port} accept
    '';
  };
}
