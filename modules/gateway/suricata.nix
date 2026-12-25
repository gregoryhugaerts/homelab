{ config, lib, pkgs, ... }:
let
  cfg = config.gateway;
  logDir = "/var/log/suricata";
  keepDays = 90;
  maxBytes = 2 * 1024 * 1024 * 1024;

  # Works without a download, and shows that the whole chain up to the SIEM is alive:
  # curl -A homelab-sensor-test http://example.com
  localRules = pkgs.writeText "local.rules" ''
    alert http $HOME_NET any -> any any (msg:"HOMELAB sensor test"; flow:established,to_server; http.user_agent; content:"homelab-sensor-test"; classtype:misc-activity; sid:9000001; rev:1;)
  '';

  # Reads the alerts on this machine.
  alerts = pkgs.writeShellApplication {
    name = "alerts";
    runtimeInputs = [ pkgs.coreutils pkgs.jq config.systemd.package ];
    text = ''
      cd ${logDir}
      show() {
        jq --unbuffered -r '"\(.timestamp[:19])  sev \(.alert.severity)  \(.src_ip):\(.src_port // "-") -> \(.dest_ip):\(.dest_port // "-")  \(.alert.signature) [\(.alert.signature_id)]"'
      }
      shopt -s nullglob
      files=(eve-*.json)
      case "''${1:-20}" in
        -f) tail -n 10 -F "eve-$(date -u +%F).json" 2>/dev/null | show ;;
        top)
          [ "''${#files[@]}" = 0 ] || jq -r '"\(.alert.signature) [\(.alert.signature_id)]"' "''${files[@]}" | sort | uniq -c | sort -rn | head -n 20 ;;
        blocked) journalctl -k -g 'lab-to-home: ' --no-pager -n 50 ;;
        *[!0-9]*)
          echo "usage: alerts [<number>]  the last ones (20), times in UTC"
          echo "       alerts -f          follow today's"
          echo "       alerts top         which rules fired most"
          echo "       alerts blocked     attempts from the lab to reach the home network"
          exit 2 ;;
        *) [ "''${#files[@]}" = 0 ] || cat "''${files[@]}" | tail -n "''${1:-20}" | show ;;
      esac
    '';
  };
in
{
  # Suricata listens on the lab side, before NAT, so alerts show the lab machine's own
  # address. It only watches (IDS): if it stops or can't keep up, traffic still flows.
  # Traffic between containers on one lab host never passes here.
  #
  # Alerts stay on this machine; read them with `alerts`. Nobody but the admin has a login
  # here, while every guest with a SIEM login in the lab sees all that is stored there.
  options.gateway.sendAlerts = {
    enable = lib.mkEnableOption ''
      also sending new alerts to the lab host's SIEM, for example when a lab machine runs real
      attacks that guests should investigate. Needs lab.sensor.enable on the lab host
    '';
    url = lib.mkOption {
      type = lib.types.str;
      default = "http://${cfg.labHost.address}:8010/events";
      description = "Where they go: lab.sensor on the lab host (modules/platform/sensor.nix).";
    };
  };

  config = {
    services.suricata = {
      enable = true;
      # One general rule set instead of the module's ten, to spare the small processor.
      enabledSources = [ "et/open" ];
      # Rules for industrial protocols that Suricata does not listen for by default. It reports
      # them as errors.
      disabledRules = [ "group:modbus-events.rules" "group:dnp3-events.rules" ];
      reloadOnRulesetUpdate = true;
      settings = {
        # 10.77.0.0/24 is the bridge inside the lab host.
        vars.address-groups.HOME_NET = "[10.78.0.0/24,10.77.0.0/24]";
        af-packet = [{
          interface = cfg.lan;
          cluster-id = 99;
          cluster-type = "cluster_flow";
          defrag = true;
        }];
        rule-files = [ "suricata.rules" "${localRules}" ];
        unix-command.enabled = true; # for the reload after a rule update
        # By default this comes with the download, and Suricata does not start without it.
        classification-file = "${config.services.suricata.package}/etc/suricata/classification.config";
        outputs = [{
          eve-log = {
            enabled = true;
            filetype = "regular";
            filename = "eve-%Y-%m-%d.json"; # one file per day (UTC)
            rotate-interval = "day";
            community-id = true;
            types = [{ alert = { metadata = true; tagged-packets = false; }; }];
          };
        }];
      };
    };

    environment.systemPackages = [
      alerts
      pkgs.jq # for questions `alerts` does not answer
      config.services.suricata.package # suricatasc, for its counters
    ];

    # The module lets Suricata wait for the rule download. Without internet that would leave
    # the lab unwatched, so start with the rules on disk; a finished download is loaded live.
    systemd.services.suricata = {
      after = lib.mkForce [ "sys-subsystem-net-devices-${cfg.lan}.device" "network.target" ];
      wants = [ "sys-subsystem-net-devices-${cfg.lan}.device" ];
      # The interface can appear late (cable, USB). Keep trying.
      startLimitIntervalSec = 0;
      serviceConfig = {
        RestartSec = "10s";
        # The module first tests all rules and does not start when one of the 50,000 has an
        # error. Without the test Suricata reports that rule, skips it and uses the others.
        ExecStartPre = lib.mkForce [ ];
      };
    };

    # The module defines a timer (30 seconds after boot, then daily) but does not start it.
    # Instead it downloads as part of every boot and every rebuild, which then wait for it.
    systemd.timers.suricata-update.wantedBy = [ "timers.target" ];
    systemd.services.suricata-update = {
      wantedBy = lib.mkForce [ ];
      # The internet or the clock may not be ready yet.
      serviceConfig = {
        Restart = "on-failure";
        RestartSec = "5min";
      };
    };

    # Keeps the disk from filling up, also when a flood of alerts comes in one day.
    systemd.services.prune-alerts = {
      description = "Delete old Suricata alerts";
      startAt = "hourly";
      path = [ pkgs.coreutils pkgs.findutils ];
      serviceConfig.Type = "oneshot";
      script = ''
        cd ${logDir}
        find . -maxdepth 1 -name 'eve-*.json' -mtime +${toString keepDays} -delete
        shopt -s nullglob
        files=(eve-*.json)
        while [ "''${#files[@]}" -gt 0 ] && [ "$(du -cb "''${files[@]}" | tail -n1 | cut -f1)" -gt ${toString maxBytes} ]; do
          if [ "''${#files[@]}" = 1 ]; then
            truncate -s 0 "''${files[0]}" # Suricata is still writing to this one
            break
          fi
          rm "''${files[0]}"
          files=("''${files[@]:1}")
        done
      '';
    };
    # Holds the blocked attempts of the lab to reach the home network.
    services.journald.settings.Journal = {
      SystemMaxUse = "1G";
      MaxRetentionSec = "${toString keepDays}day";
    };

    # Forget how far alerts were sent, so that turning it on later sends new ones only.
    systemd.tmpfiles.rules = lib.mkIf (!cfg.sendAlerts.enable) [ "r /var/lib/ship-alerts/state.json" ];

    systemd.services.ship-alerts = lib.mkIf cfg.sendAlerts.enable {
      description = "Send Suricata alerts to the SIEM";
      wantedBy = [ "multi-user.target" ];
      after = [ "network.target" ];
      serviceConfig = {
        ExecStart = "${pkgs.python3}/bin/python3 ${./ship_alerts.py} ${logDir} /var/lib/ship-alerts/state.json ${cfg.sendAlerts.url}";
        User = config.services.suricata.settings.run-as.user;
        Group = config.services.suricata.settings.run-as.group;
        StateDirectory = "ship-alerts";
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        PrivateDevices = true;
        NoNewPrivileges = true;
        CapabilityBoundingSet = "";
        RestrictAddressFamilies = [ "AF_INET" ];
        Restart = "always";
        RestartSec = "10s";
      };
    };
  };
}
