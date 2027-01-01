{ config, lib, pkgs, ... }:
let
  cfg = config.lab.brief;
  siem = config.lab.siem.enable;
  form = cfg.answers != null;
  practice = config.lab.practice.enable;

  # The SIEM container's address without the prefix length ("10.77.0.40/24" -> "10.77.0.40").
  siemIp = lib.head (lib.splitString "/" config.containers.siem.localAddress);

  # Rendered at build time: nginx only serves one static page.
  portal = pkgs.runCommand "lab-portal" { nativeBuildInputs = [ pkgs.python3 ]; } ''
    mkdir -p $out
    python3 ${../../tools/lab_brief.py} --portal ${cfg.file} $out/index.html \
      ${if siem then "--siem-port ${toString cfg.siemPort}" else "--no-siem"} \
      ${lib.optionalString form "--answers ${cfg.answers}"} \
      ${lib.optionalString practice "--practice"}
  '';

  socket = "/run/lab-answers.sock";
  runAnswers = config.lab.replay.answersFile; # null without a replay
in
{
  options.lab.brief = {
    file = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = ''
        Org file with the scenario brief for guests: the task, the data and the questions,
        never the answer key. Served without a login, so write it as public text.
      '';
    };
    answers = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = ''
        JSON file with the form under the brief and the answers it accepts (format:
        tools/answer_check.py). The page only gets the form: the answers are checked on the
        host, and a player hears right or wrong. If the scenario differs per run, its
        generator gives the answers instead (tools/lab_run.py).
      '';
    };
    port = lib.mkOption {
      type = lib.types.port;
      default = 8081;
      description = "Port of the portal page (tabs: Brief and SIEM). Opened on the Tailscale interface only.";
    };
    siemPort = lib.mkOption {
      type = lib.types.port;
      default = 5000;
      description = ''
        Port on the host that forwards to the SIEM web interface, used by the SIEM tab.
        Opened on the Tailscale interface only. Only the web interface is forwarded,
        never the SIEM backend.
      '';
    };
  };

  config = lib.mkIf (cfg.file != null) {
    services.nginx = {
      enable = true;
      recommendedProxySettings = true;
      serverTokens = false;

      # Checking is a guess at the answer, so keep trying them all slow.
      commonHttpConfig = lib.optionalString form ''
        limit_req_zone $binary_remote_addr zone=lab_answers:1m rate=10r/m;
      '' + lib.optionalString practice ''
        limit_req_zone $binary_remote_addr zone=lab_rules:1m rate=20r/m;
      '';

      # Page with the two tabs. Read-only: anything but GET and HEAD is refused, except on the
      # one address that checks answers.
      virtualHosts."lab-portal" = {
        listen = [{ addr = "0.0.0.0"; port = cfg.port; }];
        root = portal;
        locations."/".extraConfig = ''
          if ($request_method !~ ^(GET|HEAD)$) { return 405; }
        '';
        locations."= /api/check" = lib.mkIf form {
          proxyPass = "http://unix:${socket}";
          extraConfig = ''
            if ($request_method != POST) { return 405; }
            client_max_body_size 8k;
            limit_req zone=lab_answers burst=10 nodelay;
            limit_req_status 429;
          '';
        };
        locations."/api/rule" = lib.mkIf practice {
          proxyPass = "http://unix:${config.lab.practice.socket}";
          extraConfig = ''
            if ($request_method != POST) { return 405; }
            client_max_body_size 128k;
            proxy_read_timeout ${toString (config.lab.practice.seconds + 20)}s;
            limit_req zone=lab_rules burst=10 nodelay;
            limit_req_status 429;
          '';
        };
        extraConfig = ''
          add_header X-Content-Type-Options nosniff always;
          add_header Referrer-Policy no-referrer always;
          add_header X-Frame-Options DENY always;
          add_header Content-Security-Policy "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; ${lib.optionalString (form || practice) "connect-src 'self'; "}frame-src http: https:; frame-ancestors 'none'" always;
        '';
      };

      # The SIEM web interface, so guests need only Tailscale and a browser. The SIEM's own
      # login still protects it. Its frame-blocking header is dropped so the SIEM tab works.
      virtualHosts."lab-siem" = lib.mkIf siem {
        listen = [{ addr = "0.0.0.0"; port = cfg.siemPort; }];
        locations."/" = {
          proxyPass = "http://${siemIp}:5000";
          extraConfig = ''
            proxy_hide_header X-Frame-Options;
          '';
        };
      };
    };

    # Started by the first check. Only nginx may open the socket, so nobody goes around its limit.
    systemd.sockets.lab-answers = lib.mkIf form {
      wantedBy = [ "sockets.target" ];
      listenStreams = [ socket ];
      socketConfig = { SocketUser = "root"; SocketGroup = config.services.nginx.group; SocketMode = "0660"; };
    };
    systemd.services.lab-answers = lib.mkIf form {
      description = "Check the answers given on the scenario brief";
      serviceConfig = {
        ExecStart = "${pkgs.python3}/bin/python3 ${../../tools/answer_check.py} ${cfg.answers}${lib.optionalString (runAnswers != null) " ${runAnswers}"}";
        DynamicUser = true;
        SupplementaryGroups = lib.optional (runAnswers != null) config.lab.replay.answersGroup;
        PrivateNetwork = true; # it gets its socket from systemd and needs nothing else
        ProtectHome = true;
        PrivateDevices = true;
        CapabilityBoundingSet = "";
        MemoryMax = "64M";
      };
    };

    networking.firewall.interfaces.tailscale0.allowedTCPPorts =
      [ cfg.port ] ++ lib.optional siem cfg.siemPort;
  };
}
