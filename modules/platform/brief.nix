{ config, lib, pkgs, ... }:
let
  cfg = config.lab.brief;
  siem = config.lab.siem.enable;

  # The SIEM container's address without the prefix length ("10.77.0.40/24" -> "10.77.0.40").
  siemIp = lib.head (lib.splitString "/" config.containers.siem.localAddress);

  # Rendered at build time: nginx only serves one static page.
  portal = pkgs.runCommand "lab-portal" { nativeBuildInputs = [ pkgs.python3 ]; } ''
    mkdir -p $out
    python3 ${../../tools/lab_brief.py} --portal ${cfg.file} $out/index.html \
      ${if siem then "--siem-port ${toString cfg.siemPort}" else "--no-siem"}
  '';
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

      # Page with the two tabs. Read-only: anything but GET and HEAD is refused.
      virtualHosts."lab-portal" = {
        listen = [{ addr = "0.0.0.0"; port = cfg.port; }];
        root = portal;
        extraConfig = ''
          if ($request_method !~ ^(GET|HEAD)$) { return 405; }
          add_header X-Content-Type-Options nosniff always;
          add_header Referrer-Policy no-referrer always;
          add_header X-Frame-Options DENY always;
          add_header Content-Security-Policy "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; frame-src http: https:; frame-ancestors 'none'" always;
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

    networking.firewall.interfaces.tailscale0.allowedTCPPorts =
      [ cfg.port ] ++ lib.optional siem cfg.siemPort;
  };
}
