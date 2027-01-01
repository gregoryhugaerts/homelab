{ config, lib, pkgs, self, ... }:
let
  cfg = config.lab.siem;
  siem = import ../../pkgs/mini-siem.nix {
    inherit pkgs;
    backendSrc = self.inputs.mini-siem;
    frontendSrc = self.inputs.mini-siem-frontend;
  };
  ip = cfg.address;
  inherit (cfg) secretsDir;
  hostAddress = config.lab.hostAddress;

  # Start scripts read the key from the credentials directory, so it is never in the
  # nix store or on a command line.
  backendStart = pkgs.writeShellScript "mini-siem-start" ''
    export MINI_SIEM_API_KEY=$(cat "$CREDENTIALS_DIRECTORY/api-key")
    exec ${siem.backend}/bin/mini-siem
  '';
  frontendStart = pkgs.writeShellScript "mini-siem-frontend-start" ''
    export MINI_SIEM_API_KEY=$(cat "$CREDENTIALS_DIRECTORY/api-key")
    export MINI_SIEM_SECRET_KEY=$(cat "$CREDENTIALS_DIRECTORY/secret-key")
    exec ${siem.frontendEnv}/bin/waitress-serve --listen=0.0.0.0:5000 mini_siem_frontend:app
  '';
  # Only the two files it needs: ${../../tools} would copy the whole folder, tests and
  # caches included, into the lab's store.
  beaconDetect = pkgs.runCommand "lab-beacon-detect-src" { } ''
    install -Dm644 ${../../tools/beacon_detect.py} $out/beacon_detect.py
    install -Dm644 ${../../tools/siemclient.py} $out/siemclient.py
  '';
  # Runs as the same user and directory as the backend, so it edits the same database.
  provision = pkgs.writeShellScript "mini-siem-provision" ''
    users=${siem.backend}/bin/mini-siem-users
    list=""
    for i in $(seq 1 20); do
      if list=$($users list 2>/dev/null); then break; fi
      sleep 1
    done
    have=$(printf '%s\n' "$list" | cut -d' ' -f1)
    while read -r name pw; do
      [ -n "$name" ] && [ -n "$pw" ] || continue
      if ! printf '%s\n' "$have" | grep -qx "$name"; then
        printf '%s\n' "$pw" | $users create "$name" --password-stdin
      fi
    done < "$CREDENTIALS_DIRECTORY/users"
    for name in $have; do
      if ! cut -d' ' -f1 "$CREDENTIALS_DIRECTORY/users" | grep -qx "$name"; then
        $users delete "$name"
      fi
    done
  '';
in
{
  # mini-siem (backend :8000, web interface :5000) in a container of its own, so the
  # lab's logs stay inside the lab. On by default for every scenario, so the address and the guest tunnel never change.
  #  - Backend API: reachable only from the host (the shipper, lab-beacon-detect for
  #    admins). Every call needs the API key, and reading data needs a login too; the
  #    accounts come from /persist/siem/users (lab-siem-user), the key is generated.
  #  - Web interface: open on br-lab. Reach it from your attack laptop through the
  #    Tailscale route or WireGuard: http://10.77.0.40:5000
  #  - Data lives in the container's /var/lib/mini-siem, i.e. in the scenario state.
  options.lab.siem = {
    enable = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Run mini-siem in a container (lab.siem.address) in every scenario.";
    };
    # Fixed, not per scenario: the guest tunnel and the firewall tests rely on it.
    address = lib.mkOption {
      type = lib.types.str;
      readOnly = true;
      default = "10.77.0.40";
      description = "Address of the SIEM container on br-lab.";
    };
    url = lib.mkOption {
      type = lib.types.str;
      readOnly = true;
      default = "http://${cfg.address}:8000";
      defaultText = lib.literalExpression ''"http://''${config.lab.siem.address}:8000"'';
      description = "Backend URL as reachable from the host. Other lab modules default to it.";
    };
    secretsDir = lib.mkOption {
      type = lib.types.str;
      readOnly = true;
      default = "/persist/siem";
      description = "Root-only directory with the API key, session key and account list.";
    };
  };

  config = lib.mkIf cfg.enable {
    lab.shipper.url = lib.mkDefault cfg.url;

    # Guests get the web interface (behind a login of their own) through `ssh -L`, and
    # nothing else. It is not read-only: any SIEM login can search, create, change and
    # delete rules, and change alerts (deleting a rule deletes its alerts too). Guests
    # are also blocked from the backend API port, as a second layer behind the API key.
    lab.guest.forwardPorts = [ "${ip}:5000" ];
    lab.guest.outputRules = ''
      meta skgid ${toString config.lab.guest.gid} ip daddr ${ip} tcp dport 8000 drop
    '';

    containers.siem = {
      autoStart = true;
      privateNetwork = true;
      hostBridge = "br-lab";
      localAddress = "${ip}/24";
      extraFlags = [ "--property=MemoryMax=512M" ];
      # The API key, the frontend's session key and the account list, read-only.
      bindMounts."/run/siem-secrets" = { hostPath = secretsDir; isReadOnly = true; };
      config = { ... }: {
        networking.defaultGateway = hostAddress;
        networking.firewall.allowedTCPPorts = [ 5000 ];
        networking.firewall.extraCommands = ''
          iptables -A nixos-fw -p tcp -s ${hostAddress} --dport 8000 -j nixos-fw-accept
        '';

        systemd.services.mini-siem = {
          wantedBy = [ "multi-user.target" ];
          path = [ pkgs.coreutils pkgs.gnugrep ];
          serviceConfig = {
            ExecStart = backendStart;
            # Create the accounts from the list once the API is up (and drop the others).
            ExecStartPost = provision;
            LoadCredential = [
              "api-key:/run/siem-secrets/api-key"
              "users:/run/siem-secrets/users"
            ];
            # The app opens database.db relative to its working directory.
            WorkingDirectory = "/var/lib/mini-siem";
            StateDirectory = "mini-siem";
            DynamicUser = true;
            Restart = "on-failure";
          };
        };
        systemd.services.mini-siem-frontend = {
          wantedBy = [ "multi-user.target" ];
          after = [ "mini-siem.service" ];
          environment.MINI_SIEM_API_URL = "http://127.0.0.1:8000";
          # Backtests can take longer than the frontend's default 10 s; stay under nginx's 60 s.
          environment.MINI_SIEM_API_TIMEOUT = "55";
          serviceConfig = {
            ExecStart = frontendStart;
            LoadCredential = [
              "api-key:/run/siem-secrets/api-key"
              "secret-key:/run/siem-secrets/secret-key"
            ];
            DynamicUser = true;
            Restart = "on-failure";
          };
        };

        # Keep the container's logs (uvicorn logs every request) small: its RAM is limited.
        services.journald.settings.Journal = {
          RuntimeMaxUse = "30M";
          SystemMaxUse = "30M";
        };

        system.stateVersion = "25.11";
      };
    };

    # Secrets live on the host under /persist (root only, never in the repo). Generated
    # once; the account list is edited with lab-siem-user.
    systemd.tmpfiles.rules = [ "d ${secretsDir} 0700 root root -" ];
    systemd.services.lab-siem-secrets = {
      description = "Create the mini-siem API key and service login";
      wantedBy = [ "multi-user.target" ];
      before = [ "container@siem.service" ];
      path = [ pkgs.coreutils pkgs.gnugrep ];
      serviceConfig = { Type = "oneshot"; RemainAfterExit = true; };
      script = ''
        umask 077
        mkdir -p ${secretsDir}
        cd ${secretsDir}
        gen() { head -c 600 /dev/urandom | tr -dc 'A-Za-z0-9' | head -c "$1"; }
        [ -s api-key ] || gen 40 > api-key
        [ -s secret-key ] || gen 40 > secret-key
        touch users
        grep -q '^lab-service ' users || echo "lab-service $(gen 24)" >> users
        chmod 600 api-key secret-key users
      '';
    };
    systemd.services."container@siem" = {
      requires = [ "lab-siem-secrets.service" ];
      after = [ "lab-siem-secrets.service" ];
    };
    systemd.services.lab-shipper = lib.mkIf config.lab.shipper.enable {
      after = [ "lab-siem-secrets.service" ];
    };

    environment.systemPackages = [
      # Query the SIEM from the host (admins; it reads the root-only secrets).
      (pkgs.writeShellScriptBin "lab-beacon-detect" ''
        [ "$(id -u)" = 0 ] || exec sudo "$0" "$@"
        export MINI_SIEM_API_URL=''${MINI_SIEM_API_URL:-${cfg.url}}
        exec ${pkgs.python3}/bin/python3 ${beaconDetect}/beacon_detect.py "$@"
      '')
      # Manage the SIEM web logins. The list is the source of truth: every scenario
      # start (and every change made here) recreates exactly these accounts.
      (pkgs.writeShellScriptBin "lab-siem-user" ''
        [ "$(id -u)" = 0 ] || exec sudo "$0" "$@"
        f=${secretsDir}/users
        PATH=${lib.makeBinPath [ pkgs.coreutils pkgs.gnugrep pkgs.gnused pkgs.util-linux ]}:$PATH
        usage() { echo "usage: lab-siem-user add|passwd|show|del <name> | list" >&2; exit 2; }
        gen() { head -c 600 /dev/urandom | tr -dc 'A-Za-z0-9' | head -c 20; }
        apply() {
          # Restart the backend inside the container so it recreates the accounts.
          if systemctl is-active -q container@siem; then
            nixos-container run siem -- systemctl restart mini-siem
          else
            echo "(the SIEM container is not running; accounts apply when it starts)"
          fi
        }
        cmd=''${1:-}; name=''${2:-}
        case "$cmd" in
          list) cut -d' ' -f1 "$f"; exit 0 ;;
          add|passwd|show|del) ;;
          *) usage ;;
        esac
        [[ "$name" =~ ^[a-z][a-z0-9_-]{1,31}$ ]] || { echo "name: lowercase letters, digits, - and _, 2-32 chars" >&2; exit 2; }
        if [ "$name" = lab-service ]; then echo "lab-service is used by the lab tools" >&2; exit 2; fi
        exec 9>"$f.lock"; flock 9
        have() { grep -q "^$name " "$f"; }
        case "$cmd" in
          show) have || { echo "no such user" >&2; exit 1; }; grep "^$name " "$f" | cut -d' ' -f2 ;;
          add)  have && { echo "$name already exists (use passwd to reset)" >&2; exit 1; }
                pw=$(gen); echo "$name $pw" >> "$f"; apply; echo "$name $pw" ;;
          passwd) have || { echo "no such user" >&2; exit 1; }
                pw=$(gen); sed -i "s/^$name .*/$name $pw/" "$f"; apply; echo "$name $pw" ;;
          del)  have || { echo "no such user" >&2; exit 1; }
                sed -i "/^$name /d" "$f"; apply; echo "removed $name" ;;
        esac
      '')
    ];
  };
}
