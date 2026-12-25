# The firewall between a home network with "the internet" behind it, and a lab host that runs
# the real platform with mini-siem. The firewall uses its real config, except for the disk and
# the names of its network cards.
self:
{ lib, pkgs, ... }:
let
  impermanence = self.inputs.impermanence.nixosModules.impermanence;
  persist = {
    virtualisation.fileSystems."/persist" = { fsType = "tmpfs"; neededForBoot = true; };
  };
  # The test driver gives every card a fixed address; here the machines use their own setup.
  noAddresses = names: {
    networking.interfaces = lib.genAttrs names (_: {
      ipv4.addresses = lib.mkForce [ ];
      ipv6.addresses = lib.mkForce [ ];
    });
  };
in
{
  name = "firewall";

  # Router at home, a device at home, and the internet, in one machine.
  nodes.home = { pkgs, ... }: {
    virtualisation.vlans = [ 1 ];
    networking.firewall.enable = false;
    boot.kernelModules = [ "dummy" ];
    networking.interfaces.eth1.ipv4 = {
      addresses = lib.mkForce [{ address = "192.168.50.1"; prefixLength = 24; }];
      # As INSTALL.org describes for the laptop: only this machine knows the way to the lab.
      routes = [{ address = "10.78.0.0"; prefixLength = 24; via = "192.168.50.53"; }];
    };
    networking.localCommands = ''
      ip link add internet type dummy || true
      ip link set internet up
      ip addr replace 203.0.113.80/32 dev internet
      ip addr replace 9.9.9.9/32 dev internet
    '';
    services.dnsmasq = {
      enable = true;
      resolveLocalQueries = false;
      settings = {
        dhcp-range = [ "192.168.50.53,192.168.50.53,1h" ];
        address = [ "/example.com/203.0.113.80" ];
        no-resolv = true;
      };
    };
    services.nginx = {
      enable = true;
      virtualHosts.default.locations."/".return = "200 'hello $remote_addr\n'";
    };
    environment.systemPackages = [ pkgs.netcat-openbsd pkgs.nmap ];
  };

  nodes.fw = {
    imports = [ impermanence ../hosts/net-fw1 persist (noAddresses [ "eth1" "eth2" ]) ];
    virtualisation.vlans = [ 1 2 ];
    virtualisation.memorySize = 1024;
    gateway = { wan = "eth1"; lan = "eth2"; };
    specialisation.sending.configuration.gateway.sendAlerts.enable = true;
  };

  nodes.lab = { pkgs, ... }: {
    _module.args.self = self;
    imports = [
      impermanence
      ../modules/platform
      ../modules/guest.nix
      persist
      (noAddresses [ "eth1" ])
    ];
    virtualisation.vlans = [ 2 ];
    virtualisation.memorySize = 1536;
    networking.hostName = "lab-blue1";
    networking.interfaces.eth1.useDHCP = true;
    networking.dhcpcd.denyInterfaces = [ "eth0" ]; # the test driver's own card has a way out
    lab = {
      scenario = "test";
      uplink = "eth1";
      sensor.enable = true;
    };
    environment.systemPackages = [ pkgs.netcat-openbsd pkgs.dig pkgs.nmap ];
  };

  testScript = ''
    import json
    import time

    SEARCH = (
        "LAB_SIEM_SECRETS=/persist/siem PYTHONPATH=${../tools} ${pkgs.python3}/bin/python3 -c "
        "'import json, siemclient; c = siemclient.Client(\"http://10.77.0.40:8000\"); "
        "names = {s[\"id\"]: s[\"name\"] for s in c.request(\"GET\", \"/sources\", auth=True)}; "
        "print(json.dumps([[names[e[\"source\"]], e] for e in c.search(\"source = \\\"net-fw1-suricata\\\"\")]))'"
    )

    def alerts():
        return json.loads(lab.succeed(SEARCH))

    def trigger(path):
        lab.succeed(f"curl -sf -m 10 -A homelab-sensor-test http://example.com/{path}")

    home.start()
    home.wait_for_unit("nginx.service")
    home.wait_for_unit("dnsmasq.service")
    fw.start()
    fw.wait_for_unit("multi-user.target")
    fw.wait_until_succeeds("ip -4 addr show eth1 | grep 192.168.50.53", timeout=60)
    lab.start()
    lab.wait_for_unit("multi-user.target")

    with subtest("the lab host gets its fixed address, by name"):
        lab.wait_until_succeeds("ip -4 addr show eth1 | grep 'inet 10.78.0.10/24'", timeout=60)

    with subtest("lab to internet works, by name and behind NAT"):
        assert "hello 192.168.50.53" in lab.wait_until_succeeds(
            "curl -sf -m 5 http://example.com/", timeout=60)

    with subtest("lab to home network is blocked"):
        home.succeed("curl -sf -m 5 http://192.168.50.1/")  # it does answer
        lab.fail("curl -sf -m 5 http://192.168.50.1/")
        lab.fail("ping -c1 -W3 192.168.50.1")
        lab.fail("dig +time=2 +tries=1 @192.168.50.1 example.com")
        fw.succeed("journalctl -k | grep 'lab-to-home: .*DST=192.168.50.1'")

    with subtest("a lab host that sets its own route or address gets no further"):
        lab.succeed("ip addr add 192.168.50.99/24 dev eth1")
        lab.fail("curl -sf -m 5 --interface 192.168.50.99 http://192.168.50.1/")
        lab.succeed("ip route add 192.168.50.1/32 via 10.78.0.1")
        lab.fail("curl -sf -m 5 http://192.168.50.1/")
        lab.succeed("ip route del 192.168.50.1/32", "ip addr del 192.168.50.99/24 dev eth1")

    with subtest("no IPv6 through the firewall"):
        home.succeed("ip -6 addr add fd00:1::1/64 dev eth1 nodad")
        lab.succeed("ip -6 addr add fd00:2::2/64 dev eth1 nodad", "ip -6 route add default dev eth1")
        lab.fail("ping -6 -c1 -W3 fd00:1::1")

    with subtest("SSH on the firewall: from home, not from the lab"):
        home.wait_until_succeeds("ssh-keyscan -T 5 192.168.50.53 2>/dev/null | grep ed25519", timeout=30)
        for address in ("10.78.0.1", "192.168.50.53"):
            lab.fail(f"nc -z -w 3 {address} 22")
        ports = lab.succeed("nmap -Pn -n -p- --min-rate 2000 --max-retries 1 --open -oG - 10.78.0.1")
        print(ports)
        assert "53/open" in ports and ports.count("/open/") == 1, ports

    with subtest("home to lab: only Tailscale's port"):
        lab.succeed("systemd-run --unit=udp nc -u -l 41641")
        lab.succeed("nft insert rule inet nixos-fw input-allow udp dport 41641 accept",
            "nft insert rule inet nixos-fw input-allow tcp dport 8099 accept",
            "systemd-run --unit=tcp nc -k -l 8099")
        fw.succeed("nc -z -w 3 10.78.0.10 8099")  # open, so the next line tests the firewall
        home.fail("nc -z -w 3 10.78.0.10 8099")
        home.succeed("echo hello-tailscale | nc -u -w 1 10.78.0.10 41641")
        lab.wait_until_succeeds("journalctl -u udp | grep hello-tailscale", timeout=10)

    with subtest("rules are downloaded daily, and again after a failure"):
        fw.succeed("systemctl is-active suricata-update.timer")
        assert "auto-restart" in fw.succeed("systemctl show -P SubState suricata-update.service")
        fw.succeed("systemctl stop suricata-update")  # it can't work here, and counts as failed below

    with subtest("alerts stay on the firewall"):
        fw.wait_for_unit("suricata.service")
        lab.wait_for_unit("lab-sensor.service")
        lab.wait_until_succeeds(SEARCH, timeout=120)
        fw.wait_until_succeeds("journalctl -u suricata | grep -i 'engine started'", timeout=60)
        fw.succeed("su - admin -c alerts")
        trigger("zero")
        fw.wait_until_succeeds("su - admin -c alerts | grep 'HOMELAB sensor test'", timeout=30)
        print(fw.succeed("su - admin -c 'alerts; alerts top; alerts blocked'"))
        assert "1 HOMELAB sensor test" in fw.succeed("su - admin -c 'alerts top'")
        assert "DST=192.168.50.1" in fw.succeed("su - admin -c 'alerts blocked'")
        assert "9000001" in fw.succeed("su - admin -c 'timeout 5 alerts -f || true'")
        fw.succeed("su - admin -c 'jq -e .alert /var/log/suricata/eve-*.json'")
        fw.fail("systemctl cat ship-alerts")
        time.sleep(10)
        assert alerts() == []

    with subtest("old alerts are deleted, by age and by size"):
        logs = "/var/log/suricata"
        today = fw.succeed(f"ls {logs}").strip()
        fw.succeed(f"touch -d '100 days ago' {logs}/eve-2020-01-01.json",
            f"touch -d '80 days ago' {logs}/eve-2020-01-02.json", "systemctl start prune-alerts")
        assert fw.succeed(f"ls {logs}").split() == ["eve-2020-01-02.json", today]
        fw.succeed(f"truncate -s 3G {logs}/eve-2020-01-02.json", "systemctl start prune-alerts")
        assert fw.succeed(f"ls {logs}").strip() == today
        fw.succeed("alerts | grep 9000001")
        fw.succeed(f"cp {logs}/{today} /tmp/keep; truncate -s 3G {logs}/{today}", "systemctl start prune-alerts")
        assert fw.succeed(f"stat -c %s {logs}/{today}").strip() == "0"
        trigger("after-prune")
        fw.wait_until_succeeds("alerts | grep 9000001", timeout=30)

    with subtest("sending turned on: only new alerts reach the SIEM"):
        fw.succeed("/run/booted-system/specialisation/sending/bin/switch-to-configuration test >&2")
        fw.wait_until_succeeds("test -s /var/lib/ship-alerts/state.json", timeout=30)
        trigger("one")
        with_alert = SEARCH + " | grep 9000001"
        lab.wait_until_succeeds(with_alert, timeout=60)
        found = alerts()
        assert len(found) == 1, found
        name, event = found[0]
        print(json.dumps(event, indent=1))
        assert name == "net-fw1-suricata"
        assert event["data"]["src_ip"] == "10.78.0.10"
        assert event["data"]["dest_ip"] == "203.0.113.80"
        # The time is Suricata's, in UTC.
        assert event["timestamp"][:19] == event["data"]["timestamp"][:19]

    with subtest("alerts wait while the SIEM is down"):
        lab.succeed("systemctl stop container@siem")
        trigger("two")
        fw.wait_until_succeeds("journalctl -u ship-alerts | grep 'cannot send'", timeout=60)
        lab.succeed("systemctl start container@siem")
        lab.wait_until_succeeds(SEARCH + " | grep /two", timeout=180)
        assert len(alerts()) == 2, alerts()

    with subtest("only the firewall can deliver alerts"):
        post = "curl -s -m 5 -o /dev/null -w '%{http_code}' -d '[]' http://"
        assert fw.succeed(post + "10.78.0.10:8010/events") == "204"
        assert lab.succeed(post + "127.0.0.1:8010/events") == "403"
        home.fail(post + "10.78.0.10:8010/events")
        fw.fail("curl -s -m 5 http://10.77.0.40:8000/sources")
        fw.fail("nc -z -w 3 10.78.0.10 8000")

    with subtest("Suricata loads new rules without a restart"):
        pid = fw.succeed("systemctl show -P MainPID suricata")
        fw.succeed("mkdir -p /var/lib/suricata/rules")
        fw.succeed("echo 'alert http any any -> any any (msg:\"new\"; http.uri; content:\"/three\"; sid:9000002; rev:1;)' > /var/lib/suricata/rules/suricata.rules")
        fw.succeed("echo 'alert nonsense' >> /var/lib/suricata/rules/suricata.rules")
        fw.succeed("systemctl start suricata-blocking-reload")
        assert fw.succeed("systemctl show -P MainPID suricata") == pid
        trigger("three")
        lab.wait_until_succeeds(SEARCH + " | grep 9000002", timeout=60)

    with subtest("one broken rule does not keep Suricata from starting"):
        fw.succeed("systemctl restart suricata")
        fw.wait_until_succeeds(
            "journalctl _SYSTEMD_INVOCATION_ID=$(systemctl show -P InvocationID suricata) | grep -i 'engine started'",
            timeout=60)
        trigger("four")
        lab.wait_until_succeeds(SEARCH + " | grep /four", timeout=60)

    with subtest("sending turned off again"):
        fw.succeed("/run/booted-system/bin/switch-to-configuration test >&2")
        fw.fail("systemctl is-active ship-alerts")
        fw.fail("test -e /var/lib/ship-alerts/state.json")

    with subtest("traffic still flows when Suricata stops"):
        fw.succeed("systemctl stop suricata")
        lab.succeed("curl -sf -m 5 http://example.com/")

    print(fw.succeed("systemctl --failed --no-legend; free -m"))
    print(lab.succeed("systemctl --failed --no-legend"))
  '';
}
