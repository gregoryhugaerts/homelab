# Two VMs: an OpenVPN server that behaves like a room VPN (and a bit worse), and a
# workstation with the CTF role that uses `room` against it.
{ pkgs, lib, ... }:
let
  keys = pkgs.runCommand "room-test-keys" { nativeBuildInputs = [ pkgs.openssl pkgs.openvpn ]; } ''
    mkdir $out && cd $out
    openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=ca -keyout ca.key -out ca.crt
    for name in server client; do
      openssl req -newkey rsa:2048 -nodes -subj /CN=$name -keyout $name.key -out $name.csr
      printf 'keyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=%sAuth\n' $name > $name.ext
      openssl x509 -req -in $name.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 3650 \
        -extfile $name.ext -out $name.crt
    done
    openvpn --genkey secret ta.key
    # Everything in one file with inline keys, as TryHackMe and Hack The Box hand it out.
    {
      printf '%s\n' client "dev tun" "proto udp" "remote 192.168.1.2 1194" "resolv-retry infinite" \
        nobind persist-key persist-tun "remote-cert-tls server" "auth SHA512" \
        "data-ciphers AES-256-GCM:AES-256-CBC" "key-direction 1" "verb 3"
      echo "<ca>"; cat ca.crt; echo "</ca>"
      echo "<cert>"; cat client.crt; echo "</cert>"
      echo "<key>"; cat client.key; echo "</key>"
      echo "<tls-auth>"; cat ta.key; echo "</tls-auth>"
    } > room.ovpn
  '';
in
{
  name = "room";

  nodes.server = {
    networking.firewall.enable = false;
    services.openvpn.servers.room.config = ''
      dev tun
      server 10.9.0.0 255.255.255.0
      ca ${keys}/ca.crt
      cert ${keys}/server.crt
      key ${keys}/server.key
      tls-auth ${keys}/ta.key 0
      dh none
      auth SHA512
      topology subnet
      push "route 10.10.0.0 255.255.0.0"
      # What a room VPN should not be able to do to this machine.
      push "redirect-gateway def1"
      push "dhcp-option DNS 10.9.0.1"
    '';
  };

  nodes.client = { lib, ... }: {
    imports = [ ../modules/roles/ctf.nix ];
    networking.networkmanager.enable = true;
    # The test network stays with the test; only the VPN is under test here.
    networking.networkmanager.unmanaged = [ "eth0" "eth1" ];
    security.sudo.wheelNeedsPassword = false;
    nix.settings.experimental-features = [ "nix-command" "flakes" ]; # as on the workstations
    users.users.gregory = { isNormalUser = true; extraGroups = [ "wheel" ]; };
    environment.systemPackages = [
      # The real one needs the flake and 11 GB of tools. This one shows what it was asked.
      (lib.hiPrio (pkgs.writeShellScriptBin "ctf" ''echo "ctf $*"; echo "env $IP $DOMAIN $LHOST"''))
      (pkgs.writeShellScriptBin "dfir" ''echo "dfir $*"; echo "env $IP $PORT"; pwd'')
    ];
  };

  testScript = ''
    def room(args, ok=True):
        run = client.succeed if ok else client.fail
        return run(f"su - gregory -c 'room {args}' 2>&1")

    start_all()
    server.wait_for_unit("openvpn-room.service")
    client.wait_for_unit("multi-user.target")
    # Private home folder, as on the laptop: the service still has to read the file.
    client.succeed("chmod 700 /home/gregory",
        "install -o gregory -m 600 ${keys}/room.ovpn '/home/gregory/my room.ovpn'")
    routes = client.succeed("ip route show default")
    dns = client.succeed("cat /etc/resolv.conf")

    with subtest("state"):
        assert "none" in room("status")
        room("new \"bad name\"", ok=False)
        assert "/home/gregory/rooms/k2" in room("new k2")
        room("target 10.10.1", ok=False)
        room("target 10.10.1.2 \"x;id\"", ok=False)
        assert "not in /etc/hosts" in room("target 10.10.1.2 k2.thm admin.k2.thm")

    with subtest("hosts file"):
        before = client.succeed("cat /etc/hosts")
        room("hosts add")
        assert "10.10.1.2" in client.succeed("getent hosts admin.k2.thm")
        assert "not in" not in room("status")
        room("target 10.10.1.3 k2.thm")
        room("hosts add")
        assert client.succeed("grep -c '# room' /etc/hosts").strip() == "1"
        room("hosts remove")
        assert client.succeed("cat /etc/hosts") == before
        assert client.succeed("stat -c %a /etc/hosts").strip() == "644"

    with subtest("no VPN"):
        assert "VPN is down" in room("listen", ok=False)
        assert "VPN is down" in room("serve", ok=False)
        room("vpn up /nonexistent.ovpn", ok=False)
        client.succeed("echo nonsense > /tmp/bad.ovpn")
        assert "no connection" in room("vpn up /tmp/bad.ovpn", ok=False)

    with subtest("VPN up"):
        out = room("vpn up \"/home/gregory/my room.ovpn\"")
        assert "you are 10.9.0." in out, out
        client.succeed("ping -c1 -W5 10.9.0.1")
        assert client.succeed("ip route show default") == routes
        client.fail("ip route | grep -E '^(0.0.0.0|128.0.0.0)/1'")
        assert client.succeed("cat /etc/resolv.conf") == dns
        assert "Warning" not in room("status")
        assert '"on_vpn": true' in room("status --json")
        room("vpn up", ok=False)

    with subtest("each platform has its own VPN file"):
        room("platform nonsense", ok=False)
        file = '"vpn_file": "/home/gregory/my room.ovpn"'
        room("platform thm")
        assert file in room("status --json")  # from before there were platforms
        room("platform academy")
        assert '"vpn_file": ""' in room("status --json")
        room("vpn down")
        assert "which file" in room("vpn up", ok=False)
        room("vpn up \"/home/gregory/my room.ovpn\"")
        assert file in room("status --json")
        room("platform htb")
        assert '"vpn_file": ""' in room("status --json")

    with subtest("actions"):
        assert "-oA /home/gregory/rooms/k2/nmap/full 10.10.1.3" in room("scan full")
        assert "penelope -i tun0 -p 4444" in room("listen")
        assert "env 10.10.1.3 k2.thm 10.9.0." in room("shell id")
        client.succeed("su - gregory -c 'mkdir -p ~/rooms/k2/www; echo hello > ~/rooms/k2/www/f'")
        client.succeed("systemd-run --uid=gregory --setenv=HOME=/home/gregory -E PATH=$PATH room serve")
        ip = client.succeed("ip -4 -o addr show tun0 | grep -oP 'inet \\K[0-9.]+'").strip()
        server.wait_until_succeeds(f"curl -sf http://{ip}:8000/f | grep hello", timeout=30)

    with subtest("extra tools"):
        assert "Tools" not in room("status")
        path = room("tools").strip()
        assert path == "/home/gregory/rooms/k2/shell/flake.nix", path
        client.succeed(f"echo '# mine' >> {path}")
        room("tools")
        client.succeed(f"grep -q '# mine' {path}")
        assert path in room("status")
        # Without internet the shell cannot start, but it must go through the room's flake.
        out = room("shell id", ok=False)
        assert "homelab" in out, out
        room("tools nonsense", ok=False)
        client.succeed("rm -r /home/gregory/rooms/k2/shell")

    with subtest("target on the internet, with a port"):
        room("target 94.237.1.2:x", ok=False)
        out = room("target 94.237.1.2:31337")
        assert "94.237.1.2:31337" in out and "Warning" not in out, out
        out = room("scan")
        assert "-p 31337" in out and "nmap/initial 94.237.1.2" in out, out
        assert room("url web").strip() == "http://94.237.1.2:31337/"
        out = room("forensics vol -h")
        assert "dfir vol -h" in out and "env 94.237.1.2 31337" in out and "rooms/k2" in out, out

    with subtest("target outside the VPN"):
        room("target 192.168.1.1")
        assert "not the VPN" in room("status")

    with subtest("VPN down, and up again without a file"):
        room("vpn down")
        client.fail("ip link show tun0")
        room("platform academy")
        assert "you are 10.9.0." in room("vpn up")
        room("platform htb")
        room("vpn down")
        assert '"platform": "htb"' in room("new k2 && room status --json")
        room("new other")
        assert '"platform": ""' in room("status --json")
        assert "Target  none" in room("status")
  '';
}
