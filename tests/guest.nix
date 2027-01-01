# Guests over ssh: a login never ends in a shell on the host, and the lab container it ends
# in does not have the host's files. The tunnel to the SIEM's web interface keeps working.
self:
{ lib, pkgs, ... }:
let
  guest = lib.head (lib.attrNames (import ../guests.nix));
  keys = import "${self.inputs.nixpkgs}/nixos/tests/ssh-keys.nix" pkgs;
  spoiler = pkgs.writeText "spoiler" "the answer";
  key.users.users.${guest}.openssh.authorizedKeys.keys = [ keys.snakeOilPublicKey ];

  lab = {
    _module.args.self = self;
    imports = [ self.inputs.impermanence.nixosModules.impermanence ../modules/platform ../modules/guest.nix key ];
    virtualisation.emptyDiskImages = [ 1024 ];
    virtualisation.fileSystems."/persist" = {
      device = "/dev/vdb";
      fsType = "ext4";
      autoFormat = true;
      neededForBoot = true;
    };
    services.openssh = { enable = true; settings.PasswordAuthentication = false; };
    environment.etc."spoiler".source = spoiler;
    environment.systemPackages = [ pkgs.expect ];
    networking.hosts."10.77.0.11" = [ "web01" ];
    lab = {
      scenario = "test";
      siem.enable = false;
      guest = { enable = true; forwardPorts = [ "10.77.0.1:5000" ]; };
    };
    # Stands in for the SIEM.
    services.nginx = {
      enable = true;
      virtualHosts.siem = { listen = [{ addr = "0.0.0.0"; port = 5000; }]; locations."/".return = "200 siem"; };
    };
  };
in
{
  name = "guest";
  nodes.closed = lab;
  nodes.open = {
    imports = [ lab ../scenarios/baseline ];
    virtualisation.memorySize = 1536;
    # Started once the password file exists, as on the real host: a container reads it when it
    # creates the account.
    containers.web01 = { autoStart = lib.mkForce false; config = key; };
  };

  testScript = ''
    opts = "-i /root/key -o StrictHostKeyChecking=no -o BatchMode=yes -o LogLevel=ERROR"

    for m in (closed, open):
        m.wait_for_unit("sshd.service")
        m.wait_for_unit("nginx.service")
        m.succeed("install -m 600 ${keys.snakeOilPrivateKey} /root/key")
        m.succeed("grep -q 'the answer' ${spoiler}")

    with subtest("without containers, a login gets nothing"):
        closed.succeed("echo 'cat /etc/spoiler' > /root/in")
        for args in ["cat /etc/spoiler", "", "-tt", "bash -c 'cat /etc/spoiler'", "-s sftp"]:
            code, out = closed.execute(f"ssh {opts} ${guest}@localhost {args} < /root/in 2>&1", timeout=20)
            assert code != 0 and "no machines to log in to" in out and "the answer" not in out, (args, code, out)
        for flag in ["", "-O"]:
            closed.fail(f"timeout 20 scp {flag} {opts} ${guest}@localhost:/etc/spoiler /root/copy")
        closed.fail("test -e /root/copy")

    # The way in for a guest with a key.
    jump = f"ssh -n {opts} -o ProxyCommand='ssh {opts} -W %h:%p ${guest}@localhost' ${guest}@10.77.0.11 "

    with subtest("the lab container works"):
        open.succeed("mkdir -p /persist/guests; echo secret | mkpasswd -m yescrypt -s > /persist/guests/${guest}")
        open.succeed("systemctl start container@web01")
        open.wait_until_succeeds("curl -sf -m 1 http://web01/ | grep 'web01 ok'", timeout=60)
        open.wait_until_succeeds(jump + "hostname | grep web01", timeout=60)
        print(open.succeed("systemctl --machine web01 --failed --no-legend"))
        open.succeed("systemctl --machine web01 is-system-running --wait >&2 || true")

    with subtest("a login on the host ends in the container"):
        def login(args):
            return open.succeed(
                f"expect -c 'set timeout 30; spawn ssh -tt {opts} ${guest}@localhost {args}; "
                "expect assword: ; send secret\\r; expect eof' 2>&1")
        out = login("hostname")
        assert "web01" in out, out
        out = login("cat /etc/spoiler ${spoiler}")
        assert "No such file" in out and "the answer" not in out, out

    with subtest("the container has its own files only"):
        for user, run in [("guest", jump), ("root", "nixos-container run web01 -- ")]:
            open.fail(run + "cat ${spoiler}")
            listing = open.succeed(run + "ls /nix/store").split()
            host = open.succeed("ls /nix/store").split()
            print(user, "sees", len(listing), "of", len(host), "store paths")
            assert 50 < len(listing) < len(host), user
            assert not [p for p in listing if p.endswith(("-source", "-spoiler", "gen.py", "answers.json"))], listing
            for d in ["db", "daemon-socket"]:
                assert open.succeed(run + f"ls -A /nix/var/nix/{d}").strip() == "", d
        open.fail("nixos-container run web01 -- touch /nix/store/x")

    with subtest("it leaves nothing behind on the host, also after a restart"):
        for _ in range(2):
            open.succeed("grep -q 'the answer' /etc/spoiler && nix-store --query --requisites /run/current-system >/dev/null")
            open.fail("findmnt -rn | grep lab-store")
            open.succeed("systemctl restart container@web01", timeout=15)
            open.wait_until_succeeds("curl -sf -m 1 http://web01/", timeout=60)

    with subtest("the tunnel works, and only to the SIEM"):
        for m in (closed, open):
            m.succeed(f"ssh {opts} -f -N -L 6000:10.77.0.1:5000 -L 6001:10.77.0.1:22 ${guest}@localhost >/dev/null 2>&1")
            assert m.succeed("curl -sf http://localhost:6000/") == "siem"
            m.fail("timeout 5 curl -sf --http0.9 http://localhost:6001/")
  '';
}
