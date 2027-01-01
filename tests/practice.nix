# Testing rules under the brief: through nginx, in the service's sandbox and within its limits.
# The scoring itself is tested in tools/test_practice.py. The labs are random here, so this only
# looks at what holds for all of them.
self:
{ lib, ... }:
{
  name = "practice";

  nodes.lab = {
    _module.args.self = self;
    imports = [
      self.inputs.impermanence.nixosModules.impermanence
      ../modules/platform
      ../modules/guest.nix
      ../scenarios/mystery
    ];
    virtualisation.emptyDiskImages = [ 512 ];
    virtualisation.fileSystems."/persist" = {
      device = "/dev/vdb";
      fsType = "ext4";
      autoFormat = true;
      neededForBoot = true;
    };
    virtualisation.memorySize = 1536;
    virtualisation.diskSize = 2048;
    users.users.nosy.isNormalUser = true;
    networking.hostName = "lab-blue1";
    lab.scenario = "mystery";
    # The rule test must not need the run players work in.
    systemd.services.lab-replay.enable = lib.mkForce false;
  };

  testScript = ''
    import ast
    import json
    import time

    url = "http://localhost:8081"

    def post(path, body):
        lab.succeed("cat > /tmp/body <<'END'\n" + json.dumps(body) + "\nEND")
        out = lab.succeed(f"curl -s -w '\n%{{http_code}}' -H 'Content-Type: application/json' -d @/tmp/body {url}{path}")
        text, code = out.rsplit("\n", 1)
        return int(code), json.loads(text) if text.startswith("{") else text

    def test(query, interval="5m", window="", files=[]):
        rules = [{"name": "", "query": query, "interval": interval, "window": window}] if query else []
        while True:
            code, reply = post("/api/rule", {"files": files, "rules": rules})
            if code == 429:
                time.sleep(10)
            elif code == 202:
                time.sleep(5)
            else:
                return code, reply

    def show(what):
        print(what, lab.succeed("systemctl show lab-practice -P MemoryPeak -P NRestarts -P ActiveState").split())

    lab.wait_for_unit("nginx.service")
    lab.wait_for_unit("lab-practice.socket")
    lab.wait_for_open_port(8081)

    with subtest("the page has the form, and does not say what can happen"):
        page = lab.succeed(f"curl -sf {url}/")
        assert 'id="rule"' in page
        tree = ast.parse(open("${../scenarios/mystery/gen.py}").read())
        labels = [[ast.literal_eval(v)[0] for v in n.value.values] for n in tree.body
                  if isinstance(n, ast.Assign) and isinstance(n.value, ast.Dict)
                  and getattr(n.targets[0], "id", "") == "TECHNIQUES"][0]
        assert len(labels) == 16, labels
        for label in labels:
            assert label not in page

    with subtest("the first test makes the labs"):
        lab.fail("systemctl is-active lab-practice.service")
        start = time.time()
        rule = 'name = "Any logon failure"\nquery = """source = "lab-xxx-security" and data.EventID = 4625"""\ninterval = "5m"\n'
        code, reply = test(None, files=[{"name": "failed.toml", "text": rule}])
        assert code == 200, reply
        print("made and tested in", round(time.time() - start), "s")
        assert len(reply["labs"]) == 3 and len(reply["rules"]) == 1, reply
        assert reply["rules"][0]["name"] == "Any logon failure" and not reply["rules"][0]["error"], reply["rules"]
        print(json.dumps(reply["rules"])[:600])
        show("after making:")

    with subtest("a missed attack is only shown when asked for"):
        for number, attacks in enumerate(reply["labs"], 1):
            for k, attack in enumerate(attacks, 1):
                if attack["result"] == "missed":
                    assert attack["name"] == f"Attack {k}", attack
                    code, found = post("/api/rule/missed", {"set": reply["set"], "lab": number, "attack": k})
                    assert code == 200 and found["count"] > 0 and found["events"], found
                    break

    with subtest("a rule that is too heavy is stopped, and the next one works"):
        code, heavy = test("| stats count by data.client", "1m", "8h")
        assert code in (200, 422, 500), (code, heavy)
        assert code != 200 or heavy["rules"][0]["error"], heavy
        print(code, heavy if code != 200 else heavy["rules"][0]["error"])
        show("after the heavy rule:")
        code, again = test('source = "lab-mys-security" and data.EventID = 4625')
        assert code == 200 and not again["rules"][0]["error"], again
        assert lab.succeed("systemctl show lab-practice -P NRestarts").strip() == "0"

    with subtest("new labs on request"):
        while (answer := post("/api/rule/new", {}))[0] == 429:
            time.sleep(10)
        assert answer[0] == 202, answer
        code, fresh = test('source = "lab-mys-security" and data.EventID = 4625')
        assert code == 200 and fresh["set"] != reply["set"]

    with subtest("nothing else gets through"):
        got = lab.succeed(f"curl -s -o /dev/null -w '%{{http_code}}' {url}/api/rule")
        assert got == "405", got
        lab.fail("runuser -u nosy -- curl -sf --unix-socket /run/lab-practice.sock http://x/api/rule -d x")
        lab.fail("runuser -u nosy -- ls /var/cache/private/lab-practice")
        lab.fail("runuser -u nosy -- ls /var/cache/lab-practice/")
        lab.succeed("ls /var/cache/lab-practice/")
        lab.succeed("head -c 200000 /dev/zero | tr '\\0' a > /tmp/big")
        got = lab.succeed(f"curl -s -o /dev/null -w '%{{http_code}}' -d @/tmp/big {url}/api/rule")
        assert got in ("413", "429"), got

    print(lab.succeed("du -sh /var/cache/private/lab-practice; systemd-analyze security lab-practice.service --no-pager | tail -1"))
    print(lab.succeed("systemctl --failed --no-legend"))
  '';
}
