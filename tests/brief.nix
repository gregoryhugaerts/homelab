# The answer form on the brief, through nginx and the socket-activated checker.
# Answers that differ per run are tested in lab-ctl.nix, with a replay.
self:
{ pkgs, ... }:
let
  answers = pkgs.writeText "answers.json" (builtins.toJSON {
    checks = [
      {
        prompt = "Which hosts?";
        rows = 2;
        fields = [{ label = "Host"; } { label = "Destination"; }];
        accept = [ [ [ "WS-77" ] [ "evil.example" "*.evil.example" ] ] ];
      }
      { prompt = "What else?"; rows = 1; fields = [{ label = "Name"; }]; accept = [ [ [ "other.example" ] ] ]; }
    ];
  });
in
{
  name = "brief";

  nodes.lab = {
    _module.args.self = self;
    imports = [ self.inputs.impermanence.nixosModules.impermanence ../modules/platform ../modules/guest.nix ];
    virtualisation.emptyDiskImages = [ 512 ];
    virtualisation.fileSystems."/persist" = {
      device = "/dev/vdb";
      fsType = "ext4";
      autoFormat = true;
      neededForBoot = true;
    };
    users.users.guest.isNormalUser = true;
    lab = {
      scenario = "test";
      siem.enable = false;
      brief = { file = ../scenarios/beaconing/brief.org; inherit answers; };
    };
  };

  testScript = ''
    import json

    answers = json.load(open("${answers}"))["checks"]
    url = "http://localhost:8081"

    def check(body):
        out = lab.succeed(f"curl -s -w '\n%{{http_code}}' -H 'Content-Type: application/json' -d '{body}' {url}/api/check")
        text, code = out.rsplit("\n", 1)
        return int(code), text

    def body(first):
        rows = [[[""] * len(c["fields"])] * c["rows"] for c in answers]
        rows[0] = first + rows[0][len(first):]
        return json.dumps({"answers": rows})

    lab.wait_for_unit("nginx.service")
    lab.wait_for_unit("lab-answers.socket")

    with subtest("the page has the form, and no answers"):
        page = lab.succeed(f"curl -sf {url}/")
        assert 'id="answers"' in page
        for c in answers:
            for row in c["accept"]:
                for value in row[-1]:
                    assert value.strip("*.") not in page
        assert "connect-src 'self'" in lab.succeed(f"curl -sfI {url}/")

    with subtest("right and wrong"):
        lab.fail("systemctl is-active lab-answers.service")  # only runs once somebody checks
        first = answers[0]["accept"][0]
        code, text = check(body([[first[0][0], first[1][0]], ["WS-999", "example.org"]]))
        assert code == 200, text
        assert json.loads(text)["results"] == [["right", "wrong"], ["empty"]], text

    with subtest("nothing else gets through"):
        assert check("x")[0] == 400
        for path, method, want in [("/", "POST", "405"), ("/api/check", "GET", "405"),
                                   ("/answers.json", "GET", "404"), ("/", "HEAD", "200")]:
            flag = "-I" if method == "HEAD" else f"-X {method}"
            got = lab.succeed(f"curl -s -o /dev/null -w '%{{http_code}}' {flag} {url}{path}")
            assert got == want, (path, method, got)
        lab.fail("runuser -u guest -- curl -sf --unix-socket /run/lab-answers.sock http://x/api/check -d x")

    with subtest("trying everything is slowed down"):
        codes = [check(body([]))[0] for _ in range(15)]
        assert 429 in codes, codes

    print(lab.succeed("systemd-analyze security lab-answers.service --no-pager | tail -1"))
  '';
}
