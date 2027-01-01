# The admin page's helper on the real platform with mini-siem: stop and start a lab, reboot,
# and wipe. Unit tests can't show what this is about: systemd conditions and bind mounts.
self:
{ pkgs, ... }:
let
  generator = pkgs.writeText "gen.py" ''
    def details(seed):
        return str(seed)

    def generate(rng, history_s, live_s, d):
        events = [{"t": t, "source": "test-log", "data": {"n": t, "d": d}, "attack": "a"} for t in range(-600, live_s, 10)]
        return events, {"key": d}

    def answers(d):
        return [[[[d]]]]
  '';
  # Differs per run, so without the answers.
  form = pkgs.writeText "answers.json" (builtins.toJSON {
    checks = [{ prompt = "Which?"; rows = 1; fields = [{ label = "Name"; }]; }];
  });
in
{
  name = "lab-ctl";

  nodes.lab = {
    _module.args.self = self;
    imports = [ self.inputs.impermanence.nixosModules.impermanence ../modules/platform ../modules/guest.nix ];
    # A disk, so /persist survives the reboot.
    virtualisation.emptyDiskImages = [ 2048 ];
    virtualisation.fileSystems."/persist" = {
      device = "/dev/vdb";
      fsType = "ext4";
      autoFormat = true;
      neededForBoot = true;
    };
    virtualisation.memorySize = 1536;
    system.switch.enable = true; # test machines leave it out by default
    networking.hostName = "lab-blue1";
    lab = {
      scenario = "test";
      replay = { enable = true; inherit generator; historyMinutes = 10; liveMinutes = 1; };
      brief = { file = pkgs.writeText "brief.org" "* Task\n"; answers = form; };
    };
  };

  # A guest with a shell on the host. NixOS hides nothing in the store from them.
  nodes.lab.users.users.nosy.isNormalUser = true;

  testScript = ''
    import json
    import time

    def ctl(args):
        # As the web service does it: unprivileged, through sudo.
        helper = lab.succeed("systemctl show -P ExecStart lab-ctl | grep -o '/nix/store/[^ ]*/lab-ctl-root' | head -1").strip()
        return json.loads(lab.succeed(f"runuser -u labctl -- /run/wrappers/bin/sudo -n {helper} {args}"))

    def phase():
        return ctl("status")["replay"]["phase"]

    def wait_phase(want, timeout=180):
        deadline = time.time() + timeout
        while phase() != want:
            assert time.time() < deadline, ctl("status")
            time.sleep(1)

    def assert_off():
        s = ctl("status")
        assert s["lab"] == {"stopped": True, "running": False, "complete": False}, s

    def seed():
        return str(json.loads(lab.succeed("cat /var/lib/lab-replay/state.json"))["seed"])

    def verdict(answer):
        body = json.dumps({"answers": [[[answer]]]})
        out = lab.succeed(f"curl -s -w '\n%{{http_code}}' -d '{body}' http://localhost:8081/api/check")
        text, code = out.rsplit("\n", 1)
        return json.loads(text)["results"][0][0] if code == "200" else code

    lab.wait_for_unit("multi-user.target")

    with subtest("the replay runs and finishes"):
        wait_phase("live")
        wait_phase("finished")
        s = ctl("status")
        assert s["lab"] == {"stopped": False, "running": True, "complete": True}, s
        assert s["replay"]["sent"] == s["replay"]["total"] == 66, s

    with subtest("the form has the answers of this run, and nobody else can read them"):
        first = seed()
        assert first != "1"
        assert verdict(first) == "right" and verdict("1") == "wrong"
        for f in ["state.json", "answer-key.json", "answers.json"]:
            lab.succeed(f"test -s /var/lib/lab-replay/{f}")
            lab.fail(f"runuser -u nosy -- cat /var/lib/lab-replay/{f}")
            lab.fail(f"runuser -u labctl -- cat /var/lib/lab-replay/{f}")
        for unit in ["lab-replay", "lab-answers"]:
            assert first not in lab.succeed(f"journalctl -u {unit}")

    with subtest("a stopped lab stays off, also after a reboot and a rebuild"):
        ctl("lab stop")
        assert_off()
        lab.succeed("systemctl start lab-replay container@siem")  # skipped by the condition
        assert_off()
        lab.succeed("/run/current-system/bin/switch-to-configuration test >&2")
        assert_off()
        lab.shutdown()
        lab.start()
        lab.wait_for_unit("multi-user.target")
        lab.wait_for_unit("lab-ctl.service")
        assert_off()

    with subtest("starting it brings it back with its data"):
        ctl("lab start")
        s = ctl("status")
        assert s["lab"]["complete"] and s["replay"]["phase"] == "finished", s
        assert seed() == first and verdict(first) == "right"

    with subtest("wipe and leave stopped, then start: no reboot needed"):
        ctl("wipe test stopped")
        assert_off()
        assert phase() == "new"
        assert verdict(first) == "503"
        lab.fail("findmnt -rn -o SOURCE | grep deleted")
        ctl("lab start")
        wait_phase("live")
        second = seed()
        assert second != first
        assert verdict(second) == "right" and verdict(first) == "wrong"
        assert ctl("status")["lab"]["complete"]

    with subtest("wipe a running lab: it starts over"):
        ctl("wipe test")
        lab.fail("findmnt -rn -o SOURCE | grep deleted")
        wait_phase("live")
        assert ctl("status")["lab"]["complete"]

    print(lab.succeed("systemctl --failed --no-legend"))
  '';
}
