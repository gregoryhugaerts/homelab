# The weekly cleanup (modules/cleanup.nix) on a machine with a real boot menu: which
# generations stay, and that the menu offers no others.
{ ... }:
{
  name = "cleanup";

  nodes.lab = { pkgs, ... }: {
    imports = [ ../modules/cleanup.nix ];
    cleanup.keep = 3;
    virtualisation = { useBootLoader = true; useEFIBoot = true; writableStore = true; };
    boot.loader.systemd-boot.enable = true;
    boot.loader.timeout = 0;
    system.switch.enable = true; # test machines leave it out by default
  };

  testScript = ''
    import json

    profile = "/nix/var/nix/profiles/system"

    def generation(name, scenario=None):
        """Install a copy of the running system as a new generation, as if of this scenario."""
        lab.succeed(f"mkdir -p /tmp/{name} && cp -a /run/booted-system/. /tmp/{name}/ && rm /tmp/{name}/etc && mkdir -p /tmp/{name}/etc/lab-ctl && echo {name} > /tmp/{name}/etc/name")
        if scenario:
            lab.succeed(f"echo '{json.dumps({'scenario': scenario})}' > /tmp/{name}/etc/lab-ctl/conf.json")
        path = lab.succeed(f"nix-store --add /tmp/{name}").strip()
        lab.succeed(f"nix-env -p {profile} --set {path}")
        return path

    def generations():
        out = lab.succeed(f"ls -d {profile}-*-link").split()
        return sorted(int(p.split("-")[-2]) for p in out)

    lab.wait_for_unit("multi-user.target")
    start = generations() if lab.execute(f"ls {profile}-*-link")[0] == 0 else []
    print("generations in the image:", start)
    lab.succeed(f"rm -f {profile} {profile}-*-link")

    paths = {1: generation("g1", "alpha")}
    lab.succeed(f"nix-env -p {profile} --set $(readlink -f /run/booted-system)")  # 2: booted
    for n, scenario in [(3, "beta"), (4, "beta"), (5, None), (6, None), (7, "alpha"), (8, "alpha"), (9, "alpha")]:
        paths[n] = generation(f"g{n}", scenario)
    assert generations() == list(range(1, 10))
    lab.succeed(f"{profile}/bin/switch-to-configuration boot >&2")

    def menu():
        return lab.succeed("cat /boot/loader/entries/*.conf")

    print(menu())
    assert "Generation 1 " in menu() and "Generation 9 " in menu()

    with subtest("a dry run changes nothing"):
        out = lab.succeed("prune-generations --dry-run")
        assert "removing 4: 6 5 3 1" in out, out
        assert generations() == list(range(1, 10))

    with subtest("nothing happens during a scenario switch"):
        lab.succeed("systemd-run --unit=lab-switch sleep 1000")
        lab.succeed("systemctl start nix-gc")
        assert generations() == list(range(1, 10))
        lab.succeed("systemctl stop lab-switch")

    with subtest("the newest ones, the newest of each scenario and the booted one stay"):
        lab.succeed("systemctl start nix-gc")
        assert generations() == [2, 4, 7, 8, 9], generations()
        for n, path in paths.items():
            lab.succeed(f"test {'-e' if n in (4, 7, 8, 9) else '! -e'} {path}")

    with subtest("the boot menu matches"):
        for n in range(1, 10):
            assert (f"Generation {n} " in menu()) == (n in (2, 4, 7, 8, 9)), (n, menu())

    with subtest("after a rollback the chosen generation stays, however old"):
        lab.succeed(f"nix-env -p {profile} --switch-generation 2")
        for n in (10, 11, 12):
            generation(f"g{n}")
        lab.succeed(f"nix-env -p {profile} --switch-generation 7")
        lab.succeed("systemctl start nix-gc")
        assert generations() == [2, 4, 7, 9, 10, 11, 12], generations()
        assert lab.succeed(f"readlink {profile}").strip() == "system-7-link"

    lab.succeed("systemctl list-timers nix-gc.timer | grep nix-gc")
  '';
}
