{ lib, pkgs, ... }:
{
  # Scenario: mystery. Blue team only: the logs are generated, nothing but the SIEM runs.
  # Each run picks its own attacks, or none, so nobody knows what to look for. Made for testing
  # a set of detection rules: the form under the brief runs them on fresh random labs.
  # Address block 10.40.0.0/16. Spoilers: README.org.
  lab.isolation = lib.mkDefault "full";
  lab.guest.containers = [ ];

  lab.brief.file = ./brief.org; # guest-facing text, no answer key
  lab.brief.answers = ./answers.json; # the form under it; gen.py has the answers
  lab.practice.enable = true; # no names: what the attacks are is the question
  lab.replay = {
    enable = true;
    # Its background traffic comes from the generators of these two.
    generator = pkgs.runCommand "mystery-gen.py" { } ''
      install -Dm644 ${./gen.py} $out/gen.py
      install -Dm644 ${../beaconing/gen.py} $out/beaconing.py
      install -Dm644 ${../win-lateral/gen.py} $out/win-lateral.py
    '' + "/gen.py";
    mode = "hybrid"; # hybrid | bulk | live
    speed = 1; # 2 = the live phase runs twice as fast
    seed = null; # random for each run
    historyMinutes = 480;
    liveMinutes = 50;
  };
}
