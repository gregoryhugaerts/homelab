{ lib, ... }:
{
  # Scenario: win-lateral. Blue team only: no victim containers, the logs are generated.
  # A Windows domain (corp.lab) works through a normal day (loaded at once as history),
  # then an intruder moves through it in real time while background activity continues.
  # Search in the SIEM web interface; spoilers and the answer key: README.org.
  lab.isolation = lib.mkDefault "full";
  lab.guest.containers = [ ];

  lab.brief.file = ./brief.org; # guest-facing text, no answer key
  lab.replay = {
    enable = true;
    generator = ./gen.py;
    mode = "hybrid"; # hybrid | bulk | live
    speed = 1; # 2 = the live phase runs twice as fast
    seed = 1;
    historyMinutes = 480;
    liveMinutes = 50;
  };
}
