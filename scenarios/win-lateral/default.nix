{ lib, ... }:
{
  # Scenario: win-lateral. Blue team only: no victim containers, the logs are generated.
  # A Windows domain (corp.lab) works through a normal day (loaded at once as history),
  # then an intruder moves through it in real time while background activity continues.
  # Search in the SIEM web interface; spoilers and the answer key: README.org.
  lab.isolation = lib.mkDefault "full";
  lab.guest.containers = [ ];

  lab.brief.file = ./brief.org; # guest-facing text, no answer key
  lab.brief.answers = ./answers.json; # the form under it; gen.py has the answers
  # Test rules on runs with other seeds, under the brief. The numbers are the order in time.
  lab.practice = {
    enable = true;
    names = { step1 = "Step 1"; step2 = "Step 2"; step3 = "Step 3"; step4 = "Step 4"; step5 = "Step 5"; };
  };
  lab.replay = {
    enable = true;
    generator = ./gen.py;
    mode = "hybrid"; # hybrid | bulk | live
    speed = 1; # 2 = the live phase runs twice as fast
    seed = null; # random for each run; 1 is the run that README.org describes
    historyMinutes = 480;
    liveMinutes = 50;
  };
}
