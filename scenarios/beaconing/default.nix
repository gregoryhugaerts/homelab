{ lib, ... }:
{
  # Scenario: beaconing. Blue team only: the logs are generated, nothing but the SIEM runs.
  # Twelve workstations browse through a proxy; four are infected with implants of rising
  # stealth, hidden among legitimate pollers that are just as periodic. Four log sources:
  # proxy, DNS, firewall flow and Sysmon. The history (8 h) is loaded at once; tier 4 starts
  # during the live phase. Spoilers and the answer key: README.org.
  lab.isolation = lib.mkDefault "full";
  lab.guest.containers = [ ];

  lab.brief.file = ./brief.org; # guest-facing text, no answer key
  lab.brief.answers = ./answers.json; # the form under it; gen.py has the answers
  # Test rules on runs with other seeds, under the brief. The names give no more away than the
  # brief, which says that each implant is stealthier than the last.
  lab.practice = {
    enable = true;
    names = { tier1 = "Implant 1"; tier2 = "Implant 2"; tier3 = "Implant 3"; tier4 = "Implant 4"; };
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
