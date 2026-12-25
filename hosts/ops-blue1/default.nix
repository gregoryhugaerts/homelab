{ ... }:
{
  # Analyst workstation. A machine is the shared workstation plus one or more roles;
  # what it runs on is chosen by one file in ./hardware.
  imports = [
    ../../modules/workstation
    ../../modules/roles/blue.nix
    ../../modules/roles/ctf.nix
  ];

  networking.hostName = "ops-blue1";
  workstation.color = "1f5fa8"; # blue
  system.stateVersion = "27.05";
}
