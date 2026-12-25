{ ... }:
{
  # The real laptop. Compare vm.nix: no automatic login and sudo asks for a password.
  imports = [
    ../../../modules/hardware/probook-650-g4.nix
    ../../../modules/workstation/encrypted-disk.nix
    ../../../modules/workstation/notes-sync.nix
  ];

  boot.loader.systemd-boot = {
    enable = true;
    configurationLimit = 10;
    editor = false;
  };
  boot.loader.efi.canTouchEfiVariables = true;
}
