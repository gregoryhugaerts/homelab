{ ... }:
{
  # The real laptop. Compare vm.nix: no automatic login and sudo asks for a password.
  imports = [
    ../../../modules/hardware/probook-650-g4.nix
    ../../../modules/workstation/encrypted-disk.nix
    ../../../modules/workstation/notes-sync.nix
    ../../../modules/cleanup.nix
  ];

  boot.loader.systemd-boot = {
    enable = true;
    configurationLimit = 10;
    editor = false;
  };
  boot.loader.efi.canTouchEfiVariables = true;

  # Wake from suspend when a magic packet arrives over Wi-Fi (8 = "magic"). NetworkManager
  # keeps Wi-Fi connected during suspend for this, which costs some battery. It applies to
  # every Wi-Fi network, so that no network name has to be in this file; a woken laptop
  # still shows the lock screen. The BIOS needs "Wake on WLAN" switched on as well.
  networking.networkmanager.settings.connection."wifi.wake-on-wlan" = 8;
}
