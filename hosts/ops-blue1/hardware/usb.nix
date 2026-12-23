{ ... }:
{
  # USB stick: the same desktop, running from the stick, to check Wi-Fi, sound and sleep
  # on the real hardware. It also carries the finished laptop system and its installer.
  imports = [
    ../../../modules/hardware/probook-650-g4.nix
    ../../../modules/workstation/install-usb.nix
  ];
}
