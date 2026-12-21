{ lib, ... }:
{
  # Minimal installer that is reachable over SSH as soon as it gets a DHCP lease.
  # No monitor or keyboard needed after the one-time boot from USB.
  services.openssh = {
    enable = true;
    settings.PermitRootLogin = "prohibit-password";
  };
  users.users.root.openssh.authorizedKeys.keys = (import ./keys.nix).admin;
  networking.useDHCP = lib.mkForce true;
  networking.hostName = "lab-installer";
  # Wired network only; Wi-Fi would need credentials baked into the image.
}
