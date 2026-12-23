{ lib, modulesPath, ... }:
{
  # Everything that is only true for the VM. A laptop gets its own file next to this
  # one: disk layout, encryption, boot loader, firmware, and a real login.
  #
  # disk-image.nix provides the file systems and systemd-boot, and builds the image
  # (system.build.image), so `nixos-rebuild switch` works inside the VM.
  imports = [
    "${modulesPath}/virtualisation/disk-image.nix"
    "${modulesPath}/profiles/qemu-guest.nix"
  ];

  nixpkgs.hostPlatform = "x86_64-linux";
  services.qemuGuest.enable = true;

  # 3 GB of RAM: compressed swap first, then disk, so Nix evaluations fit.
  zramSwap.enable = true;
  swapDevices = [{ device = "/var/swapfile"; size = 4096; }];

  # The VM has no password and nothing listens on the network, so it logs in by
  # itself and never locks. Do not copy these lines to a laptop.
  services.displayManager.autoLogin = { enable = true; user = "gregory"; };
  services.displayManager.defaultSession = lib.mkForce "xfce"; # EWM needs a VM with 3D graphics
  security.sudo.wheelNeedsPassword = false;
  services.xserver.desktopManager.xfce.enableScreensaver = false;
  systemd.user.services.ewm-lock.enable = false;
}
