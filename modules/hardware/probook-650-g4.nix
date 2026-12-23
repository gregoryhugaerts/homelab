{ lib, pkgs, ... }:
{
  # HP ProBook 650 G4: i5-8250U, UHD 620, Intel 8265 Wi-Fi and Bluetooth, I219 Ethernet,
  # NVMe disk. Used by the installed system and by the USB stick, so a check from the
  # stick tests the same drivers.
  nixpkgs.hostPlatform = "x86_64-linux";
  boot.initrd.availableKernelModules = [ "xhci_pci" "ahci" "nvme" "usb_storage" "uas" "sd_mod" "sdhci_pci" ];
  boot.initrd.kernelModules = [ "i915" ]; # readable passphrase screen from the start
  boot.kernelModules = [ "kvm-intel" ];

  # Firmware for Wi-Fi, Bluetooth and graphics; CPU microcode; BIOS updates over LVFS.
  hardware.enableRedistributableFirmware = true;
  hardware.cpu.intel.updateMicrocode = true;
  services.fwupd.enable = true;

  hardware.graphics = {
    enable = true;
    extraPackages = [ pkgs.intel-media-driver ]; # video decoding on the GPU
  };

  hardware.bluetooth.enable = true;
  services.blueman.enable = true;

  # Battery and heat. The BIOS suspends to RAM ("deep") by default, which is the good one.
  services.thermald.enable = true;
  services.tlp.enable = true;
  services.power-profiles-daemon.enable = lib.mkForce false; # does the same job as TLP

  services.libinput.touchpad = {
    tapping = true;
    disableWhileTyping = true;
  };
}
