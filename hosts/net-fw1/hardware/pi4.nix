{ config, lib, modulesPath, pkgs, self, ... }:
{
  # Raspberry Pi 4 (8 GB) starting from a USB SSD. The built-in port goes to the lab, a USB
  # network adapter (TP-Link UE300) to the home network.
  imports = [
    self.inputs.impermanence.nixosModules.impermanence
    "${modulesPath}/installer/sd-card/sd-image.nix"
  ];

  nixpkgs.hostPlatform = "aarch64-linux";

  # Named by driver, so the two can't be mixed up and no hardware address is needed here.
  systemd.network.links = {
    "10-lan" = {
      matchConfig.Driver = "bcmgenet";
      linkConfig.Name = "lan0";
    };
    "10-wan" = {
      matchConfig.Driver = "r8152 cdc_ether cdc_ncm r8153_ecm";
      linkConfig.Name = "wan0";
    };
  };

  # The Pi's own loader starts U-Boot, which reads the list of NixOS generations in /boot.
  boot.loader.grub.enable = false;
  boot.loader.generic-extlinux-compatible = {
    enable = true;
    configurationLimit = 10;
  };
  boot.kernelParams = [ "console=ttyS1,115200n8" "console=tty0" ];

  # One partition for everything that is kept; / is in memory and starts empty at every boot.
  fileSystems =
    let
      kept = path: {
        device = "/disk${path}";
        fsType = "none";
        options = [ "bind" ];
        depends = [ "/disk" ];
        neededForBoot = true;
      };
    in
    {
      "/" = lib.mkForce {
        device = "none";
        fsType = "tmpfs";
        options = [ "size=1G" "mode=755" ];
      };
      "/disk" = {
        device = "/dev/disk/by-label/${config.sdImage.rootVolumeLabel}";
        fsType = "ext4";
        options = [ "noatime" ];
        neededForBoot = true;
      };
      "/nix" = kept "/nix";
      "/boot" = kept "/boot";
      "/persist" = kept "/persist";
    };

  # The image to write to the SSD. NixOS calls it an SD image; on USB it works the same.
  sdImage = {
    rootVolumeLabel = "net-fw1";
    nixPathRegistrationFile = "/disk/nix-path-registration";
    populateFirmwareCommands = ''
      boot=${pkgs.raspberrypifw}/share/raspberrypi/boot
      cp $boot/start4*.elf $boot/fixup4*.dat $boot/bcm2711-rpi-4-b.dtb firmware/
      cp ${pkgs.raspberrypi-armstubs}/armstub8-gic.bin firmware/
      cp ${pkgs.ubootRaspberryPiAarch64}/u-boot.bin firmware/
      cp ${pkgs.writeText "config.txt" ''
        # As in the NixOS SD image, for the Pi 4 only.
        kernel=u-boot.bin
        arm_64bit=1
        enable_uart=1
        avoid_warnings=1
        enable_gic=1
        armstub=armstub8-gic.bin
        disable_overscan=1
        arm_boost=1
      ''} firmware/config.txt
    '';
    populateRootCommands = ''
      mkdir -p files/boot files/persist
      ${config.boot.loader.generic-extlinux-compatible.populateCmd} -c ${config.system.build.toplevel} -d files/boot
    '';
    # The module's own version looks for the disk behind /, which is in memory here.
    expandOnBoot = false;
  };

  systemd.services.grow-disk = {
    description = "Use the whole SSD";
    wantedBy = [ "multi-user.target" ];
    path = [ pkgs.cloud-utils.guest pkgs.e2fsprogs pkgs.util-linux ];
    serviceConfig.Type = "oneshot";
    # Does nothing when the partition already fills the disk.
    script = ''
      part=$(findmnt -n -o SOURCE /disk)
      disk=/dev/$(lsblk -n -o PKNAME "$part")
      growpart "$disk" "$(cat "/sys/class/block/''${part##*/}/partition")" || [ $? = 1 ]
      resize2fs "$part"
    '';
  };
}
