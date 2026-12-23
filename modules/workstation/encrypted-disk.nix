{ config, lib, pkgs, self, ... }:
let
  btrfsDevice = "/dev/mapper/cryptroot";
  mount = mountpoint: { inherit mountpoint; mountOptions = [ "compress=zstd" "noatime" ]; };
in
{
  # Whole disk encrypted except the boot partition, and a root that starts empty at
  # every boot. Same idea as modules/impermanence.nix on the lab host, with two
  # differences for a machine someone works on: /home is kept, and the root of the
  # previous boot stays readable until the next one.
  imports = [
    self.inputs.disko.nixosModules.disko
    self.inputs.impermanence.nixosModules.impermanence
  ];

  #   @root       /          empty at every boot
  #   @root-prev             what @root held before this boot (see `sudo old-root`)
  #   @home       /home      kept
  #   @persist    /persist   kept: the machine's own state, listed below
  #   @nix        /nix       kept
  #   @swap       /swap      kept
  disko.devices.disk.main = {
    type = "disk";
    device = lib.mkDefault "/dev/nvme0n1"; # THIS DISK IS ERASED by the installer.
    content = {
      type = "gpt";
      partitions = {
        ESP = {
          size = "1G";
          type = "EF00";
          content = {
            type = "filesystem";
            format = "vfat";
            mountpoint = "/boot";
            mountOptions = [ "umask=0077" ];
          };
        };
        luks = {
          size = "100%";
          content = {
            type = "luks";
            name = "cryptroot";
            # Read only while formatting. The installer writes it to memory.
            passwordFile = "/run/install/passphrase";
            settings.allowDiscards = true; # SSD trim; shows which blocks are unused
            content = {
              type = "btrfs";
              extraArgs = [ "-f" ];
              subvolumes = {
                "@root" = mount "/";
                "@home" = mount "/home";
                "@nix" = mount "/nix";
                "@persist" = mount "/persist";
                "@swap" = {
                  mountpoint = "/swap";
                  swap.swapfile.size = "8G";
                };
              };
            };
          };
        };
      };
    };
  };
  zramSwap.enable = true; # used first; the swap file is the overflow

  boot.initrd.supportedFilesystems = [ "btrfs" ];
  boot.initrd.systemd.initrdBin = [ pkgs.btrfs-progs ];
  boot.initrd.systemd.services.wipe-root = {
    description = "Start with an empty root, keep the previous one as @root-prev";
    wantedBy = [ "initrd.target" ];
    requires = [ "dev-mapper-cryptroot.device" ];
    after = [ "dev-mapper-cryptroot.device" ];
    before = [ "sysroot.mount" ];
    unitConfig.DefaultDependencies = "no";
    serviceConfig.Type = "oneshot";
    script = ''
      set -eu
      mkdir -p /mnt
      mount -t btrfs -o subvol=/ ${btrfsDevice} /mnt
      if [ -e /mnt/@root ]; then
        # -R also deletes subvolumes that programs created inside the old root.
        [ ! -e /mnt/@root-prev ] || btrfs subvolume delete -R /mnt/@root-prev
        mv /mnt/@root /mnt/@root-prev
      fi
      btrfs subvolume create /mnt/@root
      chmod 0755 /mnt/@root
      umount /mnt
    '';
  };

  fileSystems."/persist".neededForBoot = true;
  environment.persistence."/persist" = {
    hideMounts = true;
    directories = [
      "/etc/NetworkManager/system-connections" # Wi-Fi and VPN profiles
      "/var/lib/AccountsService"
      "/var/lib/NetworkManager"
      "/var/lib/bluetooth"
      "/var/lib/fwupd"
      "/var/lib/nixos"
      "/var/lib/systemd"
      "/var/lib/tailscale"
      "/var/lib/upower"
      "/var/log"
    ];
    files = [ "/etc/machine-id" ];
  };

  # Users come from this repo only, because /etc/shadow does not survive a reboot. The
  # password hash is outside the repo; `sudo change-password` replaces it.
  users.mutableUsers = false;
  users.users.gregory.hashedPasswordFile = "/persist/passwords/gregory";

  environment.systemPackages = [
    (pkgs.writeShellApplication {
      name = "change-password";
      runtimeInputs = [ pkgs.mkpasswd pkgs.coreutils ];
      text = ''
        [ "$(id -u)" = 0 ] || { echo "run it with sudo" >&2; exit 1; }
        read -rsp "New login password for gregory: " a; echo
        read -rsp "Again: " b; echo
        [ -n "$a" ] && [ "$a" = "$b" ] || { echo "empty or different, nothing changed" >&2; exit 1; }
        umask 077
        mkdir -p /persist/passwords
        printf '%s' "$a" | mkpasswd -m yescrypt -s > /persist/passwords/gregory.new
        mv /persist/passwords/gregory.new /persist/passwords/gregory
        echo "Saved. It works after the next reboot or nixos-rebuild switch."
      '';
    })
    (pkgs.writeShellApplication {
      name = "old-root";
      runtimeInputs = [ pkgs.util-linux pkgs.coreutils ];
      text = ''
        # Shows the files that were on / before the last boot, read-only.
        [ "$(id -u)" = 0 ] || { echo "run it with sudo" >&2; exit 1; }
        mkdir -p /run/old-root
        mountpoint -q /run/old-root || mount -t btrfs -o ro,subvol=@root-prev ${btrfsDevice} /run/old-root
        echo /run/old-root
      '';
    })
  ];
}
