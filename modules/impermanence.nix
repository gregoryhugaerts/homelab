{ pkgs, ... }:
{
  # Root is a btrfs subvolume reset to @root-blank on every boot.
  # The initrd is systemd-based by default in current nixpkgs, so the rollback is an ordered unit.
  boot.initrd.supportedFilesystems = [ "btrfs" ];
  boot.initrd.systemd.initrdBin = [ pkgs.btrfs-progs ];

  boot.initrd.systemd.services.rollback-root = {
    description = "Reset btrfs root subvolume to the blank snapshot";
    wantedBy = [ "initrd.target" ];
    # Device unit for /dev/disk/by-partlabel/disk-main-nixos (see hosts/lab-blue1/disko.nix).
    requires = [ "dev-disk-by\\x2dpartlabel-disk\\x2dmain\\x2dnixos.device" ];
    after = [ "dev-disk-by\\x2dpartlabel-disk\\x2dmain\\x2dnixos.device" ];
    # Must finish before the real root is mounted.
    before = [ "sysroot.mount" ];
    unitConfig.DefaultDependencies = "no";
    serviceConfig.Type = "oneshot";
    script = ''
      set -eu
      mkdir -p /mnt
      mount -t btrfs -o subvol=/ /dev/disk/by-partlabel/disk-main-nixos /mnt

      delete_subvolume_recursively() {
        IFS=$'\n'
        for sub in $(btrfs subvolume list -o "$1" | cut -f 9- -d ' '); do
          delete_subvolume_recursively "/mnt/$sub"
        done
        btrfs subvolume delete "$1"
      }

      if [ -e /mnt/@root ]; then
        delete_subvolume_recursively /mnt/@root
      fi
      btrfs subvolume snapshot /mnt/@root-blank /mnt/@root
      umount /mnt
    '';
  };

  # Needed before stage 2 so bind mounts, ssh host keys and sops can use it.
  fileSystems."/persist".neededForBoot = true;

  # Host-level persistence: only what the machine needs to stay itself.
  # Scenario state is declared separately in modules/platform (per-scenario root).
  environment.persistence."/persist" = {
    hideMounts = true;
    directories = [
      "/var/lib/nixos" # uid/gid maps; required with mutableUsers = false
      "/var/log/journal" # host journal survives reboots, incl. the initrd rollback log
    ];
    files = [
      "/etc/machine-id"
    ];
  };

  # A freshly rolled-back root gets /etc created with mode 0775 on current nixpkgs.
  # sshd (StrictModes) then refuses every authorized_keys file under /etc
  # ("bad ownership or modes for directory /etc"). Force 0755 on every boot.
  systemd.tmpfiles.settings."10-etc-mode"."/etc".z = {
    mode = "0755";
    user = "root";
    group = "root";
  };
  # Also on every switch: tmpfiles only runs at boot or when its own config changes,
  # and a switch that does not restart it can leave /etc at 0775 (admin lockout seen
  # after a switch on 2026-12-20, cleared by a reboot). Runs before sshd restarts.
  system.activationScripts.etcMode = {
    text = "chmod 0755 /etc";
    deps = [ "etc" ];
  };

  # Host SSH key is read directly from /persist (see hosts/lab-blue1 and modules/secrets.nix),
  # so it is available before any bind mount exists.

  # RAM is tight (8 GB), so compressed swap in memory.
  zramSwap.enable = true;
}
