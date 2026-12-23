{ ... }:
{
  # GPT: 512M ESP + one btrfs filesystem with four subvolumes.
  #   @root        wiped every boot (recreated from @root-blank)
  #   @root-blank  empty read-only snapshot taken right after formatting
  #   @nix         the store
  #   @persist     everything that must survive (ssh host key, machine-id, lab state)
  #
  # The partition is named "nixos", so disko labels it
  # /dev/disk/by-partlabel/disk-main-nixos, which the initrd rollback unit waits for.
  disko.devices.disk.main = {
    type = "disk";
    # CHANGEME: use `ls -l /dev/disk/by-id` on the installer. THIS DISK IS ERASED.
    device = "/dev/disk/by-id/CHANGEME";
    content = {
      type = "gpt";
      partitions = {
        ESP = {
          size = "512M";
          type = "EF00";
          content = {
            type = "filesystem";
            format = "vfat";
            mountpoint = "/boot";
            mountOptions = [ "umask=0077" ];
          };
        };
        nixos = {
          size = "100%";
          content = {
            type = "btrfs";
            extraArgs = [ "-f" ];
            subvolumes = {
              "@root" = {
                mountpoint = "/";
                mountOptions = [ "compress=zstd" "noatime" ];
              };
              "@nix" = {
                mountpoint = "/nix";
                mountOptions = [ "compress=zstd" "noatime" ];
              };
              "@persist" = {
                mountpoint = "/persist";
                mountOptions = [ "compress=zstd" "noatime" ];
              };
            };
            # @root-blank is NOT declared above on purpose: it is created here as a snapshot.
            # Declaring it first would nest the snapshot inside it (@root-blank/@root).
            # Runs after the subvolumes exist and before anything is written to @root.
            postCreateHook = ''
              MNT=$(mktemp -d)
              mount -t btrfs -o subvol=/ "$device" "$MNT"
              btrfs subvolume snapshot -r "$MNT/@root" "$MNT/@root-blank"
              umount "$MNT"
              rmdir "$MNT"
            '';
          };
        };
      };
    };
  };
}
