{ config, lib, modulesPath, pkgs, self, ... }:
let
  name = config.networking.hostName;
  target = self.nixosConfigurations."${name}-laptop".config;
  disk = target.disko.devices.disk.main.device;

  installer = pkgs.writeShellApplication {
    name = "install-${name}";
    runtimeInputs = with pkgs; [ coreutils mkpasswd nixos-install-tools util-linux ];
    text = ''
      # Erase ${disk} and install ${name} from this stick. Needs no network.
      [ "$(id -u)" = 0 ] || exec /run/wrappers/bin/sudo "$0" "$@"
      [ -b ${disk} ] || { echo "${disk} does not exist, nothing done" >&2; exit 1; }
      [ -d /sys/firmware/efi ] || { echo "not started in UEFI mode, nothing done" >&2; exit 1; }
      if lsblk -nro MOUNTPOINTS ${disk} | grep -q .; then
        echo "${disk} is in use, nothing done" >&2; exit 1
      fi

      echo "This ERASES the whole disk below, including everything on it:"
      echo
      lsblk -o NAME,SIZE,MODEL,FSTYPE,LABEL ${disk}
      echo
      read -rp "Type ERASE to continue: " answer
      [ "$answer" = ERASE ] || { echo "Nothing done."; exit 1; }

      ask() { # ask <variable> <question>
        local a b
        while true; do
          read -rsp "$2: " a; echo
          read -rsp "Again: " b; echo
          if [ -n "$a" ] && [ "$a" = "$b" ]; then printf -v "$1" '%s' "$a"; return; fi
          echo "Empty or different, try again."
        done
      }
      echo "The keyboard is Belgian, here and at the passphrase question when it starts."
      passphrase="" password=""
      ask passphrase "Disk passphrase"
      ask password "Login password for gregory"

      umask 077
      mkdir -p /run/install
      trap 'rm -rf /run/install' EXIT
      printf '%s' "$passphrase" > /run/install/passphrase

      umask 022
      ${target.system.build.destroyFormatMount}/bin/disko-destroy-format-mount --yes-wipe-all-disks

      umask 077
      mkdir -p /mnt/persist/passwords
      printf '%s' "$password" | mkpasswd -m yescrypt -s > /mnt/persist/passwords/gregory
      umask 022
      nixos-install --system ${target.system.build.toplevel} --no-root-passwd --no-channel-copy
      sync
      echo
      echo "Installed. Remove the USB stick when the screen goes dark after: sudo reboot"
    '';
  };
in
{
  imports = [ "${modulesPath}/installer/cd-dvd/iso-image.nix" ];

  isoImage = {
    makeEfiBootable = true;
    makeUsbBootable = true;
    squashfsCompression = "zstd -Xcompression-level 6";
    storeContents = [ target.system.build.toplevel ];
  };
  image.baseName = lib.mkForce "${name}-usb";
  swapDevices = lib.mkImageMediaOverride [ ];
  fileSystems = lib.mkImageMediaOverride config.lib.isoFileSystems;

  environment.systemPackages = [ installer ];

  # Live session: logs in by itself, nothing kept, nothing listening on the network.
  # The screen lock is on, as on the installed laptop, so closing the lid can be checked
  # completely. It needs some password: "live". It exists on the stick only.
  # Xfce, not EWM: it also has to work on a machine without usable graphics drivers.
  services.displayManager.autoLogin = { enable = true; user = "gregory"; };
  services.displayManager.defaultSession = lib.mkForce "xfce";
  security.sudo.wheelNeedsPassword = false;
  users.users.gregory.initialPassword = "live";
}
