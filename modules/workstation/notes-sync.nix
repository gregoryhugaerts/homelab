{ lib, ... }:
let
  home = "/home/gregory";
  port = 22000;
  devices = import ../../sync-devices.nix;
in
{
  # Keeps the notes in ~/Org the same on the laptop, the phone and the desktop, directly
  # between the devices and over Tailscale only. Imported by the laptop alone: the VM and the
  # USB stick have no notes, and each would be one more device to pair.
  services.syncthing = {
    enable = true;
    # Runs as the owner of the notes. Its key, which is what the other devices recognise this
    # laptop by, is in ~/.config/syncthing: /home survives a reboot, /var/lib does not.
    user = "gregory";
    group = "users";
    dataDir = home;

    # Devices and folders come from this repo. Anything added in the web page
    # (http://127.0.0.1:8384, this machine only) is removed at the next start.
    overrideDevices = true;
    overrideFolders = true;

    settings = {
      gui.theme = "black";

      options = {
        # Only plain TCP to the addresses in sync-devices.nix: no announcing on the network or
        # to Syncthing's servers, no relays, no opening ports on a router.
        listenAddresses = [ "tcp://:${toString port}" ];
        globalAnnounceEnabled = false;
        localAnnounceEnabled = false;
        relaysEnabled = false;
        natEnabled = false;
        urAccepted = -1; # no usage statistics
        crashReportingEnabled = false;
      };

      devices = lib.mapAttrs
        (_: d: {
          inherit (d) id;
          addresses = [ "tcp://${d.address}:${toString port}" ];
          allowedNetworks = [ "100.64.0.0/10" "fd7a:115c:a1e0::/48" ]; # Tailscale
        })
        devices;

      folders.notes = {
        # Must be the same on every device: with another ID it is a different folder that never
        # syncs. If a device already shares the notes, use its ID here.
        id = "org-notes";
        label = "Org";
        path = "${home}/Org";
        devices = lib.attrNames devices;

        # When another device changes or deletes a note, the old version is kept for a year:
        # all of them at first, fewer as they get older. Outside ~/Org, so that searches in
        # Emacs don't find every note twice.
        versioning = {
          type = "staggered";
          fsPath = "${home}/.local/share/notes-versions";
          params.maxAge = toString (365 * 24 * 3600);
        };

        # Replaces ~/Org/.stignore. Syncthing does not share this list, so every device needs
        # the three /pentest lines in its own settings. The first match wins: Emacs' own files
        # come first, so they are skipped in the shell folders too, and "!" must stay above
        # the folder it makes an exception to.
        ignorePatterns = [
          ".#*" # lock and auto-save files of Emacs
          "[#]*[#]"
          "*~" # backups that Emacs leaves next to a note, seen from the desktop
          "!/pentest/assets/*/shell" # the extra tools of a CTF room, made by `room tools`
          "/pentest/assets" # its other files: scans, loot and exploits stay on this laptop
          "/pentest/tools"
        ];
      };
    };
  };

  # The firewall decides who reaches the port: Tailscale only, not the Wi-Fi or a CTF VPN.
  networking.firewall.interfaces.tailscale0.allowedTCPPorts = [ port ];
}
