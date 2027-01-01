{ lib, pkgs, ... }:
let
  guests = import ../guests.nix;
  names = lib.attrNames guests;
  pwFile = n: guests.${n}.passwordFile or null;
in
{
  # Import from a container's `config`, so guests can ssh in from the host. Same
  # accounts as the host, unprivileged, no sudo. Password login only from the host's
  # bridge address; list the container in lab.guest.containers so the hash files are
  # mounted. Keys work from anywhere the container is reachable.
  networking.firewall.allowedTCPPorts = [ 22 ];

  services.openssh = {
    enable = true;
    settings = {
      PasswordAuthentication = false;
      PermitRootLogin = "no";
      KbdInteractiveAuthentication = false; # reaches PAM and would ignore the Address match
    };
    extraConfig = lib.optionalString (lib.any (n: pwFile n != null) names) ''
      Match Address 10.77.0.1
        PasswordAuthentication yes
    '';
  };

  # NixOS ties sshd's PAM password check to the global PasswordAuthentication (off).
  security.pam.services.sshd.unixAuth = lib.mkForce true;

  users.groups.lab-guests.gid = 5000; # must match lab.guest.gid in modules/guest.nix
  users.users = lib.genAttrs names (n: {
    isNormalUser = true;
    group = "lab-guests";
    openssh.authorizedKeys.keys = guests.${n}.keys or [ ];
    hashedPasswordFile = pwFile n;
  });

  # The host's nix daemon is hidden from this container (modules/guest.nix).
  nix.enable = false;

  # Its store is a few hundred mounts, one for each path. Unmounting them one by one made
  # stopping the container take 17 seconds; they go away with the container anyway.
  systemd.packages = [
    (pkgs.writeTextDir "lib/systemd/system/nix-store-.mount.d/keep.conf" ''
      [Unit]
      DefaultDependencies=no
    '')
  ];

  environment.systemPackages = with pkgs; [ netcat-openbsd curl tcpdump ];

  # Same /etc mode fix as the host (a fresh /etc is created 0775 and sshd refuses
  # authorized_keys under it). Untested inside containers.
  systemd.tmpfiles.settings."10-etc-mode"."/etc".z = {
    mode = "0755";
    user = "root";
    group = "root";
  };
}
