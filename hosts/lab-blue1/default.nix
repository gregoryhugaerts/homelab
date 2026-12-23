{ lib, pkgs, ... }:
{
  nix.settings.experimental-features = [ "nix-command" "flakes" ];
  environment.systemPackages = [ pkgs.git pkgs.wireguard-tools ];

  imports = [
    ./disko.nix
    ./hardware.nix
    ../../modules/guest.nix
  ];

  networking.hostName = "lab-blue1";
  networking.useDHCP = lib.mkDefault true;

  # UEFI boot. On a BIOS-only machine, replace with GRUB (see INSTALL.org).
  boot.loader.systemd-boot.enable = true;
  boot.loader.efi.canTouchEfiVariables = true;

  # Impermanence requires declarative users: nothing under /etc/shadow survives a reboot.
  users.mutableUsers = false;
  users.users.admin = {
    isNormalUser = true;
    uid = 1000;
    extraGroups = [ "wheel" ];
    # No password anywhere. SSH key login only, so sudo must not ask for one.
    openssh.authorizedKeys.keys = (import ../../keys.nix).admin;
  };
  security.sudo.wheelNeedsPassword = false;

  services.openssh = {
    enable = true;
    settings = {
      PasswordAuthentication = false;
      PermitRootLogin = "no";
    };
    # Host key lives on /persist so it (and the sops age key) survives reboots.
    hostKeys = [{
      path = "/persist/etc/ssh/ssh_host_ed25519_key";
      type = "ed25519";
    }];
  };

  # Host NIC facing the home network. Find it with `ip -br link`.
  # Needed for lab.attacker and for lab.isolation != "full".
  lab.uplink = "eno1";

  # Tailscale: host SSH from anywhere, plus the lab subnet as a subnet route.
  # See INSTALL.org, "Tailscale".
  lab.tailscale.enable = true;

  # Attack laptop access (WireGuard). See INSTALL.org, "Attack laptop".
  # lab.attacker = {
  #   enable = true;
  #   publicKey = "CHANGEME_LAPTOP_PUBLIC_KEY=";
  #   allowCallbacks = false; # true only if you need reverse shells to the laptop
  # };

  # Remote colleagues: unprivileged host users from guests.nix. Set to true once guests.nix has
  # an entry (it asserts otherwise). See INSTALL.org section 12.
  lab.guest.enable = false;

  system.stateVersion = "25.11";
}
