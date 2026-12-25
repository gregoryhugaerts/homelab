{ ... }:
{
  # Firewall and Suricata sensor in front of the lab. What it does is in modules/gateway,
  # what it runs on in ./hardware.
  imports = [ ../../modules/gateway ];

  networking.hostName = "net-fw1";
  time.timeZone = "UTC";

  nix.settings.experimental-features = [ "nix-command" "flakes" ];

  # Like lab-blue1: no passwords anywhere, SSH keys only.
  users.mutableUsers = false;
  users.users.admin = {
    isNormalUser = true;
    uid = 1000;
    extraGroups = [ "wheel" ];
    openssh.authorizedKeys.keys = (import ../../keys.nix).admin;
  };
  security.sudo.wheelNeedsPassword = false;

  services.openssh = {
    enable = true;
    openFirewall = false; # the rule is in modules/gateway
    settings = {
      PasswordAuthentication = false;
      KbdInteractiveAuthentication = false;
      PermitRootLogin = "no";
    };
    # Made by the machine itself at its first start, so it is never in an image or this repo.
    hostKeys = [{
      path = "/persist/etc/ssh/ssh_host_ed25519_key";
      type = "ed25519";
    }];
  };

  # Everything else on / is gone after a reboot.
  environment.persistence."/persist" = {
    hideMounts = true;
    directories = [
      "/var/lib/dnsmasq" # DHCP leases
      "/var/lib/nixos"
      "/var/lib/ship-alerts" # how far alerts were sent, see gateway.sendAlerts
      "/var/lib/suricata" # downloaded rules, so it starts with them when offline
      "/var/lib/systemd" # includes the last known time: a Raspberry Pi has no clock battery
      "/var/log"
    ];
    files = [ "/etc/machine-id" ];
  };

  zramSwap.enable = true;
  system.stateVersion = "27.05";
}
