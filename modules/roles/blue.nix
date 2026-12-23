{ lib, pkgs, ... }:
{
  # Blue team role: detection and log analysis, plus building and administering the lab.
  programs.wireshark = {
    enable = true;
    package = pkgs.wireshark; # Qt interface; tshark is included
  };
  users.users.gregory.extraGroups = [ "wireshark" ];

  nixpkgs.config.allowUnfreePredicate = pkg: lib.elem (lib.getName pkg) [ "claude-code" "volatility3" ];

  environment.systemPackages = with pkgs; [
    # Detection and analysis
    chainsaw # search Windows event logs with Sigma rules
    sigma-cli # convert and check Sigma rules
    sqlitebrowser
    suricata # run rules over a pcap
    tcpdump
    volatility3
    yara-x
    zeek

    # Lab administration: build here, deploy over SSH
    age
    nixos-anywhere
    nixos-rebuild-ng
    restic
    rsync
    sops
    ssh-to-age
    wireguard-tools

    claude-code
  ];
}
