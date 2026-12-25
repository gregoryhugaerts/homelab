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
    # Mounts the backup drive, runs tools/lab-backup.sh and unmounts. Not in tools/: that
    # folder goes into every lab. ssh and diff come from the system, with its ssh settings.
    (writeShellApplication {
      name = "lab-backup";
      runtimeInputs = [ coreutils rsync udisks util-linux ];
      text = builtins.readFile ../../pkgs/lab-backup.sh;
    })
    rsync
    sops
    ssh-to-age
    wireguard-tools
    nixd # errors and completion for Nix files, used by Emacs (eglot in init.el)

    claude-code
    # Claude inside Emacs: agent-shell is the interface, claude-agent-acp connects it to
    # Claude Code and its login. Both from nixpkgs, so their versions belong together.
    # Built for emacs-gtk, but both desktops' Emacs find it: same Emacs version.
    # Settings and the key are in init.el.
    emacs-gtk.pkgs.agent-shell
    claude-agent-acp
  ];
}
