{ lib, pkgs, ... }:
let
  # Work without files in /etc, see there.
  wrappers = pkgs.callPackage ../../pkgs/analysis-wrappers.nix { };
in
{
  # Blue team role: detection and log analysis, plus building and administering the lab.
  programs.wireshark = {
    enable = true;
    package = pkgs.wireshark; # Qt interface; tshark is included
  };
  users.users.gregory.extraGroups = [ "wireshark" ];

  nixpkgs.config.allowUnfreePredicate = pkg: lib.elem (lib.getName pkg) [ "claude-code" "google-chrome" "volatility3" ];

  environment.systemPackages = with pkgs; [
    # Detection and analysis
    chainsaw # search Windows event logs with Sigma rules
    sigma-cli # convert and check Sigma rules
    sqlitebrowser
    wrappers.suricata # run rules over a pcap
    tcpdump
    wrappers.volatility3
    yara-x
    zeek
    # `dfir` opens a shell with these and more, such as YARA, Snort and Sleuth Kit.
    (callPackage ../../pkgs/tool-shell.nix { } "dfir")

    # Lab administration: build here, deploy over SSH
    age
    nixos-anywhere
    nixos-rebuild-ng
    restic
    # Mounts the backup drive, runs pkgs/lab-backup-restic.sh and unmounts. Not in tools/: that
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
    d2 # diagrams from text, for Claude's /d2 skill
    google-chrome # only for Claude, see below
  ];

  # Browser that Claude can control. Chrome, because Claude's extension does not exist for
  # Firefox. Apart from the everyday browser on purpose: Claude can use every login in here,
  # and a page can try to mislead it.
  programs.chromium = {
    enable = true; # installs no browser, only writes the policies for Chrome
    extraOpts = {
      # Claude in Chrome. normal_installed: it can be switched off, but not removed.
      ExtensionSettings."fcoeoabgfenejglbffodgkkbkcdhcgfn" = {
        installation_mode = "normal_installed";
        update_url = "https://clients2.google.com/service/update2/crx";
        toolbar_pin = "force_pinned";
      };
      DefaultBrowserSettingEnabled = false; # Firefox stays the default, do not ask
      PasswordManagerEnabled = false; # Bitwarden in Firefox has the passwords
      BrowserSignin = 0; # no Google account, so nothing is synced
      MetricsReportingEnabled = false;
    };
  };
}
