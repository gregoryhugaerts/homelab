{ pkgs, ... }:
let
  # Browser for CTF rooms, apart from the everyday one: its own profile, extensions and
  # logins. These extensions read every page and rooms are hostile, so no passwords here.
  firefox = pkgs.firefox.override {
    extraPolicies = {
      ExtensionSettings = {
        # FoxyProxy: send a site through Burp or a tunnel with one click.
        "foxyproxy@eric.h.jung" = {
          installation_mode = "normal_installed";
          install_url = "https://addons.mozilla.org/firefox/downloads/latest/foxyproxy-standard/latest.xpi";
        };
        # Wappalyzer: shows which software and versions a site runs on.
        "wappalyzer@crunchlabz.com" = {
          installation_mode = "normal_installed";
          install_url = "https://addons.mozilla.org/firefox/downloads/latest/wappalyzer/latest.xpi";
        };
        # User-Agent Switcher: some rooms only answer to a certain browser or bot.
        "{a6c4a591-f1b2-4f03-b3ff-767e5bedf4e7}" = {
          installation_mode = "normal_installed";
          install_url = "https://addons.mozilla.org/firefox/downloads/latest/user-agent-string-switcher/latest.xpi";
        };
        # OWASP Penetration Testing Kit: change and resend requests, edit JWTs, scan a site and
        # its JavaScript, without Burp. A scan sends attacks: only on targets you may test.
        "pentestkit@DenisPodgurskii" = {
          installation_mode = "normal_installed";
          install_url = "https://addons.mozilla.org/firefox/downloads/latest/owasp-penetration-testing-kit/latest.xpi";
        };
      };
      Preferences."browser.theme.native-theme" = { Value = true; Status = "default"; }; # see firefox.nix
      PasswordManagerEnabled = false;
      DisableFirefoxAccounts = true; # sync would bring in the everyday extensions
      DisableTelemetry = true;
      DisableAppUpdate = true;
    };
  };
  firefox-ctf = pkgs.writeShellApplication {
    name = "firefox-ctf";
    text = ''
      profile=''${XDG_DATA_HOME:-$HOME/.local/share}/firefox-ctf
      mkdir -p "$profile"
      exec ${firefox}/bin/firefox --profile "$profile" --name firefox-ctf "$@"
    '';
  };
in
{
  # CTF role: what `nix develop .#ctf` cannot do from a shell. The tools themselves are
  # in pkgs/ctf-tools.nix. `room` keeps the target and the VPN of the current room and
  # runs the usual steps; the Emacs menu is a front end for it.
  environment.systemPackages = [
    pkgs.openvpn
    # `ctf` opens the tool shell from any folder, `ctf <command>` runs one tool in it.
    # The profile keeps the downloaded tools (11 GB) out of Nix's garbage collection.
    (pkgs.writeShellApplication {
      name = "ctf";
      text = ''
        [ $# -gt 0 ] || set -- zsh
        profile=''${XDG_STATE_HOME:-$HOME/.local/state}/nix/profiles/ctf
        mkdir -p "$(dirname "$profile")"
        exec nix develop "path:$HOME/projects/homelab#ctf" --profile "$profile" -c "$@"
      '';
    })
    (pkgs.callPackage ../../pkgs/room.nix { })
    firefox-ctf
    (pkgs.makeDesktopItem {
      name = "firefox-ctf";
      desktopName = "Firefox CTF";
      exec = "firefox-ctf %U";
      icon = "firefox";
      categories = [ "Network" "WebBrowser" ];
    })
  ];
  networking.networkmanager.plugins = [ pkgs.networkmanager-openvpn ];

  # A real file instead of a read-only link, so room host names can be added by hand.
  # The next rebuild or reboot resets it.
  environment.etc.hosts.mode = "0644";

  # Listeners for reverse shells and file transfers, reachable only through the VPN.
  # Other players may be on that network too: stop a listener when you are done.
  # 4444-4450: Penelope (default 4444), several shells at once.
  networking.firewall.interfaces.tun0 = {
    allowedTCPPorts = [ 80 443 445 8000 9001 ];
    allowedTCPPortRanges = [{ from = 4444; to = 4450; }];
  };
}
