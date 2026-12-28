{ config, lib, pkgs, ... }:
let
  # Newest version from addons.mozilla.org. Firefox checks Mozilla's signature and keeps it
  # up to date. normal_installed: it can be switched off in Firefox, but not removed.
  fromMozilla = slug: {
    installation_mode = "normal_installed";
    install_url = "https://addons.mozilla.org/firefox/downloads/latest/${slug}/latest.xpi";
  };
in
{
  # The everyday browser. It holds the passwords, so extensions that read every page stay out,
  # except uBlock Origin. Those for CTF rooms are in a second browser, `firefox-ctf`
  # (../roles/ctf.nix).
  programs.firefox = {
    enable = true;
    # The policies go into the package instead of /etc/firefox. Firefox reads that folder
    # first, for every Firefox on the machine, so firefox-ctf would get this list too.
    package = pkgs.firefox.override { extraPolicies = config.programs.firefox.policies; };
    # Firefox's own "System theme" takes its colors from GTK, so from Emacs (./theme.nix).
    preferences."browser.theme.native-theme" = true;
    preferencesStatus = "default";
    policies = {
      ExtensionSettings = {
        # Bitwarden: the password manager.
        "{446900e4-71c2-419f-a6a7-df9c091e268b}" = fromMozilla "bitwarden-password-manager";
        # uBlock Origin: blocks ads and known malware sites. Reads every page, but Mozilla
        # reviews each version (Recommended).
        "uBlock0@raymondhill.net" = fromMozilla "ublock-origin";
        # Sputnik: right-click an IP address, domain or hash to look it up at VirusTotal,
        # AbuseIPDB, Shodan and others. Has no access to pages, only to the menu.
        "{78eea43d-42ab-4410-98b9-de9d50ddb1a3}" = fromMozilla "sputnik-osint";
      };
      # Bitwarden saves passwords, so Firefox does not ask. Can be changed in the settings.
      OfferToSaveLoginsDefault = false;
      DisableTelemetry = true;
    };
  };
  environment.etc."firefox/policies/policies.json".enable = lib.mkForce false;
  # Named here, because without it links go to the first browser in the alphabet: Chrome.
  xdg.mime.defaultApplications = lib.genAttrs [
    "text/html"
    "application/xhtml+xml"
    "x-scheme-handler/http"
    "x-scheme-handler/https"
  ] (_: "firefox.desktop");
}
