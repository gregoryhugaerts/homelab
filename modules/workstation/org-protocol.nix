{ pkgs, ... }:
let
  # Hands an org-protocol:// link to the running Emacs. The entry that comes with Emacs starts
  # a second, hidden Emacs if there is none, and asks for a new window on the X display, which
  # is the wrong one in EWM.
  handler = pkgs.writeShellApplication {
    name = "org-protocol";
    runtimeInputs = [ pkgs.libnotify ];
    text = ''
      case "''${1:-}" in
        org-protocol:*) ;;
        *) echo "usage: org-protocol org-protocol://..." >&2; exit 1 ;;
      esac
      # emacsclient comes from the session. Without org-protocol loaded, Emacs would open the
      # link as a file.
      if ! emacsclient --eval "(require 'org-protocol)" >/dev/null; then
        notify-send "Not captured" "Emacs is not running as a server."
        exit 1
      fi
      emacsclient -- "$1"
    '';
  };
in
{
  # Save the page or the selected text from Firefox in the Org inbox. The capture templates
  # "L" and "p" are in the personal Emacs settings.
  environment.systemPackages = [
    handler
    (pkgs.makeDesktopItem {
      name = "org-protocol";
      desktopName = "Org capture";
      exec = "org-protocol %u";
      noDisplay = true;
      mimeTypes = [ "x-scheme-handler/org-protocol" ];
    })
  ];
  xdg.mime.defaultApplications."x-scheme-handler/org-protocol" = "org-protocol.desktop";

  programs.firefox.policies = {
    # Org Capture: a button, or Ctrl+Shift+L. Sees a page only when it is used there.
    ExtensionSettings."{ddefd400-12ea-4264-8166-481f23abaa87}" = {
      installation_mode = "normal_installed";
      install_url = "https://addons.mozilla.org/firefox/downloads/latest/org-capture/latest.xpi";
    };
    # Do not ask which program to use. Firefox still asks whether a site may do this at all,
    # so a page cannot put things in the inbox by itself.
    Handlers.schemes.org-protocol = { action = "useSystemDefault"; ask = false; };
  };
}
