{ config, lib, pkgs, self, ... }:
let
  xkb = config.services.xserver.xkb;
  color = config.workstation.color;
  lock = "${lib.getExe pkgs.swaylock} -f -c ${color} --indicator-idle-visible";

  # EWM with a patch to its compositor. EWM's recipe has no option for patches, so it gets
  # a rustPlatform that adds one. Drop this when EWM handles the lights itself.
  ewm = pkgs.callPackage "${self.inputs.ewm}/nix/default.nix" {
    emacsPackage = pkgs.emacs-pgtk;
    withScreencastSupport = config.programs.ewm.screencast.enable;
    pkgs = pkgs // {
      rustPlatform = pkgs.rustPlatform // {
        buildRustPackage = args: pkgs.rustPlatform.buildRustPackage
          (args // { patches = [ ./ewm-keyboard-lights.patch ]; });
      };
    };
  };

  # Volume and brightness keys: change the level, then show it as a bar (wob).
  osd = pkgs.writeShellApplication {
    name = "ewm-osd";
    runtimeInputs = with pkgs; [ wireplumber brightnessctl gawk coreutils ];
    text = ''
      # ewm-osd volume|microphone|brightness CHANGE, where CHANGE is 5%+, 5%- or mute
      case "$1" in
        volume) device=@DEFAULT_AUDIO_SINK@ ;;
        microphone) device=@DEFAULT_AUDIO_SOURCE@ ;;
      esac
      if [ "$1" = brightness ]; then
        brightnessctl -q set "$2"
        bar="$(brightnessctl -m | cut -d, -f4 | tr -d %) brightness"
      else
        if [ "$2" = mute ]; then
          wpctl set-mute "$device" toggle
        else
          wpctl set-volume -l 1.0 "$device" "$2"
        fi
        # "Volume: 0.35" or "Volume: 0.35 [MUTED]"
        bar=$(wpctl get-volume "$device" |
          awk -v name="$1" '{ printf "%d %s", $2 * 100 + 0.5, ($3 ? "muted" : name) }')
      fi
      # Opened for reading too, so this never waits when the bar is not running.
      fifo=$XDG_RUNTIME_DIR/ewm-osd/bar
      if [ -p "$fifo" ]; then echo "$bar" 1<>"$fifo"; fi
    '';
  };
  osdStyle = pkgs.writeText "wob.ini" ''
    timeout = 1200
    anchor = bottom
    margin = 60
    width = 320
    height = 28
    border_offset = 0
    border_size = 2
    bar_padding = 4
    background_color = 1e1e1eee
    border_color = 555555ff
    bar_color = d0d0d0ff

    [style.volume]
    bar_color = d0d0d0ff

    [style.microphone]
    bar_color = 7fb4caff

    [style.muted]
    bar_color = c4544dff

    [style.brightness]
    bar_color = e6c384ff
  '';

  # Print Screen: the whole screen, or with "area" a part picked with the mouse (Esc cancels).
  screenshot = pkgs.writeShellApplication {
    name = "ewm-screenshot";
    runtimeInputs = with pkgs; [ grim slurp wl-clipboard libnotify coreutils ];
    text = ''
      area=()
      if [ "''${1:-}" = area ]; then area=(-g "$(slurp)"); fi
      mkdir -p ~/Pictures
      file=~/Pictures/screenshot-$(date +%Y%m%dT%H%M%S).png
      grim "''${area[@]}" "$file"
      wl-copy --type image/png < "$file"
      notify-send -i "$file" "Screenshot saved and copied" "$file"
    '';
  };

  # Settings that belong to this machine and to EWM, loaded after the personal init.el.
  settings = pkgs.writeText "ewm-workstation.el" ''
    ;;; -*- lexical-binding: t -*-
    (setopt ewm-input-config
            '((touchpad :tap t :dwt t :natural-scroll t)
              (keyboard :xkb-layouts "${xkb.layout}" :xkb-variants "${xkb.variant}")))

    ;; Java programs (Burp, Ghidra) keep their old size in a resized window without this.
    (setenv "_JAVA_AWT_WM_NONREPARENTING" "1")

    ;; Start programs without a terminal. Ghidra's launcher goes to the background, and
    ;; closing its terminal would kill it.
    (advice-add 'ewm-launch-xdg-command :around
                (lambda (launch &rest args)
                  (let ((process-connection-type nil)) (apply launch args)))
                '((name . no-terminal)))

    ;; EWM hands copied text to Emacs, except from Java programs: it asks for
    ;; "charset=utf-8" and they offer "charset=UTF-8". So look at the clipboard on paste.
    (defun ewm-workstation-paste ()
      (let ((text (ignore-errors (gui-get-selection 'CLIPBOARD 'UTF8_STRING))))
        (and (stringp text)
             (not (string-empty-p text))
             (not (equal text (car kill-ring)))
             text)))
    (remove-function interprogram-paste-function #'ignore)
    (add-function :override interprogram-paste-function #'ewm-workstation-paste)

    ;; EWM starts Emacs before there is a window, so init.el takes its settings for a
    ;; text terminal. Undo those two.
    ;; The personal settings can have their own mode line in `my/mode-line-format'.
    (setq-default mode-line-format
                  (or (bound-and-true-p my/mode-line-format)
                      (eval (car (get 'mode-line-format 'standard-value)) t)))
    (setq transient-force-single-column nil)

    ;; The machine's name in its own color, in the mode line of the active window.
    (defface ewm-workstation-machine
      '((t :background "#${color}" :foreground "white" :weight bold))
      "Label with the name of this machine.")
    (setq-default mode-line-format
                  (cons '(:eval (when (mode-line-window-selected-p)
                                  (propertize " ${config.networking.hostName} "
                                              'face 'ewm-workstation-machine)))
                        (default-value 'mode-line-format)))

    ;; EWM's own volume and brightness commands show nothing on screen.
    (pcase-dolist (`(,command . ,args)
                   '((ewm-volume-raise "volume" "5%+")
                     (ewm-volume-lower "volume" "5%-")
                     (ewm-volume-mute "volume" "mute")
                     (ewm-mic-mute "microphone" "mute")
                     (ewm-brightness-up "brightness" "5%+")
                     (ewm-brightness-down "brightness" "5%-")))
      (function-put command 'ewm-action `(spawn :command ("${lib.getExe osd}" ,@args))))

    (ewm--define-action ewm-workstation-screenshot
      (spawn :command ("${lib.getExe screenshot}"))
      "Save and copy a picture of the whole screen.")
    (ewm--define-action ewm-workstation-screenshot-area
      (spawn :command ("${lib.getExe screenshot}" "area"))
      "Save and copy a picture of an area picked with the mouse.")
    (define-keymap :keymap ewm-mode-map
      "<Print>" #'ewm-workstation-screenshot
      "S-<Print>" #'ewm-workstation-screenshot-area)

    ;; EWM has sent its keys by now, so send the changed ones.
    (when ewm-mode (ewm--send-intercept-keys))

    ;; The border between two windows side by side is one pixel, too thin to drag.
    (setopt window-divider-default-places 'right-only
            window-divider-default-right-width 6)
    (window-divider-mode 1)

    ;; There is no panel: clock and battery go in the mode line.
    (setq display-time-24hr-format t
          display-time-default-load-average nil)
    (display-time-mode 1)
    (when (and (require 'battery) battery-status-function)
      (display-battery-mode 1))
  '';

  # Services that belong to the EWM session only.
  sessionService = service: lib.recursiveUpdate {
    wantedBy = [ "ewm.service" ];
    partOf = [ "ewm.service" ];
    after = [ "ewm.service" ];
    serviceConfig.Restart = "always";
  } service;
in
{
  # Emacs as window manager (EWM, Wayland). It is selected on the login screen after every
  # boot, whatever was used last. Xfce stays there as a choice, with its own Emacs, for when
  # Emacs does not start.
  imports = [ self.inputs.ewm.nixosModules.default ];

  options.workstation.color = lib.mkOption {
    type = lib.types.strMatching "[0-9a-f]{6}";
    default = "555555";
    description = "Color that tells this machine from the others: mode line label and lock screen in EWM.";
  };

  config = {
    services.displayManager.defaultSession = "ewm";
    # NixOS sets the default through a field that LightDM does not read for Wayland sessions.
    # Without this, LightDM starts the last session used, or Xfce the first time.
    services.displayManager.generic.preStart = lib.mkIf (config.services.displayManager.defaultSession == "ewm")
      (lib.mkAfter ''
        accounts() { ${pkgs.systemd}/bin/busctl call org.freedesktop.Accounts "$@"; }
        user=$(accounts /org/freedesktop/Accounts org.freedesktop.Accounts FindUserByName s gregory | cut -d'"' -f2)
        accounts "$user" org.freedesktop.Accounts.User SetXSession s ewm || true
      '');
    programs.ewm = {
      enable = true;
      package = ewm;
      emacsPackage = pkgs.emacs-pgtk.pkgs.withPackages (e: [ config.programs.ewm.package e.vterm e.ghostel e.consult-ghostel (import ./grammars.nix e) ]);
      extraEmacsArgs = "-l ${settings}";
    };

    # File dialogs in Firefox and other programs. EWM's own list sends them to GNOME, which
    # passes them on to its file manager, and that is not installed. This replaces the list.
    xdg.portal.config.ewm = {
      default = [ "gnome" "gtk" ];
      "org.freedesktop.impl.portal.FileChooser" = [ "gtk" ];
      "org.freedesktop.impl.portal.Access" = [ "gtk" ];
      "org.freedesktop.impl.portal.Notification" = [ "gtk" ];
      "org.freedesktop.impl.portal.Secret" = [ "gnome-keyring" ];
    };

    # A crash ends the session and shows the login screen. The default restarts Emacs in
    # place, without a password, even if the screen was locked.
    systemd.user.services.ewm.serviceConfig.Restart = lib.mkForce "no";

    # Lock on Super+L, after 10 minutes, and before every suspend. EWM suspends when the
    # lid closes; swayidle holds that up until the screen is covered (-w and swaylock -f).
    systemd.user.services.ewm-lock = sessionService {
      description = "Screen lock for the EWM session";
      path = [ pkgs.bash ];
      serviceConfig.ExecStart =
        "${lib.getExe pkgs.swayidle} -w timeout 600 '${lock}' lock '${lock}' before-sleep '${lock}'";
    };

    # Password prompts for system changes. The usual autostart runs before EWM is up and fails.
    systemd.user.services.ewm-polkit-agent = sessionService {
      description = "Password prompts for the EWM session";
      serviceConfig.ExecStart = "${pkgs.polkit_gnome}/libexec/polkit-gnome-authentication-agent-1";
    };

    # Mount USB drives when they are plugged in, with a notification. In other desktops the
    # file manager does this. It also asks for the passphrase of encrypted drives.
    systemd.user.services.ewm-automount = sessionService {
      description = "Automatic mounting of USB drives for the EWM session";
      serviceConfig.ExecStart = "${pkgs.udiskie}/bin/udiskie --automount --notify --no-tray --no-file-manager";
    };

    # The bar itself. It reads levels from a named pipe that ewm-osd writes to.
    systemd.user.services.ewm-osd = sessionService {
      description = "Volume and brightness bar for the EWM session";
      path = [ pkgs.coreutils ];
      script = ''
        rm -f "$RUNTIME_DIRECTORY/bar"
        mkfifo "$RUNTIME_DIRECTORY/bar"
        exec ${lib.getExe pkgs.wob} -c ${osdStyle} 0<>"$RUNTIME_DIRECTORY/bar"
      '';
      serviceConfig.RuntimeDirectory = "ewm-osd";
    };

    # Sound otherwise starts on first use, and the first press of a volume key gets lost.
    systemd.user.services.wireplumber.wantedBy = [ "ewm.service" ];

    environment.systemPackages = with pkgs; [
      xwayland-satellite # X11 programs such as Burp and Ghidra
      brightnessctl # brightness keys
      swaylock
      wl-clipboard
      grim # screenshots, with slurp to select a region
      slurp
      udiskie # udiskie-umount, before unplugging a drive
      # No tray for the network applet, so an entry in the launcher (Super+D).
      (makeDesktopItem {
        name = "nmtui";
        desktopName = "Network";
        exec = "xfce4-terminal --disable-server -T Network -x nmtui";
        categories = [ "Network" ];
      })
    ];
  };
}
