{ lib, pkgs, ... }:
{
  # Shared by every workstation, whatever its role: desktop, shell, editor and
  # network. No hardware, no role-specific tools and no secrets.
  # Personal settings (Emacs, git) are kept outside this repo; this module only
  # installs the programs.
  imports = [ ./ewm.nix ./firefox.nix ./org-protocol.nix ./theme.nix ];

  nix.settings.experimental-features = [ "nix-command" "flakes" ];
  nix.settings.auto-optimise-store = true;
  # Packages that cache.nixos.org lacks, mainly EWM. GitHub builds them after a push to the
  # public repo (.github/workflows/laptop.yml), so they don't have to be compiled here.
  nix.settings.substituters = [ "https://gregory-homelab.cachix.org" ];
  nix.settings.trusted-public-keys = [ "gregory-homelab.cachix.org-1:B6oZZZNeEUs8/nTHQ0OlY+G7KJ/SEoDUTf3M4UmrVug=" ];

  time.timeZone = "Europe/Brussels";
  i18n.defaultLocale = "en_US.UTF-8";

  # Belgian keyboard on the console, the login screen and the desktop.
  console.useXkbConfig = true;
  services.xserver = {
    enable = true;
    xkb.layout = "be";
    # Xfce: light enough for 8 GB, floating windows. Defaults are in ./xfce and only
    # apply until a setting is changed in the desktop itself.
    desktopManager.xfce.enable = true;
    displayManager.lightdm.enable = true;
  };
  environment.etc."xdg/xfce4/xfconf/xfce-perchannel-xml".source = ./xfce;

  services.pipewire = {
    enable = true;
    pulse.enable = true;
    alsa.enable = true;
  };
  security.rtkit.enable = true;
  networking.networkmanager.enable = true;

  # Outbound only: no sshd and no open ports, except for the notes on the laptop
  # (./notes-sync.nix, over Tailscale). Tailscale is installed but not joined;
  # joining is a manual `sudo tailscale up --accept-routes`.
  networking.firewall.enable = true;
  services.tailscale = {
    enable = true;
    useRoutingFeatures = "client";
  };

  users.users.gregory = {
    isNormalUser = true;
    uid = 1000;
    extraGroups = [ "wheel" "networkmanager" ];
    shell = pkgs.zsh;
    # No password here: this repo is public. The hardware file decides how the
    # first login works.
  };

  programs.zsh = {
    enable = true;
    autosuggestions.enable = true;
    syntaxHighlighting.enable = true;
    interactiveShellInit = ''
      eval "$(${lib.getExe pkgs.atuin} init zsh)"
    '';
  };
  # An empty .zshrc, only if there is none: without it zsh starts with a questionnaire.
  systemd.user.tmpfiles.users.gregory.rules = [ "f %h/.zshrc 0644 - - -" ];
  programs.starship.enable = true;
  programs.direnv.enable = true; # includes nix-direnv
  programs.git.enable = true;
  # Runs prebuilt binaries that npm and uv download (portfolio site, Python tools).
  programs.nix-ld.enable = true;

  fonts.packages = [
    pkgs.jetbrains-mono
    pkgs.hack-font
    pkgs.nerd-fonts.symbols-only # icons in Emacs; without it, Emacs stays plain text
  ];

  environment.systemPackages = with pkgs; [
    # The terminals vterm and ghostel have a native module, so they come from nixpkgs. The
    # other Emacs packages are installed by init.el.
    (emacs-gtk.pkgs.withPackages (e: [ e.vterm e.ghostel e.consult-ghostel (import ./grammars.nix e) ]))
    greybird # dark GTK and window theme used in ./xfce
    elementary-xfce-icon-theme
    xfce4-whiskermenu-plugin
    atuin
    curl
    dig
    fd
    file
    gh
    htop
    jq
    neovim
    nodejs
    python3
    ripgrep
    snapshot # camera app, "Camera" in the menu
    tmux
    unzip
    uv
  ];
}
