{ pkgs, ... }:
{
  # Other programs take their colors from the Emacs theme. Emacs writes them to files in the
  # home folder at every theme change (app-theme.el in my personal settings, not in this
  # repo); this installs what can read them. Without it, programs keep their own colors.
  environment.systemPackages = [
    pkgs.adw-gtk3 # GTK theme that Emacs changes the colors of
    pkgs.glib # gsettings, to tell running programs about a new theme
  ];
  # Qt programs (Wireshark, DB Browser). Installs qt5ct and qt6ct; "qt5ct" selects both.
  qt = {
    enable = true;
    platformTheme = "qt5ct";
  };
}
