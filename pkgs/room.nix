# `room`: target, VPN, scan, listener, notes folder and screenshots for one CTF room.
# Run `room help`. Needs the `ctf` and `dfir` commands (pkgs/tool-shell.nix) for the tools.
{ writeShellApplication, coreutils, gnugrep, grim, iproute2, jq, maim, openvpn, python3, slurp, xdg-utils }:
writeShellApplication {
  name = "room";
  # sudo is not here: it only works as the system's own setuid copy.
  runtimeInputs = [ coreutils gnugrep grim iproute2 jq maim openvpn python3 slurp xdg-utils ];
  text = ''
    template=${./room-flake.nix}
  '' + builtins.readFile ./room.sh;
}
