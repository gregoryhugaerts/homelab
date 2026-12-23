{ pkgs, ... }:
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
