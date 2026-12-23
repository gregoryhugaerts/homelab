{ pkgs, ... }:
{
  # CTF role: what `nix develop .#ctf` cannot do from a shell. The tools themselves are
  # in pkgs/ctf-tools.nix. Room VPNs: `sudo openvpn <file>.ovpn`, or import the file in
  # the network menu.
  environment.systemPackages = [ pkgs.openvpn ];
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
