{ config, lib, ... }:
{
  # Scenario: baseline. Stub with one target to prove the platform works.
  # Add hosts here; keep each container's MemoryMax small (8 GB host).
  # mkDefault so the host (or a debugging session) can raise it without mkForce.
  lab.isolation = lib.mkDefault "full";
  lab.guest.containers = [ "web01" ]; # guests may log in to these (needs lab.guest.enable on the host)

  containers.web01 = {
    autoStart = true;
    privateNetwork = true;
    hostBridge = "br-lab";
    localAddress = "10.77.0.11/24";
    extraFlags = [ "--property=MemoryMax=512M" ];
    config = { ... }: {
      imports = [ ../../modules/container-guest.nix ]; # lets the host guest user ssh in
      # Replies to the attack tunnel (10.77.1.0/24) go back through the host.
      networking.defaultGateway = config.lab.hostAddress;
      services.nginx = {
        enable = true;
        # Without a virtual host nginx listens on nothing.
        virtualHosts."web01" = {
          default = true;
          locations."/".return = "200 'web01 ok'";
          extraConfig = "default_type text/plain;";
        };
      };
      networking.firewall.allowedTCPPorts = [ 80 ];
      system.stateVersion = "25.11";
    };
  };
}
