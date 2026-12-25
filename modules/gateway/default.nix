{ config, lib, ... }:
let
  cfg = config.gateway;
in
{
  # Router and firewall between the home network and the lab:
  #
  #   home network -- [wan] this machine [lan] -- lab (10.78.0.0/24)
  #
  #  - Lab to internet: allowed, behind NAT.
  #  - Lab to home network: dropped and logged.
  #  - Home network to lab: only Tailscale's UDP port on the lab host.
  #  - This machine: SSH from the home side only. The lab side gets DHCP, DNS and ping, so
  #    a hacked lab machine finds no login to attack here.
  #
  # The ruleset below is complete. The NixOS firewall is off, so that every rule is in one place.
  imports = [ ./suricata.nix ];

  options.gateway = {
    wan = lib.mkOption {
      type = lib.types.str;
      default = "wan0";
      description = "Interface to the home network. Gets its address from the router there.";
    };
    lan = lib.mkOption {
      type = lib.types.str;
      default = "lan0";
      description = "Interface to the lab.";
    };
    labHost = {
      name = lib.mkOption {
        type = lib.types.str;
        default = "lab-blue1";
        description = "Host name the lab host sends with its DHCP request.";
      };
      address = lib.mkOption {
        type = lib.types.str;
        default = "10.78.0.10";
        description = "Fixed address handed to the lab host.";
      };
    };
  };

  config = {
    networking = {
      useNetworkd = true;
      useDHCP = false;
      firewall.enable = false;
      nftables.enable = true;
    };

    systemd.network = {
      networks."10-wan" = {
        matchConfig.Name = cfg.wan;
        networkConfig = {
          DHCP = "ipv4";
          IPv6AcceptRA = false;
          LinkLocalAddressing = "no";
        };
        dhcpV4Config.UseDNS = false; # see dnsmasq
      };
      networks."10-lan" = {
        matchConfig.Name = cfg.lan;
        address = [ "10.78.0.1/24" ];
        networkConfig = {
          ConfigureWithoutCarrier = true; # the lab host may be off
          IPv6AcceptRA = false;
          LinkLocalAddressing = "no";
        };
        linkConfig.RequiredForOnline = false;
      };
      wait-online.extraArgs = [ "--interface=${cfg.wan}" ];
    };

    boot.kernel.sysctl = {
      "net.ipv4.ip_forward" = 1;
      # IPv4 only. IPv6 would need its own rules for "the home network", because its
      # addresses there are public ones.
      "net.ipv6.conf.all.forwarding" = 0;
      "net.ipv4.conf.all.rp_filter" = 1;
      "net.ipv4.conf.default.rp_filter" = 1;
      "net.ipv4.conf.all.accept_redirects" = 0;
      "net.ipv4.conf.default.accept_redirects" = 0;
      "net.ipv4.conf.all.send_redirects" = 0;
      "net.ipv4.conf.default.send_redirects" = 0;
    };

    networking.nftables.tables.gateway = {
      family = "inet";
      content = ''
        # Every address that is not on the internet. The home network is one of these, so
        # the rules keep working when it gets another range, and it need not be written here.
        set not_internet {
          type ipv4_addr
          flags interval
          elements = {
            0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16,
            172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3
          }
        }

        chain input {
          type filter hook input priority filter; policy drop;
          iifname "lo" accept
          ct state vmap { established : accept, related : accept, invalid : drop }
          icmp type echo-request limit rate 10/second accept
          iifname "${cfg.lan}" udp dport { 53, 67 } accept
          iifname "${cfg.lan}" tcp dport 53 accept
          iifname "${cfg.wan}" udp sport 67 udp dport 68 accept
          iifname "${cfg.wan}" ip saddr @not_internet tcp dport 22 accept
        }

        chain forward {
          type filter hook forward priority filter; policy drop;
          ct state vmap { established : accept, related : accept, invalid : drop }
          iifname "${cfg.lan}" ip saddr != 10.78.0.0/24 counter drop
          iifname "${cfg.lan}" ip daddr @not_internet limit rate 5/minute log prefix "lab-to-home: "
          iifname "${cfg.lan}" ip daddr @not_internet counter drop
          iifname "${cfg.lan}" oifname "${cfg.wan}" meta nfproto ipv4 accept
          # Lets a machine at home reach the lab host's Tailscale directly instead of through
          # Tailscale's relays. It needs a route to 10.78.0.0/24, see INSTALL.org.
          iifname "${cfg.wan}" oifname "${cfg.lan}" ip saddr @not_internet ip daddr ${cfg.labHost.address} udp dport 41641 accept
        }

        chain postrouting {
          type nat hook postrouting priority srcnat; policy accept;
          oifname "${cfg.wan}" ip saddr 10.78.0.0/24 masquerade
        }
      '';
    };

    services.resolved.enable = false;
    services.dnsmasq = {
      enable = true;
      settings = {
        interface = cfg.lan;
        bind-dynamic = true;
        # Not the DNS server of the home router: it knows the names of the devices at home.
        no-resolv = true;
        server = [ "9.9.9.9" "149.112.112.112" ];
        domain-needed = true;
        bogus-priv = true;
        dhcp-authoritative = true;
        dhcp-range = [ "10.78.0.100,10.78.0.199,12h" ];
        # By name, so that no hardware address ends up in the public repo.
        dhcp-host = [ "${cfg.labHost.name},${cfg.labHost.address}" ];
      };
    };
  };
}
