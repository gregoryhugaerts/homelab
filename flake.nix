{
  description = "Security homelab: NixOS host, impermanent root, switchable scenarios";

  inputs = {
    # Pinned by flake.lock. Swap for a stable branch if you prefer.
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    disko = {
      url = "github:nix-community/disko";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    impermanence.url = "github:nix-community/impermanence";
    sops-nix = {
      url = "github:Mic92/sops-nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    # The SIEM that runs in the lab (modules/platform/siem.nix). Plain source trees, not flakes.
    mini-siem = { url = "github:gregoryhugaerts/mini-siem"; flake = false; };
    mini-siem-frontend = { url = "github:gregoryhugaerts/mini-siem-frontend"; flake = false; };
  };

  outputs = { self, nixpkgs, disko, impermanence, sops-nix, ... }:
    let
      inherit (nixpkgs) lib;
      system = "x86_64-linux";

      # Every directory under hosts/ is a machine, every one under scenarios/ a scenario.
      dirNames = path:
        builtins.attrNames
          (lib.filterAttrs (_: type: type == "directory") (builtins.readDir path));

      hosts = dirNames ./hosts;
      scenarios = dirNames ./scenarios;

      # One NixOS system per (host, scenario) pair, named "<host>-<scenario>".
      # Platform and host config are shared; only ./scenarios/<scenario> changes.
      mkLab = { host, scenario }:
        nixpkgs.lib.nixosSystem {
          inherit system;
          specialArgs = { inherit self; };
          modules = [
            disko.nixosModules.disko
            impermanence.nixosModules.impermanence
            sops-nix.nixosModules.sops
            ./modules/platform
            ./modules/impermanence.nix
            ./modules/secrets.nix
            ./hosts/${host}
            ./scenarios/${scenario}
            { lab.scenario = scenario; }
          ];
        };
    in
    {
      nixosConfigurations = lib.listToAttrs (lib.concatMap
        (host: map
          (scenario: {
            name = "${host}-${scenario}";
            value = mkLab { inherit host scenario; };
          })
          scenarios)
        hosts) // {
        # Headless installer ISO: sshd on, your key baked in. Build: nix build .#installer-iso
        installer = nixpkgs.lib.nixosSystem {
          inherit system;
          modules = [
            "${nixpkgs}/nixos/modules/installer/cd-dvd/installation-cd-minimal.nix"
            ./installer.nix
          ];
        };
      };

      packages.${system}.installer-iso =
        self.nixosConfigurations.installer.config.system.build.isoImage;
    };
}
