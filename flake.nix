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
    # Emacs as window manager, a second desktop on the workstations (modules/workstation/ewm.nix).
    ewm = {
      url = "github:ezemtsov/ewm";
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
      # Machines named lab-* run scenarios; the others (ops-*) are workstations.
      dirNames = path:
        builtins.attrNames
          (lib.filterAttrs (_: type: type == "directory") (builtins.readDir path));

      labHosts = lib.filter (lib.hasPrefix "lab-") (dirNames ./hosts);
      workstationHosts = lib.subtractLists labHosts (dirNames ./hosts);
      scenarios = dirNames ./scenarios;

      # One NixOS system per (lab host, scenario) pair, named "<host>-<scenario>".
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

      # Workstations have no scenarios. Each file in hosts/<name>/hardware is
      # something the workstation runs on; the system is named "<name>-<hardware>".
      mkWorkstation = { name, hardware }:
        nixpkgs.lib.nixosSystem {
          specialArgs = { inherit self; };
          modules = [
            ./hosts/${name}
            ./hosts/${name}/hardware/${hardware}.nix
          ];
        };
      workstations = lib.listToAttrs (lib.concatMap
        (name: map
          (file:
            let hardware = lib.removeSuffix ".nix" file; in {
              name = "${name}-${hardware}";
              value = mkWorkstation { inherit name hardware; };
            })
          (builtins.attrNames (builtins.readDir ./hosts/${name}/hardware)))
        workstationHosts);
    in
    {
      nixosConfigurations = lib.listToAttrs (lib.concatMap
        (host: map
          (scenario: {
            name = "${host}-${scenario}";
            value = mkLab { inherit host scenario; };
          })
          scenarios)
        labHosts) // workstations // {
        # Headless installer ISO: sshd on, your key baked in. Build: nix build .#installer-iso
        installer = nixpkgs.lib.nixosSystem {
          inherit system;
          modules = [
            "${nixpkgs}/nixos/modules/installer/cd-dvd/installation-cd-minimal.nix"
            ./installer.nix
          ];
        };
      };

      packages.${system} = {
        installer-iso = self.nixosConfigurations.installer.config.system.build.isoImage;

        # What GitHub uploads to the public Cachix cache (.github/workflows/laptop.yml): both
        # Emacs builds, with EWM and the terminals, exactly as the laptop uses them. A fixed
        # list, so nothing unfree ends up there. claude-agent-acp doesn't qualify: it contains
        # Claude Code.
        laptop-cache =
          let laptop = self.nixosConfigurations.ops-blue1-laptop; in
          laptop.pkgs.linkFarmFromDrvs "laptop-cache"
            ([ laptop.config.programs.ewm.emacsPackage ]
              ++ lib.filter (p: lib.hasPrefix "emacs-gtk3-with-packages" (lib.getName p))
                laptop.config.environment.systemPackages);
      };

      # The room command against a real OpenVPN server, in two small VMs: nix build .#checks.x86_64-linux.room
      checks.${system}.room =
        nixpkgs.legacyPackages.${system}.testers.runNixOSTest ./tests/room.nix;

      # CTF and TryHackMe tools on demand, nothing installed: nix develop .#ctf -c zsh
      devShells.${system}.ctf =
        let
          pkgs = import nixpkgs {
            inherit system;
            config.allowUnfreePredicate = pkg:
              lib.elem (lib.getName pkg) [ "burpsuite" "wpscan" ];
          };
        in
        pkgs.mkShellNoCC {
          name = "ctf";
          # One merged directory instead of a package list: mkShell would otherwise put
          # the libraries of every Python tool on PYTHONPATH, which breaks some of them.
          packages = [
            (pkgs.buildEnv {
              name = "ctf-tools";
              paths = import ./pkgs/ctf-tools.nix pkgs;
              pathsToLink = [ "/bin" "/share" ];
              ignoreCollisions = true;
            })
          ];
          SECLISTS = "${pkgs.seclists}/share/wordlists/seclists";
          ROCKYOU = "${pkgs.rockyou}/share/wordlists/rockyou.txt";
          OCL_ICD_VENDORS = "${pkgs.pocl}/etc/OpenCL/vendors"; # hashcat on the CPU
        };
    };
}
