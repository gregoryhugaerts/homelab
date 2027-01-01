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
      # Machines named lab-* run scenarios. The others don't: workstations (ops-*) and the
      # firewall (net-*).
      dirNames = path:
        builtins.attrNames
          (lib.filterAttrs (_: type: type == "directory") (builtins.readDir path));

      labHosts = lib.filter (lib.hasPrefix "lab-") (dirNames ./hosts);
      otherHosts = lib.subtractLists labHosts (dirNames ./hosts);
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

      # Each file in hosts/<name>/hardware is something the machine runs on; the system is
      # named "<name>-<hardware>".
      mkHost = { name, hardware }:
        nixpkgs.lib.nixosSystem {
          specialArgs = { inherit self; };
          modules = [
            ./hosts/${name}
            ./hosts/${name}/hardware/${hardware}.nix
          ];
        };
      others = lib.listToAttrs (lib.concatMap
        (name: map
          (file:
            let hardware = lib.removeSuffix ".nix" file; in {
              name = "${name}-${hardware}";
              value = mkHost { inherit name hardware; };
            })
          (builtins.attrNames (builtins.readDir ./hosts/${name}/hardware)))
        otherHosts);
    in
    {
      nixosConfigurations = lib.listToAttrs (lib.concatMap
        (host: map
          (scenario: {
            name = "${host}-${scenario}";
            value = mkLab { inherit host scenario; };
          })
          scenarios)
        labHosts) // others // {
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
      checks.${system} = {
        room = nixpkgs.legacyPackages.${system}.testers.runNixOSTest ./tests/room.nix;
        # The lab firewall between a home network and a lab host with the SIEM, in three VMs.
        firewall = nixpkgs.legacyPackages.${system}.testers.runNixOSTest (import ./tests/firewall.nix self);
        # Stopping, starting and wiping a lab from the admin page, with a reboot in between.
        lab-ctl = nixpkgs.legacyPackages.${system}.testers.runNixOSTest (import ./tests/lab-ctl.nix self);
        # The answer form on the brief: checked on the host, no answers in the page.
        brief = nixpkgs.legacyPackages.${system}.testers.runNixOSTest (import ./tests/brief.nix self);
        # Testing rules on practice labs, with the mystery scenario: nix build .#checks.x86_64-linux.practice
        practice = nixpkgs.legacyPackages.${system}.testers.runNixOSTest (import ./tests/practice.nix self);
        # Which generations the weekly cleanup removes, and that the boot menu follows.
        cleanup = nixpkgs.legacyPackages.${system}.testers.runNixOSTest ./tests/cleanup.nix;
      } // lib.optionalAttrs (import ./guests.nix != { }) {
        # What a guest can do over ssh, in a scenario with and without containers for them.
        # It logs in as the first guest in guests.nix, so it only exists once there is one.
        guest = nixpkgs.legacyPackages.${system}.testers.runNixOSTest (import ./tests/guest.nix self);
      };

      # Disk image for the Raspberry Pi. Has to be built on an ARM machine or with emulation.
      packages.aarch64-linux.net-fw1-image =
        self.nixosConfigurations.net-fw1-pi4.config.system.build.sdImage;

      devShells.${system} = {
        # CTF and TryHackMe tools on demand, nothing installed: nix develop .#ctf -c zsh
        ctf =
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

        # Forensics and detection tools on demand: nix develop .#dfir -c zsh
        dfir =
          let
            pkgs = import nixpkgs {
              inherit system;
              config.allowUnfreePredicate = pkg: lib.getName pkg == "volatility3";
            };
          in
          pkgs.mkShellNoCC {
            name = "dfir";
            packages = [
              # One merged directory, for the same reason as in the ctf shell.
              (pkgs.buildEnv {
                name = "dfir-tools";
                paths = import ./pkgs/dfir-tools.nix pkgs;
                pathsToLink = [ "/bin" "/share" ];
                ignoreCollisions = true;
              })
            ];
          };
      };
    };
}
