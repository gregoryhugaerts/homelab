{
  # Extra tools for this room, on top of the CTF tools. `room shell` uses this file.
  # flake.lock pins everything on first use, so the same tools come back later.
  # Nix copies this folder to its store, which every user can read: no loot or keys here.
  inputs.homelab.url = "github:gregoryhugaerts/homelab";

  outputs = { homelab, ... }:
    let
      system = "x86_64-linux";
      pkgs = import homelab.inputs.nixpkgs {
        inherit system;
        config.allowUnfree = true;
      };

      # From nixpkgs: https://search.nixos.org/packages, or `nix search nixpkgs <word>`.
      packages = with pkgs; [
        # cewl
        # (python3.withPackages (p: [ p.pwntools p.requests p.pycryptodome ])) # replaces the default python3
        # gitdumper
      ];

      # From GitHub: `nix run nixpkgs#nurl https://github.com/<owner>/<repo>` prints the
      # fetchFromGitHub block with commit and hash. Add the name to the list above.
      gitdumper =
        let
          src = pkgs.fetchFromGitHub {
            owner = "internetwache";
            repo = "GitTools";
            rev = "8fa09eb2412f76a017624b917643dad598964e7e";
            hash = "sha256-cJ9rMHPgqgGuRvCwQ4chNUJfY1QGPJrckeCmzmNvNO8=";
          };
        in
        pkgs.writeShellScriptBin "gitdumper.sh" ''exec bash ${src}/Dumper/gitdumper.sh "$@"'';
    in
    {
      devShells.${system}.default = homelab.devShells.${system}.ctf.overrideAttrs (old: {
        # One merged folder, for the same reason as in the homelab flake (PYTHONPATH).
        nativeBuildInputs = [
          (pkgs.buildEnv {
            name = "room-tools";
            paths = packages;
            pathsToLink = [ "/bin" "/share" ];
            ignoreCollisions = true;
          })
        ] ++ old.nativeBuildInputs;
      });
    };
}
