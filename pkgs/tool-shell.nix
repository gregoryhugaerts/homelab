# A command that opens one of the flake's tool shells from any folder: `ctf` or `dfir`.
# With arguments it runs one tool in that shell. The profile keeps the downloaded tools
# (11 GB for ctf) out of Nix's garbage collection.
{ writeShellApplication }: name: writeShellApplication {
  inherit name;
  text = ''
    [ $# -gt 0 ] || set -- zsh
    profile=''${XDG_STATE_HOME:-$HOME/.local/state}/nix/profiles/${name}
    mkdir -p "$(dirname "$profile")"
    exec nix develop "path:$HOME/projects/homelab#${name}" --profile "$profile" -c "$@"
  '';
}
