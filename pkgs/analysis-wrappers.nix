# Suricata and Volatility as you use them at a prompt. Both expect to be installed in /etc
# and /usr, and fail from the read-only Nix store. Used by modules/roles/blue.nix and the
# dfir shell (dfir-tools.nix). Your own -c and -s still work and win.
{ lib, writeShellScriptBin, symlinkJoin, suricata, volatility3 }:
let
  # The programs in `bin` replace those of `package`; the rest of it stays.
  wrap = package: bin: symlinkJoin {
    inherit (package) name meta;
    paths = bin ++ [ package ];
  };
in
{
  # Without -c it looks for /etc/suricata/suricata.yaml, which does not exist here. The two
  # other settings point to files in /etc and /var as well.
  suricata = wrap suricata [
    (writeShellScriptBin "suricata" ''
      for arg in "$@"; do
        case "$arg" in
          -c* | --build-info | --list-* | -V | -h | --help) exec ${lib.getExe' suricata "suricata"} "$@" ;;
        esac
      done
      etc=${suricata}/etc/suricata
      exec ${lib.getExe' suricata "suricata"} -c "$etc/suricata.yaml" \
        --set threshold-file="$etc/threshold.config" --set detect.sgh-mpm-caching=no "$@"
    '')
  ];

  # For a Windows image it downloads the symbols that fit and saves them next to its own code.
  # On a read-only file system it stops there, instead of trying the next folder.
  volatility3 = wrap volatility3 (map
    (name: writeShellScriptBin name ''
      exec ${lib.getExe' volatility3 name} -s "''${XDG_CACHE_HOME:-$HOME/.cache}/volatility3/symbols" "$@"
    '') [ "vol" "volshell" ]);
}
