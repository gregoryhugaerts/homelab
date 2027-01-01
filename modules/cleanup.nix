{ config, lib, pkgs, ... }:
let
  cfg = config.cleanup;
  profile = "/nix/var/nix/profiles/system";

  prune = pkgs.writeShellApplication {
    name = "prune-generations";
    runtimeInputs = [ config.nix.package pkgs.coreutils pkgs.jq ];
    text = ''
      profile=${profile}
      keep=${toString cfg.keep}
      current=$(readlink "$profile")
      booted=$(readlink -f /run/booted-system || true)

      declare -A seen
      drop=()
      n=0
      while read -r id; do
        link=$profile-$id-link
        n=$((n + 1))
        # A lab host switches between scenarios. The newest generation of each one stays,
        # however old it is: switching back then finds nearly everything in the store.
        scenario=$(jq -r '.scenario // empty' "$link/etc/lab-ctl/conf.json" 2>/dev/null || true)
        newest=
        if [ -n "$scenario" ] && [ -z "''${seen[$scenario]-}" ]; then
          seen[$scenario]=1
          newest=1
        fi
        if [ "$n" -le "$keep" ] || [ -n "$newest" ] \
          || [ "''${link##*/}" = "$current" ] || [ "$(readlink -f "$link")" = "$booted" ]; then
          continue
        fi
        drop+=("$id")
      done < <(for l in "$profile"-*-link; do l=''${l%-link}; echo "''${l##*-}"; done | sort -rn)

      echo "$n generations, removing ''${#drop[@]}: ''${drop[*]}"
      if [ "''${1-}" = --dry-run ]; then exit 0; fi
      if [ "''${#drop[@]}" -gt 0 ]; then
        nix-env --profile "$profile" --delete-generations "''${drop[@]}"
      fi
      # Otherwise the boot menu keeps offering systems that are about to disappear. Every time,
      # in case the previous run was cut off here. The default stays what it was.
      "$profile/bin/switch-to-configuration" boot
    '';
  };
in
{
  # Once a week: remove old NixOS generations, then everything in the store that nothing uses
  # any more. By count and not by age: nix.gc's --delete-older-than leaves nothing to roll back
  # to on a machine that has not been changed for a while.
  options.cleanup.keep = lib.mkOption {
    type = lib.types.ints.positive;
    default = 10;
    description = "How many of the newest generations stay.";
  };

  config = {
    nix.gc = {
      automatic = true;
      dates = "weekly";
      randomizedDelaySec = "15min";
    };
    systemd.services.nix-gc = {
      # If this fails, nothing is collected.
      preStart = "${prune}/bin/prune-generations";
      serviceConfig = {
        # Not during a scenario switch from the admin page or a nixos-rebuild.
        ExecCondition = pkgs.writeShellScript "no-switch-running" ''
          ! ${config.systemd.package}/bin/systemctl is-active --quiet \
            lab-switch.service nixos-rebuild-switch-to-configuration.service
        '';
        # A missed run is made up for after boot, when somebody may be working.
        CPUWeight = 20;
        IOWeight = 20;
      };
    };
    environment.systemPackages = [ prune ]; # prune-generations --dry-run
  };
}
