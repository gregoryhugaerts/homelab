#!/usr/bin/env bash
# Build something for an ARM machine on an x86 workstation, for example the Raspberry Pi image:
#
#   hosts/build-arm.sh net-fw1-image
#
# The processor is emulated. That normally takes root and a change to the system; here it is
# set up in a namespace of its own, with a separate Nix store, so neither is needed. Most
# packages are downloaded; only what is specific to the machine is built, slowly.
set -euo pipefail

name=${1:?usage: hosts/build-arm.sh <package from packages.aarch64-linux in flake.nix>}
repo=$(cd "$(dirname "$0")/.." && pwd)
work=${ARM_DIR:-$HOME/.local/share/homelab-arm}
mkdir -p "$work/binfmt" "$work/store"

# Statically linked, because it also has to run inside the build sandbox.
nix build --inputs-from "path:$repo" nixpkgs#pkgsStatic.qemu-user --out-link "$work/qemu-user"
qemu=$(readlink -f "$work/qemu-user")/bin/qemu-aarch64

export repo work qemu name
# shellcheck disable=SC2016
out=$(unshare --user --mount --map-root-user bash -euc '
  mount -t binfmt_misc none "$work/binfmt"
  # Recognizes ARM programs by the start of the file. F: load the emulator now, so that it is
  # also there inside the sandbox.
  magic="\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\xb7\x00"
  mask="\xff\xff\xff\xff\xff\xff\xff\x00\xff\xff\xff\xff\xff\xff\x00\xff\xfe\xff\xff\xff"
  printf "%s" ":aarch64:M::$magic:$mask:$qemu:F" > "$work/binfmt/register"
  nix build -L --no-link --print-out-paths --store "$work/store" \
    --option extra-platforms aarch64-linux \
    --option substituters https://cache.nixos.org \
    --option build-users-group "" \
    --option require-drop-supplementary-groups false \
    --option filter-syscalls false \
    "path:$repo#packages.aarch64-linux.$name"
')
# The store is a separate one, so the path starts there.
echo "$work/store$out"
