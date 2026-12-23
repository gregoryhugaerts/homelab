#!/usr/bin/env bash
# Start a workstation VM: run-vm.sh <name> [extra QEMU arguments], e.g. run-vm.sh ops-blue1
# The first run builds the disk image and copies it to the state directory; later runs
# boot that disk and never overwrite it.
# Settings: VM_DIR, VM_MEM (MiB), VM_CPUS, VM_DISPLAY.
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
name=${1:-}
if [ -z "$name" ] || [ ! -e "$repo/workstations/$name/hardware/vm.nix" ]; then
  echo "usage: run-vm.sh <name> [QEMU arguments]" >&2
  echo "VMs:" >&2
  (cd "$repo/workstations" && ls -d ./*/hardware/vm.nix | cut -d/ -f2) >&2
  exit 1
fi
shift
state=${VM_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/homelab-vm/$name}
ovmf=/usr/share/OVMF # Debian/Parrot package "ovmf"

if [ ! -e "$state/disk.qcow2" ]; then
  mkdir -p "$state"
  # Build from a filtered copy: a path flake is copied whole into the world-readable
  # Nix store. extra/ may hold an installer host key, so it is skipped.
  src=$(mktemp -d)
  trap 'rm -rf "$src"' EXIT
  tar -C "$repo" --exclude=./extra --exclude=./.git --exclude=./result --exclude='*.log' -cf - . | tar -C "$src" -xf -
  image=$(nix --extra-experimental-features 'nix-command flakes' \
    build "path:$src#nixosConfigurations.$name-vm.config.system.build.image" --no-link --print-out-paths)
  cp --reflink=auto "$image"/*.qcow2 "$state/disk.qcow2.new"
  chmod 600 "$state/disk.qcow2.new"
  qemu-img resize "$state/disk.qcow2.new" 60G
  cp "$ovmf/OVMF_VARS_4M.fd" "$state/vars.fd"
  mv "$state/disk.qcow2.new" "$state/disk.qcow2"
fi

# bootindex: always start from the disk. Without it the firmware keeps its own order
# in vars.fd and may try network boot (PXE) first.
exec qemu-system-x86_64 \
  -name "$name" -machine q35,accel=kvm -cpu host \
  -smp "${VM_CPUS:-4}" -m "${VM_MEM:-3072}" \
  -drive if=pflash,format=raw,readonly=on,file="$ovmf/OVMF_CODE_4M.fd" \
  -drive if=pflash,format=raw,file="$state/vars.fd" \
  -drive if=none,id=disk,format=qcow2,discard=unmap,file="$state/disk.qcow2" \
  -device virtio-blk-pci,drive=disk,bootindex=0 \
  -nic user,model=virtio-net-pci \
  -device virtio-vga-gl -display "${VM_DISPLAY:-gtk,gl=on,window-close=off}" \
  -device qemu-xhci -device usb-tablet \
  -audiodev pipewire,id=snd -device intel-hda -device hda-duplex,audiodev=snd \
  -device virtio-rng-pci -device virtio-balloon \
  "$@"
