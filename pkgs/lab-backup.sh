# lab-backup: mount the backup drive, back up this laptop and the lab host, unmount.
# The work is done by pkgs/lab-backup-restic.sh, which asks for the passphrase and tests a restore.
#
#   lab-backup          the laptop and the lab host
#   lab-backup laptop   the laptop only, for when the lab host is off

die() { echo "lab-backup: $*" >&2; exit 1; }

repo=${LAB_REPO:-$HOME/projects/homelab}
host=${LAB_BACKUP_HOST:-lab-blue1}
drive=/dev/disk/by-label/${LAB_BACKUP_LABEL:-$USER}

case "${1:-}" in
  "") args=("$host") ;;
  laptop) args=() ;;
  *) die "usage: lab-backup [laptop]" ;;
esac

# Everything that can fail early does so before the passphrase is asked for.
if [ ${#args[@]} -gt 0 ]; then
  ssh -o BatchMode=yes -o ConnectTimeout=5 "$host" true ||
    die "$host does not answer. Without it: lab-backup laptop"
fi
[ -b "$drive" ] || die "the backup drive is not plugged in"

mounted() { findmnt --noheadings --first-only --output TARGET --source "$(realpath "$drive")"; }
if ! target=$(mounted); then
  # The automatic mount may get there first, so only the result counts.
  udisksctl mount --block-device "$drive" >/dev/null || true
  target=$(mounted) || die "the backup drive cannot be mounted"
fi

finish() {
  status=$?
  trap - EXIT
  result="Backup FAILED, see the lines above."
  if [ "$status" -eq 0 ]; then result="Backup passed."; fi
  for _ in 1 2 3 4 5; do
    if udisksctl unmount --block-device "$drive" >/dev/null 2>&1; then
      echo "$result The drive is unmounted, you can unplug it."
      exit "$status"
    fi
    sleep 1
  done
  echo "$result The drive is still in use and NOT unmounted: do not unplug it."
  exit $((status ? status : 1))
}
trap finish EXIT

# The script would start a new, empty backup if there is none.
[ -e "$target/homelab-backup/config" ] || die "no backup found in $target/homelab-backup"

# Claude's notes on this project are outside the folders that are backed up.
notes=$HOME/.claude/projects/${repo//\//-}/memory
if [ -d "$notes" ] && [ -d "$repo-private" ]; then
  rsync -a --delete "$notes/" "$repo-private/claude-memory/"
fi

# "| cat" waits for the last line of the script's log before the result is printed.
LAB_BACKUP_REPO=$target/homelab-backup "$repo/pkgs/lab-backup-restic.sh" "${args[@]}" | cat
