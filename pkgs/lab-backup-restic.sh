#!/usr/bin/env bash
# Encrypted backup of the lab to an external drive, plus a test restore.
# Erases nothing on the drive: it only adds a restic repository in one folder.
#
#   pkgs/lab-backup-restic.sh              back up this laptop, check, test restore
#   pkgs/lab-backup-restic.sh admin@<lab>  the same, plus /persist from the lab host
#   LAB_BACKUP_REPO=/path/to/repo    override the repository location
#
# The passphrase is asked for once, kept in this process only and never written to disk.
set -euo pipefail
umask 077

repo="${LAB_BACKUP_REPO:-/media/$USER/$USER/homelab-backup}"
lab="${1:-}"
log="${LAB_BACKUP_LOG:-$HOME/.local/state/lab-backup.log}"
sources=("$HOME/.ssh" "$HOME/.gitconfig" "$HOME/.emacs.d" "$HOME/.authinfo" "$HOME/Org" "$HOME/projects")
# The installer ISO can be rebuilt with: nix build .#installer-iso
excludes=(--exclude "$HOME/projects/lab-installer.iso")
# Emacs: compiled code and lock files are recreated, and EAF is an unmodified git clone (600 MB):
#   git clone https://github.com/emacs-eaf/emacs-application-framework ~/.emacs.d/site-lisp/emacs-application-framework
excludes+=(--exclude "$HOME/.emacs.d/eln-cache" --exclude "$HOME/.emacs.d/var/lock-files"
  --exclude "$HOME/.emacs.d/site-lisp/emacs-application-framework")
# Skipped when comparing: the excludes above, and history files a running Emacs keeps rewriting.
compare_skip=(--exclude lab-installer.iso --exclude eln-cache --exclude lock-files
  --exclude emacs-application-framework --exclude savehist.el --exclude recentf-save.el)

# Runs as root on the lab host and writes a tar of /persist to stdout. Changes nothing under
# /persist. The SIEM databases go through SQLite's backup call, because the SIEM may be writing
# to them; those copies sit in /run (memory) until the tar is done.
host_script='
set -euo pipefail
umask 077
tmp=$(mktemp -d /run/lab-backup.XXXXXX)
trap "rm -rf $tmp" EXIT
mkdir "$tmp/lab-backup"
py=$(ls -d /nix/store/*-python3-3.*/bin/python3 | head -n1)
"$py" - "$tmp/lab-backup" <<PY
import glob, sqlite3, sys
paths = glob.glob("/persist/lab/state/*/var/lib/nixos-containers/siem/var/lib/private/mini-siem/database.db")
if not paths:
    sys.exit("no SIEM database found")
for p in paths:
    src = sqlite3.connect("file:" + p + "?mode=ro", uri=True)
    dst = sqlite3.connect(sys.argv[1] + "/siem-" + p.split("/")[4] + ".db")
    src.backup(dst)
    dst.close()
PY
{
  cd "$tmp" && sha256sum lab-backup/*.db
  cd / && find persist/etc persist/guests persist/siem persist/var/lib/tailscale/tailscaled.state \
    persist/var/lib/lab-ctl -type f -exec sha256sum {} +
} > "$tmp/SHA256SUMS"
mv "$tmp/SHA256SUMS" "$tmp/lab-backup/"
# Exit code 1 only means that a log grew while it was being read.
tar --create --file=- --numeric-owner --warning=no-file-changed --warning=no-file-ignored \
  --exclude="persist/lab/state/*/mini-siem/database.db" -C "$tmp" lab-backup -C / persist || [ $? -eq 1 ]
'

die() { echo "error: $*" >&2; exit 1; }

restic="$(command -v restic || true)"
if [ -z "$restic" ]; then
  restic="$(nix --extra-experimental-features 'nix-command flakes' \
    build --no-link --print-out-paths nixpkgs#restic)/bin/restic"
fi

# An unplugged drive must not turn into a "backup" on the laptop's own disk.
parent="$(dirname "$repo")"
[ -d "$parent" ] || die "$parent does not exist. Is the drive plugged in and mounted?"
if [ -z "${LAB_BACKUP_ANY_DISK:-}" ]; then
  dev="$(findmnt -nvo SOURCE -T "$parent")"
  lsblk -nso TRAN "$dev" 2>/dev/null | grep -qw usb || die "$parent is on $dev, which is not a USB drive"
fi

if [ -e "$repo/config" ]; then
  read -rsp "Backup passphrase: " RESTIC_PASSWORD; echo
else
  echo "New backup in $repo"
  echo "Without this passphrase the backup cannot be opened. Keep a copy off this laptop."
  read -rsp "Choose a passphrase: " RESTIC_PASSWORD; echo
  read -rsp "Repeat it: " again; echo
  [ "$RESTIC_PASSWORD" = "$again" ] || die "the passphrases differ, nothing was written"
  [ "${#RESTIC_PASSWORD}" -ge 12 ] || die "use at least 12 characters, nothing was written"
fi
export RESTIC_PASSWORD RESTIC_REPOSITORY="$repo"

mkdir -p "$(dirname "$log")"
exec > >(tee "$log") 2>&1
date '+started %F %T'

[ -e "$repo/config" ] || "$restic" init
"$restic" backup --tag laptop "${excludes[@]}" "${sources[@]}"

echo "Checking all stored data"
"$restic" check --read-data

echo "Test restore"
# In memory, so the restored keys never touch the disk.
tmp="$(mktemp -d /dev/shm/lab-restore.XXXXXX)"
trap 'rm -rf "$tmp"' EXIT
"$restic" restore latest --tag laptop --target "$tmp"
for s in "${sources[@]}"; do
  diff -r --no-dereference "${compare_skip[@]}" "$s" "$tmp$s" ||
    die "the restored copy of $s differs from the original"
  echo "restored copy matches: $s"
done

if [ -n "$lab" ]; then
  echo "Backing up /persist from $lab"
  export host_script lab
  "$restic" backup --tag host --stdin-filename lab-persist.tar --stdin-from-command -- \
    bash -c 'env -u RESTIC_PASSWORD ssh -o BatchMode=yes "$lab" "sudo -n bash -s" <<<"$host_script"'

  echo "Checking all stored data"
  "$restic" check --read-data

  echo "Test restore of the host backup"
  mkdir "$tmp/host"
  "$restic" dump --tag host latest lab-persist.tar | tar --extract --no-same-owner -C "$tmp/host"
  (cd "$tmp/host" && sha256sum --check --quiet lab-backup/SHA256SUMS) ||
    die "restored host files differ from the originals"
  echo "restored host files match: $(wc -l < "$tmp/host/lab-backup/SHA256SUMS") files"
  python3 - "$tmp"/host/lab-backup/*.db <<'PY'
import os, sqlite3, sys
for p in sys.argv[1:]:
    c = sqlite3.connect(p)
    state = c.execute("pragma integrity_check").fetchone()[0]
    tables = [t for (t,) in c.execute("select name from sqlite_master where type='table'")]
    rows = sum(c.execute(f'select count(*) from "{t}"').fetchone()[0] for t in tables)
    print(f"{os.path.basename(p)}: {state}, {len(tables)} tables, {rows} rows")
    if state != "ok":
        sys.exit(1)
PY
fi

"$restic" snapshots
sync
date '+OK, backup and test restore passed %F %T'
