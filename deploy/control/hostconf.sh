#!/bin/bash
# Daily host configuration backup for mtpanel-hostconf.service (design 1.2, 13.1).
#
#   tar(/etc/amnezia/amneziawg, /etc/mtpanel without master.key, /etc/caddy) -> zstd -> age
#   -> BACKUPS_DIR/TIMESTAMP-hostconf.tar.zst.age
#
# Runs as root: the AmneziaWG config holds the hub's private key. The archive is encrypted to
# the age PUBLIC recipients of [backup] age_recipients in the panel config. The plaintext archive
# exists only inside the pipe, never on disk, and the script refuses to run without at least one
# valid recipient. The master key is excluded on purpose: it is kept offline (design 11.5);
# any file whose name CONTAINS master.key is left out, so copies such as master.key.old, a
# backup-master.key or the installer's temporary .master.key.XXXXXX (left behind if it was killed)
# cannot slip in. The unit also hides /etc/mtpanel/master.key at the mount level.
#
# The result is written under a temporary name and renamed when complete, so mtpanel-upload
# (which only looks at *.age) never sees a partial file. Local rotation of old files is the
# job of the panel's backup rotation; this script never deletes finished backups.
#
# Environment overrides (tests and non-standard layouts): MTPANEL_CONFIG, MTPANEL_BACKUPS_DIR,
# MTPANEL_FS_ROOT (the directory that holds etc/, default /).
set -euo pipefail
umask 0027

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
# shellcheck source=lib.sh
. "$SCRIPT_DIR/lib.sh"
MTPANEL_PROG=mtpanel-hostconf

CONFIG=${MTPANEL_CONFIG:-/etc/mtpanel/mtpanel.toml}
BACKUPS_DIR=${MTPANEL_BACKUPS_DIR:-/var/lib/mtpanel/backups}
FS_ROOT=${MTPANEL_FS_ROOT:-/}

SOURCES=(etc/amnezia/amneziawg etc/mtpanel etc/caddy)

for cmd in python3 tar zstd age; do
  need_cmd "$cmd"
done
[ -d "$BACKUPS_DIR" ] || die "backups directory $BACKUPS_DIR does not exist"
for src in "${SOURCES[@]}"; do
  [ -d "$FS_ROOT/$src" ] || die "/$src does not exist; refusing to write an incomplete host backup"
done

recipients=$(toml_get "$CONFIG" backup age_recipients || true)
age_args=()
while IFS= read -r recipient; do
  [ -n "$recipient" ] || continue
  [[ $recipient =~ ^age1[a-z0-9]{58}$ ]] || die "[backup] age_recipients contains an invalid age public key"
  age_args+=(-r "$recipient")
done <<<"$recipients"
[ "${#age_args[@]}" -gt 0 ] || die "no age recipients in [backup] age_recipients of $CONFIG; refusing to write an unencrypted backup"

name="$(utc_stamp)-hostconf.tar.zst.age"
final="$BACKUPS_DIR/$name"
part="$BACKUPS_DIR/.$name.part"
[ ! -e "$final" ] || die "$name already exists; refusing to overwrite it"

cleanup() {
  rm -f -- "$part"
}
trap cleanup EXIT

tar --create --file=- --directory="$FS_ROOT" --numeric-owner --sort=name \
  --exclude='*master.key*' "${SOURCES[@]}" |
  zstd --quiet --threads=1 -10 |
  age "${age_args[@]}" >"$part"

[ -s "$part" ] || die "encrypted archive is empty"
mv -- "$part" "$final"
trap - EXIT
log "wrote $name ($(wc -c <"$final") bytes)"
