#!/bin/bash
# Upload age-encrypted backups to GCS for mtpanel-upload.service (design 1.2, 13.1).
#
# Runs as the dedicated mtpanel-upload uid, the only one that may reach the GCE metadata server.
#
# What it does
#   * uploads every regular file *.age from the backups directory with `gcloud storage cp`
#     (names must be plain: letters, digits, dot, dash, underscore; others are skipped);
#   * destination: gs://BUCKET/HOSTNAME/FILENAME. Backup names carry a UTC timestamp and the
#     hostname keeps restore drills on another VM apart, so object names are unique;
#   * remembers what it uploaded in UPLOAD_DIR/uploaded.txt and skips those files next time;
#   * writes UPLOAD_DIR/last.json (see below) after every run, also after a failed one.
# What it never does
#   * delete or overwrite anything, locally or in the bucket (no rm, no gcloud storage rm/mv/
#     rsync; the bucket role is storage.objectCreator);
#   * upload a file that does not start with an age header (plaintext must never leave the VM),
#     or follow a symlink.
#
# The bucket comes from [backup] gcs_bucket in the panel config.
#
# last.json fields: ok (this run), finished_at (unix seconds), uploaded / skipped / failed
# (counts of this run), error (null or a short code: no_bucket, bad_bucket, bad_header,
# gcloud_failed), last_upload_at and last_object (carried over from earlier runs until a new
# object is uploaded). Alert rules read last_upload_at, so a run that has nothing to upload does
# not make an old backup look fresh.
#
# Environment overrides (tests and non-standard layouts): MTPANEL_CONFIG, MTPANEL_BACKUPS_DIR,
# MTPANEL_UPLOAD_DIR, MTPANEL_GCLOUD.
set -euo pipefail
umask 0027
shopt -s nullglob

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
# shellcheck source=lib.sh
. "$SCRIPT_DIR/lib.sh"
MTPANEL_PROG=mtpanel-upload

CONFIG=${MTPANEL_CONFIG:-/etc/mtpanel/mtpanel.toml}
BACKUPS_DIR=${MTPANEL_BACKUPS_DIR:-/var/lib/mtpanel/backups}
UPLOAD_DIR=${MTPANEL_UPLOAD_DIR:-/var/lib/mtpanel-upload}
GCLOUD=${MTPANEL_GCLOUD:-gcloud}
MAX_CONSECUTIVE_FAILURES=3

STATUS="$UPLOAD_DIR/last.json"
LEDGER="$UPLOAD_DIR/uploaded.txt"

uploaded=0
skipped=0
failed=0
error=""
last_object=""
last_upload_at=""

# write_status OK: write last.json atomically from the counters above.
write_status() {
  python3 -I -c '
import json
import sys
import time

path, ok, uploaded, skipped, failed, error, last_object, last_upload_at = sys.argv[1:9]
previous = {}
try:
    with open(path, encoding="utf-8") as fh:
        previous = json.load(fh)
except (OSError, ValueError):
    pass
if not isinstance(previous, dict):
    previous = {}
now = int(time.time())
status = {
    "ok": ok == "true",
    "finished_at": now,
    "uploaded": int(uploaded),
    "skipped": int(skipped),
    "failed": int(failed),
    "error": error or None,
    "last_upload_at": int(last_upload_at) if last_upload_at else previous.get("last_upload_at"),
    "last_object": last_object or previous.get("last_object"),
}
tmp = path + ".tmp"
with open(tmp, "w", encoding="utf-8") as fh:
    json.dump(status, fh)
    fh.write("\n")
' "$STATUS" "$1" "$uploaded" "$skipped" "$failed" "$error" "$last_object" "$last_upload_at"
  mv -f -- "$STATUS.tmp" "$STATUS"
}

fail_early() {
  error=$1
  shift
  log "ERROR: $*"
  write_status false
  exit 1
}

need_cmd python3
need_cmd "$GCLOUD"
[ -d "$UPLOAD_DIR" ] || die "state directory $UPLOAD_DIR does not exist (tmpfiles.d creates it)"
[ -d "$BACKUPS_DIR" ] || die "backups directory $BACKUPS_DIR does not exist"

bucket=$(toml_get "$CONFIG" backup gcs_bucket || true)
bucket=${bucket#gs://}
bucket=${bucket%/}
[ -n "$bucket" ] || fail_early no_bucket "no [backup] gcs_bucket configured in $CONFIG"
[[ $bucket =~ ^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$ ]] || fail_early bad_bucket "[backup] gcs_bucket is not a valid bucket name"

# The trailing newline of `hostname` is removed first: `tr -c` would turn it into an underscore.
host=$(hostname -s 2>/dev/null | tr -d '\n' | tr -c 'A-Za-z0-9._-' '_' || true)
# A real hostname starts with a letter or digit; anything else (empty, ".", "..") becomes "host".
[[ $host =~ ^[A-Za-z0-9] ]] || host=host

touch "$LEDGER"

# Names the panel writes look like 20261006T100000Z-hourly.tar.zst.age. Anything else is not
# ours; in particular gcloud treats * ? [ ] in a path or URL as wildcards, so such names never
# reach it.
name_re='^[A-Za-z0-9][A-Za-z0-9._-]*\.age$'

consecutive=0
for file in "$BACKUPS_DIR"/*.age; do
  name=${file##*/}
  if ! [[ $name =~ $name_re ]]; then
    log "skipping $name: unexpected file name (only letters, digits, dot, dash and underscore)"
    continue
  fi
  if [ -L "$file" ] || [ ! -f "$file" ]; then
    log "skipping $name: not a regular file"
    continue
  fi
  if grep -Fxq -- "$name" "$LEDGER"; then
    skipped=$((skipped + 1))
    continue
  fi
  # An age file starts with "age-encryption.org/v1" (binary) or an ASCII armor line.
  magic=$(head -c 21 -- "$file" | tr -d '\0') || magic=
  if [ "$magic" != "age-encryption.org/v1" ] && [ "${magic:0:11}" != "-----BEGIN " ]; then
    log "ERROR: refusing to upload $name: it does not look like an age file"
    failed=$((failed + 1))
    error=bad_header
    continue
  fi
  if "$GCLOUD" storage cp --quiet "$file" "gs://$bucket/$host/$name"; then
    printf '%s\n' "$name" >>"$LEDGER"
    uploaded=$((uploaded + 1))
    last_object=$name
    last_upload_at=$(date +%s)
    consecutive=0
    log "uploaded $name"
  else
    failed=$((failed + 1))
    error=gcloud_failed
    consecutive=$((consecutive + 1))
    log "ERROR: upload of $name failed"
    if [ "$consecutive" -ge "$MAX_CONSECUTIVE_FAILURES" ]; then
      log "ERROR: $MAX_CONSECUTIVE_FAILURES uploads in a row failed; giving up until the next run"
      break
    fi
  fi
done

if [ "$failed" -gt 0 ]; then
  write_status false
  log "finished with errors: uploaded=$uploaded skipped=$skipped failed=$failed"
  exit 1
fi
write_status true
log "finished: uploaded=$uploaded skipped=$skipped"
