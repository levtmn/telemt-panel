#!/usr/bin/env bash
# shellcheck shell=bash
# Shared helpers for deploy.sh / verify.sh. Runs on the OWNER'S machine (not on the dev VM).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/../.." && pwd)"

# The SSH host alias as configured in ~/.ssh/config on the owner's machine.
HOST="${MTPANEL_DEV_HOST:-dev-vm}"
SSH_BIN="${MTPANEL_DEV_SSH:-ssh}"
# Directory on the dev VM, relative to the login user's $HOME (or absolute).
REMOTE_DIR="${MTPANEL_DEV_DIR:-mtpanel-dev}"
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=15 -o ServerAliveInterval=20 -o ServerAliveCountMax=6)

export COPYFILE_DISABLE=1 # macOS tar: do not add ._* AppleDouble files

log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
die() {
  log "ERROR: $*"
  exit 1
}

validate_settings() {
  [[ "$HOST" =~ ^[A-Za-z0-9._@-]+$ ]] || die "MTPANEL_DEV_HOST has unexpected characters: $HOST"
  [[ "$REMOTE_DIR" =~ ^[A-Za-z0-9._/-]+$ ]] || die "MTPANEL_DEV_DIR has unexpected characters: $REMOTE_DIR"
  [[ "${MTPANEL_DEV_PORT:-8000}" =~ ^[0-9]+$ ]] || die "MTPANEL_DEV_PORT must be a number"
  [[ "${MTPANEL_DEV_VERIFY_MEMORY_MAX:-400M}" =~ ^[0-9]+[KMGT]?$ ]] || die "MTPANEL_DEV_VERIFY_MEMORY_MAX must look like 400M"
  [[ "${MTPANEL_DEV_VERIFY_CPU_QUOTA:-50%}" =~ ^[0-9]+%$ ]] || die "MTPANEL_DEV_VERIFY_CPU_QUOTA must look like 50%"
  [[ "${MTPANEL_DEV_VERIFY_RUNTIME_MAX:-1800}" =~ ^[0-9]+$ ]] || die "MTPANEL_DEV_VERIFY_RUNTIME_MAX must be seconds"
  [[ "${MTPANEL_DEV_VERIFY_GUARD:-1}" =~ ^[01]$ ]] || die "MTPANEL_DEV_VERIFY_GUARD must be 0 or 1"
}

preflight() {
  validate_settings
  command -v git >/dev/null || die "git is required"
  command -v tar >/dev/null || die "tar is required"
  command -v "$SSH_BIN" >/dev/null || die "ssh client '$SSH_BIN' not found"
  [ -f "$REPO_ROOT/pyproject.toml" ] || die "run this from a checkout of telemt-panel"
  log "checking ssh access to '$HOST' ..."
  "$SSH_BIN" "${SSH_OPTS[@]}" "$HOST" true \
    || die "cannot ssh to '$HOST' non-interactively (BatchMode). Test: ssh $HOST true"
}

# Run remote.sh on the VM with the given sub-command and args (script is piped over stdin).
remote_script() {
  local quoted
  quoted="$(printf '%q ' "$@")"
  "$SSH_BIN" "${SSH_OPTS[@]}" "$HOST" \
    "MTPANEL_DEV_DIR='$REMOTE_DIR' MTPANEL_DEV_PORT='${MTPANEL_DEV_PORT:-8000}' MTPANEL_DEV_VERIFY_GUARD='${MTPANEL_DEV_VERIFY_GUARD:-1}' MTPANEL_DEV_VERIFY_MEMORY_MAX='${MTPANEL_DEV_VERIFY_MEMORY_MAX:-400M}' MTPANEL_DEV_VERIFY_CPU_QUOTA='${MTPANEL_DEV_VERIFY_CPU_QUOTA:-50%}' MTPANEL_DEV_VERIFY_RUNTIME_MAX='${MTPANEL_DEV_VERIFY_RUNTIME_MAX:-1800}' bash -s -- $quoted" \
    <"$HERE/remote.sh"
}

# Tar the working tree (tracked + untracked-but-not-ignored, so local edits ship too) and unpack on the VM.
ship_code() {
  local list rev dirty=""
  list="$(mktemp)"
  # shellcheck disable=SC2064
  trap "rm -f '$list'" RETURN
  (
    cd "$REPO_ROOT"
    git ls-files -z --cached --others --exclude-standard | while IFS= read -r -d '' f; do
      [ -e "$f" ] && printf '%s\0' "$f"
    done
  ) >"$list"
  rev="$(git -C "$REPO_ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)"
  [ -z "$(git -C "$REPO_ROOT" status --porcelain 2>/dev/null)" ] || dirty="-dirty"
  log "shipping $rev$dirty ($(tr -cd '\0' <"$list" | wc -c | tr -d ' ') files) to $HOST:$REMOTE_DIR"
  tar -C "$REPO_ROOT" --null -T "$list" -czf - \
    | "$SSH_BIN" "${SSH_OPTS[@]}" "$HOST" "mkdir -p '$REMOTE_DIR' && cat > '$REMOTE_DIR/incoming.tgz'"
  remote_script swap "$rev$dirty"
}
