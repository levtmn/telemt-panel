#!/bin/bash
# First-time installer for the telemt-panel control VM (Debian 12). Idempotent: running it
# again repeats only what is missing and never touches existing secrets or configuration.
#
# Run as root from an unpacked release tree (a checkout of this repository):
#
#   deploy/control/install-control.sh [--version VER] [--switch] [--skip-apt] [--profile P]
#
# --profile dedicated (default): the whole control VM of the design.
# --profile colocated: the panel shares the host with other services (deploy/control/colocated/
#   README.md): only the mtpanel user, the web/worker/backup units with resource caps, the
#   system Python, no Caddy/nft/sysctl/ingest/upload/hostconf/hubcheck files.
#
# What it does
#   1. installs the packages the units need (age zstd tar python3 curl nftables ...);
#   2. creates the system users and groups (sysusers.d) and the directories (tmpfiles.d);
#      the caddy user must already exist: install Caddy first;
#   3. creates /etc/mtpanel and, only if missing, /etc/mtpanel/master.key (32 random bytes,
#      mode 0400, owner root). An existing key is never replaced;
#   4. installs the release into /opt/mtpanel/releases/VER (a copy of this tree plus a uv-built
#      virtualenv; the interpreter lives in /opt/mtpanel/python so that service users can run
#      it), checks that the mtpanel user can import the package, and points /opt/mtpanel/current
#      at it when nothing is linked yet (--switch repoints);
#   5. installs the systemd units, the Caddy drop-in, the sysctl drop-in and the mtpanel wrapper,
#      reloads systemd and ENABLES the units without starting any of them;
#   6. prints the manual steps that remain (AmneziaWG, Caddy, firewall, configuration).
#
# What it does not do: render or load the firewall (a wrong ruleset can lock you out), write the
# panel config, create tokens, touch Caddy or AmneziaWG, or start anything.
#
# Requires uv (https://docs.astral.sh/uv/) on the PATH and network access for the first run.
#
# MTPANEL_INSTALL_TEST_ROOT (TESTS ONLY): prefix for every file destination, so the test-suite
# can run the installer unprivileged in a temporary directory. System tools (systemctl,
# systemd-sysusers, systemd-tmpfiles, uv, ...) are still invoked as they are; tests stub them.
set -euo pipefail
umask 0022

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
# shellcheck source=lib.sh
. "$SCRIPT_DIR/lib.sh"
MTPANEL_PROG=install-control
SRC_DIR=$(CDPATH='' cd -- "$SCRIPT_DIR/../.." && pwd)

R=${MTPANEL_INSTALL_TEST_ROOT:-}
R=${R%/}

RELEASE_VERSION=""
SWITCH=0
SKIP_APT=0
PROFILE=dedicated

usage() {
  sed -n '2,/^set -euo/p' "$0" | sed -e '$d' -e 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
  case $1 in
    --version)
      [ $# -ge 2 ] && [ -n "$2" ] || die "--version needs a value"
      RELEASE_VERSION=$2
      shift 2
      ;;
    --switch)
      SWITCH=1
      shift
      ;;
    --skip-apt)
      SKIP_APT=1
      shift
      ;;
    --profile)
      [ $# -ge 2 ] || die "--profile needs a value"
      case $2 in
        dedicated | colocated) PROFILE=$2 ;;
        *) die "unknown profile: $2 (dedicated or colocated)" ;;
      esac
      shift 2
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      die "unknown argument: $1 (see --help)"
      ;;
  esac
done

step() {
  log "==> $*"
}

if [ -z "$R" ] && [ "$(id -u)" -ne 0 ]; then
  die "must run as root"
fi
if [ ! -f "$SRC_DIR/pyproject.toml" ] || [ ! -d "$SRC_DIR/src/mtpanel" ]; then
  die "$SRC_DIR does not look like a telemt-panel release tree"
fi
if [ -z "$R" ] && [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  os_id=$(. /etc/os-release && echo "${ID:-unknown}-${VERSION_ID:-unknown}")
  case "$PROFILE:$os_id" in
    dedicated:debian-12 | colocated:debian-12 | colocated:ubuntu-24.04) ;;
    *) log "WARNING: not a tested system for the $PROFILE profile: $os_id" ;;
  esac
fi

for cmd in install tar python3 uv runuser systemctl systemd-sysusers systemd-tmpfiles getent sha256sum head wc; do
  need_cmd "$cmd"
done
python3 -c 'import tomllib' 2>/dev/null || die "python3 3.11 or newer is required (tomllib)"

# --- version ----------------------------------------------------------------------------------
default_version() {
  local base sha
  base=$(toml_get "$SRC_DIR/pyproject.toml" project version 2>/dev/null || echo 0)
  if command -v git >/dev/null 2>&1 && git -C "$SRC_DIR" rev-parse --git-dir >/dev/null 2>&1; then
    sha=$(git -C "$SRC_DIR" rev-parse --short=12 HEAD)
    if [ -n "$(git -C "$SRC_DIR" status --porcelain 2>/dev/null)" ]; then
      sha="$sha-dirty-$(utc_stamp)"
    fi
    printf '%s-%s' "$base" "$sha"
  else
    printf '%s-%s' "$base" "$(utc_stamp)"
  fi
}
[ -n "$RELEASE_VERSION" ] || RELEASE_VERSION=$(default_version)
# No leading dot: ".." must never name a directory below releases/.
[[ $RELEASE_VERSION =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]] || die "invalid release version: $RELEASE_VERSION"

CTRL="$SRC_DIR/deploy/control"
# Where the sysusers/tmpfiles definitions come from (the colocated profile ships its own).
DEFS="$CTRL"
[ "$PROFILE" = dedicated ] || DEFS="$CTRL/colocated"
ETC="$R/etc"
OPT="$R/opt/mtpanel"
RELEASES="$OPT/releases"
DEST="$RELEASES/$RELEASE_VERSION"
KEY="$ETC/mtpanel/master.key"

# --- packages ---------------------------------------------------------------------------------
if [ "$SKIP_APT" -eq 0 ] && [ -z "$R" ]; then
  step "checking packages"
  missing=()
  packages=(age zstd tar python3 curl ca-certificates)
  [ "$PROFILE" = colocated ] || packages+=(nftables)
  for pkg in "${packages[@]}"; do
    dpkg -s "$pkg" >/dev/null 2>&1 || missing+=("$pkg")
  done
  if [ "${#missing[@]}" -gt 0 ]; then
    log "installing: ${missing[*]}"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y --no-install-recommends "${missing[@]}"
  fi
fi

# --- users and directories --------------------------------------------------------------------
step "creating system users"
install -D -m 0644 "$DEFS/sysusers.d/mtpanel.conf" "$ETC/sysusers.d/mtpanel.conf"
systemd-sysusers "$ETC/sysusers.d/mtpanel.conf"

getent group caddy >/dev/null ||
  die "the caddy user and group do not exist: install Caddy (with the DNS provider module) first, then run this script again"

step "creating directories"
install -D -m 0644 "$DEFS/tmpfiles.d/mtpanel.conf" "$ETC/tmpfiles.d/mtpanel.conf"
systemd-tmpfiles --create "$ETC/tmpfiles.d/mtpanel.conf"

# --- /etc/mtpanel and the master key ----------------------------------------------------------
step "preparing /etc/mtpanel"
install -d -m 0755 "$ETC/mtpanel"
created_key=0
if [ -e "$KEY" ]; then
  [ "$(wc -c <"$KEY")" -eq 32 ] || die "$KEY exists but is not 32 bytes; refusing to continue (it is never replaced automatically)"
  chmod 0400 "$KEY"
  log "master.key already exists; left as it is"
else
  tmp=$(mktemp "$ETC/mtpanel/.master.key.XXXXXX")
  head -c 32 /dev/urandom >"$tmp"
  [ "$(wc -c <"$tmp")" -eq 32 ] || {
    rm -f -- "$tmp"
    die "could not read 32 random bytes"
  }
  chmod 0400 "$tmp"
  # A hard link fails if the key appeared meanwhile: no check-then-create race, no overwrite.
  if ln -- "$tmp" "$KEY"; then
    created_key=1
  fi
  rm -f -- "$tmp"
  [ -e "$KEY" ] || die "could not create $KEY"
fi

# --- release ----------------------------------------------------------------------------------
step "installing release $RELEASE_VERSION"
install -d -m 0755 "$OPT" "$RELEASES"
if [ -f "$DEST/.install-complete" ]; then
  log "release $RELEASE_VERSION is already installed (use another --version to install different code)"
else
  if [ -e "$DEST" ]; then
    log "removing the incomplete earlier attempt at $DEST"
    rm -rf -- "$DEST"
  fi
  install -d -m 0755 "$DEST"
  tar -C "$SRC_DIR" -cf - \
    --exclude=.git --exclude=.venv --exclude=__pycache__ --exclude=.mypy_cache \
    --exclude=.pytest_cache --exclude=.ruff_cache --exclude=.hypothesis \
    --exclude=.install-complete . |
    tar -C "$DEST" -xf - --no-same-owner
  # The service users must be able to read the release whatever modes the checkout had (a
  # checkout made under umask 077 would otherwise leave the sources unreadable for them).
  chmod -R a+rX,go-w "$DEST"
  log "building the virtualenv with uv (needs network on the first run)"
  # colocated: the host's own Python 3.12 (no second interpreter on a small disk)
  py_pref=only-managed
  [ "$PROFILE" = dedicated ] || py_pref=only-system
  (
    cd "$DEST"
    UV_PYTHON_INSTALL_DIR="$OPT/python" UV_PYTHON_PREFERENCE=$py_pref \
      UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy \
      uv sync --frozen --no-dev --python 3.12
  )
  "$DEST/.venv/bin/python" -c 'import mtpanel' || die "the installed release cannot import mtpanel"
  # The interpreter that uv installed must be usable by the service users too: uv unpacks it
  # through a private temporary directory, which can leave it at mode 0700.
  [ ! -d "$OPT/python" ] || chmod -R a+rX "$OPT/python"
  # What counts is that the service user, not root, can run the release. Start from / so that
  # the caller's working directory (often /root, mode 0700) does not matter.
  (cd / && runuser -u mtpanel -- "$DEST/.venv/bin/python" -I -c 'import mtpanel') ||
    die "the mtpanel user cannot run the installed release in $DEST (check the modes of $DEST and $OPT/python)"
  : >"$DEST/.install-complete"
fi

if [ ! -e "$OPT/current" ] && [ ! -L "$OPT/current" ]; then
  ln -sfn "$DEST" "$OPT/current"
  log "current -> $DEST"
elif [ "$SWITCH" -eq 1 ]; then
  ln -sfn "$DEST" "$OPT/current.new"
  mv -T -- "$OPT/current.new" "$OPT/current"
  log "current -> $DEST (switched)"
else
  log "current is left as it is ($(readlink "$OPT/current")); pass --switch to point it at $RELEASE_VERSION"
fi

# --- units, wrapper, sysctl -------------------------------------------------------------------
step "installing units, wrapper and sysctl drop-in"
install -d -m 0755 "$ETC/systemd/system"
if [ "$PROFILE" = dedicated ]; then
  for unit in "$CTRL"/systemd/*.service "$CTRL"/systemd/*.timer; do
    install -m 0644 "$unit" "$ETC/systemd/system/${unit##*/}"
  done
  install -D -m 0644 "$CTRL/systemd/caddy.service.d/mtpanel.conf" "$ETC/systemd/system/caddy.service.d/mtpanel.conf"
  install -D -m 0644 "$CTRL/sysctl.d/90-mtpanel.conf" "$ETC/sysctl.d/90-mtpanel.conf"
  sysctl -q -p "$ETC/sysctl.d/90-mtpanel.conf" || log "WARNING: could not apply the sysctl drop-in now; it applies at next boot"
else
  for unit in mtpanel-web.service mtpanel-worker.service mtpanel-trial.service \
    mtpanel-backup.service mtpanel-backup.timer mtpanel-notify-failure@.service; do
    install -m 0644 "$CTRL/systemd/$unit" "$ETC/systemd/system/$unit"
  done
  # No uploader in this profile. An empty OnSuccess= in a drop-in does not clear the base
  # unit's value (seen on systemd 255: "Failed to enqueue OnSuccess= job"), so the line is
  # removed from the installed copy instead.
  sed -i '/^OnSuccess=mtpanel-upload\.service$/d' "$ETC/systemd/system/mtpanel-backup.service"
  for dropin in "$CTRL"/colocated/systemd/*.d/*.conf; do
    dir=${dropin%/*}
    install -D -m 0644 "$dropin" "$ETC/systemd/system/${dir##*/}/${dropin##*/}"
  done
fi
install -D -m 0755 "$CTRL/mtpanel" "$R/usr/local/bin/mtpanel"

systemctl daemon-reload
# Enabled, not started: the config, the firewall and the tunnel do not exist yet.
if [ "$PROFILE" = dedicated ]; then
  systemctl enable \
    mtpanel-web.service mtpanel-worker.service mtpanel-ingest.service \
    mtpanel-backup.timer mtpanel-hostconf.timer mtpanel-hubcheck.timer
else
  systemctl enable mtpanel-web.service mtpanel-worker.service mtpanel-backup.timer
  # The trial API (T16) is installed but NOT enabled: while the old telemt-trial service still owns
  # 10.99.0.1:7712 a reboot must not start it. The operator enables it in the cutover night
  # (the command is printed below, docs/design/trial-api.md).
fi

# --- what is left -----------------------------------------------------------------------------
key_note=""
if [ "$created_key" -eq 1 ]; then
  key_note="A NEW master key was created. Its sha256 starts with $(sha256sum "$KEY" | cut -c1-16)."
fi

if [ "$PROFILE" = colocated ]; then
  cat <<TEXT

Release $RELEASE_VERSION is installed (colocated profile). Nothing has been started.
${key_note}

No port was opened; Caddy, haproxy, the firewall, AmneziaWG and telemt were not touched.
Remaining steps (deploy/control/colocated/README.md, docs/operations/migration.md):
copy the master key offline, write /etc/mtpanel/mtpanel.toml, hand
deploy/control/colocated/caddy-site.example to the Caddy owner, mtpanel db upgrade, start the
units and check their resource caps (systemctl show -p MemoryMax -p CPUQuotaPerSecUSec ...).
mtpanel-trial.service is installed but NOT enabled and not started, so a reboot cannot make it race the
live telemt-trial for 10.99.0.1:7712. In the cutover night, after telemt-trial is stopped and
[trial] enabled = true is set (docs/design/trial-api.md):
  systemctl enable --now mtpanel-trial.service
TEXT
  exit 0
fi

cat <<TEXT

Release $RELEASE_VERSION is installed. Nothing has been started.
${key_note}

Remaining manual steps, in this order (CTRL=/opt/mtpanel/current/deploy/control):

 1. COPY THE MASTER KEY OFFLINE NOW. /etc/mtpanel/master.key is not in any backup, and without
    it the encrypted settings in a restored database are unreadable. Keep it together with the
    age private key (age-keygen; the public half goes into [backup] age_recipients).

 2. Panel config: render it with your admin DNS name and egress IP, then edit the telegram,
    smtp and backup sections by hand:
      \$CTRL/render.sh \$CTRL/mtpanel.toml.example PANEL_HOST=admin.example.com \\
        EGRESS_IP=203.0.113.10 > /etc/mtpanel/mtpanel.toml
      chmod 0644 /etc/mtpanel/mtpanel.toml

 3. Caddy (needs a build with the DNS provider module; caddy.service.d/mtpanel.conf is in place):
      \$CTRL/render.sh \$CTRL/Caddyfile PANEL_HOST=admin.example.com EGRESS_IP=203.0.113.10 \\
        > /etc/caddy/Caddyfile
      install -m 0600 \$CTRL/caddy.env.example /etc/caddy/caddy.env   # then put the DNS token in it
      systemctl restart caddy

 4. AmneziaWG hub awg0 (manual; the panel never touches the tunnel): address 10.66.0.1/24,
    MTU 1280, every peer's AllowedIPs exactly its own /32, no ip_forward, no MASQUERADE.
      systemctl enable --now awg-quick@awg0

 5. Firewall. Keep a second SSH session open, and have the GCP firewall rules in place:
      \$CTRL/render.sh \$CTRL/nftables.conf EGRESS_IP=203.0.113.10 AWG_PORT=51820 \\
        NODE_PUBLIC_IPS=198.51.100.11,198.51.100.12 PROBE_AWG_IP=10.66.0.200 > /etc/nftables.conf.new
      nft -c -f /etc/nftables.conf.new && mv /etc/nftables.conf.new /etc/nftables.conf
      systemctl enable --now nftables

 6. Failure alerts (a dedicated Telegram bot):
      install -m 0600 \$CTRL/failure-notify.env.example /etc/mtpanel/failure-notify.env
      # edit it, then test:  systemctl start mtpanel-notify-failure@test.service
      # (a second test within 10 minutes is refused by the unit's start limit; run
      #  systemctl reset-failed mtpanel-notify-failure@test.service  first)

 7. Database, then start the panel and the timers:
      mtpanel db upgrade          # see: mtpanel --help for the admin account commands
      systemctl start mtpanel-worker.service mtpanel-web.service
      systemctl start mtpanel-backup.timer mtpanel-hostconf.timer mtpanel-hubcheck.timer
    mtpanel-ingest.service starts once /etc/mtpanel/probe-token.sha256 exists (probe setup).

 8. GCP: VM service account with only roles/storage.objectCreator on the backup bucket
    (versioning and a retention lock on the bucket), OS Login on, project-wide SSH keys off.
TEXT
