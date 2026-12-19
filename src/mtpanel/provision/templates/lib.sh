# ----- shared library of bootstrap-node.sh and install-node.sh (generated; do not edit) -----
# Expects the generator's parameters (NODE_NAME, HUB_IP, HELPER_SHA, HELPER_VERSION, FW_PORTS,
# NEED_DOWNLOAD) and the emitters emit_helper, emit_sudoers, emit_authorized_keys, emit_journald.

# Tool lookup: in production PATH is fixed here. A test prefix (MTPANEL_PROVISION_ROOT) keeps the
# caller's PATH (fake tools) and is the ONLY thing that can fake the uid; without it neither
# the prefix nor a uid override has any effect.
ROOT="${MTPANEL_PROVISION_ROOT:-}"
ROOT="${ROOT%/}"
if [ -z "$ROOT" ]; then
  PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
  export PATH
fi

HELPER_PATH="${ROOT}/usr/local/sbin/mtpanel-node"
SUDOERS_FILE="${ROOT}/etc/sudoers.d/mtpanel"
JOURNALD_FILE="${ROOT}/etc/systemd/journald.conf.d/mtpanel.conf"
ETC_TELEMT="${ROOT}/etc/telemt"
LOCK_FILE="${ETC_TELEMT}/telemt.toml.lock"
NODE_DIR="${ROOT}/etc/mtpanel-node"
HOST_KEY_PUB="${ROOT}/etc/ssh/ssh_host_ed25519_key.pub"

# ----- run state (read by the exit trap) -----
MODE_CHECK=0
SELF_DELETE=0
FORCE=0
EXIT_CODE=""
INSTALL_RESULT=""
MTPANEL_HOME="/home/mtpanel"
SCRIPT_PATH="${BASH_SOURCE[0]:-}"
TMP_FILES=()
CHANGES=()
WORK_DIR=""

say() { printf '%s\n' "$*"; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }
err() { printf 'ERROR: %s\n' "$*" >&2; }

die() {
  local code="$1"
  shift
  err "$*"
  EXIT_CODE="$code"
  exit "$code"
}

shown() { printf '%s' "${1#"$ROOT"}"; }
have() { command -v "$1" >/dev/null 2>&1; }
record_change() { CHANGES+=("$1"); }

file_sha() {
  local sum
  sum="$(sha256sum <"$1")" || return 1
  printf '%s' "${sum%% *}"
}

# "<mode> <owner>:<group>" of a path, the form the checks compare against
meta_of() { stat -c '%a %U:%G' -- "$1"; }

on_exit() {
  local rc=$?
  trap '' INT TERM HUP
  trap - EXIT
  set +e
  if [ -n "$EXIT_CODE" ]; then rc="$EXIT_CODE"; elif [ "$rc" -ne 0 ]; then rc=1; fi
  local path
  for path in "${TMP_FILES[@]+"${TMP_FILES[@]}"}"; do rm -f -- "$path"; done
  if [ -n "$WORK_DIR" ]; then rm -rf -- "$WORK_DIR"; fi
  if [ "$rc" -eq 0 ] && [ "$SELF_DELETE" -eq 1 ] && [ -f "$SCRIPT_PATH" ]; then
    rm -f -- "$SCRIPT_PATH" && say "this script removed itself"
  fi
  exit "$rc"
}

on_signal() {
  err "interrupted"
  exit 1
}

# ----- preflight (no change to the host) -----
require_root() {
  local uid="$EUID"
  if [ -n "$ROOT" ] && [ -n "${MTPANEL_PROVISION_EUID:-}" ]; then uid="$MTPANEL_PROVISION_EUID"; fi
  if [ "$uid" -ne 0 ]; then
    die 2 "this script must run as root (it creates users and writes /etc and /usr/local/sbin): use sudo"
  fi
}

check_os() {
  local file="${ROOT}/etc/os-release" id=""
  [ -r "$file" ] || die 2 "cannot read /etc/os-release: only Debian and Ubuntu hosts are supported"
  id="$(sed -n 's/^ID=//p' "$file" | head -n 1 | tr -d "\"'")"
  case "$id" in
    debian | ubuntu) ;;
    *) die 2 "unsupported operating system '${id:-unknown}': only Debian and Ubuntu are supported" ;;
  esac
  have apt-get || die 2 "apt-get is missing: only Debian and Ubuntu hosts are supported"
}

check_systemd() {
  [ -d "${ROOT}/run/systemd/system" ] ||
    die 2 "systemd is not running as the init system on this host (/run/systemd/system is missing)"
  have systemctl || die 2 "systemctl is missing"
}

check_tools() {
  local missing=() cmd
  for cmd in sha256sum mktemp mv cp rm cat cut mkdir chmod chown stat sed grep tr head diff dirname ln; do
    have "$cmd" || missing+=("$cmd")
  done
  if [ "${#missing[@]}" -gt 0 ]; then
    die 2 "required commands not found: ${missing[*]}"
  fi
}

# ufw_allows PORT: does `ufw status` list an ALLOW rule for the TCP port?
ufw_allows() {
  ufw status 2>/dev/null | grep -Eq "(^|[^0-9])$1(/tcp)?[[:space:]]+ALLOW"
}

# firewalld_allows PORT: is the TCP port opened in the default zone (port or the https service)?
firewalld_allows() {
  local port="$1"
  if firewall-cmd --list-ports 2>/dev/null | tr ' ' '\n' | grep -qx "${port}/tcp"; then return 0; fi
  if [ "$port" = "443" ] && firewall-cmd --list-services 2>/dev/null | tr ' ' '\n' | grep -qx https; then
    return 0
  fi
  return 1
}

check_firewall() {
  local port blocked=() tool=""
  if have ufw && ufw status 2>/dev/null | head -n 1 | grep -q '^Status: active'; then
    tool=ufw
    for port in $FW_PORTS; do ufw_allows "$port" || blocked+=("$port"); done
  elif have firewall-cmd && [ "$(firewall-cmd --state 2>/dev/null)" = "running" ]; then
    tool=firewalld
    for port in $FW_PORTS; do firewalld_allows "$port" || blocked+=("$port"); done
  fi
  if [ "${#blocked[@]}" -gt 0 ]; then
    err "$tool is active and does not allow TCP port(s) ${blocked[*]}: clients could not connect."
    if [ "$tool" = ufw ]; then
      err "allow them first, for example: ufw allow ${blocked[0]}/tcp"
    else
      err "allow them first, for example: firewall-cmd --permanent --add-port=${blocked[0]}/tcp && firewall-cmd --reload"
    fi
    die 2 "refusing to continue: open the port(s) in $tool and run this script again. Nothing was changed."
  fi
}

# the home directory of mtpanel: from the passwd database when the user exists
detect_home() {
  local entry home=""
  if id mtpanel >/dev/null 2>&1; then
    entry="$(getent passwd mtpanel)" || die 1 "cannot look up the mtpanel account"
    home="$(printf '%s' "$entry" | cut -d: -f6)"
    case "$home" in
      /?*) ;;
      *) die 1 "the home directory of mtpanel is not an absolute path" ;;
    esac
    case "$home" in
      *[[:cntrl:]]* | *[[:space:]]*) die 1 "the home directory of mtpanel has unusual characters" ;;
    esac
    MTPANEL_HOME="$home"
  fi
}

# the authorized_keys that is already there must not be replaced silently
check_authorized_keys_conflict() {
  local file="${ROOT}${MTPANEL_HOME}/.ssh/authorized_keys" tmp
  if [ -L "$file" ]; then
    die 2 "$(shown "$file") is a symlink; refusing to write through it. Nothing was changed."
  fi
  [ -e "$file" ] || return 0
  [ -f "$file" ] || die 2 "$(shown "$file") exists and is not a regular file. Nothing was changed."
  tmp="$(mktemp)" || die 1 "cannot create a temporary file"
  TMP_FILES+=("$tmp")
  emit_authorized_keys >"$tmp"
  if [ "$(file_sha "$file")" != "$(file_sha "$tmp")" ]; then
    if [ "$FORCE" -eq 1 ]; then
      warn "$(shown "$file") differs from the panel's key line; --force: it will be replaced (a copy is kept)"
    else
      err "$(shown "$file") already exists and differs from the key line of the panel."
      err "difference (- existing, + panel):"
      diff -u -- "$file" "$tmp" >&2 || true
      die 3 "not overwriting it silently. Nothing was changed. Review the diff; run again with --force to replace it."
    fi
  fi
  rm -f -- "$tmp"
}

preflight() {
  require_root
  check_tools
  check_os
  check_systemd
  check_firewall
  detect_home
  check_authorized_keys_conflict
}

# ----- idempotent writers -----
# ensure_dir PATH MODE OWNER GROUP: create when missing, fix mode and owner when different
ensure_dir() {
  local path="$1" mode="$2" owner="$3" group="$4" created=0
  if [ -L "$path" ]; then die 1 "$(shown "$path") is a symlink"; fi
  if [ -e "$path" ] && [ ! -d "$path" ]; then die 1 "$(shown "$path") exists and is not a directory"; fi
  if [ ! -d "$path" ]; then
    mkdir -p -- "$path"
    created=1
  fi
  if [ "$(meta_of "$path")" != "$mode $owner:$group" ]; then
    chmod "$mode" -- "$path"
    chown "$owner:$group" -- "$path"
    if [ "$created" -eq 1 ]; then
      record_change "created directory $(shown "$path") ($mode $owner:$group)"
    else
      record_change "fixed mode/owner of $(shown "$path") ($mode $owner:$group)"
    fi
  elif [ "$created" -eq 1 ]; then
    record_change "created directory $(shown "$path") ($mode $owner:$group)"
  fi
}

# ensure_empty_file PATH MODE OWNER GROUP: the file exists (created empty), mode and owner are right
ensure_empty_file() {
  local path="$1" mode="$2" owner="$3" group="$4" created=0
  if [ -L "$path" ]; then die 1 "$(shown "$path") is a symlink"; fi
  if [ ! -e "$path" ]; then
    : >"$path"
    created=1
  fi
  [ -f "$path" ] || die 1 "$(shown "$path") exists and is not a regular file"
  if [ "$(meta_of "$path")" != "$mode $owner:$group" ]; then
    chmod "$mode" -- "$path"
    chown "$owner:$group" -- "$path"
    created=1
  fi
  if [ "$created" -eq 1 ]; then record_change "prepared $(shown "$path") ($mode $owner:$group)"; fi
}

# install_file DEST MODE OWNER GROUP EMITTER [EXPECTED_SHA [VALIDATOR [KEEP_COPY]]]
# Writes the emitter's output to a temp file NEXT TO dest, checks the digest, runs the validator on
# the temp file, fixes mode/owner, then renames. Content, mode and owner already right: nothing
# is touched. Sets INSTALL_RESULT to unchanged | fixed | created | updated.
install_file() {
  local dest="$1" mode="$2" owner="$3" group="$4" emitter="$5" expected="${6:-}"
  local validator="${7:-}" keep="${8:-}" tmp sum
  if [ -L "$dest" ]; then die 1 "$(shown "$dest") is a symlink; refusing to write through it"; fi
  if [ -e "$dest" ] && [ ! -f "$dest" ]; then die 1 "$(shown "$dest") exists and is not a regular file"; fi
  tmp="$(mktemp "${dest}.XXXXXX")" || die 1 "cannot create a temporary file next to $(shown "$dest")"
  TMP_FILES+=("$tmp")
  "$emitter" >"$tmp" || die 1 "cannot write $(shown "$dest")"
  sum="$(file_sha "$tmp")" || die 1 "cannot read back $(shown "$dest")"
  if [ -n "$expected" ] && [ "$sum" != "$expected" ]; then
    die 1 "the embedded data for $(shown "$dest") is damaged (checksum mismatch; was the script copied completely?). Nothing was installed."
  fi
  if [ -f "$dest" ] && [ "$(file_sha "$dest")" = "$sum" ]; then
    rm -f -- "$tmp"
    INSTALL_RESULT=unchanged
    if [ "$(meta_of "$dest")" != "$mode $owner:$group" ]; then
      chmod "$mode" -- "$dest"
      chown "$owner:$group" -- "$dest"
      INSTALL_RESULT=fixed
      record_change "fixed mode/owner of $(shown "$dest") ($mode $owner:$group)"
    fi
    return 0
  fi
  chmod "$mode" -- "$tmp"
  chown "$owner:$group" -- "$tmp"
  if [ -n "$validator" ]; then
    "$validator" "$tmp" || die 1 "the new $(shown "$dest") was rejected by the check; the existing file (if any) is untouched"
  fi
  if [ -e "$dest" ]; then
    INSTALL_RESULT=updated
    if [ -n "$keep" ]; then
      cp -- "$dest" "$keep" || die 1 "cannot keep a copy of $(shown "$dest")"
      chmod "$mode" -- "$keep"
      chown "$owner:$group" -- "$keep"
    fi
  else
    INSTALL_RESULT=created
  fi
  mv -f -- "$tmp" "$dest"
  record_change "$INSTALL_RESULT $(shown "$dest") ($mode $owner:$group)"
}

# ----- packages and time -----
NTP_UNITS="chrony.service chronyd.service ntp.service ntpd.service ntpsec.service openntpd.service systemd-timesyncd.service"

ntp_active() {
  local unit
  for unit in $NTP_UNITS; do
    if systemctl is-active --quiet "$unit"; then
      printf '%s' "$unit"
      return 0
    fi
  done
  return 1
}

timesyncd_installed() {
  [ -e "${ROOT}/lib/systemd/systemd-timesyncd" ] || [ -e "${ROOT}/usr/lib/systemd/systemd-timesyncd" ]
}

install_packages() {
  local pkgs=()
  { have sudo && have visudo; } || pkgs+=(sudo)
  have python3 || pkgs+=(python3-minimal)
  have nft || pkgs+=(nftables)
  have sshd || pkgs+=(openssh-server)
  if ! ntp_active >/dev/null && ! timesyncd_installed; then pkgs+=(systemd-timesyncd); fi
  if [ "$NEED_DOWNLOAD" -eq 1 ]; then
    have curl || pkgs+=(curl)
    have tar || pkgs+=(tar)
    [ -s "${ROOT}/etc/ssl/certs/ca-certificates.crt" ] || pkgs+=(ca-certificates)
  fi
  if [ "${#pkgs[@]}" -eq 0 ]; then return 0; fi
  say "installing missing packages: ${pkgs[*]}"
  DEBIAN_FRONTEND=noninteractive apt-get update -qq || warn "apt-get update failed; trying to install anyway"
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${pkgs[@]}" ||
    die 1 "apt-get could not install: ${pkgs[*]}"
  record_change "installed packages: ${pkgs[*]}"
}

check_python() {
  have python3 || die 1 "python3 is missing"
  python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null ||
    die 2 "python3 3.11 or newer is required by the node helper (Debian 12 and Ubuntu 24.04 have it)"
}

setup_time_sync() {
  local active
  if active="$(ntp_active)"; then
    say "time synchronisation: $active is active (left alone)"
    return 0
  fi
  if systemctl enable --now systemd-timesyncd.service; then
    record_change "enabled systemd-timesyncd"
  else
    warn "systemd-timesyncd could not be enabled: make sure the clock is synchronised (expiry depends on it)"
  fi
}

setup_journald() {
  mkdir -p -- "$(dirname -- "$JOURNALD_FILE")"
  install_file "$JOURNALD_FILE" 644 root root emit_journald
  if [ "$INSTALL_RESULT" = created ] || [ "$INSTALL_RESULT" = updated ]; then
    systemctl restart systemd-journald.service ||
      warn "systemd-journald could not be restarted: the size limits apply after the next restart"
  fi
}

# ----- users, access, helper, layout -----
ensure_user() {
  local name="$1" home="$2" shell="$3"
  if id "$name" >/dev/null 2>&1; then
    return 0
  fi
  useradd --system --user-group --home-dir "$home" --no-create-home --shell "$shell" "$name" ||
    die 1 "cannot create the user $name"
  record_change "created user $name"
}

setup_users() {
  local shadow_hash
  ensure_user telemt /var/lib/telemt /usr/sbin/nologin
  # sshd runs a forced command through the user's shell, so mtpanel needs a real one; it is
  # confined by the key options (restrict, from=, command=) and by sudoers, and has no password
  ensure_user mtpanel /home/mtpanel /bin/sh
  shadow_hash="$(getent shadow mtpanel 2>/dev/null | cut -d: -f2 || true)"
  case "$shadow_hash" in
    '!'*)
      # `*` = no usable password but not locked: sshd refuses public keys for a locked account
      usermod -p '*' mtpanel || die 1 "cannot unlock the mtpanel account for key logins"
      record_change "unlocked the mtpanel account for key logins (no password)"
      ;;
  esac
  detect_home
}

setup_helper() {
  mkdir -p -- "$(dirname -- "$HELPER_PATH")"
  install_file "$HELPER_PATH" 755 root root emit_helper "$HELPER_SHA"
}

visudo_check() {
  visudo -cf "$1" >/dev/null
}

# the temp file's name contains a dot, so sudo ignores it until it is checked and renamed
setup_sudoers() {
  mkdir -p -- "$(dirname -- "$SUDOERS_FILE")"
  install_file "$SUDOERS_FILE" 440 root root emit_sudoers "" visudo_check
}

setup_authorized_keys() {
  local home="${ROOT}${MTPANEL_HOME}" ssh_dir
  ssh_dir="${home}/.ssh"
  ensure_dir "$home" 755 root root
  ensure_dir "$ssh_dir" 755 root root
  install_file "${ssh_dir}/authorized_keys" 644 root root emit_authorized_keys "" "" "${ssh_dir}/authorized_keys.mtpanel-prev"
}

setup_layout() {
  ensure_dir "$ETC_TELEMT" 750 root telemt
  ensure_dir "${ETC_TELEMT}/access" 700 telemt telemt
  ensure_dir "${ROOT}/var/lib/telemt" 700 telemt telemt
  ensure_dir "$NODE_DIR" 700 root root
  ensure_dir "${ROOT}/opt/telemt" 755 root root
  ensure_dir "${ROOT}/opt/telemt/versions" 755 root root
  ensure_empty_file "$LOCK_FILE" 600 telemt telemt
}

# the node's SSH host key: the admin pastes it into the node form BEFORE the first connection
print_host_key() {
  local type blob fp
  if [ ! -r "$HOST_KEY_PUB" ]; then
    die 1 "no ed25519 SSH host key at /etc/ssh/ssh_host_ed25519_key.pub: run 'ssh-keygen -A' and restart sshd, then run this script again"
  fi
  read -r type blob _ <"$HOST_KEY_PUB" || true
  if [ "$type" != "ssh-ed25519" ] || ! [[ "$blob" =~ ^AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}$ ]]; then
    die 1 "/etc/ssh/ssh_host_ed25519_key.pub is not a valid ed25519 public key"
  fi
  fp="$(ssh-keygen -lf "$HOST_KEY_PUB" -E sha256 | cut -d' ' -f2)" || die 1 "ssh-keygen could not read the host key"
  say ""
  say "SSH host key of this node (paste it into the node form BEFORE the first connection):"
  say "host_key: ssh-ed25519 $blob"
  say "host_key_fingerprint: $fp"
  say "helper_version: $HELPER_VERSION"
  say "helper_sha256: $HELPER_SHA"
}

report_changes() {
  local change
  say ""
  if [ "${#CHANGES[@]}" -eq 0 ]; then
    say "nothing changed: this node was already set up exactly like this."
  else
    say "changed (${#CHANGES[@]}):"
    for change in "${CHANGES[@]}"; do say "  - $change"; done
  fi
}

usage_common() {
  cat <<'USAGE'
  --check        run the preflight checks only; change nothing
  --force        replace an existing, different authorized_keys of the mtpanel user (a copy is kept)
  --self-delete  remove this script after a successful run
  --help         this text
Exit codes: 0 done or nothing to do, 1 a step failed, 2 refused (not root, unsupported system,
no systemd, firewall blocks the ports, bad option), 3 an existing different authorized_keys was
found (nothing changed; review the diff, then use --force), 4 telemt did not become healthy.
USAGE
}

parse_args() {
  local arg
  for arg in "$@"; do
    case "$arg" in
      --check) MODE_CHECK=1 ;;
      --force) FORCE=1 ;;
      --self-delete) SELF_DELETE=1 ;;
      -h | --help)
        usage
        exit 0
        ;;
      *)
        usage >&2
        die 2 "unknown option: $arg"
        ;;
    esac
  done
}
