#!/bin/bash
# Render a deploy/control template (Caddyfile, nftables.conf, mtpanel.toml.example) to stdout.
#
# Usage: render.sh TEMPLATE KEY=VALUE...
#
# Keys (every value is validated; there is no way to smuggle syntax into the output):
#   PANEL_HOST       lowercase DNS name with at least one dot
#   EGRESS_IP        IPv4 address
#   PROBE_AWG_IP     IPv4 address
#   AWG_PORT         integer 1..65535
#   NODE_PUBLIC_IPS  comma separated IPv4 addresses (nodes and probe), at least one
#
# Every placeholder the template contains must be given; keys the template does not use are
# validated and ignored, so one set of arguments can render all templates. The script fails if
# any placeholder is left over. Example:
#
#   render.sh nftables.conf EGRESS_IP=203.0.113.10 AWG_PORT=51820 \
#     NODE_PUBLIC_IPS=198.51.100.11,198.51.100.12 PROBE_AWG_IP=10.66.0.200 > nftables.rendered
#
# This is a deliberately small stand-in for `mtpanel admin set-egress` (milestone M7).
set -euo pipefail
shopt -u patsub_replacement 2>/dev/null || true

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
# shellcheck source=lib.sh
. "$SCRIPT_DIR/lib.sh"
MTPANEL_PROG=render

is_ipv4() {
  local ip=$1 octet first
  [[ $ip =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
  first=${BASH_REMATCH[1]}
  for octet in "${BASH_REMATCH[@]:1}"; do
    [[ $octet == 0 || $octet =~ ^[1-9][0-9]{0,2}$ ]] || return 1
    [ "$octet" -le 255 ] || return 1
  done
  [ "$first" != 0 ]
}

is_hostname() {
  local host=$1
  [ "${#host}" -le 253 ] || return 1
  is_ipv4 "$host" && return 1
  [[ $host =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$ ]]
}

[ $# -ge 1 ] || die "usage: render.sh TEMPLATE KEY=VALUE..."
template=$1
shift
[ -f "$template" ] || die "template not found: $template"

declare -A values=()
for arg in "$@"; do
  [[ $arg =~ ^([A-Z][A-Z0-9_]*)=(.*)$ ]] || die "arguments must look like KEY=VALUE"
  key=${BASH_REMATCH[1]}
  value=${BASH_REMATCH[2]}
  [[ $value != *[[:cntrl:]]* ]] || die "$key: control characters are not allowed"
  case $key in
    PANEL_HOST)
      value=${value,,}
      is_hostname "$value" || die "PANEL_HOST must be a DNS name such as admin.example.com"
      ;;
    EGRESS_IP | PROBE_AWG_IP)
      is_ipv4 "$value" || die "$key must be an IPv4 address"
      ;;
    AWG_PORT)
      [[ $value =~ ^[1-9][0-9]{0,4}$ ]] && [ "$value" -le 65535 ] || die "AWG_PORT must be an integer in 1..65535"
      ;;
    NODE_PUBLIC_IPS)
      stripped=${value//[[:space:]]/}
      [[ -n $stripped && $stripped != ,* && $stripped != *, && $stripped != *,,* ]] ||
        die "NODE_PUBLIC_IPS must be a comma separated list without empty items"
      joined=""
      IFS=',' read -r -a parts <<<"$stripped"
      for part in "${parts[@]}"; do
        is_ipv4 "$part" || die "NODE_PUBLIC_IPS must be comma separated IPv4 addresses"
        joined+="${joined:+, }$part"
      done
      value=$joined
      ;;
    *)
      die "unknown key: $key"
      ;;
  esac
  values[$key]=$value
done

content=$(
  cat -- "$template"
  printf x
)
content=${content%x}

for key in "${!values[@]}"; do
  content=${content//"<$key>"/"${values[$key]}"}
done

if [[ $content =~ \<([A-Z][A-Z0-9_]*)\> ]]; then
  die "template still has the placeholder ${BASH_REMATCH[1]}; pass it as ${BASH_REMATCH[1]}=VALUE"
fi
printf '%s' "$content"
