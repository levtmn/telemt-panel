#!/bin/bash
# Hub sanity check for mtpanel-hubcheck.service (design 1.7, 9.4 rule awg_misconfig).
#
# Writes ONLY booleans to $MTPANEL_HUBCHECK_DIR/result.json (default
# /run/mtpanel-hubcheck/result.json): no keys, no addresses, no counts.
#
#   awg_query_ok          `awg show awg0 allowed-ips` ran successfully
#   awg_allowed_ips_ok    every peer's AllowedIPs is exactly one IPv4 /32 inside net.awg_subnet,
#                         is not the hub's own address and is not shared with another peer.
#                         False when the query failed: an unverifiable hub is not a healthy one.
#   ipv4_forwarding_off   /proc/sys/net/ipv4/ip_forward is 0
#   ipv6_forwarding_off   /proc/sys/net/ipv6/conf/all/forwarding is 0 (or IPv6 is absent)
#   ok                    all of the above are true
#
# The exit status is 0 when ok is true and 1 otherwise (the result file is written either way),
# so a misconfigured hub also raises the OnFailure= alarm of the unit.
#
# net.awg_subnet and net.hub_awg_ip come from the panel config (defaults 10.66.0.0/24 and
# 10.66.0.1), the single source of truth for the addressing plan.
#
# Environment overrides (tests and non-standard layouts): MTPANEL_CONFIG, MTPANEL_AWG_BIN,
# MTPANEL_AWG_IFACE, MTPANEL_PROC_SYS, MTPANEL_HUBCHECK_DIR.
set -euo pipefail
umask 0027

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
# shellcheck source=lib.sh
. "$SCRIPT_DIR/lib.sh"
MTPANEL_PROG=mtpanel-hubcheck

CONFIG=${MTPANEL_CONFIG:-/etc/mtpanel/mtpanel.toml}
AWG_BIN=${MTPANEL_AWG_BIN:-awg}
AWG_IFACE=${MTPANEL_AWG_IFACE:-awg0}
PROC_SYS=${MTPANEL_PROC_SYS:-/proc/sys}
OUT_DIR=${MTPANEL_HUBCHECK_DIR:-/run/mtpanel-hubcheck}

need_cmd python3
[ -d "$OUT_DIR" ] || die "output directory $OUT_DIR does not exist (tmpfiles.d creates it)"

subnet=10.66.0.0/24
hub_ip=10.66.0.1
if [ -r "$CONFIG" ]; then
  subnet=$(toml_get "$CONFIG" net awg_subnet || true)
  hub_ip=$(toml_get "$CONFIG" net hub_awg_ip || true)
  subnet=${subnet:-10.66.0.0/24}
  hub_ip=${hub_ip:-10.66.0.1}
fi

# --- awg0 allowed-ips -------------------------------------------------------------------------
awg_query_ok=false
awg_allowed_ips_ok=false
if awg_out=$("$AWG_BIN" show "$AWG_IFACE" allowed-ips); then
  awg_query_ok=true
  # The python snippet sees the peer keys on stdin and prints a single word; nothing else.
  verdict=$(printf '%s\n' "$awg_out" | python3 -I -c '
import ipaddress
import sys

subnet = ipaddress.ip_network(sys.argv[1], strict=False)
hub = ipaddress.ip_address(sys.argv[2])
seen = set()
ok = True
for line in sys.stdin.read().splitlines():
    if not line.strip():
        continue
    fields = line.split("\t")
    if len(fields) != 2 or len(fields[1].split()) != 1:
        ok = False
        continue
    try:
        net = ipaddress.ip_network(fields[1].split()[0], strict=True)
    except ValueError:
        ok = False
        continue
    addr = net.network_address
    if net.version != 4 or net.prefixlen != 32 or addr not in subnet or addr == hub or addr in seen:
        ok = False
        continue
    seen.add(addr)
print("true" if ok else "false")
' "$subnet" "$hub_ip") || verdict=false
  [ "$verdict" = true ] && awg_allowed_ips_ok=true
fi
unset awg_out

# --- forwarding sysctls -----------------------------------------------------------------------
ipv4_forwarding_off=false
if [ -r "$PROC_SYS/net/ipv4/ip_forward" ]; then
  read -r value <"$PROC_SYS/net/ipv4/ip_forward" || value=
  [ "$value" = 0 ] && ipv4_forwarding_off=true
fi

ipv6_forwarding_off=false
if [ ! -e "$PROC_SYS/net/ipv6/conf/all/forwarding" ]; then
  ipv6_forwarding_off=true # no IPv6 stack, nothing can be forwarded
elif [ -r "$PROC_SYS/net/ipv6/conf/all/forwarding" ]; then
  read -r value <"$PROC_SYS/net/ipv6/conf/all/forwarding" || value=
  [ "$value" = 0 ] && ipv6_forwarding_off=true
fi

ok=false
if [ "$awg_query_ok" = true ] && [ "$awg_allowed_ips_ok" = true ] &&
  [ "$ipv4_forwarding_off" = true ] && [ "$ipv6_forwarding_off" = true ]; then
  ok=true
fi

# --- result (atomic replace) ------------------------------------------------------------------
tmp="$OUT_DIR/result.json.tmp"
printf '{"awg_query_ok": %s, "awg_allowed_ips_ok": %s, "ipv4_forwarding_off": %s, "ipv6_forwarding_off": %s, "ok": %s}\n' \
  "$awg_query_ok" "$awg_allowed_ips_ok" "$ipv4_forwarding_off" "$ipv6_forwarding_off" "$ok" >"$tmp"
mv -f -- "$tmp" "$OUT_DIR/result.json"

log "awg_query_ok=$awg_query_ok awg_allowed_ips_ok=$awg_allowed_ips_ok ipv4_forwarding_off=$ipv4_forwarding_off ipv6_forwarding_off=$ipv6_forwarding_off ok=$ok"
[ "$ok" = true ]
