# shellcheck shell=bash
# Helpers shared by the deploy/control scripts. Sourced, never executed.
#
# Callers set MTPANEL_PROG (used as the log prefix) before logging.

log() {
  printf '%s: %s\n' "${MTPANEL_PROG:-mtpanel}" "$*" >&2
}

die() {
  log "ERROR: $*"
  exit 1
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

# toml_get FILE SECTION KEY
#   Print the value of KEY inside [SECTION] ("" selects the top level) of a TOML file, one item
#   per line for arrays. Parsed with the stdlib tomllib of the system python3 (3.11+), so quoting
#   and multi-line arrays are handled correctly and nothing in the file is ever executed.
#   Exit status: 0 found, 3 section is not a table, 4 key missing, other: file or parse error.
toml_get() {
  python3 -I -c '
import sys
import tomllib

path, section, key = sys.argv[1:4]
with open(path, "rb") as fh:
    node = tomllib.load(fh)
for part in filter(None, section.split(".")):
    node = node.get(part, {})
    if not isinstance(node, dict):
        sys.exit(3)
value = node.get(key)
if value is None:
    sys.exit(4)
for item in value if isinstance(value, list) else [value]:
    print(item)
' "$@"
}

# utc_stamp: filesystem-safe UTC timestamp, e.g. 20261006T120000Z.
utc_stamp() {
  date -u +%Y%m%dT%H%M%SZ
}
