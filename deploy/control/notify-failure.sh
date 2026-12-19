#!/bin/bash
# Telegram alert "unit X failed" for mtpanel-notify-failure@.service (design 1.2).
#
# Usage: notify-failure.sh UNIT_NAME
# Environment (from /etc/mtpanel/failure-notify.env, loaded by systemd):
#   TELEGRAM_BOT_TOKEN  bot token
#   TELEGRAM_CHAT_ID    numeric chat id
#
# This is the last-resort alarm, so it is deliberately standalone: no database, no python, no
# sourced helpers. The token never appears on a command line: the request is described to curl
# through a config file on stdin, and the token is dropped from the environment before curl runs.
# The token is never printed.
set -euo pipefail
set +x

prog=mtpanel-notify-failure

say() {
  printf '%s: %s\n' "$prog" "$*" >&2
}

# Keep only characters that are safe inside a unit name, a hostname and a curl config string.
sanitize() {
  printf '%s' "$1" | tr -c 'A-Za-z0-9:_.@-' '?' | cut -c1-120
}

unit=$(sanitize "${1:-unknown-unit}")
host=$(sanitize "$(hostname 2>/dev/null || echo unknown-host)")

token="${TELEGRAM_BOT_TOKEN:-}"
chat="${TELEGRAM_CHAT_ID:-}"
unset TELEGRAM_BOT_TOKEN TELEGRAM_CHAT_ID

if ! [[ $token =~ ^[0-9]{5,16}:[A-Za-z0-9_-]{20,}$ ]]; then
  say "TELEGRAM_BOT_TOKEN is missing or malformed in /etc/mtpanel/failure-notify.env; nothing sent for $unit"
  exit 1
fi
if ! [[ $chat =~ ^-?[0-9]{1,20}$ ]]; then
  say "TELEGRAM_CHAT_ID is missing or not numeric in /etc/mtpanel/failure-notify.env; nothing sent for $unit"
  exit 1
fi

text="Юнит ${unit} упал на хосте ${host}. Подробности: journalctl -u ${unit}"

# curl config on stdout; printf is a shell builtin, so the token is not in any argv.
curl_config() {
  printf 'url = "https://api.telegram.org/bot%s/sendMessage"\n' "$token"
  printf 'data-urlencode = "chat_id=%s"\n' "$chat"
  printf 'data-urlencode = "text=%s"\n' "$text"
}

rc=0
curl_config | curl --silent --show-error --fail --proto '=https' --tlsv1.2 \
  --max-time 20 --retry 2 --retry-delay 3 --output /dev/null --config - || rc=$?

if [ "$rc" -ne 0 ]; then
  say "Telegram request failed (curl exit $rc); no alert delivered for $unit"
  exit 1
fi
say "alert sent for $unit"
