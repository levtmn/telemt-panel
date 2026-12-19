#!/bin/bash
# ExecStopPost= helper of the long-running mtpanel units (web, worker, ingest): ask the failure
# notifier to send an alert when the service did not stop cleanly (design 1.2, 9.5).
#
# Why this exists: OnFailure= only fires when a unit enters the "failed" state, and a service with
# Restart=always and StartLimitIntervalSec=0 (design 1.2: never give up) never does. After a crash,
# an OOM kill or a watchdog kill of a hung worker it goes straight to auto-restart, so a crash loop
# would never reach mtpanel-notify-failure@.service through OnFailure= alone.
#
# Usage, from the unit (the "+" runs it as root outside the sandbox, because starting a unit needs
# privileges; the "-" ignores a failure of the helper itself):
#   ExecStopPost=-+/opt/mtpanel/current/deploy/control/notify-if-failed.sh %n
#
# systemd puts the outcome of the run into $SERVICE_RESULT:
#   success      clean stop (systemctl stop/restart, an upgrade, shutdown): nothing is sent;
#   anything else (exit-code, signal, core-dump, watchdog, timeout, oom-kill, resources, ...): the
#   notifier instance mtpanel-notify-failure@UNIT.service is started without waiting for it.
# It is the same instance OnFailure=mtpanel-notify-failure@%n.service names, so the notifier's own
# start-rate limit (see that unit) keeps a crash loop at one message per window.
# An unset $SERVICE_RESULT (the script run by hand) counts as a clean stop: nothing to report.
set -euo pipefail

prog=mtpanel-notify-if-failed

unit=${1:-}
# The name goes into a unit name: allow only what a unit name made of %n can contain.
if ! [[ $unit =~ ^[A-Za-z0-9:_.@-]{1,120}$ ]]; then
  printf '%s: usage: notify-if-failed.sh UNIT (the unit name, %%n)\n' "$prog" >&2
  exit 2
fi

result=${SERVICE_RESULT:-success}
if [ "$result" = success ]; then
  exit 0
fi

printf '%s: %s ended with result "%s"; asking the notifier to alert\n' "$prog" "$unit" "$result" >&2
exec systemctl --no-block start "mtpanel-notify-failure@${unit}.service"
