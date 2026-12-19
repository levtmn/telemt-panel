#!/usr/bin/env bash
# Deploy the working tree to the dev VM and manage the dev server there.
# RUN THIS ON YOUR OWN MACHINE (where `ssh dev-vm` works), from a checkout of the repo.
#
#   deploy/dev/deploy.sh [deploy]   ship code, uv sync, migrate, (re)start the dev server  (default)
#   deploy/dev/deploy.sh --no-start ship code, uv sync, migrate; do not touch the server
#   deploy/dev/deploy.sh start|stop|status|logs
#   deploy/dev/deploy.sh worker start|restart|stop|status|logs
#                                   the dev worker as a user-systemd service (does not enable lingering:
#                                   it prints the one command you need to run as an administrator)
#   deploy/dev/deploy.sh tunnel     print the ssh command that forwards the dev UI to localhost:8000
#   deploy/dev/deploy.sh admin create <username>   (also: list | set-password <username> | unlock <username>)
#                                   runs `mtpanel admin ...` on the VM in an interactive ssh session, so the
#                                   password is typed on the VM and never appears in a command line
#
# Environment: MTPANEL_DEV_HOST (default: dev-vm), MTPANEL_DEV_DIR (default: mtpanel-dev),
#              MTPANEL_DEV_PORT (default: 8000), MTPANEL_DEV_SSH (ssh binary).
# The dev server listens on 127.0.0.1 ON THE VM only; reach it through an ssh tunnel (never exposed).
set -euo pipefail
# shellcheck source=deploy/dev/common.sh
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"

cmd="${1:-deploy}"
case "$cmd" in
  deploy | --no-start)
    preflight
    ship_code
    remote_script prepare
    remote_script sync
    remote_script config
    remote_script migrate
    if [ "$cmd" = deploy ]; then
      remote_script restart
    fi
    log "done. UI: $0 tunnel   then open http://127.0.0.1:${MTPANEL_DEV_PORT:-8000}"
    ;;
  start | stop | status | logs)
    preflight
    remote_script "$cmd"
    ;;
  worker)
    shift
    case "${1:-}" in start | restart | stop | status | logs) ;; *) die "usage: $0 worker start|restart|stop|status|logs" ;; esac
    preflight
    remote_script worker "$1"
    ;;
  admin)
    shift
    [ $# -ge 1 ] || die "usage: $0 admin create <username> | list | set-password <username> | unlock <username>"
    preflight
    # -t: the password prompt needs a terminal. The script is already on the VM (shipped by a deploy).
    "$SSH_BIN" -t "${SSH_OPTS[@]}" "$HOST" \
      "MTPANEL_DEV_DIR='$REMOTE_DIR' MTPANEL_DEV_PORT='${MTPANEL_DEV_PORT:-8000}' bash '$REMOTE_DIR/src/deploy/dev/remote.sh' admin $(printf '%q ' "$@")"
    ;;
  tunnel)
    validate_settings
    p="${MTPANEL_DEV_PORT:-8000}"
    echo "ssh -N -L $p:127.0.0.1:$p $HOST    # then open http://127.0.0.1:$p"
    ;;
  -h | --help | help)
    sed -n '2,17p' "$0"
    ;;
  *)
    die "unknown command '$cmd' (see --help)"
    ;;
esac
