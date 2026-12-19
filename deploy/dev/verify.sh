#!/usr/bin/env bash
# Ship the working tree to the dev VM and run the full verification there; write a report you can paste back.
# RUN THIS ON YOUR OWN MACHINE (where `ssh dev-vm` works), from a checkout of the repo.
#
#   deploy/dev/verify.sh            stages: env, sync, config, ruff, mypy, unit, migrate, e2e, selftest, docker
#   deploy/dev/verify.sh --no-ship  re-run the stages against the code already on the VM
#
# Both first run the same prepare step as deploy.sh (installs uv user-locally if missing), so this is
# the only command a pristine VM needs. The stages run under a resource guard when `systemd-run --user`
# exists on the VM (dev web server and worker are stopped meanwhile and restarted afterwards).
#
# Output: ./verify-report-<timestamp>.txt (long hex strings, i.e. proxy secrets, are masked).
# Exit status: 0 all stages passed (skips allowed), 1 a stage failed, 2 the run did not complete.
# Environment: same as deploy.sh, plus MTPANEL_DEV_VERIFY_MEMORY_MAX (400M), MTPANEL_DEV_VERIFY_CPU_QUOTA (50%),
#              MTPANEL_DEV_VERIFY_RUNTIME_MAX (1800 s), MTPANEL_DEV_VERIFY_GUARD=0 (no guard).
set -euo pipefail
# shellcheck source=deploy/dev/common.sh
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"

ship=1
case "${1:-}" in
  --no-ship) ship=0 ;;
  -h | --help)
    sed -n '2,16p' "$0"
    exit 0
    ;;
  "") ;;
  *) die "unknown argument '$1' (see --help)" ;;
esac

report="${MTPANEL_DEV_REPORT:-verify-report-$(date +%Y%m%d-%H%M%S).txt}"
preflight
{
  echo "telemt-panel dev verification"
  echo "host: $HOST   remote dir: $REMOTE_DIR   local commit: $(git -C "$REPO_ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)"
  echo "started: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo
} >"$report"

if [ "$ship" = 1 ]; then ship_code; fi

# The same bootstrap as deploy.sh: directories, and uv if the VM has none.
set +e
remote_script prepare 2>&1 | sed -E 's/(ee|dd)?[0-9a-fA-F]{32,}/<hex-redacted>/g' | tee -a "$report"
prep_rc=${PIPESTATUS[0]}
set -e
if [ "$prep_rc" -ne 0 ]; then
  echo "VERIFY INCOMPLETE (prepare step failed with exit $prep_rc)" | tee -a "$report"
  exit 2
fi

set +e
# Mask anything that looks like a proxy secret before it can reach the report file or the terminal.
remote_script verify 2>&1 | sed -E 's/(ee|dd)?[0-9a-fA-F]{32,}/<hex-redacted>/g' | tee -a "$report"
ssh_rc=${PIPESTATUS[0]}
set -e

results="$(grep -E '^::stage-result:: ' "$report" | sed -E 's/^::stage-result:: //' || true)"
fail="$(printf '%s\n' "$results" | grep -c ' FAIL' || true)"
completed="$(grep -c '^::verify-done::' "$report" || true)"
{
  echo
  echo "================ summary ================"
  printf '%s\n' "$results"
  echo
  echo "report: $report"
} | tee -a "$report"

# The remote entry point exits 0 (all stages passed) or 1 (a stage failed, markers say which); anything
# else, or a missing completion marker, means the run was cut short.
if { [ "$ssh_rc" -ne 0 ] && [ "$ssh_rc" -ne 1 ]; } || [ "$completed" -eq 0 ]; then
  echo "VERIFY INCOMPLETE (ssh exit $ssh_rc, completion marker missing)" | tee -a "$report"
  exit 2
fi
if [ "$fail" -gt 0 ] || [ "$ssh_rc" -ne 0 ]; then
  echo "VERIFY FAILED ($fail stage(s), remote exit $ssh_rc)" | tee -a "$report"
  exit 1
fi
echo "VERIFY OK" | tee -a "$report"
