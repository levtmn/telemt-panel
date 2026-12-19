#!/bin/bash
# Run the whole suite in resumable chunks (one pytest run per test directory, output per chunk).
# A finished chunk leaves <name>.done and is skipped on the next run, so a restarted container does not lose
# hours of work. Usage: scripts/test_chunks.sh [OUTDIR]   (default: .test-chunks/)
# The tests write a lot into the temp directory (TMPDIR, else /tmp): the script refuses to start
# when it has less than MTPANEL_MIN_TMP_MB (default 3072) free. Point TMPDIR at a bigger disk.
set -u
cd "$(dirname "$0")/.." || exit 2
out="${1:-.test-chunks}"
py="${PYTHON:-.venv/bin/python}"

tmp="${TMPDIR:-/tmp}"
need_mb="${MTPANEL_MIN_TMP_MB:-3072}"
free_mb="$(df -Pm -- "$tmp" 2>/dev/null | awk 'NR==2 {print $4}')"
if [ -z "$free_mb" ]; then
  echo "test_chunks: cannot read the free space of the temp directory '$tmp'" >&2
  exit 2
fi
if [ "$free_mb" -lt "$need_mb" ]; then
  echo "test_chunks: the temp directory '$tmp' has only ${free_mb} MB free, ${need_mb} MB are needed" >&2
  echo "test_chunks: the suite fills it (a 2 GB tmpfs /tmp overflows); set TMPDIR to a directory on a bigger disk" >&2
  exit 2
fi

mkdir -p "$out"
fail=0
for d in tests/unit tests/integration/*/ tests/e2e; do
  d="${d%/}"
  [ -d "$d" ] || continue
  # skip directories without a test file (__pycache__, helper-only directories)
  [ -n "$(find "$d" -name '__pycache__' -prune -o -name 'test_*.py' -print -quit)" ] || continue
  n="$(echo "$d" | tr '/' '_')"
  [ -f "$out/$n.done" ] && continue
  "$py" -m pytest -o addopts="" -p no:cacheprovider -q -rs "$d" > "$out/$n.txt" 2>&1
  rc=$?
  tail -1 "$out/$n.txt" > "$out/$n.done"
  [ "$rc" -eq 0 ] || [ "$rc" -eq 5 ] || fail=1
done
# loose test files directly under tests/integration
files=$(ls tests/integration/test_*.py 2>/dev/null)
if [ -n "$files" ] && [ ! -f "$out/integration_loose.done" ]; then
  # shellcheck disable=SC2086
  "$py" -m pytest -o addopts="" -p no:cacheprovider -q -rs $files > "$out/integration_loose.txt" 2>&1 || fail=1
  tail -1 "$out/integration_loose.txt" > "$out/integration_loose.done"
fi
echo "--- summary"; for f in "$out"/*.done; do echo "$(basename "$f" .done): $(cat "$f")"; done
exit "$fail"
