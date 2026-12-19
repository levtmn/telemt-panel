"""A fake node for running the generated ``cutover-node.sh`` and the rollback script for real.

The scripts run under ``bash`` inside a temp tree (``MTPANEL_CUTOVER_ROOT``) with fake
``systemctl`` / ``curl`` / ``sleep`` / ``visudo`` / ``useradd`` / ``usermod`` / ``id`` / ``getent``
/ ``runuser`` / ``apt-get`` / ``chown`` binaries that append every call to a log, and wrapped real
``mv`` / ``cp`` / ``chmod`` / ``mktemp`` / ``base64`` / ``cat`` / ``touch`` / ``mkdir`` / ``rm`` /
``rmdir`` that tests can make fail. Failures are injected with ``FAKE_FAIL`` (newline-separated
globs matched against ``"<tool>:<arguments>"``, e.g. ``systemctl:restart telemt*``).
"""

# ruff: noqa: S603, S607

from __future__ import annotations

import os
import re
import shutil
import subprocess
import textwrap
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from mtpanel.cutover.export_legacy import ExportUser, render_access_toml
from mtpanel.cutover.script import (
    NodeAssets,
    RenderedCutover,
    RenderedRollback,
    render_rollback_script,
    render_script,
)
from tests.unit.test_cutover_support import API_AUTH, HUB, LEGACY, SECRET, SECRET_2, SSH_KEY

WRAPPED = ("mv", "cp", "chmod", "mktemp", "base64", "touch", "mkdir", "rm", "rmdir", "cat")
FAKED = (
    "systemctl",
    "curl",
    "sleep",
    "visudo",
    "useradd",
    "usermod",
    "id",
    "getent",
    "runuser",
    "apt-get",
    "chown",
    "ss",
)

FAKE_TOOL = textwrap.dedent(
    r"""
    #!/usr/bin/env bash
    # One fake for every external tool; it behaves according to its own file name.
    PATH=/usr/local/bin:/usr/bin:/bin   # the fake's own helpers must not hit the wrapped tools
    REAL="@@REAL@@"
    name="$(basename "$0")"
    [ -n "$REAL" ] || printf '%s %s\n' "$name" "$*" >> "$FAKE_LOG"
    state="$FAKE_STATE"
    mkdir -p "$state"
    while IFS= read -r pattern; do
      [ -n "$pattern" ] || continue
      case "$name:$*" in $pattern) echo "fake $name: injected failure" >&2; exit 1 ;; esac
    done <<< "${FAKE_FAIL:-}"
    while IFS= read -r pattern; do
      [ -n "$pattern" ] || continue
      key="$(printf '%s' "$pattern" | cksum | cut -d' ' -f1)"
      case "$name:$*" in
        $pattern)
          if [ ! -e "$state/once.$key" ]; then
            : > "$state/once.$key"
            echo "fake $name: injected one-time failure" >&2
            exit 1
          fi ;;
      esac
    done <<< "${FAKE_FAIL_ONCE:-}"
    if [ -n "$REAL" ]; then
      while IFS= read -r pattern; do
        [ -n "$pattern" ] || continue
        case "$name:$*" in
          $pattern) "$REAL" "$@"; echo "fake $name: failed after running" >&2; exit 1 ;;
        esac
      done <<< "${FAKE_FAIL_AFTER:-}"
      exec "$REAL" "$@"
    fi
    case "$name" in
      systemctl)
        case "$1" in
          is-active)
            unit="${*: -1}"
            [ -e "$state/off.$unit" ] && exit 3
            [ -e "$state/on.$unit" ] && exit 0
            case " ${FAKE_ACTIVE:-} " in *" $unit "*) exit 0 ;; *) exit 3 ;; esac ;;
          is-enabled)
            unit="${*: -1}"
            if [ -e "$state/disabled.$unit" ]; then echo disabled; exit 1; fi
            if [ -e "$state/enabled.$unit" ]; then echo enabled; exit 0; fi
            case " ${FAKE_ENABLED:-} " in
              *" $unit "*) echo enabled; exit 0 ;;
              *) echo disabled; exit 1 ;;
            esac ;;
          enable|disable|start|stop)
            verb="$1"; shift; now=0
            [ "${1:-}" = "--now" ] && { now=1; shift; }
            unit="${1:-}"
            case "$verb" in
              enable) rm -f "$state/disabled.$unit"; : > "$state/enabled.$unit"
                      [ "$now" = 1 ] && { rm -f "$state/off.$unit"; : > "$state/on.$unit"; } ;;
              disable) rm -f "$state/enabled.$unit"; : > "$state/disabled.$unit"
                      [ "$now" = 1 ] && { rm -f "$state/on.$unit"; : > "$state/off.$unit"; } ;;
              start) rm -f "$state/off.$unit"; : > "$state/on.$unit" ;;
              stop) rm -f "$state/on.$unit"; : > "$state/off.$unit" ;;
            esac
            exit 0 ;;
          cat)
            unit="${*: -1}"
            base="${MTPANEL_CUTOVER_ROOT:-}/etc/systemd/system"
            [ -f "$base/$unit" ] || exit 0
            echo "# $base/$unit"; cat "$base/$unit"
            for f in "$base/$unit.d"/*.conf; do
              [ -f "$f" ] || continue
              echo; echo "# $f"; cat "$f"
            done
            exit 0 ;;
          show)
            # `show -p MainPID --value UNIT`: a constant pid, or a new one on every call
            n=0; [ -e "$state/showcount" ] && n="$(cat "$state/showcount")"
            echo $((n + 1)) > "$state/showcount"
            if [ -n "${FAKE_MAINPID_CHANGES:-}" ]; then echo $((4000 + n)); else echo 4000; fi
            exit 0 ;;
          restart)
            n=0; [ -e "$state/restarts" ] && n="$(cat "$state/restarts")"
            echo $((n + 1)) > "$state/restarts"
            if [ -e "$FAKE_LEGACY" ]; then
              sum="$(sha256sum < "$FAKE_LEGACY" | cut -d' ' -f1)"
              echo "at-restart legacy-config present sha $sum" >> "$FAKE_LOG"
            else
              echo "at-restart legacy-config absent" >> "$FAKE_LOG"
            fi
            if [ -e "$FAKE_NEW_ROOT" ]; then
              sum="$(sha256sum < "$FAKE_NEW_ROOT" | cut -d' ' -f1)"
              echo "at-restart new-root sha $sum" >> "$FAKE_LOG"
            fi
            [ -e "$FAKE_DROPIN" ] && echo "at-restart dropin present" >> "$FAKE_LOG"
            exit 0 ;;
        esac
        exit 0 ;;
      curl)
        count=0
        [ -e "$state/curl.count" ] && count="$(cat "$state/curl.count")"
        count=$((count + 1))
        echo "$count" > "$state/curl.count"
        case " $* " in *" -K - "*) cat > "$state/curl.stdin" ;; esac
        if [ -n "${FAKE_CURL_FAIL:-}" ]; then exit 7; fi
        if [ -n "${FAKE_CURL_RC:-}" ]; then exit "$FAKE_CURL_RC"; fi
        if [ "$count" -le "${FAKE_CURL_FAIL_FIRST:-0}" ]; then exit 7; fi
        case " $* " in *" -w "*) printf '%s' "${FAKE_CURL_CODE:-200}" ;; esac
        exit 0 ;;
      id)
        user="${*: -1}"
        case " ${FAKE_USERS:-} " in *" $user "*) exit 0 ;; esac
        [ -e "$state/users" ] && grep -qx "$user" "$state/users" && exit 0
        exit 1 ;;
      useradd)
        echo "${*: -1}" >> "$state/users"; exit 0 ;;
      getent)
        if [ "$1 $2" = "passwd mtpanel" ]; then
          echo "mtpanel:x:998:998::${FAKE_MTPANEL_HOME:-/home/mtpanel}:/bin/sh"; exit 0
        fi
        exit 2 ;;
      ss)
        # `ss -ltn` with the listeners named in FAKE_SS_LISTEN (space separated Local:Port)
        echo "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process"
        for addr in ${FAKE_SS_LISTEN:-}; do echo "LISTEN 0 4096 $addr 0.0.0.0:*"; done
        exit 0 ;;
      runuser|visudo|usermod|apt-get|chown|sleep)
        exit 0 ;;
    esac
    exit 0
    """
).lstrip()

ROOT_DIRS = ("etc/systemd/system", "usr/local/bin", "usr/local/sbin")


@dataclass
class NodeEnv:
    """A temp tree that looks like a node, plus the fake tools."""

    root: Path
    bin: Path
    log: Path
    state: Path
    base_env: dict[str, str]
    extra_env: dict[str, str] = field(default_factory=dict)

    # -- paths ----------------------------------------------------------------
    @property
    def legacy(self) -> Path:
        return self.root / "etc" / "telemt.toml"

    @property
    def legacy_saved(self) -> Path:
        return self.root / "etc" / "telemt.toml.legacy"

    @property
    def legacy_aside(self) -> list[Path]:
        """The renamed copies the rollback leaves (``telemt.toml.legacy.rolled-back-<stamp>``)."""
        return sorted((self.root / "etc").glob("telemt.toml.legacy.rolled-back-*"))

    @property
    def etc_telemt(self) -> Path:
        return self.root / "etc" / "telemt"

    @property
    def new_root(self) -> Path:
        return self.etc_telemt / "telemt.toml"

    @property
    def access(self) -> Path:
        return self.etc_telemt / "access" / "access.toml"

    @property
    def lock(self) -> Path:
        return self.etc_telemt / "telemt.toml.lock"

    @property
    def dropin(self) -> Path:
        return self.root / "etc/systemd/system/telemt.service.d/95-mtpanel-cutover.conf"

    @property
    def helper(self) -> Path:
        return self.root / "usr/local/sbin/mtpanel-node"

    @property
    def sudoers(self) -> Path:
        return self.root / "etc/sudoers.d/mtpanel"

    @property
    def authorized_keys(self) -> Path:
        return self.root / "home/mtpanel/.ssh/authorized_keys"

    @property
    def expire_service(self) -> Path:
        return self.root / "etc/systemd/system/mtpanel-expire.service"

    @property
    def expire_timer(self) -> Path:
        return self.root / "etc/systemd/system/mtpanel-expire.timer"

    @property
    def telemt_bin(self) -> Path:
        return self.root / "usr/local/bin/telemt"

    # -- setup ----------------------------------------------------------------
    def write_legacy(self, text: str = LEGACY, mode: int = 0o640) -> None:
        self.legacy.parent.mkdir(parents=True, exist_ok=True)
        self.legacy.write_bytes(text.encode("utf-8"))
        self.legacy.chmod(mode)

    def render(self, text: str = LEGACY, **kw: object) -> RenderedCutover:
        params: dict[str, object] = {
            "node_name": "node-a",
            "telemt_toml": text,
            "hub_awg_ip": HUB,
            "api_auth": API_AUTH,
            "ssh_public_key": SSH_KEY,
            "telemt_bin": "/usr/local/bin/telemt",
            "stop_units": ("legacy-panel.service", "legacy-notify.timer"),
            "start_units": ("legacy-notify.timer", "legacy-panel.service"),
            "generated_at": 1_800_000_000,
            "assets": FAKE_ASSETS,
        }
        params.update(kw)
        return render_script(**params)  # type: ignore[arg-type]

    def render_rollback(self, legacy_text: str = LEGACY, **kw: object) -> RenderedRollback:
        access = render_access_toml(
            [
                ExportUser("alice", SECRET, 1_782_852_000, True),
                ExportUser("zed", SECRET_2, None, True),
            ]
        )
        params: dict[str, object] = {
            "node_name": "node-a",
            "legacy_toml": legacy_text,
            "access_toml": access,
            "start_units": ("legacy-panel.service", "legacy-notify.timer"),
            "generated_at": 1_800_000_000,
        }
        params.update(kw)
        return render_rollback_script(**params)  # type: ignore[arg-type]

    def script_file(self, rendered: RenderedCutover | RenderedRollback, name: str) -> Path:
        path = self.root / name
        path.write_text(rendered.text, encoding="utf-8")
        path.chmod(0o600)
        return path

    def run(
        self,
        script: Path | RenderedCutover | RenderedRollback,
        *args: str,
        env: dict[str, str] | None = None,
        timeout: int = 90,
    ) -> subprocess.CompletedProcess[str]:
        path = script if isinstance(script, Path) else self.script_file(script, "script.sh")
        full = {**self.base_env, **self.extra_env, **(env or {})}
        return subprocess.run(
            ["bash", str(path), *args],
            env=full,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )

    def calls(self) -> list[str]:
        if not self.log.exists():
            return []
        return self.log.read_text().splitlines()

    def tool_calls(self, tool: str) -> list[str]:
        return [c for c in self.calls() if c.startswith(tool + " ")]

    def restarts(self) -> int:
        return sum(1 for c in self.calls() if c == "systemctl restart telemt.service")

    def snapshot(self) -> dict[str, bytes]:
        """Every file below the node root (relative path -> bytes), for exact comparisons."""
        out: dict[str, bytes] = {}
        for p in sorted(self.root.rglob("*")):
            if p.is_file() and p.name not in ("script.sh",):
                out[str(p.relative_to(self.root))] = p.read_bytes()
        return out

    def leftovers(self) -> list[Path]:
        """Temp / previous-copy files the scripts must never leave behind."""
        found = [
            p
            for p in self.root.rglob("*")
            if re.search(r"\.[A-Za-z0-9]{6}$", p.name)
            and p.is_file()
            and p.name != "script.sh"
            and not p.name.endswith(".legacy")
        ]
        found += list(self.root.rglob("*.cutover-prev"))
        return sorted(set(found))


HELPER_TEXT = b"#!/usr/bin/env python3\n# fake helper\nHELPER_VERSION = '0'\n"
FAKE_ASSETS = NodeAssets(
    helper=HELPER_TEXT,
    expire_service="# Managed by mtpanel-node install-unit; test\n[Service]\nType=oneshot",
    expire_timer="# Managed by mtpanel-node install-unit; test\n[Timer]\nOnCalendar=*:*:05",
)


@pytest.fixture
def node(tmp_path: Path) -> NodeEnv:
    root = tmp_path / "node root"  # a space in the prefix on purpose
    bindir = tmp_path / "fakebin"
    state = tmp_path / "fakestate"
    log = tmp_path / "calls.log"
    for sub in ROOT_DIRS:
        (root / sub).mkdir(parents=True)
    bindir.mkdir()
    for tool in FAKED:
        (bindir / tool).write_text(FAKE_TOOL.replace("@@REAL@@", ""))
        (bindir / tool).chmod(0o755)
    for tool in WRAPPED:  # real tools that tests can make fail
        real = shutil.which(tool)
        assert real, tool
        (bindir / tool).write_text(FAKE_TOOL.replace("@@REAL@@", real))
        (bindir / tool).chmod(0o755)
    env = {
        "PATH": f"{bindir}:{os.environ['PATH']}",
        "HOME": str(tmp_path),
        "MTPANEL_CUTOVER_ROOT": str(root),
        # the scripts refuse to run unless root; inside the fake root they honour a pretended uid,
        # so these suites also run as an unprivileged user (chown & co are fakes here)
        "MTPANEL_CUTOVER_EUID": "0",
        "MTPANEL_SYSTEMCTL": str(bindir / "systemctl"),
        "MTPANEL_CURL": str(bindir / "curl"),
        "MTPANEL_SLEEP": str(bindir / "sleep"),
        "MTPANEL_SS": str(bindir / "ss"),
        "MTPANEL_VISUDO": str(bindir / "visudo"),
        "MTPANEL_USERADD": str(bindir / "useradd"),
        "MTPANEL_USERMOD": str(bindir / "usermod"),
        "MTPANEL_ID": str(bindir / "id"),
        "MTPANEL_GETENT": str(bindir / "getent"),
        "MTPANEL_RUNUSER": str(bindir / "runuser"),
        "MTPANEL_APT_GET": str(bindir / "apt-get"),
        "FAKE_LOG": str(log),
        "FAKE_STATE": str(state),
        "FAKE_LEGACY": str(root / "etc" / "telemt.toml"),
        "FAKE_NEW_ROOT": str(root / "etc/telemt/telemt.toml"),
        "FAKE_DROPIN": str(root / "etc/systemd/system/telemt.service.d/95-mtpanel-cutover.conf"),
        "FAKE_ACTIVE": "legacy-panel.service legacy-notify.timer",
        "FAKE_USERS": "",
    }
    env_obj = NodeEnv(root, bindir, log, state, env)
    env_obj.write_legacy(LEGACY)
    env_obj.telemt_bin.write_text("#!/bin/sh\nexit 0\n")
    env_obj.telemt_bin.chmod(0o755)
    return env_obj


def assert_no_secrets(*streams: str, extra: Sequence[str] = ()) -> None:
    """No user secret (32 hex) and no API key in what a script printed."""
    from tests.unit.test_cutover_support import SECRET_3

    pattern = re.compile(r"(?<![0-9a-f])[0-9a-fA-F]{32}(?![0-9a-fA-F])")
    for text in streams:
        for secret in (SECRET, SECRET_2, SECRET_3, API_AUTH, *extra):
            assert secret not in text
        assert not pattern.search(text), pattern.search(text)
