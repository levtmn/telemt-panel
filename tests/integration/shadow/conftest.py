"""A fake node for running the generated ``legacy-shadow.sh`` for real.

The script runs under ``bash`` inside a temp tree (``MTPANEL_SHADOW_ROOT``) with fake
``systemctl`` / ``nft`` / ``curl`` / ``sleep`` / ``journalctl`` binaries that append every call to
a log. Failures are injected with ``FAKE_FAIL`` (newline-separated globs matched against
``"<tool>:<arguments>"``, e.g. ``systemctl:restart telemt*``).
"""

# ruff: noqa: S603, S607

from __future__ import annotations

import os
import shutil
import subprocess
import textwrap
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from mtpanel.shadow import RenderedScript, render_script
from tests.unit.test_shadow_support import HUB, LEGACY, MIRROR

WRAPPED = ("mv", "cp", "chmod", "chown", "mktemp", "base64", "sync", "stat", "cat", "date")

FAKE_TOOL = textwrap.dedent(
    r"""
    #!/usr/bin/env bash
    # One fake for every external tool; it behaves according to its own file name.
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
    while IFS= read -r pattern; do
      [ -n "$pattern" ] || continue
      case "$name:$*" in
        $pattern)
          if [ ! -e "$state/blocked" ]; then : > "$state/blocked"; exec /bin/sleep 60; fi ;;
      esac
    done <<< "${FAKE_BLOCK:-}"
    if [ -n "$REAL" ]; then
      if [ "$name" = chmod ]; then
        mode="$(stat -c %a -- "${@: -1}")"
        printf 'chmod-saw %s %s\n' "$mode" "${@: -1}" >> "$FAKE_LOG"
      fi
      while IFS= read -r pattern; do
        [ -n "$pattern" ] || continue
        case "$name:$*" in $pattern) echo corrupted >> "${@: -2:1}" ;; esac
      done <<< "${FAKE_CORRUPT_BEFORE:-}"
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
            case " ${FAKE_ACTIVE:-} " in *" $unit "*) exit 0 ;; *) exit 3 ;; esac ;;
          restart)
            sum="$(sha256sum < "$FAKE_CONFIG" | cut -d' ' -f1)"
            echo "at-restart config-sha $sum" >> "$FAKE_LOG"
            [ -e "$FAKE_DROPIN" ] && echo "at-restart dropin present" >> "$FAKE_LOG"
            [ -e "$state/nft.loaded" ] && echo "at-restart nft loaded" >> "$FAKE_LOG"
            exit 0 ;;
        esac
        exit 0 ;;
      nft)
        case "$1" in
          list) [ -n "${FAKE_NFT_EXISTS:-}" ] && exit 0; exit 1 ;;
          -c)
            if [ -n "${FAKE_NFT_REAL_CHECK:-}" ]; then exec "$FAKE_REAL_NFT" "$@"; fi
            exit 0 ;;
          -f) cp -- "$2" "$state/nft.loaded"; exit 0 ;;
          delete) rm -f "$state/nft.loaded"; exit 0 ;;
        esac
        exit 0 ;;
      curl)
        count=0
        [ -e "$state/curl.count" ] && count="$(cat "$state/curl.count")"
        count=$((count + 1))
        echo "$count" > "$state/curl.count"
        if [ -n "${FAKE_CURL_FAIL:-}" ]; then exit 7; fi
        if [ "$count" -le "${FAKE_CURL_FAIL_FIRST:-0}" ]; then exit 7; fi
        exit 0 ;;
    esac
    exit 0
    """
).lstrip()


@dataclass
class NodeEnv:
    """A temp tree that looks like a node, plus the fake tools."""

    root: Path
    bin: Path
    log: Path
    state: Path
    base_env: dict[str, str]
    extra_env: dict[str, str] = field(default_factory=dict)

    @property
    def config(self) -> Path:
        return self.root / "etc" / "telemt.toml"

    @property
    def dropin(self) -> Path:
        return self.root / "etc/systemd/system/telemt.service.d/90-mtpanel-shadow.conf"

    @property
    def nft_conf(self) -> Path:
        return self.root / "etc/mtpanel-node/nft.conf"

    @property
    def nft_unit(self) -> Path:
        return self.root / "etc/systemd/system/mtpanel-nft.service"

    def write_config(self, text: str, mode: int = 0o640) -> None:
        self.config.parent.mkdir(parents=True, exist_ok=True)
        self.config.write_bytes(text.encode("utf-8"))
        self.config.chmod(mode)

    def render(self, text: str = LEGACY, **kw: object) -> RenderedScript:
        params: dict[str, object] = {
            "node_name": "node-a",
            "telemt_toml": text,
            "hub_awg_ip": HUB,
            "mirror_source_ips": (MIRROR,),
            "mirror_listen_port": 8443,
            "stop_units": ("legacy-panel.service", "legacy-notify.timer"),
            "start_units": ("legacy-notify.timer", "legacy-panel.service"),
            "generated_at": 1_800_000_000,
        }
        params.update(kw)
        return render_script(**params)  # type: ignore[arg-type]

    def script_file(self, rendered: RenderedScript, name: str = "legacy-shadow.sh") -> Path:
        path = self.root / name
        path.write_text(rendered.text, encoding="utf-8")
        path.chmod(0o600)
        return path

    def run(
        self,
        script: Path | RenderedScript,
        *args: str,
        env: dict[str, str] | None = None,
        timeout: int = 60,
    ) -> subprocess.CompletedProcess[str]:
        path = script if isinstance(script, Path) else self.script_file(script)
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
        """Every logged call, in order."""
        if not self.log.exists():
            return []
        return self.log.read_text().splitlines()

    def tool_calls(self, tool: str) -> list[str]:
        return [c for c in self.calls() if c.startswith(tool + " ")]

    def backups(self) -> list[Path]:
        return sorted(self.config.parent.glob("telemt.toml.shadow-bak.*"))

    def leftovers(self) -> list[Path]:
        """Temp files the script must never leave behind."""
        return sorted(self.config.parent.glob("telemt.toml.shadow-new.*")) + sorted(
            self.config.parent.glob("telemt.toml.shadow-rb.*")
        )


@pytest.fixture
def node(tmp_path: Path) -> NodeEnv:
    root = tmp_path / "node root"  # a space in the prefix on purpose
    bindir = tmp_path / "fakebin"
    state = tmp_path / "fakestate"
    log = tmp_path / "calls.log"
    for sub in ("etc/systemd/system",):
        (root / sub).mkdir(parents=True)
    bindir.mkdir()
    for tool in ("systemctl", "nft", "curl", "sleep", "journalctl"):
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
        "MTPANEL_SHADOW_ROOT": str(root),
        # the script refuses to run unless root; inside the fake root it honours a pretended uid,
        # so this suite also runs as an unprivileged user
        "MTPANEL_SHADOW_EUID": "0",
        "MTPANEL_SYSTEMCTL": str(bindir / "systemctl"),
        "MTPANEL_NFT": str(bindir / "nft"),
        "MTPANEL_CURL": str(bindir / "curl"),
        "MTPANEL_SLEEP": str(bindir / "sleep"),
        "MTPANEL_JOURNALCTL": str(bindir / "journalctl"),
        "FAKE_LOG": str(log),
        "FAKE_STATE": str(state),
        "FAKE_CONFIG": str(root / "etc" / "telemt.toml"),
        "FAKE_DROPIN": str(root / "etc/systemd/system/telemt.service.d/90-mtpanel-shadow.conf"),
        "FAKE_ACTIVE": "legacy-panel.service legacy-notify.timer",
        "FAKE_REAL_NFT": "/usr/sbin/nft",
    }
    env_obj = NodeEnv(root, bindir, log, state, env)
    env_obj.write_config(LEGACY)
    return env_obj


NodeFactory = Callable[[], NodeEnv]


def assert_no_secrets(*streams: str) -> None:
    """No user secret (32 hex, as such or inside an ee-link) in what the script printed."""
    import re

    from tests.unit.test_shadow_support import SECRET, SECRET_2

    pattern = re.compile(r"(?<![0-9a-f])[0-9a-fA-F]{32}(?![0-9a-fA-F])")
    for text in streams:
        assert SECRET not in text
        assert SECRET_2 not in text
        assert not pattern.search(text), pattern.search(text)
