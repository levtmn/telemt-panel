"""A fake node for running the generated bootstrap and install scripts for real.

The scripts run under ``bash`` inside a temp tree (``MTPANEL_PROVISION_ROOT``) with fake tools in
front of ``PATH``: ``systemctl``, ``apt-get``, ``useradd``, ``usermod``, ``id``, ``getent``,
``visudo``, ``ssh-keygen``, ``ufw``, ``firewall-cmd``, ``curl``, ``runuser``, ``sudo``, ``sshd``,
``nft``, ``uname`` and ``chown`` (no real ownership changes: an unprivileged test run works),
plus wrappers around ``stat`` (reports the ownership ``chown`` recorded), ``chmod``, ``mv`` (carries
the recorded ownership) and ``mktemp``. Every call is appended to a log. Failures are injected with
``FAKE_FAIL`` (newline-separated globs matched against ``"<tool>:<arguments>"``).

State lives in ``state/``: ``users`` (created users), ``unlocked`` (usermod -p done), ``active`` and
``enabled`` (systemd units), ``meta/`` (recorded owners).
"""

# ruff: noqa: S603, S607, E501

from __future__ import annotations

import base64
import os
import re
import shutil
import subprocess
import sys
import textwrap
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from mtpanel.provision.bootstrap import render_bootstrap
from mtpanel.provision.common import RenderedScript
from mtpanel.provision.install_script import default_access_toml, render_install_script
from tests.unit.test_provision_support import (
    API_AUTH,
    FAKE_ASSETS,
    HUB,
    PROBE_SECRET,
    ROOT_TOML,
    SSH_KEY,
    TAR_SHA,
    USER_SECRET,
    VERSION,
)

HOST_KEY_BLOB = base64.b64encode(
    b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + b"host-key-of-the-fake-node-0123456"[:32]
).decode()
FINGERPRINT = "SHA256:FAKEFINGERPRINTFAKEFINGERPRINTFAKEFINGERPR"

FAKE_TOOL = textwrap.dedent(
    r"""
    #!/usr/bin/env bash
    # One fake for every external tool; it behaves according to its own file name.
    PATH=/usr/local/bin:/usr/bin:/bin
    name="$(basename "$0")"
    printf '%s %s\n' "$name" "$*" >> "$FAKE_LOG"
    state="$FAKE_STATE"
    mkdir -p "$state/meta"
    while IFS= read -r pattern; do
      [ -n "$pattern" ] || continue
      case "$name:$*" in $pattern) echo "fake $name: injected failure" >&2; exit 1 ;; esac
    done <<< "${FAKE_FAIL:-}"
    inlist() { # inlist FILE ITEM  (also honours the env list named by $3)
      [ -e "$1" ] && grep -qxF -- "$2" "$1" && return 0
      case " ${3:-} " in *" $2 "*) return 0 ;; esac
      return 1
    }
    case "$name" in
      systemctl)
        sub="$1"; shift
        case "$sub" in
          is-active)
            unit="${*: -1}"; inlist "$state/active" "$unit" "${FAKE_ACTIVE:-}" ;;
          is-enabled)
            unit="${*: -1}"; inlist "$state/enabled" "$unit" "${FAKE_ENABLED:-}" ;;
          enable)
            now=0; units=()
            for a in "$@"; do case "$a" in --now) now=1 ;; --*) ;; *) units+=("$a") ;; esac; done
            for u in "${units[@]}"; do
              echo "$u" >> "$state/enabled"
              [ "$now" -eq 1 ] && echo "$u" >> "$state/active"
            done
            exit 0 ;;
          start|restart)
            echo "${*: -1}" >> "$state/active"
            case "${*: -1}" in telemt.service) : > "$state/telemt-up" ;; esac
            exit 0 ;;
          stop)
            grep -vxF -- "${*: -1}" "$state/active" > "$state/active.new" 2>/dev/null; mv "$state/active.new" "$state/active"; exit 0 ;;
          *) exit 0 ;;
        esac ;;
      apt-get)
        if [ "$1" = install ]; then
          for p in "$@"; do
            case "$p" in
              sudo) for t in sudo visudo; do printf '#!/bin/sh\nexit 0\n' > "$FAKE_BIN/$t"; chmod 755 "$FAKE_BIN/$t"; done ;;
              nftables) printf '#!/bin/sh\nexit 0\n' > "$FAKE_BIN/nft"; chmod 755 "$FAKE_BIN/nft" ;;
              openssh-server) printf '#!/bin/sh\nexit 0\n' > "$FAKE_BIN/sshd"; chmod 755 "$FAKE_BIN/sshd" ;;
              curl) : ;;
              systemd-timesyncd) mkdir -p "$FAKE_ROOT/lib/systemd"; : > "$FAKE_ROOT/lib/systemd/systemd-timesyncd" ;;
            esac
          done
        fi
        exit 0 ;;
      useradd) echo "${*: -1}" >> "$state/users"; exit 0 ;;
      usermod) : > "$state/unlocked"; exit 0 ;;
      id)
        user="${*: -1}"
        inlist "$state/users" "$user" "${FAKE_USERS:-}" ;;
      getent)
        if [ "$1 $2" = "passwd mtpanel" ]; then
          echo "mtpanel:x:998:998::${FAKE_MTPANEL_HOME:-/home/mtpanel}:/bin/sh"; exit 0
        fi
        if [ "$1 $2" = "shadow mtpanel" ]; then
          if [ -e "$state/unlocked" ] || [ -n "${FAKE_UNLOCKED:-}" ]; then echo "mtpanel:*:19000:0:99999:7:::"; else echo "mtpanel:!:19000:0:99999:7:::"; fi
          exit 0
        fi
        exit 2 ;;
      visudo)
        # `visudo -cf FILE`: the file must exist; the content is recorded for the tests
        [ "$1" = "-cf" ] || exit 1
        cp -- "$2" "$state/visudo-checked" 2>/dev/null
        [ -z "${FAKE_VISUDO_FAIL:-}" ] ;;
      ssh-keygen) echo "256 $FAKE_FINGERPRINT mtpanel (ED25519)"; exit 0 ;;
      ufw) [ "$1" = status ] && { printf '%s\n' "${FAKE_UFW_STATUS:-Status: inactive}"; exit 0; }; exit 0 ;;
      firewall-cmd)
        case "$1" in
          --state) echo "${FAKE_FIREWALLD_STATE:-not running}"; [ "${FAKE_FIREWALLD_STATE:-}" = running ] ;;
          --list-ports) echo "${FAKE_FIREWALLD_PORTS:-}" ;;
          --list-services) echo "${FAKE_FIREWALLD_SERVICES:-}" ;;
        esac ;;
      curl)
        # health check (-K -): succeeds once telemt was started; release downloads: the scripted replies
        case " $* " in
          *" -K - "*) cat > "$state/curl.stdin"
            [ -n "${FAKE_HEALTH_FAIL:-}" ] && exit 22
            [ -e "$state/telemt-up" ] && exit 0
            exit 22 ;;
        esac
        out=""; prev=""; url=""
        for a in "$@"; do [ "$prev" = "-o" ] && out="$a"; prev="$a"; url="$a"; done
        n=0; [ -e "$state/dl.count" ] && n="$(cat "$state/dl.count")"
        n=$((n + 1)); echo "$n" > "$state/dl.count"
        # FAKE_DL_SCRIPT: one reply per line "<code> <redirect-or-file>"
        reply="$(sed -n "${n}p" "$FAKE_DL_SCRIPT")"
        code="${reply%% *}"; rest="${reply#* }"
        if [ "$code" = 200 ]; then cp -- "$rest" "$out"; printf '200 '; exit 0; fi
        : > "$out"; printf '%s %s' "$code" "$rest"; exit 0 ;;
      runuser)
        # runuser -u USER -- CMD...
        shift 3; exec "$@" ;;
      uname) echo "${FAKE_MACHINE:-x86_64}" ;;
      sudo|sshd|nft|sleep) exit 0 ;;
      stat)
        # stat -c FORMAT -- PATH: mode from the real file, owner from the record (default root:root)
        path="${*: -1}"
        mode="$(/usr/bin/stat -c %a -- "$path")" || exit 1
        key="$(readlink -f -- "$path" | cksum | cut -d' ' -f1)"
        owner="root:root"; [ -e "$state/meta/$key" ] && owner="$(cat "$state/meta/$key")"
        echo "$mode $owner" ;;
      chown)
        spec="$1"; shift
        for p in "$@"; do [ "$p" = "--" ] && continue
          key="$(readlink -f -- "$p" | cksum | cut -d' ' -f1)"; echo "$spec" > "$state/meta/$key"; done ;;
      mv)
        args=(); for a in "$@"; do case "$a" in -f|-T|--) ;; *) args+=("$a") ;; esac; done
        src="${args[0]}"; dst="${args[1]}"
        skey="$(readlink -f -- "$src" | cksum | cut -d' ' -f1)"
        [ -n "${FAKE_MV_FAIL:-}" ] && case "$dst" in $FAKE_MV_FAIL) echo "fake mv: injected failure" >&2; exit 1 ;; esac
        /usr/bin/mv "$@" || exit 1
        dkey="$(readlink -f -- "$dst" | cksum | cut -d' ' -f1)"
        if [ -e "$state/meta/$skey" ]; then mv "$state/meta/$skey" "$state/meta/$dkey"; else rm -f "$state/meta/$dkey"; fi ;;
    esac
    """
).lstrip()

FAKED = (
    "systemctl", "apt-get", "useradd", "usermod", "id", "getent", "visudo", "ssh-keygen", "ufw",
    "firewall-cmd", "curl", "runuser", "uname", "sudo", "sshd", "nft", "sleep", "stat", "chown", "mv",
)  # fmt: skip

REAL_TOOLS = (
    "bash", "sh", "env", "sha256sum", "mktemp", "cp", "rm", "rmdir", "cat", "cut", "mkdir", "chmod",
    "sed", "grep", "tr", "head", "tail", "diff", "dirname", "basename", "ln", "readlink", "cksum",
    "python3", "tar", "gzip", "timeout", "touch", "wc", "sort", "tee", "true", "false", "date",
)  # fmt: skip

ROOT_DIRS = ("etc/ssh", "run/systemd/system", "etc/ssl/certs", "lib/systemd", "usr/local/sbin")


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
    def p(self, rel: str) -> Path:
        return self.root / rel

    @property
    def helper(self) -> Path:
        return self.p("usr/local/sbin/mtpanel-node")

    @property
    def sudoers(self) -> Path:
        return self.p("etc/sudoers.d/mtpanel")

    @property
    def authorized_keys(self) -> Path:
        return self.p("home/mtpanel/.ssh/authorized_keys")

    # -- rendering ------------------------------------------------------------
    def bootstrap(self, **kw: object) -> RenderedScript:
        params: dict[str, object] = {
            "node_name": "node-a",
            "hub_awg_ip": HUB,
            "ssh_public_key": SSH_KEY,
            "generated_at": 1_800_000_000,
            "assets": FAKE_ASSETS,
        }
        params.update(kw)
        return render_bootstrap(**params)  # type: ignore[arg-type]

    def install(self, **kw: object) -> RenderedScript:
        params: dict[str, object] = {
            "node_name": "node-a",
            "hub_awg_ip": HUB,
            "ssh_public_key": SSH_KEY,
            "telemt_toml": ROOT_TOML,
            "access_toml": default_access_toml(PROBE_SECRET),
            "version": VERSION,
            "tar_sha256": {"x86_64": TAR_SHA},
            "generated_at": 1_800_000_000,
            "assets": FAKE_ASSETS,
        }
        params.update(kw)
        return render_install_script(**params)  # type: ignore[arg-type]

    def script_file(self, rendered: RenderedScript | str, name: str = "script.sh") -> Path:
        path = self.root.parent / name
        path.write_text(rendered if isinstance(rendered, str) else rendered.text, encoding="utf-8")
        path.chmod(0o600)
        return path

    # -- running --------------------------------------------------------------
    def run(
        self,
        script: Path | RenderedScript,
        *args: str,
        env: dict[str, str] | None = None,
        timeout: int = 90,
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
        return self.log.read_text().splitlines() if self.log.exists() else []

    def tool_calls(self, tool: str) -> list[str]:
        return [c for c in self.calls() if c.startswith(tool + " ")]

    def owner_of(self, path: Path) -> str | None:
        real = subprocess.run(
            ["readlink", "-f", "--", str(path)], capture_output=True, text=True, check=True
        ).stdout
        crc = subprocess.run(
            ["cksum"], input=real, capture_output=True, text=True, check=True
        ).stdout.split()[0]
        meta = self.state / "meta" / crc
        return meta.read_text().strip() if meta.exists() else None

    def meta(self, path: Path) -> str:
        """``"<mode> <owner>:<group>"`` the way the scripts see it."""
        mode = f"{path.stat().st_mode & 0o7777:o}"
        return f"{mode} {self.owner_of(path) or 'root:root'}"

    def snapshot(self) -> dict[str, tuple[bytes | str, str]]:
        """Every file below the root: relative path -> (content or link target, mode and owner)."""
        out: dict[str, tuple[bytes | str, str]] = {}
        for p in sorted(self.root.rglob("*")):
            rel = str(p.relative_to(self.root))
            if p.is_symlink():
                out[rel] = (os.readlink(p), "link")
            elif p.is_file():
                out[rel] = (p.read_bytes(), self.meta(p))
            else:
                out[rel] = (b"", "dir " + self.meta(p))
        return out

    def leftovers(self) -> list[Path]:
        """Temp files (``name.XXXXXX``) the scripts must never leave behind."""
        return sorted(
            p
            for p in self.root.rglob("*")
            if re.search(r"\.[A-Za-z0-9]{6}$", p.name)
            and p.is_file()
            and "mtpanel-prev" not in p.name
        )


def make_node(tmp_path: Path, *, omit: Sequence[str] = ()) -> NodeEnv:
    root = tmp_path / "node root"  # a space in the prefix on purpose
    bindir = tmp_path / "fakebin"
    state = tmp_path / "fakestate"
    log = tmp_path / "calls.log"
    for sub in ROOT_DIRS:
        (root / sub).mkdir(parents=True)
    bindir.mkdir()
    state.mkdir()
    for tool in FAKED:
        if tool in omit:
            continue
        (bindir / tool).write_text(FAKE_TOOL)
        (bindir / tool).chmod(0o755)
    (root / "etc/os-release").write_text(
        'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nID=debian\nVERSION_ID="12"\n'
    )
    (root / "etc/ssh/ssh_host_ed25519_key.pub").write_text(
        f"ssh-ed25519 {HOST_KEY_BLOB} root@node\n"
    )
    (root / "etc/ssl/certs/ca-certificates.crt").write_text("fake\n")
    (root / "lib/systemd/systemd-timesyncd").write_text("")
    # hermetic PATH: the fakes plus the plain tools the scripts need; a tool a test omits is MISSING
    for tool in REAL_TOOLS:
        real = str(Path(sys.executable).resolve()) if tool == "python3" else shutil.which(tool)
        assert real, tool
        (bindir / tool).symlink_to(real)
    env = {
        "PATH": str(bindir),
        "HOME": str(tmp_path),
        "MTPANEL_PROVISION_ROOT": str(root),
        "MTPANEL_PROVISION_EUID": "0",
        "FAKE_LOG": str(log),
        "FAKE_STATE": str(state),
        "FAKE_BIN": str(bindir),
        "FAKE_ROOT": str(root),
        "FAKE_FINGERPRINT": FINGERPRINT,
        "FAKE_ACTIVE": "systemd-timesyncd.service",
    }
    return NodeEnv(root, bindir, log, state, env)


@pytest.fixture
def node(tmp_path: Path) -> NodeEnv:
    return make_node(tmp_path)


def assert_no_secrets(*streams: str, extra: Sequence[str] = ()) -> None:
    """No API key, no user/probe secret and no 32-hex run in what a script printed."""
    from tests.unit.test_provision_support import PROBE_SECRET as probe

    pattern = re.compile(r"(?<![0-9a-f])[0-9a-fA-F]{32}(?![0-9a-fA-F])")
    for text in streams:
        for secret in (API_AUTH, probe, USER_SECRET, *extra):
            assert secret not in text
        assert not pattern.search(text), pattern.search(text)


def make_release_tar(path: Path, *, member: str = "telemt", body: str | None = None) -> str:
    """A tar.gz holding one fake `telemt` binary; returns its sha256."""
    import hashlib
    import tarfile

    content = body if body is not None else "#!/bin/sh\necho 'telemt 3.5.11'\n"
    src = path.parent / "telemt-src"
    src.write_text(content)
    src.chmod(0o755)
    with tarfile.open(path, "w:gz") as tar:
        tar.add(src, arcname=member)
    return hashlib.sha256(path.read_bytes()).hexdigest()


def dl_script(env: NodeEnv, lines: Mapping[int, str] | Sequence[str]) -> None:
    """Script the fake curl's release downloads: one reply per line."""
    text = "\n".join(lines if not isinstance(lines, Mapping) else [lines[k] for k in sorted(lines)])
    path = env.state.parent / "dl-script"
    path.write_text(text + "\n")
    env.extra_env["FAKE_DL_SCRIPT"] = str(path)
