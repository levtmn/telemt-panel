"""Shared test support for the node helper: module loader, fake tools and the ``NodeRig``."""

# ruff: noqa: PT018, PT011, PT017, S104, S603, S607, E501, SIM102, RUF005, C420, RUF100

from __future__ import annotations

import hashlib
import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType
from typing import Any

REPO = Path(__file__).resolve().parents[3]
HELPER = Path(
    os.environ.get("MTPANEL_HELPER_UNDER_TEST") or REPO / "deploy" / "node" / "mtpanel-node"
)
UNITS_DIR = REPO / "deploy" / "node" / "units"
FAKE_TOOL = Path(__file__).with_name("fake_tool.py")
TOOLS = ("systemctl", "setpriv", "nft", "journalctl", "timeout_unused", "ufw", "firewall-cmd")

SHA_A = "a" * 64
FAKE_SECRET = "00112233445566778899aabbccddeeff"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_helper(path: Path = HELPER) -> ModuleType:
    """Import the helper script (no .py extension) as a module, fresh each time."""
    loader = importlib.machinery.SourceFileLoader("mtpanel_node_under_test", str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[loader.name] = module  # dataclasses look the module up while it executes
    loader.exec_module(module)
    return module


@dataclass
class NodeRig:
    """A temp node tree plus fake binaries; runs the helper as a subprocess."""

    root: Path
    fake_dir: Path
    bin_dir: Path
    helper: Path = HELPER
    extra_env: dict[str, str] = field(default_factory=dict)

    def path(self, absolute: str) -> Path:
        return self.root / absolute.lstrip("/")

    def env(self, **extra: str) -> dict[str, str]:
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "MTPANEL_NODE_ROOT": str(self.root),
            "MTPANEL_NODE_UID_CHECK": "0",
            "MTPANEL_FAKE_DIR": str(self.fake_dir),
            "MTPANEL_NODE_LOCK_WAIT": "5",
        }
        for tool in ("systemctl", "setpriv", "nft", "journalctl", "ufw", "firewall-cmd"):
            env["MTPANEL_NODE_" + tool.upper().replace("-", "_")] = str(self.bin_dir / tool)
        env.update(self.extra_env)
        env.update(extra)
        return env

    def run(
        self,
        *args: str,
        stdin: bytes = b"",
        ssh: str | None = None,
        timeout: float = 60,
        **extra_env: str,
    ) -> subprocess.CompletedProcess[bytes]:
        env = self.env(**extra_env)
        argv = [sys.executable, str(self.helper), *args]
        if ssh is not None:
            argv = [sys.executable, str(self.helper), "--ssh"]
            env["SSH_ORIGINAL_COMMAND"] = ssh
        return subprocess.run(  # noqa: S603
            argv, input=stdin, capture_output=True, env=env, timeout=timeout, check=False
        )

    def popen(self, *args: str, **extra_env: str) -> subprocess.Popen[bytes]:
        """Start the helper with stdin/stdout/stderr pipes (for stalled-client tests)."""
        return subprocess.Popen(  # noqa: S603
            [sys.executable, str(self.helper), *args],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=self.env(**extra_env),
        )

    # --- fake tool control ---
    def set_rules(self, rules: list[dict[str, Any]]) -> None:
        (self.fake_dir / "rules.json").write_text(json.dumps(rules))

    def set_state(self, state: str) -> None:
        (self.fake_dir / "state").write_text(state)

    def set_show(self, props: dict[str, str]) -> None:
        (self.fake_dir / "show.json").write_text(json.dumps(props))

    def set_journal(self, text: str) -> None:
        (self.fake_dir / "journal.txt").write_text(text)

    def calls(self) -> list[dict[str, Any]]:
        log = self.fake_dir / "calls.jsonl"
        if not log.exists():
            return []
        return [json.loads(line) for line in log.read_text().splitlines()]

    def calls_of(self, tool: str) -> list[list[str]]:
        return [c["argv"] for c in self.calls() if c["tool"] == tool]

    def clear_calls(self) -> None:
        log = self.fake_dir / "calls.jsonl"
        if log.exists():
            log.unlink()

    # --- tree helpers ---
    def make_telemt_tree(self) -> None:
        make_telemt_tree(self.root)


def make_telemt_tree(root: Path) -> None:
    """The directories a provisioned node has (modes as in design 1.4)."""
    for d, mode in (
        ("/etc/telemt", 0o750),
        ("/etc/telemt/access", 0o700),
        ("/etc/systemd/system", 0o755),
        ("/opt/telemt/versions", 0o755),
        ("/etc/mtpanel-node", 0o700),
        ("/var/lib/telemt", 0o700),
        ("/run", 0o755),
    ):
        path = root / d.lstrip("/")
        # mkdir(parents=True) creates the intermediate directories with the caller's umask: a
        # normal user's 002 would leave them group-writable, which the helper rightly refuses
        # ("not root-owned and private"). Pin every directory this call creates.
        created = [p for p in (path, *path.parents) if not p.exists() and root in p.parents]
        path.mkdir(parents=True, exist_ok=True)
        for directory in created:
            directory.chmod(0o755)
        path.chmod(mode)


def make_rig(tmp_path: Path) -> NodeRig:
    root = tmp_path / "node"
    root.mkdir(mode=0o755)
    root.chmod(0o755)
    fake_dir = tmp_path / "fake"
    fake_dir.mkdir()
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for tool in ("systemctl", "setpriv", "nft", "journalctl", "ufw", "firewall-cmd"):
        script = bin_dir / tool
        script.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{FAKE_TOOL}" {tool} "$@"\n')
        script.chmod(0o755)
    rig = NodeRig(root, fake_dir, bin_dir)
    rig.make_telemt_tree()
    return rig


# ----------------------------------------------------------------------------------------
# In-process harness (fast; used by the validation and fuzz tests)
# ----------------------------------------------------------------------------------------


@dataclass
class Result:
    code: int
    out: str
    err: str


class InProc:
    """Run ``main()`` of a freshly loaded helper in this process with ``run_cmd`` recorded."""

    def __init__(self, root: Path, module: ModuleType | None = None, *, tree: bool = True) -> None:
        self.helper = module or load_helper()
        if tree:
            root.mkdir(parents=True, exist_ok=True)
            root.chmod(0o755)
            make_telemt_tree(root)
        self.root = root
        self.commands: list[list[str]] = []
        self.rc_for: dict[str, int] = {}
        self.stdout_for: dict[str, str] = {}

        def _fake_run(
            argv: Any, *, env: Any, timeout: float = 30.0, stdin_data: bytes | None = None
        ) -> Any:
            self.commands.append(list(argv))
            key = os.path.basename(argv[0])
            out = self.stdout_for.get(key, "")
            if key == "systemctl" and list(argv[1:2]) == ["is-active"]:
                out = self.stdout_for.get("is-active", "inactive\n")
            return self.helper.CmdResult(self.rc_for.get(key, 0), out, "")

        self.helper.run_cmd = _fake_run

    def env(self, **extra: str) -> dict[str, str]:
        env = {
            "MTPANEL_NODE_ROOT": str(self.root),
            "MTPANEL_NODE_UID_CHECK": "0",
            "MTPANEL_NODE_LOCK_WAIT": "1",
            "MTPANEL_NODE_STDIN_TIMEOUT": "0",
        }
        env.update(extra)
        return env

    def call(
        self,
        *args: str,
        ssh: str | None = None,
        stdin: bytes = b"",
        env: dict[str, str] | None = None,
    ) -> Result:
        import io

        environment = self.env(**(env or {}))
        argv = list(args)
        if ssh is not None:
            argv = ["--ssh"]
            environment["SSH_ORIGINAL_COMMAND"] = ssh
        out, err = io.StringIO(), io.StringIO()
        code = self.helper.main(argv, environment, io.BytesIO(stdin), out, err)
        return Result(code, out.getvalue(), err.getvalue())
