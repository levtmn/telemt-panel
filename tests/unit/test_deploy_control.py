"""Static and functional checks for the control VM deployment files (deploy/control).

Sources of truth: design sections 1.2 (processes, shared hardening, directory table, CLI wrapper),
11.1 (network, Caddy, nftables) and 13 (backups, upload, hostconf, hubcheck).

* The systemd units, sysusers/tmpfiles, nftables, Caddy and the config example are parsed and
  compared with the design.
* The scripts are syntax-checked (``bash -n`` / ``sh -n``, shellcheck when installed) and exercised
  with fake ``gcloud``, ``curl``, ``awg``, ``systemctl`` ... in temporary directories. Nothing here
  touches the network, the clock or the real system.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import shlex
import shutil
import stat
import struct
import subprocess
import tarfile
import tempfile
import tomllib
from dataclasses import dataclass, field
from io import BytesIO
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from pydantic import BaseModel

from mtpanel.config import CONFIG_ENV, DEFAULT_CONFIG_PATH, Settings

ROOT = Path(__file__).resolve().parents[2]
CONTROL = ROOT / "deploy" / "control"
SYSTEMD = CONTROL / "systemd"

WEB = "mtpanel-web.service"
WORKER = "mtpanel-worker.service"
INGEST = "mtpanel-ingest.service"
TRIAL = "mtpanel-trial.service"
BACKUP = "mtpanel-backup.service"
UPLOAD = "mtpanel-upload.service"
HOSTCONF = "mtpanel-hostconf.service"
HUBCHECK = "mtpanel-hubcheck.service"
NOTIFY = "mtpanel-notify-failure@.service"

LONG_RUNNING = [WEB, WORKER, INGEST, TRIAL]
#: The trial API exits 0 while `[trial] enabled = false`, so it restarts only on failure.
RESTART_ON_FAILURE = {TRIAL}
# Units that may hold the master key (design 1.2): everybody else must not even see the file.
MASTER_KEY = "/etc/mtpanel/master.key"
MASTER_KEY_UNITS = (WEB, WORKER, TRIAL)
# Appended to ExecStopPost= of the restarting units; see notify-if-failed.sh for the reason.
STOP_POST = "-+/opt/mtpanel/current/deploy/control/notify-if-failed.sh %n"
ONESHOT = [BACKUP, UPLOAD, HOSTCONF, HUBCHECK, NOTIFY]
SERVICES = [*LONG_RUNNING, *ONESHOT]
TIMERS = {
    "mtpanel-backup.timer": BACKUP,
    "mtpanel-hostconf.timer": HOSTCONF,
    "mtpanel-hubcheck.timer": HUBCHECK,
}

# Design 1.2 "Общие настройки unit-ов mtpanel".
SHARED_HARDENING = {
    "NoNewPrivileges": "yes",
    "ProtectSystem": "strict",
    "ProtectHome": "yes",
    "PrivateTmp": "yes",
    "PrivateDevices": "yes",
    "ProtectProc": "invisible",
    "ProcSubset": "pid",
    "UMask": "0027",
    "CapabilityBoundingSet": "",
    "RestrictAddressFamilies": "AF_INET AF_INET6 AF_UNIX",
    "SystemCallFilter": "@system-service",
}
# Extra hardening we add on top; compatible with every unit.
EXTRA_HARDENING = {
    "ProtectKernelTunables": "yes",
    "ProtectKernelModules": "yes",
    "ProtectKernelLogs": "yes",
    "ProtectControlGroups": "yes",
    "ProtectClock": "yes",
    "RestrictNamespaces": "yes",
    "RestrictRealtime": "yes",
    "RestrictSUIDSGID": "yes",
    "LockPersonality": "yes",
    "SystemCallArchitectures": "native",
}
# The only places where a unit may differ from the shared list. Each one is the minimum the job
# needs, and each key must be explained in a comment of the unit itself.
DEVIATIONS = {
    HOSTCONF: {"CapabilityBoundingSet": "CAP_DAC_OVERRIDE"},
    HUBCHECK: {
        "CapabilityBoundingSet": "CAP_NET_ADMIN",
        "ProcSubset": "all",
        "RestrictAddressFamilies": "AF_INET AF_INET6 AF_UNIX AF_NETLINK",
    },
}
MEMORY_MAX = {WEB: "300M", WORKER: "600M", INGEST: "150M", TRIAL: "120M"}
RUN_AS = {
    WEB: "mtpanel",
    WORKER: "mtpanel",
    TRIAL: "mtpanel",
    BACKUP: "mtpanel",
    INGEST: "mtpanel-ingest",
    UPLOAD: "mtpanel-upload",
    HOSTCONF: "root",
    HUBCHECK: "root",
    NOTIFY: "root",
}

TEMPLATE_PLACEHOLDERS = {
    "Caddyfile": {"PANEL_HOST", "EGRESS_IP"},
    "nftables.conf": {"EGRESS_IP", "AWG_PORT", "NODE_PUBLIC_IPS", "PROBE_AWG_IP"},
    "mtpanel.toml.example": {"PANEL_HOST", "EGRESS_IP"},
}
PLACEHOLDER_RE = re.compile(r"<[A-Z][A-Z0-9_]*>")

SAMPLE = {
    "PANEL_HOST": "panel.example.com",
    "EGRESS_IP": "203.0.113.10",
    "AWG_PORT": "51820",
    "NODE_PUBLIC_IPS": "198.51.100.11,198.51.100.12",
    "PROBE_AWG_IP": "10.66.0.200",
}

SCRIPTS = sorted(p.name for p in CONTROL.glob("*.sh"))
EXECUTABLE = [
    "upload.sh",
    "hostconf.sh",
    "hubcheck.sh",
    "notify-failure.sh",
    "notify-if-failed.sh",
    "install-control.sh",
    "render.sh",
    "mtpanel",
]


# ---------------------------------------------------------------------------------------------
# helpers


def active_lines(text: str) -> list[str]:
    """Non-empty lines that are not comments."""
    return [
        ln.strip() for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")
    ]


def logical_lines(text: str) -> list[str]:
    """Shell/ini lines with backslash continuations joined and comment lines dropped."""
    out: list[str] = []
    buf = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not buf and (not line or line.startswith("#")):
            continue
        if line.endswith("\\"):
            buf += line[:-1].rstrip() + " "
            continue
        out.append((buf + line).strip())
        buf = ""
    if buf:
        out.append(buf.strip())
    return out


def run(
    cmd: list[str],
    *,
    env: dict[str, str] | None = None,
    input_text: str | None = None,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        cmd,
        env=env,
        input=input_text,
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def write_exe(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)
    return path


def script_env(bin_dir: Path | None = None, **extra: str) -> dict[str, str]:
    """A clean environment: no MTPANEL_*/cloud/Telegram variables leak in from the developer."""
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("MTPANEL_", "CLOUDSDK_", "TELEGRAM_", "FAKE_", "SERVICE_RESULT"))
    }
    env["LC_ALL"] = "C"
    if bin_dir is not None:
        env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '/usr/bin:/bin')}"
    env.update(extra)
    return env


def require(*tools: str) -> None:
    for tool in tools:
        if shutil.which(tool) is None:
            pytest.skip(f"{tool} is not installed")


def python3_has_tomllib() -> bool:
    exe = shutil.which("python3")
    if exe is None:
        return False
    return run([exe, "-c", "import tomllib"]).returncode == 0


def render(template: str, **values: str) -> str:
    args = [f"{k}={v}" for k, v in values.items()]
    proc = run(["bash", str(CONTROL / "render.sh"), str(CONTROL / template), *args])
    assert proc.returncode == 0, proc.stderr
    return proc.stdout


# ---------------------------------------------------------------------------------------------
# systemd unit parser (tolerant)


@dataclass
class Unit:
    name: str
    text: str
    sections: dict[str, dict[str, list[str]]] = field(default_factory=dict)
    problems: list[str] = field(default_factory=list)

    def values(self, section: str, key: str) -> list[str]:
        return self.sections.get(section, {}).get(key, [])

    def single(self, section: str, key: str) -> str:
        vals = self.values(section, key)
        assert len(vals) == 1, f"{self.name}: [{section}] {key} is assigned {len(vals)} times"
        return vals[0]

    def all_values(self) -> list[str]:
        return [v for sec in self.sections.values() for vals in sec.values() for v in vals]

    def comments(self) -> str:
        return "\n".join(ln for ln in self.text.splitlines() if ln.lstrip().startswith("#"))


_SECTION_RE = re.compile(r"^\[([^\]]+)\]$")
_ASSIGN_RE = re.compile(r"^([A-Za-z][A-Za-z0-9_]*)\s*=\s*(.*)$")


def parse_unit(text: str, name: str = "<memory>") -> Unit:
    """Parse systemd unit syntax tolerantly.

    Handles ``#``/``;`` comments, blank lines, trailing-backslash continuations (comments inside
    a continuation are skipped), repeated keys and empty assignments (kept as ``""``, they are
    meaningful: ``CapabilityBoundingSet=``). Anything it cannot make sense of is collected in
    ``problems`` instead of raising.
    """
    unit = Unit(name=name, text=text)
    logical: list[tuple[int, str]] = []
    buf = ""
    start = 0
    for number, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if stripped[:1] in ("#", ";"):
            continue
        if not stripped:
            if buf:
                logical.append((start, buf.strip()))
                buf = ""
            continue
        if not buf:
            start = number
        if stripped.endswith("\\"):
            buf += stripped[:-1].rstrip() + " "
            continue
        logical.append((start, (buf + stripped).strip()))
        buf = ""
    if buf:
        logical.append((start, buf.strip()))

    section: str | None = None
    for number, line in logical:
        header = _SECTION_RE.match(line)
        if header:
            section = header.group(1)
            unit.sections.setdefault(section, {})
            continue
        assign = _ASSIGN_RE.match(line)
        if assign is None:
            unit.problems.append(f"line {number}: not a section or an assignment: {line!r}")
        elif section is None:
            unit.problems.append(f"line {number}: assignment before any section: {line!r}")
        else:
            unit.sections[section].setdefault(assign.group(1), []).append(assign.group(2).strip())
    return unit


def load_unit(name: str) -> Unit:
    return parse_unit((SYSTEMD / name).read_text(encoding="utf-8"), name)


def norm(value: str) -> str:
    return " ".join(value.split())


def exec_args(unit: Unit, key: str = "ExecStart") -> list[str]:
    return shlex.split(unit.single("Service", key))


# ---------------------------------------------------------------------------------------------
# the parser itself


def test_parser_handles_comments_continuations_duplicates_and_empty_assignments() -> None:
    text = """\
# leading comment
; another comment style
[Unit]
Description = A unit
OnFailure=a.service
OnFailure=b.service

[Service]
ExecStart=/bin/echo one \\
   two \\
   # comment inside a continuation
   three
CapabilityBoundingSet=
Environment="A=1 2"
junk line without an assignment
[Install]
WantedBy=multi-user.target
"""
    unit = parse_unit(text, "sample")
    assert unit.values("Unit", "Description") == ["A unit"]
    assert unit.values("Unit", "OnFailure") == ["a.service", "b.service"]
    assert unit.values("Service", "ExecStart") == ["/bin/echo one two three"]
    assert unit.values("Service", "CapabilityBoundingSet") == [""]
    assert unit.values("Service", "Environment") == ['"A=1 2"']
    assert unit.values("Install", "WantedBy") == ["multi-user.target"]
    assert len(unit.problems) == 1
    assert "junk line" in unit.problems[0]


def test_parser_reports_assignments_before_a_section() -> None:
    unit = parse_unit("Key=value\n[Unit]\nA=b\n")
    assert unit.values("Unit", "A") == ["b"]
    assert any("before any section" in p for p in unit.problems)


def test_parser_is_tolerant_of_empty_and_dangling_input() -> None:
    assert parse_unit("").sections == {}
    assert parse_unit("[Service]\nExecStart=a \\\n").values("Service", "ExecStart") == ["a"]
    assert parse_unit("[Service]\r\nUser=x\r\n").values("Service", "User") == ["x"]


_KEYS = st.from_regex(r"[A-Z][A-Za-z0-9]{0,15}", fullmatch=True)
_WORDS = st.lists(
    st.from_regex(r"[A-Za-z0-9_./:=@%-]{1,12}", fullmatch=True), min_size=0, max_size=5
)


@settings(
    max_examples=100,
    suppress_health_check=[HealthCheck.too_slow],
    deadline=None,
    derandomize=True,
)
@given(
    entries=st.lists(st.tuples(st.sampled_from(["Unit", "Service", "Install"]), _KEYS, _WORDS)),
    split_at=st.integers(min_value=0, max_value=4),
)
def test_parser_round_trips_generated_units(
    entries: list[tuple[str, str, list[str]]], split_at: int
) -> None:
    expected: dict[str, dict[str, list[str]]] = {}
    chunks: dict[str, list[str]] = {}
    for section, key, words in entries:
        value = " ".join(words)
        expected.setdefault(section, {}).setdefault(key, []).append(value)
        if split_at and len(words) > split_at:
            head, tail = " ".join(words[:split_at]), " ".join(words[split_at:])
            line = f"{key}={head} \\\n    # noise\n    {tail}"
        else:
            line = f"{key} = {value}"
        chunks.setdefault(section, []).append(line)
    text = "# header\n" + "".join(
        f"[{section}]\n" + "\n; comment\n".join(lines) + "\n\n" for section, lines in chunks.items()
    )
    unit = parse_unit(text)
    assert unit.problems == []
    assert unit.sections == expected


# ---------------------------------------------------------------------------------------------
# unit inventory and structure


def test_the_expected_set_of_units_exists() -> None:
    present = sorted(p.name for p in SYSTEMD.iterdir() if p.is_file())
    assert present == sorted([*SERVICES, *TIMERS])
    assert (SYSTEMD / "caddy.service.d" / "mtpanel.conf").is_file()


@pytest.mark.parametrize("name", [*SERVICES, *TIMERS])
def test_units_parse_cleanly_and_are_ascii(name: str) -> None:
    unit = load_unit(name)
    assert unit.problems == []
    assert unit.text.isascii()
    assert unit.text.endswith("\n")
    assert unit.values("Unit", "Description")
    assert unit.values("Unit", "Documentation")


@pytest.mark.parametrize("name", SERVICES)
def test_shared_hardening_is_applied_exactly(name: str) -> None:
    unit = load_unit(name)
    deviations = DEVIATIONS.get(name, {})
    for key, shared in SHARED_HARDENING.items():
        assert norm(unit.single("Service", key)) == deviations.get(key, shared), f"{name}: {key}"


@pytest.mark.parametrize("name", SERVICES)
def test_extra_hardening_is_applied(name: str) -> None:
    unit = load_unit(name)
    for key, value in EXTRA_HARDENING.items():
        assert norm(unit.single("Service", key)) == value, f"{name}: {key}"


def test_deviations_from_the_shared_list_are_few_and_explained() -> None:
    assert set(DEVIATIONS) == {HOSTCONF, HUBCHECK}
    for name, deviations in DEVIATIONS.items():
        comments = load_unit(name).comments()
        for key in deviations:
            assert key in comments, f"{name} deviates in {key} without saying why"
    # Root units that deviate still keep every other directive, and no other unit has a
    # non-empty capability set, an open /proc or extra address families.
    for name in SERVICES:
        if name in DEVIATIONS:
            continue
        unit = load_unit(name)
        assert unit.single("Service", "CapabilityBoundingSet") == ""
        assert "AF_NETLINK" not in unit.single("Service", "RestrictAddressFamilies")


@pytest.mark.parametrize("name", LONG_RUNNING)
def test_long_running_units_restart_always(name: str) -> None:
    unit = load_unit(name)
    expected = "on-failure" if name in RESTART_ON_FAILURE else "always"
    assert unit.single("Service", "Restart") == expected
    assert unit.single("Service", "RestartSec") == "5"
    assert unit.single("Install", "WantedBy") == "multi-user.target"


@pytest.mark.parametrize("name", ONESHOT)
def test_oneshot_units_have_no_restart_because_systemd_refuses_it(name: str) -> None:
    """Restart=always is rejected for Type=oneshot ("Refusing"); the timer is the retry."""
    unit = load_unit(name)
    assert unit.single("Service", "Type") == "oneshot"
    assert unit.values("Service", "Restart") in ([], ["no"])


@pytest.mark.parametrize("name", SERVICES)
def test_start_limit_is_disabled_and_failures_are_reported(name: str) -> None:
    unit = load_unit(name)
    on_failure = unit.values("Unit", "OnFailure")
    if name == NOTIFY:
        assert on_failure == [], "the notifier must not trigger itself"
        # The notifier is the one unit that keeps a start limit: it is what stops a crash loop
        # from flooding the chat (see the next tests).
        assert unit.single("Unit", "StartLimitIntervalSec") == "10min"
        assert unit.single("Unit", "StartLimitBurst") == "1"
    else:
        assert unit.single("Unit", "StartLimitIntervalSec") == "0"
        assert on_failure == ["mtpanel-notify-failure@%n.service"]


@pytest.mark.parametrize("name", LONG_RUNNING)
def test_restarting_units_alert_through_exec_stop_post_because_on_failure_never_fires(
    name: str,
) -> None:
    """OnFailure= fires only on the "failed" state, which Restart=always with the start limit
    disabled never reaches: a crash loop or a watchdog kill would stay silent. ExecStopPost=
    closes the gap."""
    unit = load_unit(name)
    assert unit.single("Service", "Restart") in ("always", "on-failure")
    assert unit.single("Unit", "StartLimitIntervalSec") == "0"  # the reason OnFailure= is blind
    assert unit.values("Service", "ExecStopPost") == [STOP_POST]
    # "+" (root, outside the sandbox: starting a unit needs privileges) and "-" (a failure of the
    # helper must not turn a clean stop into a failed one).
    prefix = STOP_POST.split("/", 1)[0]
    assert set(prefix) == {"-", "+"}
    assert "notify-if-failed.sh" in unit.comments(), "the unit must say why it has the hook"
    assert unit.values("Unit", "OnFailure") == ["mtpanel-notify-failure@%n.service"]


@pytest.mark.parametrize("name", [n for n in SERVICES if n not in LONG_RUNNING])
def test_oneshot_units_do_not_need_the_stop_hook(name: str) -> None:
    """A oneshot that fails does enter the failed state, so OnFailure= is enough (and the hook
    would also fire for a clean stop of a unit the notifier itself runs under)."""
    unit = load_unit(name)
    assert unit.values("Service", "ExecStopPost") == []
    assert unit.values("Service", "Restart") in ([], ["no"])


@pytest.mark.parametrize("name", TIMERS)
def test_timers_report_failures_too(name: str) -> None:
    assert load_unit(name).values("Unit", "OnFailure") == ["mtpanel-notify-failure@%n.service"]


@pytest.mark.parametrize("name", SERVICES)
def test_memory_limits(name: str) -> None:
    unit = load_unit(name)
    value = unit.single("Service", "MemoryMax")
    assert re.fullmatch(r"\d+[MG]", value)
    if name in MEMORY_MAX:
        assert value == MEMORY_MAX[name]


@pytest.mark.parametrize("name", SERVICES)
def test_service_users(name: str) -> None:
    unit = load_unit(name)
    assert unit.single("Service", "User") == RUN_AS[name]
    if RUN_AS[name] != "root":
        assert unit.single("Service", "Group") == RUN_AS[name]


@pytest.mark.parametrize("name", SERVICES)
def test_directories_come_from_tmpfiles_not_from_systemd(name: str) -> None:
    unit = load_unit(name)
    for key in (
        "RuntimeDirectory",
        "StateDirectory",
        "CacheDirectory",
        "LogsDirectory",
        "ConfigurationDirectory",
    ):
        assert unit.values("Service", key) == [], f"{name}: {key}"


def test_credentials_are_handed_only_to_the_units_that_need_them() -> None:
    for name in SERVICES:
        unit = load_unit(name)
        creds = unit.values("Service", "LoadCredential")
        if name in (WEB, WORKER, TRIAL):
            assert creds == ["master.key:/etc/mtpanel/master.key"]
        elif name == INGEST:
            assert creds == ["probe-token:/etc/mtpanel/probe-token.sha256"]
        else:
            assert creds == [], name
        for key in ("SetCredential", "LoadCredentialEncrypted", "SetCredentialEncrypted"):
            assert unit.values("Service", key) == [], f"{name}: {key}"
        # Only the key file counts here (comments and descriptions may talk about it), and only
        # outside InaccessiblePaths=, which exists to hide it.
        names_master = any(
            MASTER_KEY in v
            for sec in unit.sections.values()
            for key, vals in sec.items()
            if key != "InaccessiblePaths"
            for v in vals
        )
        assert names_master == (name in MASTER_KEY_UNITS), f"{name} and the master key"


@pytest.mark.parametrize("name", SERVICES)
def test_the_master_key_is_hidden_from_every_unit_that_does_not_get_it(name: str) -> None:
    """The file is root:0400, which a root unit (hostconf tars /etc/mtpanel; hubcheck, the
    notifier) can read without any capability. Mount-level denial backs up the rule."""
    unit = load_unit(name)
    hidden = [v for v in unit.values("Service", "InaccessiblePaths") if MASTER_KEY in v]
    if name in MASTER_KEY_UNITS:
        assert hidden == [], f"{name} receives the key through LoadCredential="
    else:
        # "-" keeps the unit startable before the installer has created the key.
        assert hidden == [f"-{MASTER_KEY}"], name


def test_ingest_has_no_master_key_no_db_and_no_tunnel_dependency() -> None:
    unit = load_unit(INGEST)
    # Only the key file matters here: the Description may say "no master key" in prose, and
    # InaccessiblePaths= names the file in order to hide it.
    assert all(
        MASTER_KEY not in v
        for key, vals in unit.sections["Service"].items()
        if key != "InaccessiblePaths"
        for v in vals
    )
    assert unit.values("Service", "LoadCredential") == [
        "probe-token:/etc/mtpanel/probe-token.sha256"
    ]
    assert "/var/lib/mtpanel" in unit.values("Service", "InaccessiblePaths")
    for name in (WEB, WORKER, INGEST):
        for value in load_unit(name).all_values():
            assert "awg-quick" not in value, f"{name} must not depend on the tunnel"
    # Never open the port before the firewall is loaded; start only once a token is provisioned.
    assert "nftables.service" in unit.single("Unit", "After").split()
    assert unit.single("Unit", "ConditionPathExists") == "/etc/mtpanel/probe-token.sha256"
    assert f"-{MASTER_KEY}" in unit.values("Service", "InaccessiblePaths")


def test_web_command_line() -> None:
    unit = load_unit(WEB)
    args = exec_args(unit)
    assert args[0] == "/opt/mtpanel/current/.venv/bin/uvicorn"
    assert args[1] == "mtpanel.web.app:create_app"
    assert "--factory" in args
    assert args[args.index("--uds") + 1] == "/run/mtpanel-web/web.sock"
    assert args[args.index("--workers") + 1] == "1"
    assert "--proxy-headers" not in args
    assert "--no-proxy-headers" in args
    assert "--no-access-log" in args  # design 11.5: uvicorn's access log is off
    assert "--host" not in args
    assert "--port" not in args
    assert unit.single("Service", "Type") == "simple"


def test_worker_command_line_and_watchdog() -> None:
    unit = load_unit(WORKER)
    assert exec_args(unit) == ["/opt/mtpanel/current/.venv/bin/python", "-m", "mtpanel.worker"]
    assert unit.single("Service", "Type") == "notify"
    assert unit.single("Service", "WatchdogSec") == "60"
    assert unit.single("Service", "NotifyAccess") == "main"


def test_ingest_command_line() -> None:
    args = exec_args(load_unit(INGEST))
    assert args[0] == "/opt/mtpanel/current/.venv/bin/uvicorn"
    assert args[1] == "mtpanel.ingest.app:create_app"
    assert "--factory" in args
    assert args[args.index("--host") + 1] == "0.0.0.0"  # noqa: S104
    assert args[args.index("--port") + 1] == "8081"
    assert "--uds" not in args
    assert "--proxy-headers" not in args


def test_backup_service_runs_the_cli_and_hands_over_to_the_uploader() -> None:
    unit = load_unit(BACKUP)
    assert exec_args(unit) == [
        "/opt/mtpanel/current/.venv/bin/python",
        "-m",
        "mtpanel.cli",
        "backup",
        "create",
    ]
    assert unit.values("Unit", "OnSuccess") == [UPLOAD]
    for name in SERVICES:
        if name != BACKUP:
            assert load_unit(name).values("Unit", "OnSuccess") == []
    # The Python CLI refuses to run as root, and the backup does not need the master key.
    assert unit.single("Service", "User") == "mtpanel"


@pytest.mark.parametrize(
    ("name", "script"),
    [
        (UPLOAD, "upload.sh"),
        (HOSTCONF, "hostconf.sh"),
        (HUBCHECK, "hubcheck.sh"),
        (NOTIFY, "notify-failure.sh"),
    ],
)
def test_script_units_point_at_scripts_of_the_release(name: str, script: str) -> None:
    args = exec_args(load_unit(name))
    assert args[0] == f"/opt/mtpanel/current/deploy/control/{script}"
    path = CONTROL / script
    assert path.is_file()
    assert os.access(path, os.X_OK), f"{script} must be executable"


@pytest.mark.parametrize("name", SERVICES)
def test_every_script_a_unit_runs_exists_in_the_release_and_is_executable(name: str) -> None:
    unit = load_unit(name)
    prefix = "/opt/mtpanel/current/deploy/control/"
    commands = [
        v
        for key in ("ExecStart", "ExecStartPre", "ExecStopPost", "ExecStop")
        for v in unit.values("Service", key)
    ]
    for command in commands:
        word = shlex.split(command)[0].lstrip("-+!@:")
        if word.startswith(prefix):
            path = CONTROL / word.removeprefix(prefix)
            assert path.is_file(), f"{name}: {word} does not exist in deploy/control"
            assert os.access(path, os.X_OK), f"{name}: {path.name} must be executable"


def test_notify_unit_passes_the_instance_and_loads_the_env_file() -> None:
    unit = load_unit(NOTIFY)
    assert exec_args(unit)[1:] == ["%i"]  # %i, not %I: dashes must stay dashes
    assert unit.values("Service", "EnvironmentFile") == ["-/etc/mtpanel/failure-notify.env"]
    assert unit.single("Service", "User") == "root"


# Least privilege: the exact set of paths each unit may write (everything else is read-only under
# ProtectSystem=strict). A new entry here is a deliberate decision, not a side effect.
WRITABLE = {
    WEB: ["/var/lib/mtpanel", "/run/mtpanel-web"],
    WORKER: [
        "/var/lib/mtpanel",
        "/run/mtpanel",
        "/var/lib/mtpanel-ingest/inbox",
        "/var/lib/mtpanel-ingest/targets",
    ],
    INGEST: ["/var/lib/mtpanel-ingest/inbox"],
    TRIAL: ["/var/lib/mtpanel"],
    BACKUP: ["/var/lib/mtpanel"],
    UPLOAD: ["/var/lib/mtpanel-upload"],
    HOSTCONF: ["/var/lib/mtpanel/backups"],
    HUBCHECK: ["/run/mtpanel-hubcheck"],
    NOTIFY: [],
}


@pytest.mark.parametrize("name", SERVICES)
def test_each_unit_may_write_only_where_the_design_says(name: str) -> None:
    unit = load_unit(name)
    paths = [path for value in unit.values("Service", "ReadWritePaths") for path in value.split()]
    assert paths == WRITABLE[name]
    # The ingest service may read the targets file but must not write it.
    if name == INGEST:
        assert unit.values("Service", "ReadOnlyPaths") == ["/var/lib/mtpanel-ingest/targets"]


def test_hubcheck_and_hostconf_write_only_where_they_must() -> None:
    assert load_unit(HUBCHECK).values("Service", "ReadWritePaths") == ["/run/mtpanel-hubcheck"]
    assert load_unit(HOSTCONF).values("Service", "ReadWritePaths") == ["/var/lib/mtpanel/backups"]
    upload = load_unit(UPLOAD)
    assert upload.values("Service", "ReadOnlyPaths") == ["/var/lib/mtpanel/backups"]
    assert upload.values("Service", "ReadWritePaths") == ["/var/lib/mtpanel-upload"]


def test_every_unit_that_installs_itself_is_wanted_by_the_right_target() -> None:
    for name in SERVICES:
        install = load_unit(name).sections.get("Install", {})
        if name in LONG_RUNNING:
            assert install == {"WantedBy": ["multi-user.target"]}
        else:
            assert install == {}, f"{name} is started by a timer, OnSuccess= or OnFailure="
    for name in TIMERS:
        assert load_unit(name).sections["Install"] == {"WantedBy": ["timers.target"]}


def test_timers_reference_the_right_services() -> None:
    for timer, service in TIMERS.items():
        unit = load_unit(timer)
        assert unit.single("Timer", "Unit") == service
        assert (SYSTEMD / service).is_file()
        assert unit.single("Timer", "Persistent") == "true"
    backup = load_unit("mtpanel-backup.timer")
    assert backup.values("Timer", "OnCalendar") == ["hourly"]
    assert load_unit("mtpanel-hostconf.timer").values("Timer", "OnCalendar") == ["daily"]
    hub = load_unit("mtpanel-hubcheck.timer")
    assert hub.values("Timer", "OnCalendar") == ["daily"]
    assert re.fullmatch(r"\d+min|\d+s", hub.single("Timer", "OnBootSec")), "must also run at boot"
    # The uploader and the notifier are never scheduled directly.
    assert not (SYSTEMD / "mtpanel-upload.timer").exists()


@pytest.mark.parametrize("name", [*SERVICES, *TIMERS])
def test_systemd_analyze_finds_no_unknown_keys_or_refusals(name: str) -> None:
    exe = shutil.which("systemd-analyze")
    if exe is None:
        pytest.skip("systemd-analyze is not installed")
    proc = run([exe, "verify", "--man=no", str(SYSTEMD / name)])
    bad = [
        ln
        for ln in (proc.stdout + proc.stderr).splitlines()
        if re.search(
            r"unknown (key|section|lvalue)|refusing|bad unit file|failed to parse", ln, re.I
        )
    ]
    assert not bad, "\n".join(bad)


def test_caddy_drop_in_loads_the_env_file() -> None:
    text = (SYSTEMD / "caddy.service.d" / "mtpanel.conf").read_text()
    unit = parse_unit(text, "caddy-dropin")
    assert unit.problems == []
    assert unit.values("Service", "EnvironmentFile") == ["/etc/caddy/caddy.env"]


# ---------------------------------------------------------------------------------------------
# sysusers.d and tmpfiles.d


def parse_fields(text: str, count: int) -> list[list[str]]:
    rows = []
    for line in active_lines(text):
        rows.append(shlex.split(line))
    for row in rows:
        assert len(row) >= count, row
    return rows


def test_sysusers_defines_exactly_the_panel_users() -> None:
    rows = parse_fields((CONTROL / "sysusers.d" / "mtpanel.conf").read_text(), 6)
    assert [(r[0], r[1]) for r in rows] == [
        ("u", "mtpanel"),
        ("u", "mtpanel-ingest"),
        ("u", "mtpanel-upload"),
        ("u", "mtpanel-bot"),
    ]
    for row in rows:
        assert row[2] == "-", "system uids are allocated by systemd"
        assert row[5] == "/usr/sbin/nologin"
    active = "\n".join(active_lines((CONTROL / "sysusers.d" / "mtpanel.conf").read_text()))
    assert "caddy" not in active, "the caddy user comes from the Caddy package"


def test_sysusers_file_is_accepted_by_systemd_sysusers(tmp_path: Path) -> None:
    """The real parser, in --dry-run mode: nothing is created or written."""
    exe = shutil.which("systemd-sysusers")
    if exe is None:
        pytest.skip("systemd-sysusers is not installed")
    sample = tmp_path / "probe.conf"
    sample.write_text('u mtpanel-probe-sample - "sample" - /usr/sbin/nologin\n')
    if run([exe, "--dry-run", str(sample)]).returncode != 0:
        pytest.skip("systemd-sysusers --dry-run is not usable here")
    proc = run([exe, "--dry-run", str(CONTROL / "sysusers.d" / "mtpanel.conf")])
    output = proc.stdout + proc.stderr
    assert proc.returncode == 0, output
    assert not re.search(r"failed|invalid|unknown|ignoring|cannot|not valid", output, re.I), output


DESIGN_TABLE = [
    ("/run/mtpanel", "0750", "mtpanel", "mtpanel"),
    ("/run/mtpanel-web", "0750", "mtpanel", "caddy"),
    ("/var/lib/mtpanel", "0750", "mtpanel", "mtpanel"),
    ("/var/lib/mtpanel/backups", "2750", "mtpanel", "mtpanel-upload"),
    ("/var/lib/mtpanel-ingest/inbox", "2770", "mtpanel-ingest", "mtpanel"),
    ("/var/lib/mtpanel-ingest/targets", "2750", "mtpanel", "mtpanel-ingest"),
]
TABLE_ADDITIONS = [
    ("/var/lib/mtpanel-ingest", "0711", "root", "root"),
    ("/var/lib/mtpanel-upload", "2750", "mtpanel-upload", "mtpanel"),
    ("/run/mtpanel-hubcheck", "2750", "root", "mtpanel"),
    ("/run/caddy", "0750", "caddy", "caddy"),
]


def tmpfiles_rows() -> list[list[str]]:
    return parse_fields((CONTROL / "tmpfiles.d" / "mtpanel.conf").read_text(), 6)


def test_tmpfiles_reproduces_the_design_table_exactly() -> None:
    dirs = {r[1]: (r[2], r[3], r[4]) for r in tmpfiles_rows() if r[0] == "d"}
    for path, mode, user, group in DESIGN_TABLE:
        assert dirs[path] == (mode, user, group), path


def test_tmpfiles_has_only_the_documented_additions() -> None:
    rows = tmpfiles_rows()
    directories = [(r[1], r[2], r[3], r[4]) for r in rows if r[0] == "d"]
    assert sorted(directories) == sorted(DESIGN_TABLE + TABLE_ADDITIONS)
    assert len({d[0] for d in directories}) == len(directories), "a path is declared twice"
    others = [r for r in rows if r[0] != "d"]
    assert [(r[0], r[1], r[-1]) for r in others] == [
        ("a+", "/var/lib/mtpanel", "u:mtpanel-upload:--x")
    ]
    for row in rows:
        assert re.fullmatch(r"[0-7]{4}|-", row[2]), row
        assert len(row) in (6, 7)


def test_tmpfiles_users_and_groups_exist() -> None:
    sysusers = {
        r[1] for r in parse_fields((CONTROL / "sysusers.d" / "mtpanel.conf").read_text(), 6)
    }
    known = sysusers | {"root", "caddy"}  # caddy comes from the Caddy package
    for row in tmpfiles_rows():
        if row[0] == "d":
            assert row[3] in known, row
            assert row[4] in known, row


FAKE_IDS = {
    "root": 0,
    "mtpanel": 991,
    "mtpanel-ingest": 992,
    "mtpanel-upload": 993,
    "mtpanel-bot": 994,
    "caddy": 995,
}


def test_real_systemd_tmpfiles_creates_exactly_the_table_with_the_acl(tmp_path: Path) -> None:
    """Run the real systemd-tmpfiles against a fake root with the panel users.

    The file's own parser and applier decide: every directory ends up with the owner, group and
    mode of the design table (setgid bits included), the search ACL for the uploader is accepted,
    and a second run changes nothing. Needs root (chown) and tmpfiles --root, else skipped.
    """
    exe = shutil.which("systemd-tmpfiles")
    if exe is None:
        pytest.skip("systemd-tmpfiles is not installed")
    if os.geteuid() != 0:
        pytest.skip("applying owners needs root")
    root = tmp_path / "root"
    (root / "etc").mkdir(parents=True)
    (root / "etc" / "passwd").write_text(
        "".join(f"{n}:x:{i}:{i}::/nonexistent:/usr/sbin/nologin\n" for n, i in FAKE_IDS.items())
    )
    (root / "etc" / "group").write_text("".join(f"{n}:x:{i}:\n" for n, i in FAKE_IDS.items()))
    probe = tmp_path / "probe.conf"
    probe.write_text("d /probe 0750 mtpanel caddy -\n")
    first = run([exe, f"--root={root}", "--create", str(probe)])
    if first.returncode != 0 or not (root / "probe").is_dir():
        pytest.skip(f"systemd-tmpfiles --root is not usable here: {first.stderr.strip()}")
    owner = (root / "probe").stat()
    if (owner.st_uid, owner.st_gid) != (FAKE_IDS["mtpanel"], FAKE_IDS["caddy"]):
        pytest.skip("this systemd-tmpfiles does not resolve users from the --root passwd file")
    # libacl resolves the user name of an ACL on the HOST, which has no such user: use the uid.
    conf = tmp_path / "mtpanel.conf"
    text = (CONTROL / "tmpfiles.d" / "mtpanel.conf").read_text()
    assert "u:mtpanel-upload:--x" in text
    conf.write_text(text.replace("u:mtpanel-upload:--x", f"u:{FAKE_IDS['mtpanel-upload']}:--x"))

    def apply() -> str:
        proc = run([exe, f"--root={root}", "--create", str(conf)])
        output = proc.stdout + proc.stderr
        assert proc.returncode == 0, output
        assert not re.search(r"duplicate|ignoring|failed|invalid|unknown", output, re.I), output
        return output

    def snapshot() -> dict[str, tuple[int, int, int]]:
        found = {}
        for row in tmpfiles_rows():
            if row[0] == "d":
                info = (root / row[1].lstrip("/")).stat()
                found[row[1]] = (stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid)
        return found

    apply()
    first_state = snapshot()
    for row in tmpfiles_rows():
        if row[0] != "d":
            continue
        path, mode, user, group = row[1], row[2], row[3], row[4]
        assert first_state[path] == (int(mode, 8), FAKE_IDS[user], FAKE_IDS[group]), path
    apply()
    assert snapshot() == first_state, "a second run must change nothing"

    # The ACL: one named user with search (x) only, and the mask (= the group bits) allows it.
    try:
        raw = os.getxattr(root / "var/lib/mtpanel", "system.posix_acl_access")
    except OSError:
        pytest.skip("the filesystem has no POSIX ACL support")
    entries: dict[int, dict[int, int]] = {}
    for offset in range(4, len(raw), 8):
        tag, perm, ident = struct.unpack_from("<HHI", raw, offset)
        entries.setdefault(tag, {})[ident] = perm
    assert entries[0x02] == {FAKE_IDS["mtpanel-upload"]: 0o1}, "search only, for the uploader only"
    assert entries[0x10][0xFFFFFFFF] & 0o1, "the mask must not hide the search bit"
    assert 0x08 not in entries, "no named group entries"
    assert first_state["/var/lib/mtpanel"][0] == 0o750


# A small POSIX permission model over the tmpfiles table: who can do what where.
@dataclass(frozen=True)
class Entry:
    mode: int
    user: str
    group: str


def permission_table() -> tuple[dict[str, Entry], dict[str, dict[str, int]]]:
    entries: dict[str, Entry] = {}
    acls: dict[str, dict[str, int]] = {}
    for row in tmpfiles_rows():
        if row[0] == "d":
            entries[row[1]] = Entry(int(row[2], 8), row[3], row[4])
        elif row[0] == "a+":
            who, name, perms = row[-1].split(":")
            assert who == "u"
            acls.setdefault(row[1], {})[name] = sum(
                bit for flag, bit in zip(perms, (4, 2, 1), strict=True) if flag != "-"
            )
    return entries, acls


def effective(user: str, path: str) -> int:
    """rwx bits (4/2/1) the user holds on a tmpfiles directory; 0 when it cannot be entered."""
    entries, acls = permission_table()
    entry = entries[path]
    groups = {user}  # every panel user has only its own primary group
    if user == entry.user:
        return (entry.mode >> 6) & 7
    group_bits = (entry.mode >> 3) & 7
    named = acls.get(path, {})
    if user in named:
        return named[user] & group_bits  # the ACL mask equals the group bits
    if entry.group in groups:
        return group_bits
    return entry.mode & 7


def can(user: str, path: str, need: str) -> bool:
    """True when the user holds ``need`` (some of "rwx") on the path, with every table ancestor
    traversable. Ancestors outside the table (/var/lib, /run) are root 0755."""
    entries, _ = permission_table()
    parts = Path(path).parents
    for ancestor in reversed(list(parts)):
        if str(ancestor) in entries and not effective(user, str(ancestor)) & 1:
            return False
    wanted = sum({"r": 4, "w": 2, "x": 1}[c] for c in need)
    return effective(user, path) & wanted == wanted


@pytest.mark.parametrize(
    ("user", "path", "need"),
    [
        ("mtpanel", "/var/lib/mtpanel", "rwx"),  # web and worker: database, WAL
        ("mtpanel", "/run/mtpanel", "rwx"),  # worker lock
        ("mtpanel", "/run/mtpanel-web", "rwx"),  # web creates the socket
        ("caddy", "/run/mtpanel-web", "x"),  # Caddy connects to it
        ("mtpanel", "/var/lib/mtpanel/backups", "rwx"),  # backup writes
        ("mtpanel-upload", "/var/lib/mtpanel/backups", "rx"),  # uploader reads (via the ACL)
        ("mtpanel-ingest", "/var/lib/mtpanel-ingest/inbox", "rwx"),
        ("mtpanel", "/var/lib/mtpanel-ingest/inbox", "rwx"),  # worker consumes and deletes
        ("mtpanel", "/var/lib/mtpanel-ingest/targets", "rwx"),  # worker publishes targets.json
        ("mtpanel-ingest", "/var/lib/mtpanel-ingest/targets", "rx"),
        ("mtpanel-upload", "/var/lib/mtpanel-upload", "rwx"),  # last.json, ledger
        ("mtpanel", "/var/lib/mtpanel-upload", "rx"),  # worker reads last.json
        ("mtpanel", "/run/mtpanel-hubcheck", "rx"),  # worker reads result.json
        ("caddy", "/run/caddy", "rwx"),  # admin socket
    ],
)
def test_every_consumer_can_reach_what_it_needs(user: str, path: str, need: str) -> None:
    assert can(user, path, need), f"{user} needs {need} on {path}"


@pytest.mark.parametrize(
    ("user", "path", "need"),
    [
        ("mtpanel-ingest", "/var/lib/mtpanel", "x"),  # no database access at all
        ("mtpanel-ingest", "/var/lib/mtpanel/backups", "r"),
        ("mtpanel-ingest", "/run/mtpanel-web", "x"),
        ("mtpanel-ingest", "/var/lib/mtpanel-ingest/targets", "w"),
        ("mtpanel-upload", "/var/lib/mtpanel", "r"),  # may pass through, not list
        ("mtpanel-upload", "/var/lib/mtpanel", "w"),
        ("mtpanel-upload", "/var/lib/mtpanel/backups", "w"),  # reads only, never deletes
        ("mtpanel-upload", "/run/mtpanel", "x"),
        ("mtpanel-bot", "/var/lib/mtpanel", "x"),
        ("mtpanel-bot", "/run/mtpanel", "x"),
        ("mtpanel-bot", "/run/mtpanel-web", "x"),
        ("mtpanel-bot", "/var/lib/mtpanel-ingest/inbox", "x"),
        ("caddy", "/var/lib/mtpanel", "x"),
        ("caddy", "/run/mtpanel", "x"),
        ("caddy", "/run/mtpanel-web", "w"),  # only the socket is reachable
        ("caddy", "/var/lib/mtpanel-upload", "x"),
    ],
)
def test_nobody_gets_more_than_the_design_allows(user: str, path: str, need: str) -> None:
    assert not can(user, path, need), f"{user} must not hold {need} on {path}"


@pytest.mark.parametrize("name", SERVICES)
def test_sandbox_paths_exist_and_are_usable_by_the_unit_user(name: str) -> None:
    """ProtectSystem=strict makes a missing ReadWritePaths= a start failure."""
    unit = load_unit(name)
    entries, _ = permission_table()
    user = unit.single("Service", "User")
    for key, need in (
        ("ReadWritePaths", "rwx"),
        ("ReadOnlyPaths", "rx"),
        ("InaccessiblePaths", ""),
    ):
        for value in unit.values("Service", key):
            for path in value.split():
                if path.startswith("-"):
                    continue  # optional path: systemd ignores it when it is missing
                assert path in entries, f"{name}: {key}={path} is not created by tmpfiles"
                if user != "root" and need:
                    assert can(user, path, need), f"{name}: {user} cannot use {path} ({need})"


def test_tmpfiles_agrees_with_the_settings_defaults() -> None:
    paths = Settings.model_validate({"env": "dev"}).paths
    entries, _ = permission_table()
    for path in (
        paths.state_dir,
        paths.run_dir,
        paths.web_socket.parent,
        paths.backups_dir,
        paths.ingest_dir / "inbox",
        paths.ingest_dir / "targets",
        paths.upload_dir,
    ):
        assert str(path) in entries, path
    web = exec_args(load_unit(WEB))
    assert paths.web_socket == Path(web[web.index("--uds") + 1])


def test_units_point_at_the_default_config_location() -> None:
    for name in (WEB, WORKER, INGEST, BACKUP, UPLOAD, HOSTCONF, HUBCHECK):
        assert f"{CONFIG_ENV}={DEFAULT_CONFIG_PATH}" in load_unit(name).values(
            "Service", "Environment"
        ), name


def test_sysctl_drop_in_turns_forwarding_off() -> None:
    values = dict(
        ln.replace(" ", "").split("=", 1)
        for ln in active_lines((CONTROL / "sysctl.d" / "90-mtpanel.conf").read_text())
    )
    assert values["net.ipv4.ip_forward"] == "0"
    assert values["net.ipv6.conf.all.forwarding"] == "0"
    assert set(values.values()) == {"0"}


# ---------------------------------------------------------------------------------------------
# nftables


NFT = CONTROL / "nftables.conf"
INPUT_RULES = [
    "iif lo accept",
    "ct state established,related accept",
    "ip saddr <EGRESS_IP>/32 tcp dport { 22, 443 } accept",
    "udp dport <AWG_PORT> ip saddr { <NODE_PUBLIC_IPS> } accept",
    'iifname "awg0" ip saddr <PROBE_AWG_IP> tcp dport 8081 accept',
    'iifname "awg0" drop',
    "meta l4proto { icmp, ipv6-icmp } accept",
]
METADATA = "169.254.169.254"
METADATA_DNS_RULES = [
    f"ip daddr {METADATA} udp dport 53 accept",
    f"ip daddr {METADATA} tcp dport 53 accept",
]


def nft_chains(text: str) -> dict[str, list[str]]:
    chains: dict[str, list[str]] = {}
    for match in re.finditer(r"^\s*chain\s+(\w+)\s*\{\n(.*?)\n\s*\}\s*$", text, re.M | re.S):
        chains[match.group(1)] = [
            ln.strip()
            for ln in match.group(2).splitlines()
            if ln.strip() and not ln.lstrip().startswith("#")
        ]
    return chains


def test_nftables_template_is_design_11_1() -> None:
    text = NFT.read_text()
    body = "\n".join(active_lines(text))
    assert body.startswith("table inet mtpanel {}\nflush table inet mtpanel\ntable inet mtpanel {")
    assert body.count("table inet mtpanel") == 3
    chains = nft_chains(text)
    assert sorted(chains) == ["forward", "input", "output"]
    assert chains["input"][0] == "type filter hook input priority 0; policy drop;"
    assert chains["input"][1:] == INPUT_RULES  # the order matters: awg0 accept before awg0 drop
    assert chains["forward"] == ["type filter hook forward priority 0; policy drop;"]
    assert chains["output"][0] == "type filter hook output priority 0; policy accept;"
    # Design 11.1 has only the last rule. The two DNS accepts before it are our one addition
    # (see test_nftables_lets_dns_reach_the_gce_resolver_but_not_the_token_endpoint).
    assert chains["output"][1:] == [
        *METADATA_DNS_RULES,
        "ip daddr 169.254.169.254 meta skuid { mtpanel, mtpanel-ingest, mtpanel-bot, caddy } drop",
    ]


def test_nftables_has_no_nat_and_never_forwards() -> None:
    body = "\n".join(active_lines(NFT.read_text())).lower()
    for word in ("masquerade", "snat", "dnat", "redirect", "ip_forward", "flowtable"):
        assert word not in body
    assert "table ip " not in body
    assert body.count("policy drop") == 2
    assert nft_chains(NFT.read_text())["forward"] == [
        "type filter hook forward priority 0; policy drop;"
    ]


def test_nftables_ports_match_the_rest_of_the_deployment() -> None:
    chains = nft_chains(NFT.read_text())
    ingest = exec_args(load_unit(INGEST))
    assert f"tcp dport {ingest[ingest.index('--port') + 1]} accept" in chains["input"][5]
    settings_net = Settings.model_validate({"env": "dev"}).net
    assert settings_net.ingest_port == 8081
    assert str(settings_net.probe_awg_ip) == SAMPLE["PROBE_AWG_IP"]
    assert "tcp dport { 22, 443 }" in chains["input"][3]


def test_nftables_metadata_block_names_every_panel_user_except_the_uploader() -> None:
    line = nft_chains(NFT.read_text())["output"][-1]
    assert line.endswith(" drop")
    match = re.search(r"skuid \{ ([^}]+) \}", line)
    assert match is not None
    blocked = {u.strip() for u in match.group(1).split(",")}
    sysusers = {
        r[1] for r in parse_fields((CONTROL / "sysusers.d" / "mtpanel.conf").read_text(), 6)
    }
    assert blocked == (sysusers - {"mtpanel-upload"}) | {"caddy"}
    assert "mtpanel-upload" not in blocked, "the uploader is the only uid that may use the metadata"


def test_nftables_lets_dns_reach_the_gce_resolver_but_not_the_token_endpoint() -> None:
    """On GCE the metadata address is also the VM's resolver (resolv.conf: 169.254.169.254).
    Dropping everything to it for the panel users would break name resolution for the panel
    (Telegram, SMTP, GitHub) and for Caddy (ACME, DNS-01). Only port 53 may pass; the token
    endpoint is HTTP on port 80."""
    rules = nft_chains(NFT.read_text())["output"][1:]
    drop = next(i for i, rule in enumerate(rules) if rule.endswith(" drop"))
    before = rules[:drop]
    assert before == METADATA_DNS_RULES, "DNS must be accepted before the drop, and nothing else"
    assert drop == len(rules) - 1, "the drop is the last rule of the chain"
    for rule in rules:
        assert f"daddr {METADATA}" in rule, "every output rule is about the metadata server"
        # Nothing but port 53 is ever accepted towards it, in particular not 80, 443 or any port.
        if rule.endswith(" accept"):
            assert re.search(r"(udp|tcp) dport 53 accept$", rule), rule
    output_chain = "\n".join(active_lines(NFT.read_text())).split("chain output", 1)[1]
    assert not re.search(r"dport (80|443|\{)", output_chain), "no HTTP(S) and no port list"


def test_rendered_nftables_passes_nft_check() -> None:
    require("nft")
    text = render("nftables.conf", **SAMPLE)
    # Users must exist for nft to resolve them; check the syntax with numeric uids instead.
    text = re.sub(r"skuid \{[^}]*\}", "skuid { 991, 992, 993, 994 }", text)
    probe = run(["nft", "-c", "-f", "-"], input_text="table inet t_probe {\n}\n")
    if probe.returncode != 0:
        pytest.skip(f"nft -c is not usable here: {probe.stderr.strip()}")
    proc = run(["nft", "-c", "-f", "-"], input_text=text)
    assert proc.returncode == 0, proc.stderr
    assert 'iifname "awg0" drop' in text
    assert "ip saddr 203.0.113.10/32 tcp dport { 22, 443 } accept" in text
    assert "udp dport 51820 ip saddr { 198.51.100.11, 198.51.100.12 } accept" in text


# ---------------------------------------------------------------------------------------------
# Caddy


CADDYFILE = CONTROL / "Caddyfile"


def test_caddyfile_is_design_11_1() -> None:
    lines = active_lines(CADDYFILE.read_text())
    body = "\n".join(lines)
    assert lines[0] == "{"
    assert lines[1] == "admin unix//run/caddy/admin.sock"
    assert "<PANEL_HOST> {" in lines
    assert "@deny not remote_ip <EGRESS_IP>/32" in lines
    assert "abort @deny" in lines
    assert lines.index("abort @deny") < lines.index("reverse_proxy unix//run/mtpanel-web/web.sock")
    assert 'Strict-Transport-Security "max-age=63072000; includeSubDomains"' in lines
    assert "-Server" in lines
    assert re.search(r"request_body \{\s*max_size 12MB\s*\}", body)
    assert "reverse_proxy unix//run/mtpanel-web/web.sock" in lines
    assert "dns cloudflare {env.DNS_API_TOKEN}" in lines


def test_caddyfile_does_not_trust_any_proxy_or_expose_the_admin_api() -> None:
    body = "\n".join(active_lines(CADDYFILE.read_text()))
    for forbidden in (
        "trusted_proxies",
        "header_up",
        "client_ip",
        "tls internal",
        "on_demand",
        "localhost:2019",
        "admin off",
    ):
        assert forbidden not in body, forbidden
    assert len(re.findall(r"^admin ", body, re.M)) == 1
    assert "admin unix//" in body


def test_caddy_env_example_holds_a_placeholder_not_a_token() -> None:
    lines = active_lines((CONTROL / "caddy.env.example").read_text())
    assert len(lines) == 1
    assert re.fullmatch(r"DNS_API_TOKEN=CHANGE_ME[A-Za-z_]*", lines[0])


def test_failure_notify_env_example_holds_placeholders_not_credentials() -> None:
    lines = active_lines((CONTROL / "failure-notify.env.example").read_text())
    assert sorted(ln.split("=")[0] for ln in lines) == ["TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID"]
    assert all(ln.split("=", 1)[1].startswith("CHANGE_ME") for ln in lines)


def test_rendered_caddyfile_has_the_values_and_no_placeholder_left() -> None:
    text = render("Caddyfile", PANEL_HOST="Panel.Example.COM", EGRESS_IP="203.0.113.10")
    assert "panel.example.com {" in text
    assert "@deny not remote_ip 203.0.113.10/32" in text
    assert not PLACEHOLDER_RE.search(text)


# ---------------------------------------------------------------------------------------------
# templates and placeholders


def all_control_files() -> list[Path]:
    return sorted(p for p in CONTROL.rglob("*") if p.is_file() and "__pycache__" not in p.parts)


def test_placeholders_live_only_in_the_templates() -> None:
    for path in all_control_files():
        found = set(PLACEHOLDER_RE.findall(path.read_text(encoding="utf-8")))
        wanted = {f"<{p}>" for p in TEMPLATE_PLACEHOLDERS.get(path.name, set())}
        assert found == wanted, f"{path.relative_to(CONTROL)}: {sorted(found)}"


def test_no_credential_shaped_strings_anywhere() -> None:
    patterns = {
        "telegram token": r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b",
        "age secret key": r"AGE-SECRET-KEY-",
        "private key block": r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
        "64 hex digits": r"\b[0-9a-fA-F]{64}\b",
        "mtproto secret": r"\b(?:ee|dd)?[0-9a-f]{32}\b",
    }
    for path in all_control_files():
        text = path.read_text(encoding="utf-8")
        for label, pattern in patterns.items():
            assert not re.search(pattern, text), f"{path.relative_to(CONTROL)} looks like {label}"


# ---------------------------------------------------------------------------------------------
# config example


def field_paths(model: type[BaseModel], prefix: str = "") -> set[str]:
    out: set[str] = set()
    for name, info in model.model_fields.items():
        annotation = info.annotation
        if isinstance(annotation, type) and issubclass(annotation, BaseModel):
            out |= field_paths(annotation, f"{prefix}{name}.")
        else:
            out.add(f"{prefix}{name}")
    return out


def toml_paths(data: dict[str, object], prefix: str = "") -> set[str]:
    out: set[str] = set()
    for key, value in data.items():
        if isinstance(value, dict):
            out |= toml_paths(value, f"{prefix}{key}.")
        else:
            out.add(f"{prefix}{key}")
    return out


def rendered_config() -> str:
    return render("mtpanel.toml.example", PANEL_HOST="panel.example.com", EGRESS_IP="203.0.113.10")


def test_example_config_loads_through_settings() -> None:
    cfg = Settings.model_validate(tomllib.loads(rendered_config()))
    assert cfg.env == "prod"
    assert cfg.base_url == "https://panel.example.com"
    assert cfg.access.allowed_admin_ips == [ipaddress.ip_network("203.0.113.10/32")]
    assert cfg.secure_cookies
    assert cfg.backup.keep_local_days == 14
    assert cfg.backup.hourly_keep == 48
    assert cfg.backup.gcs_bucket


def test_example_config_documents_every_settings_field() -> None:
    """When Settings grows a field, the example must grow with it (and vice versa)."""
    data = tomllib.loads(rendered_config())
    assert toml_paths(data) == field_paths(Settings)


def test_example_config_matches_the_deployment() -> None:
    cfg = Settings.model_validate(tomllib.loads(rendered_config()))
    default = Settings.model_validate({"env": "dev"})
    assert cfg.paths == default.paths
    assert cfg.net == default.net
    assert cfg.sessions == default.sessions
    assert cfg.access.xff_values_expected == 1
    ingest = exec_args(load_unit(INGEST))
    assert cfg.net.ingest_port == int(ingest[ingest.index("--port") + 1])
    assert cfg.paths.upload_dir == Path("/var/lib/mtpanel-upload")


def test_example_config_has_comments_and_only_fake_values() -> None:
    text = (CONTROL / "mtpanel.toml.example").read_text()
    assert sum(1 for ln in text.splitlines() if ln.lstrip().startswith("#")) >= 20
    cfg = Settings.model_validate(tomllib.loads(rendered_config()))
    assert cfg.backup.age_recipients == ["age1" + "q" * 58]  # a fake, not a usable key
    assert cfg.smtp.host == "smtp.example.com"
    assert cfg.backup.gcs_bucket == "example-mtpanel-backups"
    # No credential-bearing key at all (min_password_len is a policy number, not a password).
    keys = [ln.split("=", 1)[0].strip().lower() for ln in active_lines(text) if "=" in ln]
    sensitive = [k for k in keys if re.search(r"token|secret|passw|api_?key|auth", k)]
    assert sensitive == ["min_password_len"]


def test_example_config_is_rejected_by_prod_rules_when_not_rendered() -> None:
    """The raw template must not be usable by accident."""
    with pytest.raises(ValueError, match=r"does not appear to be an IPv4 or IPv6 network"):
        Settings.model_validate(tomllib.loads((CONTROL / "mtpanel.toml.example").read_text()))


# ---------------------------------------------------------------------------------------------
# render.sh


def render_proc(template: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return run(["bash", str(CONTROL / "render.sh"), str(template), *args])


def test_render_fills_every_placeholder_and_keeps_the_rest_byte_for_byte() -> None:
    template = CONTROL / "nftables.conf"
    out = render("nftables.conf", **SAMPLE)
    expected = (
        template.read_text()
        .replace("<EGRESS_IP>", "203.0.113.10")
        .replace("<AWG_PORT>", "51820")
        .replace("<NODE_PUBLIC_IPS>", "198.51.100.11, 198.51.100.12")
        .replace("<PROBE_AWG_IP>", "10.66.0.200")
    )
    assert out == expected


def test_render_ignores_unused_keys_but_still_validates_them() -> None:
    ok = render_proc(CONTROL / "Caddyfile", *[f"{k}={v}" for k, v in SAMPLE.items()])
    assert ok.returncode == 0, ok.stderr
    bad = render_proc(CONTROL / "Caddyfile", *[f"{k}={v}" for k, v in SAMPLE.items()], "AWG_PORT=0")
    assert bad.returncode != 0
    assert bad.stdout == ""


def test_render_requires_every_placeholder(tmp_path: Path) -> None:
    proc = render_proc(CONTROL / "nftables.conf", "EGRESS_IP=203.0.113.10")
    assert proc.returncode != 0
    assert proc.stdout == ""
    assert "still has the placeholder" in proc.stderr
    custom = tmp_path / "t"
    custom.write_text("a <PANEL_HOST> b <SOMETHING_ELSE> c\n")
    proc = render_proc(custom, "PANEL_HOST=a.example.com")
    assert proc.returncode != 0
    assert "SOMETHING_ELSE" in proc.stderr


@pytest.mark.parametrize(
    "argument",
    [
        "PANEL_HOST=",
        "PANEL_HOST=localhost",
        "PANEL_HOST=a.com{",
        "PANEL_HOST=a.com\nb.com",
        "PANEL_HOST=a.com; rm -rf /",
        "PANEL_HOST=-a.example.com",
        "PANEL_HOST=a..example.com",
        "PANEL_HOST=1.2.3.4",
        "PANEL_HOST=" + "a" * 64 + ".example.com",
        "PANEL_HOST=ünicode.example.com",
        "EGRESS_IP=",
        "EGRESS_IP=203.0.113",
        "EGRESS_IP=203.0.113.256",
        "EGRESS_IP=203.0.113.010",
        "EGRESS_IP=0.0.0.0",
        "EGRESS_IP=203.0.113.10/32",
        "EGRESS_IP=203.0.113.10 ",
        "EGRESS_IP=203.0.113.10\n",
        "EGRESS_IP=::1",
        "PROBE_AWG_IP=10.66.0.200, 10.66.0.201",
        "AWG_PORT=0",
        "AWG_PORT=65536",
        "AWG_PORT=051820",
        "AWG_PORT=5e4",
        "AWG_PORT=-1",
        "AWG_PORT=51820 }",
        "NODE_PUBLIC_IPS=",
        "NODE_PUBLIC_IPS=,",
        "NODE_PUBLIC_IPS=1.1.1.1,",
        "NODE_PUBLIC_IPS=,1.1.1.1",
        "NODE_PUBLIC_IPS=1.1.1.1,,2.2.2.2",
        "NODE_PUBLIC_IPS=1.1.1.1;2.2.2.2",
        "NODE_PUBLIC_IPS=1.1.1.1\n2.2.2.2",
        "NODE_PUBLIC_IPS=1.1.1.1, example.com",
        "UNKNOWN=1",
        "lowercase=1",
        "no-equals-sign",
    ],
)
def test_render_rejects_bad_values(argument: str) -> None:
    proc = render_proc(CONTROL / "nftables.conf", argument)
    assert proc.returncode != 0
    assert proc.stdout == ""
    assert proc.stderr.strip()


def test_render_normalises_host_case_and_the_node_list() -> None:
    out = render("Caddyfile", PANEL_HOST="Admin.EXAMPLE.org", EGRESS_IP="198.51.100.7")
    assert "admin.example.org {" in out
    out = render(
        "nftables.conf",
        **{**SAMPLE, "NODE_PUBLIC_IPS": " 198.51.100.11 ,198.51.100.12 ,   198.51.100.13"},
    )
    assert "{ 198.51.100.11, 198.51.100.12, 198.51.100.13 }" in out


def test_render_usage_and_missing_template() -> None:
    assert run(["bash", str(CONTROL / "render.sh")]).returncode != 0
    proc = run(["bash", str(CONTROL / "render.sh"), "/nonexistent/template", "EGRESS_IP=1.2.3.4"])
    assert proc.returncode != 0
    assert "not found" in proc.stderr


def _valid_ipv4(text: str) -> bool:
    try:
        ipaddress.IPv4Address(text)
    except ValueError:
        return False
    return not text.startswith("0.")


_IP_LIKE = st.one_of(
    st.from_regex(r"[0-9]{1,3}(\.[0-9]{1,3}){3}", fullmatch=True),
    st.text(alphabet="0123456789.", max_size=18),
    st.text(alphabet="0123456789. /\n", max_size=18),
)


@settings(
    max_examples=120,
    suppress_health_check=[HealthCheck.too_slow],
    deadline=None,
    derandomize=True,
)
@given(value=_IP_LIKE)
def test_render_accepts_exactly_the_ipv4_addresses_python_accepts(value: str) -> None:
    proc = render_proc(CONTROL / "nftables.conf", f"EGRESS_IP={value}")
    # Without the other placeholders a valid address still ends in "placeholder left over".
    accepted = "still has the placeholder" in proc.stderr and "EGRESS_IP" not in proc.stderr
    assert accepted == _valid_ipv4(value), (value, proc.stderr)


@settings(
    max_examples=100,
    suppress_health_check=[HealthCheck.too_slow],
    deadline=None,
    derandomize=True,
)
@given(
    value=st.one_of(
        st.integers(min_value=-5, max_value=70000).map(str),
        st.text(alphabet="0123456789 e+-", max_size=7),
    )
)
def test_render_accepts_exactly_the_valid_ports(value: str) -> None:
    proc = render_proc(CONTROL / "nftables.conf", f"AWG_PORT={value}")
    valid = re.fullmatch(r"[1-9][0-9]{0,4}", value) is not None and int(value) <= 65535
    accepted = "AWG_PORT must be" not in proc.stderr
    assert accepted == valid, (value, proc.stderr)


# ---------------------------------------------------------------------------------------------
# the scripts: static checks


def shell_of(path: Path) -> str:
    first = path.read_text().splitlines()[0]
    if first.startswith("#!"):
        return "sh" if first.rstrip().endswith("/sh") else "bash"
    return "bash"  # lib.sh is sourced by bash scripts


@pytest.mark.parametrize("name", [*SCRIPTS, "mtpanel"])
def test_scripts_pass_the_shell_syntax_check(name: str) -> None:
    path = CONTROL / name
    shell = shell_of(path)
    proc = run([shell, "-n", str(path)])
    assert proc.returncode == 0, proc.stderr
    exe = shutil.which("shellcheck")
    if exe is not None:
        # -P SCRIPTDIR resolves "# shellcheck source=lib.sh" next to the script, whatever the cwd.
        check = run(
            [exe, "-S", "warning", "-x", "-P", "SCRIPTDIR", "-s", shell, str(path)], cwd=CONTROL
        )
        assert check.returncode == 0, check.stdout + check.stderr


def test_the_script_inventory_is_complete() -> None:
    assert SCRIPTS == [
        "hostconf.sh",
        "hubcheck.sh",
        "install-control.sh",
        "lib.sh",
        "notify-failure.sh",
        "notify-if-failed.sh",
        "render.sh",
        "upload.sh",
    ]
    for name in EXECUTABLE:
        assert os.access(CONTROL / name, os.X_OK), f"{name} must be executable"
    assert not (CONTROL / "upgrade.sh").exists(), "upgrade.sh is milestone M7"


@pytest.mark.parametrize("name", [n for n in SCRIPTS if n != "lib.sh"])
def test_bash_scripts_are_strict(name: str) -> None:
    lines = (CONTROL / name).read_text().splitlines()
    assert lines[0] == "#!/bin/bash"
    assert "set -euo pipefail" in lines
    text = "\n".join(lines)
    assert "eval " not in text
    assert "set -x" not in text.replace("set +x", "")


def test_the_wrapper_is_the_design_command_in_posix_sh() -> None:
    path = CONTROL / "mtpanel"
    assert path.read_text().splitlines()[0] == "#!/bin/sh"
    assert logical_lines(path.read_text()) == [
        "exec systemd-run --pipe --wait --quiet --collect -p User=mtpanel -p Group=mtpanel "
        "-p LoadCredential=master.key:/etc/mtpanel/master.key -p ReadWritePaths=/var/lib/mtpanel "
        '/opt/mtpanel/current/.venv/bin/python -m mtpanel.cli "$@"'
    ]
    assert "[[" not in path.read_text()


# "curl" in command position: line start, after a pipe/separator, a command substitution or a
# prefix command. A bare "(curl" inside a log message is prose, not a command.
_CURL_COMMAND = re.compile(
    r"(?:^|[|;&]|\$\(|`|\bexec\s|\bsudo\s|\btimeout\s+\S+\s|\bxargs\s)\s*curl(?![\w-])"
)
_SECRET_WORDS = re.compile(
    r"token|secret|passw|authorization|bearer|api\.telegram\.org|\bbot[%$]", re.IGNORECASE
)


@pytest.mark.parametrize("name", SCRIPTS)
def test_no_script_puts_a_token_on_a_curl_command_line(name: str) -> None:
    for line in logical_lines((CONTROL / name).read_text()):
        if _CURL_COMMAND.search(line):
            assert not _SECRET_WORDS.search(line), f"{name}: {line}"


def test_the_notifier_hands_curl_its_request_on_stdin() -> None:
    lines = logical_lines((CONTROL / "notify-failure.sh").read_text())
    curl_lines = [ln for ln in lines if _CURL_COMMAND.search(ln)]
    assert len(curl_lines) == 1
    assert re.search(r"(--config|-K) -(\s|$)", curl_lines[0])
    assert "unset TELEGRAM_BOT_TOKEN" in "\n".join(lines)


def test_the_curl_check_actually_catches_a_token() -> None:
    bad = 'curl -s "https://api.telegram.org/bot${TOKEN}/sendMessage"'
    assert _CURL_COMMAND.search(bad)
    assert _SECRET_WORDS.search(bad)
    assert not _CURL_COMMAND.search('say "request failed (curl exit $rc)"')
    assert not _CURL_COMMAND.search("curl_config")  # a function name, not the program
    assert _CURL_COMMAND.search("curl_config | curl --config -")
    assert _CURL_COMMAND.search('out=$(curl -s "https://example.org/?t=$TOKEN")')
    assert _CURL_COMMAND.search('exec curl -H "Authorization: Bearer $T" https://example.org')
    assert _CURL_COMMAND.search("timeout 5 curl --user-agent x https://example.org")


def test_upload_never_deletes() -> None:
    text = (CONTROL / "upload.sh").read_text()
    code = "\n".join(active_lines(text))
    for forbidden in (
        r"\brm\b",
        r"\bshred\b",
        r"\bunlink\b",
        r"storage\s+(rm|mv|rsync)",
        r"\bgsutil\b",
        r"--delete",
        r"\bfind\b.*-delete",
        r"--remove-source-files",
    ):
        assert not re.search(forbidden, code), forbidden
    assert "gcloud" in code.lower() or "GCLOUD" in code
    assert re.search(r"\.age\b", code)
    assert "storage cp" in code


def test_hostconf_excludes_the_master_key_and_never_writes_plaintext() -> None:
    text = (CONTROL / "hostconf.sh").read_text()
    assert "SOURCES=(etc/amnezia/amneziawg etc/mtpanel etc/caddy)" in text
    assert re.search(
        r"^tar .*--exclude='\*master\.key\*'.*\|\s*zstd .*\|\s*age ", text, re.M | re.S
    )
    assert '>"$part"' in text, "the plaintext archive stays inside the pipe"
    assert 'mv -- "$part" "$final"' in text
    assert "tar.zst.age" in text


def test_hubcheck_reads_the_design_inputs_and_writes_a_single_file() -> None:
    code = "\n".join(logical_lines((CONTROL / "hubcheck.sh").read_text()))
    assert "show" in code
    assert "allowed-ips" in code
    assert "net/ipv4/ip_forward" in code
    assert "net/ipv6/conf/all/forwarding" in code
    assert "/run/mtpanel-hubcheck" in code


def test_the_installer_never_starts_anything_itself() -> None:
    code = "\n".join(
        ln
        for ln in logical_lines((CONTROL / "install-control.sh").read_text())
        if not ln.startswith(("log ", "step ", "die "))
    ).split("cat <<TEXT")[0]
    assert not re.search(r"systemctl\s+(start|restart|reload-or-restart|try-restart)\b", code)
    assert "--now" not in code
    assert "head -c 32 /dev/urandom" in code


# ---------------------------------------------------------------------------------------------
# the scripts: functional checks with fakes


def argv_of(path: Path) -> list[str]:
    return path.read_bytes().decode().split("\0")[:-1]


def test_wrapper_runs_the_cli_through_systemd_run_with_the_design_arguments(
    tmp_path: Path,
) -> None:
    bin_dir = tmp_path / "bin"
    write_exe(
        bin_dir / "systemd-run",
        '#!/bin/sh\nprintf \'%s\\0\' "$@" > "$FAKE_OUT"\nexit "${FAKE_RC:-0}"\n',
    )
    out = tmp_path / "argv"
    env = script_env(bin_dir, FAKE_OUT=str(out))
    user_args = ["backup", "restore", "--file", "with space", "$HOME", "*", "", 'it\'s "quoted"']
    proc = run(["sh", str(CONTROL / "mtpanel"), *user_args], env=env)
    assert proc.returncode == 0, proc.stderr
    assert argv_of(out) == [
        "--pipe",
        "--wait",
        "--quiet",
        "--collect",
        "-p",
        "User=mtpanel",
        "-p",
        "Group=mtpanel",
        "-p",
        "LoadCredential=master.key:/etc/mtpanel/master.key",
        "-p",
        "ReadWritePaths=/var/lib/mtpanel",
        "/opt/mtpanel/current/.venv/bin/python",
        "-m",
        "mtpanel.cli",
        *user_args,
    ]
    failing = run(["sh", str(CONTROL / "mtpanel"), "x"], env={**env, "FAKE_RC": "7"})
    assert failing.returncode == 7, "the exit status of the CLI must reach the caller"


FAKE_TOKEN = "123456789" + ":" + "FAKE" * 9
CURL_RECORDER = """#!/bin/sh
printf '%s\\0' "$@" > "$FAKE_OUT/argv"
cat > "$FAKE_OUT/stdin"
env > "$FAKE_OUT/env"
if [ "${FAKE_CURL_RC:-0}" -ne 0 ]; then
  echo "curl: (22) The requested URL returned error: 401" >&2
fi
exit "${FAKE_CURL_RC:-0}"
"""


def run_notifier(
    tmp_path: Path, unit: str = "mtpanel-worker.service", **extra: str
) -> subprocess.CompletedProcess[str]:
    bin_dir = tmp_path / "bin"
    out = tmp_path / "curl"
    out.mkdir(exist_ok=True)
    write_exe(bin_dir / "curl", CURL_RECORDER)
    write_exe(bin_dir / "hostname", "#!/bin/sh\necho cvm-test\n")
    env = script_env(bin_dir, FAKE_OUT=str(out), **extra)
    return run(["bash", str(CONTROL / "notify-failure.sh"), unit], env=env)


def good_notifier_env() -> dict[str, str]:
    return {"TELEGRAM_BOT_TOKEN": FAKE_TOKEN, "TELEGRAM_CHAT_ID": "-1001234567890"}


def test_notifier_sends_through_a_config_on_stdin_and_never_leaks_the_token(
    tmp_path: Path,
) -> None:
    proc = run_notifier(tmp_path, **good_notifier_env())
    assert proc.returncode == 0, proc.stderr
    out = tmp_path / "curl"
    argv = argv_of(out / "argv")
    assert argv[-2:] == ["--config", "-"]
    assert "--fail" in argv
    assert "https" in " ".join(argv)
    assert FAKE_TOKEN not in " ".join(argv)
    assert "FAKEFAKE" not in " ".join(argv)
    stdin = (out / "stdin").read_text(encoding="utf-8")
    assert f'url = "https://api.telegram.org/bot{FAKE_TOKEN}/sendMessage"' in stdin
    assert 'data-urlencode = "chat_id=-1001234567890"' in stdin
    assert 'data-urlencode = "text=Юнит mtpanel-worker.service упал на хосте cvm-test.' in stdin
    env_dump = (out / "env").read_text(encoding="utf-8")
    assert FAKE_TOKEN not in env_dump, "curl must not inherit the token in its environment"
    assert "TELEGRAM_BOT_TOKEN" not in env_dump
    assert FAKE_TOKEN not in proc.stdout + proc.stderr
    assert "alert sent" in proc.stderr


def test_notifier_failure_is_reported_without_the_token(tmp_path: Path) -> None:
    proc = run_notifier(tmp_path, FAKE_CURL_RC="22", **good_notifier_env())
    assert proc.returncode == 1
    assert FAKE_TOKEN not in proc.stdout + proc.stderr
    assert "curl exit 22" in proc.stderr
    assert "no alert delivered" in proc.stderr


@pytest.mark.parametrize(
    ("env", "message"),
    [
        ({}, "TELEGRAM_BOT_TOKEN"),
        (
            {"TELEGRAM_BOT_TOKEN": "CHANGE_ME_bot_token_from_BotFather", "TELEGRAM_CHAT_ID": "1"},
            "TOKEN",
        ),
        ({"TELEGRAM_BOT_TOKEN": FAKE_TOKEN}, "TELEGRAM_CHAT_ID"),
        (
            {"TELEGRAM_BOT_TOKEN": FAKE_TOKEN, "TELEGRAM_CHAT_ID": "CHANGE_ME_numeric_chat_id"},
            "CHAT_ID",
        ),
        ({"TELEGRAM_BOT_TOKEN": FAKE_TOKEN, "TELEGRAM_CHAT_ID": "12 34"}, "CHAT_ID"),
        ({"TELEGRAM_BOT_TOKEN": FAKE_TOKEN + '"\nx', "TELEGRAM_CHAT_ID": "1"}, "TOKEN"),
    ],
)
def test_notifier_refuses_missing_or_placeholder_credentials(
    tmp_path: Path, env: dict[str, str], message: str
) -> None:
    proc = run_notifier(tmp_path, **env)
    assert proc.returncode == 1
    assert message in proc.stderr
    assert not (tmp_path / "curl" / "argv").exists(), "curl must not run without credentials"
    assert FAKE_TOKEN not in proc.stdout + proc.stderr


@pytest.mark.parametrize(
    "unit",
    ['evil"\nurl = "http://attacker', "a b", "x\\y", "ünicode.service", "a;rm -rf /", ""],
)
def test_notifier_sanitises_the_unit_name(tmp_path: Path, unit: str) -> None:
    proc = run_notifier(tmp_path, unit, **good_notifier_env())
    assert proc.returncode == 0, proc.stderr
    stdin = (tmp_path / "curl" / "stdin").read_text(encoding="utf-8")
    config_lines = stdin.splitlines()
    assert len(config_lines) == 3, "the unit name must not add curl options"
    assert [ln.split(" = ", 1)[0] for ln in config_lines] == [
        "url",
        "data-urlencode",
        "data-urlencode",
    ]
    assert "attacker" not in "".join(ln for ln in config_lines if ln.startswith("url"))
    assert "\\" not in config_lines[2]


def test_notifier_without_an_argument_still_reports_something(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    out = tmp_path / "curl"
    out.mkdir()
    write_exe(bin_dir / "curl", CURL_RECORDER)
    env = script_env(bin_dir, FAKE_OUT=str(out), **good_notifier_env())
    proc = run(["bash", str(CONTROL / "notify-failure.sh")], env=env)
    assert proc.returncode == 0, proc.stderr
    assert "unknown-unit" in (out / "stdin").read_text(encoding="utf-8")


@pytest.mark.skipif(shutil.which("curl") is None, reason="curl is not installed")
def test_the_notifier_config_is_valid_curl_syntax(tmp_path: Path) -> None:
    """Feed the exact config the script produces to the real curl, aimed at a closed port."""
    run_notifier(tmp_path, **good_notifier_env())
    stdin = (tmp_path / "curl" / "stdin").read_text(encoding="utf-8")
    config = stdin.replace("https://api.telegram.org", "http://127.0.0.1:9")
    proc = run(
        ["curl", "--silent", "--show-error", "--max-time", "3", "--config", "-"],
        input_text=config,
    )
    # Connection refused (7) proves curl parsed every option; a bad config would give 2 or 3.
    assert proc.returncode == 7, proc.stderr
    assert FAKE_TOKEN not in proc.stderr


# --- notify-if-failed (ExecStopPost= hook) ----------------------------------------------------

SYSTEMCTL_RECORDER = """#!/bin/sh
printf '%s\\n' "$*" >> "$FAKE_OUT/systemctl_calls"
exit "${FAKE_RC:-0}"
"""


@dataclass
class StopHook:
    proc: subprocess.CompletedProcess[str]
    calls: list[str]


def run_stop_hook(
    tmp_path: Path, *args: str, result: str | None = None, systemctl_rc: int = 0
) -> StopHook:
    bin_dir = tmp_path / "bin"
    out = tmp_path / "out"
    out.mkdir(exist_ok=True)
    write_exe(bin_dir / "systemctl", SYSTEMCTL_RECORDER)
    extra = {"SERVICE_RESULT": result} if result is not None else {}
    env = script_env(bin_dir, FAKE_OUT=str(out), FAKE_RC=str(systemctl_rc), **extra)
    proc = run(["bash", str(CONTROL / "notify-if-failed.sh"), *args], env=env)
    log = out / "systemctl_calls"
    return StopHook(proc, log.read_text().splitlines() if log.exists() else [])


def test_stop_hook_stays_silent_on_a_clean_stop(tmp_path: Path) -> None:
    """systemctl stop/restart, an upgrade and shutdown end with SERVICE_RESULT=success."""
    hook = run_stop_hook(tmp_path, "mtpanel-worker.service", result="success")
    assert hook.proc.returncode == 0, hook.proc.stderr
    assert hook.calls == []


def test_stop_hook_treats_an_unset_result_as_a_clean_stop(tmp_path: Path) -> None:
    """Run by hand there is nothing to report; a false page is worse than none."""
    hook = run_stop_hook(tmp_path, "mtpanel-worker.service")
    assert hook.proc.returncode == 0, hook.proc.stderr
    assert hook.calls == []


@pytest.mark.parametrize(
    "result",
    [
        "exit-code",
        "signal",
        "core-dump",
        "watchdog",
        "timeout",
        "oom-kill",
        "resources",
        "start-limit-hit",
        "protocol",
        "something-new",
    ],
)
def test_stop_hook_asks_the_notifier_for_every_unclean_end(tmp_path: Path, result: str) -> None:
    hook = run_stop_hook(tmp_path, "mtpanel-worker.service", result=result)
    assert hook.proc.returncode == 0, hook.proc.stderr
    assert hook.calls == ["--no-block start mtpanel-notify-failure@mtpanel-worker.service.service"]
    assert result in hook.proc.stderr


@pytest.mark.parametrize("name", LONG_RUNNING)
def test_stop_hook_and_on_failure_name_the_same_notifier_instance(
    tmp_path: Path, name: str
) -> None:
    """Both paths must hit one instance, so the notifier's start limit deduplicates them."""
    unit = load_unit(name)
    (on_failure,) = unit.values("Unit", "OnFailure")
    hook = run_stop_hook(tmp_path, name, result="exit-code")
    assert hook.calls == [f"--no-block start {on_failure.replace('%n', name)}"]


def test_stop_hook_never_blocks_on_the_notifier(tmp_path: Path) -> None:
    """ExecStopPost= runs inside the stop job: waiting for another unit could deadlock it."""
    hook = run_stop_hook(tmp_path, "mtpanel-web.service", result="signal")
    assert hook.calls[0].startswith("--no-block start ")


@pytest.mark.parametrize(
    "unit",
    ["", "a b", "x;y", "../x", "evil\nname", "$(id)", "ünicode.service", "a" * 121, "x/y"],
)
def test_stop_hook_refuses_a_unit_name_it_could_not_put_into_a_unit_name(
    tmp_path: Path, unit: str
) -> None:
    hook = run_stop_hook(tmp_path, unit, result="exit-code")
    assert hook.proc.returncode == 2
    assert hook.calls == []
    assert "usage" in hook.proc.stderr


def test_stop_hook_without_an_argument_is_a_usage_error(tmp_path: Path) -> None:
    hook = run_stop_hook(tmp_path, result="exit-code")
    assert hook.proc.returncode == 2
    assert hook.calls == []


def test_stop_hook_passes_the_exit_status_of_systemctl_on(tmp_path: Path) -> None:
    """The unit says "-", so a failing systemctl cannot fail the stop; the script hides nothing."""
    hook = run_stop_hook(tmp_path, "mtpanel-web.service", result="exit-code", systemctl_rc=5)
    assert hook.proc.returncode == 5
    assert len(hook.calls) == 1


@settings(max_examples=60, deadline=None, derandomize=True)
@given(result=st.text(alphabet="abcdefghijklmnopqrstuvwxyz-", min_size=1, max_size=20))
def test_stop_hook_alerts_for_everything_but_success(result: str) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        hook = run_stop_hook(Path(tmp), "mtpanel-ingest.service", result=result)
    assert hook.proc.returncode == 0
    assert bool(hook.calls) == (result != "success")


# --- hubcheck --------------------------------------------------------------------------------

PEER_KEYS = [f"pk{i}" + "A" * 40 + "=" for i in range(6)]
HUB_FAKE_AWG = """#!/bin/sh
printf '%s\\0' "$@" > "$FAKE_OUT/awg_argv"
if [ -n "${FAKE_AWG_FAIL:-}" ]; then
  echo "Unable to access interface: No such device" >&2
  exit 1
fi
cat "$FAKE_OUT/awg_output"
"""


@dataclass
class Hub:
    tmp: Path
    out_dir: Path
    proc: subprocess.CompletedProcess[str]

    @property
    def result(self) -> dict[str, object]:
        data = json.loads((self.out_dir / "result.json").read_text())
        assert isinstance(data, dict)
        return data


def run_hubcheck(
    tmp_path: Path,
    peers: list[str] | None = None,
    *,
    ipv4: str = "0",
    ipv6: str | None = "0",
    awg_fail: bool = False,
    config: str | None = None,
) -> Hub:
    tmp_path.mkdir(parents=True, exist_ok=True)
    bin_dir = tmp_path / "bin"
    fake = tmp_path / "fake"
    fake.mkdir()
    write_exe(bin_dir / "awg", HUB_FAKE_AWG)
    lines = [f"{PEER_KEYS[i]}\t{ips}" for i, ips in enumerate(peers or [])]
    (fake / "awg_output").write_text("".join(f"{ln}\n" for ln in lines))
    proc_sys = tmp_path / "proc"
    (proc_sys / "net" / "ipv4").mkdir(parents=True)
    (proc_sys / "net" / "ipv4" / "ip_forward").write_text(f"{ipv4}\n")
    if ipv6 is not None:
        (proc_sys / "net" / "ipv6" / "conf" / "all").mkdir(parents=True)
        (proc_sys / "net" / "ipv6" / "conf" / "all" / "forwarding").write_text(f"{ipv6}\n")
    out_dir = tmp_path / "hubcheck"
    out_dir.mkdir()
    cfg = tmp_path / "mtpanel.toml"
    cfg.write_text(config if config is not None else "")
    extra = {"FAKE_AWG_FAIL": "1"} if awg_fail else {}
    env = script_env(
        bin_dir,
        FAKE_OUT=str(fake),
        MTPANEL_PROC_SYS=str(proc_sys),
        MTPANEL_HUBCHECK_DIR=str(out_dir),
        MTPANEL_CONFIG=str(cfg),
        **extra,
    )
    proc = run(["bash", str(CONTROL / "hubcheck.sh")], env=env)
    return Hub(tmp_path, out_dir, proc)


def assert_only_booleans(hub: Hub) -> None:
    result = hub.result
    assert set(result) == {
        "awg_query_ok",
        "awg_allowed_ips_ok",
        "ipv4_forwarding_off",
        "ipv6_forwarding_off",
        "ok",
    }
    assert all(isinstance(v, bool) for v in result.values()), result
    raw = (hub.out_dir / "result.json").read_text()
    seen = raw + hub.proc.stdout + hub.proc.stderr
    for key in PEER_KEYS:
        assert key not in seen, "peer keys must never leave the check"
    assert "10.66." not in seen
    assert sorted(p.name for p in hub.out_dir.iterdir()) == ["result.json"]


@pytest.fixture
def needs_python3() -> None:
    if not python3_has_tomllib():
        pytest.skip("python3 with tomllib (3.11+) is required by the scripts")


def test_hubcheck_healthy_hub(tmp_path: Path, needs_python3: None) -> None:
    hub = run_hubcheck(tmp_path, ["10.66.0.11/32", "10.66.0.12/32", "10.66.0.200/32"])
    assert hub.proc.returncode == 0, hub.proc.stderr
    assert hub.result == {
        "awg_query_ok": True,
        "awg_allowed_ips_ok": True,
        "ipv4_forwarding_off": True,
        "ipv6_forwarding_off": True,
        "ok": True,
    }
    assert_only_booleans(hub)
    assert argv_of(tmp_path / "fake" / "awg_argv") == ["show", "awg0", "allowed-ips"]
    assert stat.S_IMODE((hub.out_dir / "result.json").stat().st_mode) == 0o640


def test_hubcheck_with_no_peers_yet_is_fine(tmp_path: Path, needs_python3: None) -> None:
    hub = run_hubcheck(tmp_path, [])
    assert hub.proc.returncode == 0, hub.proc.stderr
    assert hub.result["ok"] is True


@pytest.mark.parametrize(
    "bad_peers",
    [
        ["10.66.0.0/24"],  # a subnet instead of a /32
        ["10.66.0.11/32 10.66.0.12/32"],  # two addresses on one peer
        ["0.0.0.0/0"],  # default route
        ["(none)"],  # peer without any allowed ip
        ["10.66.0.11/24"],  # host bits set
        ["10.66.0.10/31"],
        ["10.66.0.1/32"],  # a peer claiming the hub's own address
        ["10.67.0.5/32"],  # outside the AWG subnet
        ["192.168.1.5/32"],
        ["fd00::5/128"],  # IPv6
        ["10.66.0.11/32 fd00::5/128"],
        ["10.66.0.11/32", "10.66.0.11/32"],  # shared by two peers
        ["10.66.0.11/32", "10.66.0.0/24"],  # one good peer does not excuse a bad one
        ["not-an-address"],
        [""],
    ],
)
def test_hubcheck_flags_every_allowed_ips_mistake(
    tmp_path: Path, needs_python3: None, bad_peers: list[str]
) -> None:
    hub = run_hubcheck(tmp_path, bad_peers)
    assert hub.proc.returncode == 1
    assert hub.result["awg_query_ok"] is True
    assert hub.result["awg_allowed_ips_ok"] is False
    assert hub.result["ok"] is False
    assert_only_booleans(hub)


@pytest.mark.parametrize(
    ("ipv4", "ipv6", "flag"),
    [
        ("1", "0", "ipv4_forwarding_off"),
        ("0", "1", "ipv6_forwarding_off"),
        ("2", "0", "ipv4_forwarding_off"),
        ("", "0", "ipv4_forwarding_off"),
        ("0", "garbage", "ipv6_forwarding_off"),
    ],
)
def test_hubcheck_flags_forwarding(
    tmp_path: Path, needs_python3: None, ipv4: str, ipv6: str, flag: str
) -> None:
    hub = run_hubcheck(tmp_path, ["10.66.0.11/32"], ipv4=ipv4, ipv6=ipv6)
    assert hub.proc.returncode == 1
    assert hub.result[flag] is False
    assert hub.result["awg_allowed_ips_ok"] is True
    assert hub.result["ok"] is False
    assert_only_booleans(hub)


def test_hubcheck_without_an_ipv6_stack_is_fine(tmp_path: Path, needs_python3: None) -> None:
    hub = run_hubcheck(tmp_path, ["10.66.0.11/32"], ipv6=None)
    assert hub.proc.returncode == 0, hub.proc.stderr
    assert hub.result["ipv6_forwarding_off"] is True


def test_hubcheck_cannot_verify_a_hub_whose_awg_fails(tmp_path: Path, needs_python3: None) -> None:
    hub = run_hubcheck(tmp_path, ["10.66.0.11/32"], awg_fail=True)
    assert hub.proc.returncode == 1
    assert hub.result["awg_query_ok"] is False
    assert hub.result["awg_allowed_ips_ok"] is False
    assert hub.result["ok"] is False
    assert_only_booleans(hub)


def test_hubcheck_takes_the_subnet_and_hub_address_from_the_config(
    tmp_path: Path, needs_python3: None
) -> None:
    config = '[net]\nawg_subnet = "10.77.0.0/24"\nhub_awg_ip = "10.77.0.1"\n'
    good = run_hubcheck(tmp_path / "a", ["10.77.0.5/32"], config=config)
    assert good.proc.returncode == 0, good.proc.stderr
    bad = run_hubcheck(tmp_path / "b", ["10.66.0.11/32"], config=config)
    assert bad.proc.returncode == 1
    assert bad.result["awg_allowed_ips_ok"] is False
    hub_peer = run_hubcheck(tmp_path / "c", ["10.77.0.1/32"], config=config)
    assert hub_peer.result["awg_allowed_ips_ok"] is False


def test_hubcheck_needs_its_output_directory(tmp_path: Path, needs_python3: None) -> None:
    hub = run_hubcheck(tmp_path, ["10.66.0.11/32"])
    shutil.rmtree(hub.out_dir)
    env = script_env(
        tmp_path / "bin",
        FAKE_OUT=str(tmp_path / "fake"),
        MTPANEL_PROC_SYS=str(tmp_path / "proc"),
        MTPANEL_HUBCHECK_DIR=str(hub.out_dir),
        MTPANEL_CONFIG=str(tmp_path / "mtpanel.toml"),
    )
    proc = run(["bash", str(CONTROL / "hubcheck.sh")], env=env)
    assert proc.returncode != 0
    assert "does not exist" in proc.stderr


def test_hubcheck_replaces_the_result_atomically_and_overwrites_a_stale_one(
    tmp_path: Path, needs_python3: None
) -> None:
    hub = run_hubcheck(tmp_path, ["10.66.0.11/32"])
    assert hub.result["ok"] is True
    (hub.out_dir / "result.json").write_text('{"ok": false, "stale": true}\n')
    env = script_env(
        tmp_path / "bin",
        FAKE_OUT=str(tmp_path / "fake"),
        MTPANEL_PROC_SYS=str(tmp_path / "proc"),
        MTPANEL_HUBCHECK_DIR=str(hub.out_dir),
        MTPANEL_CONFIG=str(tmp_path / "mtpanel.toml"),
    )
    assert run(["bash", str(CONTROL / "hubcheck.sh")], env=env).returncode == 0
    assert hub.result["ok"] is True
    assert "stale" not in hub.result


# --- upload ----------------------------------------------------------------------------------

AGE_HEADER = b"age-encryption.org/v1\n-> X25519 fake\n--- fake\n"
GCLOUD_RECORDER = """#!/bin/sh
printf '%s\\n' "$*" >> "$FAKE_OUT/gcloud_calls"
case "$*" in *"${FAKE_GCLOUD_FAIL_ON:-@@never@@}"*) echo "ERROR: 403" >&2; exit 1 ;; esac
exit 0
"""


@dataclass
class Uploader:
    tmp: Path
    backups: Path
    upload_dir: Path
    config: Path
    fake: Path

    def add(self, name: str, content: bytes = AGE_HEADER + b"payload") -> Path:
        path = self.backups / name
        path.write_bytes(content)
        return path

    def run(self, **extra: str) -> subprocess.CompletedProcess[str]:
        env = script_env(
            self.tmp / "bin",
            FAKE_OUT=str(self.fake),
            MTPANEL_CONFIG=str(self.config),
            MTPANEL_BACKUPS_DIR=str(self.backups),
            MTPANEL_UPLOAD_DIR=str(self.upload_dir),
            **extra,
        )
        return run(["bash", str(CONTROL / "upload.sh")], env=env)

    def calls(self) -> list[str]:
        path = self.fake / "gcloud_calls"
        return path.read_text().splitlines() if path.exists() else []

    def status(self) -> dict[str, object]:
        data = json.loads((self.upload_dir / "last.json").read_text())
        assert isinstance(data, dict)
        return data

    def ledger(self) -> list[str]:
        path = self.upload_dir / "uploaded.txt"
        return path.read_text().splitlines() if path.exists() else []


@pytest.fixture
def uploader(tmp_path: Path, needs_python3: None) -> Uploader:
    bin_dir = tmp_path / "bin"
    write_exe(bin_dir / "gcloud", GCLOUD_RECORDER)
    write_exe(bin_dir / "hostname", "#!/bin/sh\necho cvm-test\n")
    backups = tmp_path / "backups"
    backups.mkdir()
    upload_dir = tmp_path / "upload"
    upload_dir.mkdir()
    fake = tmp_path / "fake"
    fake.mkdir()
    config = tmp_path / "mtpanel.toml"
    config.write_text('[backup]\ngcs_bucket = "example-mtpanel-backups"\n')
    return Uploader(tmp_path, backups, upload_dir, config, fake)


NAME1 = "20261006T100000Z-hourly.tar.zst.age"
NAME2 = "20261006T110000Z-hourly.tar.zst.age"
NAME3 = "20261006T120000Z-pre_upgrade.tar.zst.age"


def test_upload_sends_each_age_file_once_under_a_unique_name(uploader: Uploader) -> None:
    uploader.add(NAME1)
    uploader.add(NAME2)
    proc = uploader.run()
    assert proc.returncode == 0, proc.stderr
    assert uploader.calls() == [
        f"storage cp --quiet {uploader.backups / NAME1} gs://example-mtpanel-backups/cvm-test/{NAME1}",
        f"storage cp --quiet {uploader.backups / NAME2} gs://example-mtpanel-backups/cvm-test/{NAME2}",
    ]
    status = uploader.status()
    assert status["ok"] is True
    assert (status["uploaded"], status["skipped"], status["failed"]) == (2, 0, 0)
    assert status["error"] is None
    assert status["last_object"] == NAME2
    assert isinstance(status["last_upload_at"], int)
    assert isinstance(status["finished_at"], int)
    assert uploader.ledger() == [NAME1, NAME2]
    assert stat.S_IMODE((uploader.upload_dir / "last.json").stat().st_mode) == 0o640
    assert not (uploader.upload_dir / "last.json.tmp").exists()


def test_upload_is_idempotent_and_keeps_the_last_upload_time(uploader: Uploader) -> None:
    uploader.add(NAME1)
    assert uploader.run().returncode == 0
    first = uploader.status()
    (uploader.fake / "gcloud_calls").unlink()
    again = uploader.run()
    assert again.returncode == 0
    assert uploader.calls() == [], "an uploaded file must not be sent again"
    second = uploader.status()
    assert (second["uploaded"], second["skipped"]) == (0, 1)
    assert second["last_upload_at"] == first["last_upload_at"]
    assert second["last_object"] == NAME1
    uploader.add(NAME2)
    assert uploader.run().returncode == 0
    assert [c.split()[-1].rsplit("/", 1)[-1] for c in uploader.calls()] == [NAME2]
    assert uploader.ledger() == [NAME1, NAME2]


def test_upload_failure_is_recorded_and_retried_next_time(uploader: Uploader) -> None:
    for name in (NAME1, NAME2, NAME3):
        uploader.add(name)
    proc = uploader.run(FAKE_GCLOUD_FAIL_ON=NAME2)
    assert proc.returncode == 1
    status = uploader.status()
    assert status["ok"] is False
    assert (status["uploaded"], status["failed"]) == (2, 1)
    assert status["error"] == "gcloud_failed"
    assert uploader.ledger() == [NAME1, NAME3], "a failed file must stay un-recorded"
    (uploader.fake / "gcloud_calls").unlink()
    retry = uploader.run()
    assert retry.returncode == 0, retry.stderr
    assert [c.split()[-1].rsplit("/", 1)[-1] for c in uploader.calls()] == [NAME2]
    assert uploader.status()["ok"] is True


def test_upload_gives_up_after_three_failures_in_a_row(uploader: Uploader) -> None:
    for i in range(6):
        uploader.add(f"20261006T1{i}0000Z-hourly.tar.zst.age")
    proc = uploader.run(FAKE_GCLOUD_FAIL_ON="gs://")
    assert proc.returncode == 1
    assert len(uploader.calls()) == 3
    assert uploader.status()["failed"] == 3
    assert uploader.ledger() == []


def test_upload_never_deletes_or_changes_a_local_file(uploader: Uploader) -> None:
    uploader.add(NAME1)
    uploader.add(NAME2, AGE_HEADER + b"second")
    before = {p.name: p.read_bytes() for p in uploader.backups.iterdir()}
    uploader.run()
    uploader.run(FAKE_GCLOUD_FAIL_ON="gs://")
    after = {p.name: p.read_bytes() for p in uploader.backups.iterdir()}
    assert before == after
    for call in uploader.calls():
        assert call.startswith("storage cp ")
        assert " rm " not in call
        assert " mv " not in call


def test_upload_only_considers_regular_age_files(uploader: Uploader, tmp_path: Path) -> None:
    uploader.add(NAME1)
    uploader.add("20261006T100000Z-hourly.tar.zst", b"plain")
    uploader.add(f".{NAME2}.part", AGE_HEADER)
    uploader.add("notes.txt", b"hello")
    outside = tmp_path / "outside.age"
    outside.write_bytes(AGE_HEADER)
    (uploader.backups / "link.age").symlink_to(outside)
    (uploader.backups / "dir.age").mkdir()
    proc = uploader.run()
    assert proc.returncode == 0, proc.stderr
    assert [c.split()[-1].rsplit("/", 1)[-1] for c in uploader.calls()] == [NAME1]
    assert "link.age" in proc.stderr
    assert uploader.ledger() == [NAME1]


@pytest.mark.parametrize(
    "bad",
    [
        "a b.age",
        "star*.age",
        "question?.age",
        "bracket[1].age",
        "brace{a,b}.age",
        "-dash.age",
        "semi;colon.age",
        "dollar$x.age",
        "new\nline.age",
        "\u00fcnicode.age",
    ],
)
def test_upload_skips_names_that_gcloud_would_treat_as_wildcards_or_options(
    uploader: Uploader, bad: str
) -> None:
    """Names the panel never writes stay local: gcloud expands * ? [ ] in paths and URLs."""
    uploader.add(NAME1)
    uploader.add(bad)
    proc = uploader.run()
    assert proc.returncode == 0, proc.stderr
    assert [c.split()[-1].rsplit("/", 1)[-1] for c in uploader.calls()] == [NAME1]
    assert "unexpected file name" in proc.stderr
    assert uploader.ledger() == [NAME1]
    assert uploader.status()["failed"] == 0, "a stray file must not raise the alarm every hour"


def test_upload_refuses_a_file_that_is_not_age_encrypted(uploader: Uploader) -> None:
    uploader.add(NAME1, b"-- plaintext database dump --\n")
    uploader.add(NAME2)
    proc = uploader.run()
    assert proc.returncode == 1
    assert [c.split()[-1].rsplit("/", 1)[-1] for c in uploader.calls()] == [NAME2]
    assert uploader.status()["error"] == "bad_header"
    assert uploader.status()["failed"] == 1


def test_upload_accepts_armored_age_files(uploader: Uploader) -> None:
    uploader.add(
        NAME1, b"-----BEGIN AGE ENCRYPTED FILE-----\nYWdl\n-----END AGE ENCRYPTED FILE-----\n"
    )
    assert uploader.run().returncode == 0
    assert len(uploader.calls()) == 1


def test_upload_needs_a_bucket(uploader: Uploader) -> None:
    uploader.config.write_text("[backup]\nage_recipients = []\n")
    uploader.add(NAME1)
    proc = uploader.run()
    assert proc.returncode == 1
    assert uploader.calls() == []
    assert uploader.status()["error"] == "no_bucket"
    assert uploader.status()["ok"] is False


@pytest.mark.parametrize("bucket", ["UPPER", "a", "has space", "bad/../name", "-lead", "x" * 300])
def test_upload_rejects_an_invalid_bucket_name(uploader: Uploader, bucket: str) -> None:
    uploader.config.write_text(f'[backup]\ngcs_bucket = "{bucket}"\n')
    uploader.add(NAME1)
    assert uploader.run().returncode == 1
    assert uploader.calls() == []
    assert uploader.status()["error"] == "bad_bucket"


def test_upload_accepts_a_gs_url_for_the_bucket(uploader: Uploader) -> None:
    uploader.config.write_text('[backup]\ngcs_bucket = "gs://example-mtpanel-backups/"\n')
    uploader.add(NAME1)
    assert uploader.run().returncode == 0
    assert uploader.calls()[0].endswith(f"gs://example-mtpanel-backups/cvm-test/{NAME1}")


def test_upload_without_backups_succeeds_and_does_not_claim_a_fresh_upload(
    uploader: Uploader,
) -> None:
    proc = uploader.run()
    assert proc.returncode == 0, proc.stderr
    status = uploader.status()
    assert status["ok"] is True
    assert status["last_upload_at"] is None
    assert status["last_object"] is None


def test_upload_status_survives_garbage_in_the_previous_file(uploader: Uploader) -> None:
    (uploader.upload_dir / "last.json").write_text("{not json")
    uploader.add(NAME1)
    assert uploader.run().returncode == 0
    assert uploader.status()["uploaded"] == 1


def test_upload_requires_its_directories(uploader: Uploader) -> None:
    shutil.rmtree(uploader.upload_dir)
    proc = uploader.run()
    assert proc.returncode != 0
    assert "does not exist" in proc.stderr


# --- hostconf --------------------------------------------------------------------------------


@dataclass
class Host:
    tmp: Path
    fs_root: Path
    backups: Path
    config: Path
    identity: Path
    recipient: str
    bin_dir: Path
    real_zstd: bool

    def run(self) -> subprocess.CompletedProcess[str]:
        env = script_env(
            self.bin_dir,
            MTPANEL_CONFIG=str(self.config),
            MTPANEL_BACKUPS_DIR=str(self.backups),
            MTPANEL_FS_ROOT=str(self.fs_root),
        )
        return run(["bash", str(CONTROL / "hostconf.sh")], env=env)

    def outputs(self) -> list[Path]:
        return sorted(self.backups.iterdir())

    def members(self, path: Path) -> dict[str, bytes]:
        dec = subprocess.run(  # noqa: S603
            ["age", "-d", "-i", str(self.identity), str(path)],  # noqa: S607
            capture_output=True,
            check=True,
            timeout=60,
        )
        data = dec.stdout
        if self.real_zstd:
            data = subprocess.run(
                ["zstd", "-d", "-c"],  # noqa: S607
                input=data,
                capture_output=True,
                check=True,
                timeout=60,
            ).stdout
        out: dict[str, bytes] = {}
        with tarfile.open(fileobj=BytesIO(data)) as tar:
            for member in tar.getmembers():
                handle = tar.extractfile(member) if member.isfile() else None
                out[member.name] = handle.read() if handle else b""
        return out


@pytest.fixture
def host(tmp_path: Path, needs_python3: None) -> Host:
    require("age", "age-keygen", "tar")
    bin_dir = tmp_path / "bin"
    real_zstd = shutil.which("zstd") is not None
    if not real_zstd:
        write_exe(bin_dir / "zstd", "#!/bin/sh\nexec cat\n")  # stand-in; the pipeline is the same
    fs_root = tmp_path / "fs"
    for rel, files in {
        "etc/amnezia/amneziawg": {"awg0.conf": "[Interface]\nPrivateKey = FAKE-HUB-PRIVATE-KEY\n"},
        "etc/mtpanel": {
            "mtpanel.toml": "[backup]\n",
            "master.key": "MASTER-KEY-BYTES",
            "master.key.old": "OLD-MASTER-KEY-BYTES",
            ".master.key.AbC123": "TEMP-MASTER-KEY-BYTES",  # the installer's temp file, if killed
            "backup-master.key": "RENAMED-MASTER-KEY-BYTES",
            "master.key~": "EDITOR-MASTER-KEY-BYTES",
            "probe-token.sha256": "abc\n",
            "failure-notify.env": "TELEGRAM_CHAT_ID=1\n",
        },
        "etc/caddy": {"Caddyfile": "example.com {\n}\n"},
    }.items():
        directory = fs_root / rel
        directory.mkdir(parents=True)
        for name, content in files.items():
            (directory / name).write_text(content)
    identity = tmp_path / "identity.txt"
    keygen = run(["age-keygen", "-o", str(identity)])
    match = re.search(r"(age1[a-z0-9]{58})", keygen.stderr + keygen.stdout)
    assert match, keygen.stderr
    recipient = match.group(1)
    config = tmp_path / "mtpanel.toml"
    config.write_text(f'[backup]\nage_recipients = ["{recipient}"]\n')
    backups = tmp_path / "backups"
    backups.mkdir()
    return Host(tmp_path, fs_root, backups, config, identity, recipient, bin_dir, real_zstd)


def test_hostconf_writes_an_encrypted_archive_without_the_master_key(host: Host) -> None:
    proc = host.run()
    assert proc.returncode == 0, proc.stderr
    (output,) = host.outputs()
    assert re.fullmatch(r"\d{8}T\d{6}Z-hostconf\.tar\.zst\.age", output.name)
    assert output.read_bytes().startswith(b"age-encryption.org/v1")
    assert stat.S_IMODE(output.stat().st_mode) == 0o640
    members = host.members(output)
    files = {name for name, data in members.items() if data}
    assert "etc/amnezia/amneziawg/awg0.conf" in files
    assert "etc/mtpanel/mtpanel.toml" in files
    assert "etc/caddy/Caddyfile" in files
    assert "etc/mtpanel/probe-token.sha256" in files
    assert not any("master.key" in name for name in members), sorted(members)
    assert b"MASTER-KEY-BYTES" not in b"".join(members.values())  # also matches every copy
    assert sorted(name for name in files if name.startswith("etc/mtpanel/")) == [
        "etc/mtpanel/failure-notify.env",
        "etc/mtpanel/mtpanel.toml",
        "etc/mtpanel/probe-token.sha256",
    ]
    assert b"FAKE-HUB-PRIVATE-KEY" in b"".join(members.values())
    assert b"FAKE-HUB-PRIVATE-KEY" not in output.read_bytes(), "the archive must be encrypted"


def test_hostconf_leaves_nothing_but_the_final_file(host: Host) -> None:
    host.run()
    names = [p.name for p in host.outputs()]
    assert len(names) == 1
    assert not names[0].startswith(".")
    assert not any(name.endswith(".part") for name in names)


def test_hostconf_encrypts_to_every_recipient(host: Host, tmp_path: Path) -> None:
    second = tmp_path / "second.txt"
    keygen = run(["age-keygen", "-o", str(second)])
    other = re.search(r"(age1[a-z0-9]{58})", keygen.stderr + keygen.stdout)
    assert other
    host.config.write_text(
        f'[backup]\nage_recipients = [\n  "{host.recipient}",\n  "{other.group(1)}",\n]\n'
    )
    assert host.run().returncode == 0
    (output,) = host.outputs()
    for identity in (host.identity, second):
        proc = subprocess.run(  # noqa: S603
            ["age", "-d", "-i", str(identity), str(output)],  # noqa: S607
            capture_output=True,
            timeout=60,
            check=False,
        )
        assert proc.returncode == 0


@pytest.mark.parametrize(
    "recipients",
    [
        "[]",
        '[""]',
        '["not-an-age-key"]',
        '["age1' + "q" * 57 + '"]',
        '["age1' + "Q" * 58 + '"]',
        '["ssh-ed25519 AAAA"]',
        '["age1' + "q" * 58 + '\\n-i /etc/shadow"]',
    ],
)
def test_hostconf_refuses_to_run_without_a_valid_recipient(host: Host, recipients: str) -> None:
    host.config.write_text(f"[backup]\nage_recipients = {recipients}\n")
    proc = host.run()
    assert proc.returncode != 0
    assert host.outputs() == [], "nothing may be written, least of all unencrypted"
    assert proc.stderr.strip()


def test_hostconf_refuses_when_one_bad_recipient_hides_among_good_ones(host: Host) -> None:
    host.config.write_text(f'[backup]\nage_recipients = ["{host.recipient}", "bogus"]\n')
    assert host.run().returncode != 0
    assert host.outputs() == []


def test_hostconf_without_a_backup_section(host: Host) -> None:
    host.config.write_text("")
    proc = host.run()
    assert proc.returncode != 0
    assert "age recipients" in proc.stderr
    assert host.outputs() == []


@pytest.mark.parametrize("missing", ["etc/amnezia/amneziawg", "etc/mtpanel", "etc/caddy"])
def test_hostconf_refuses_an_incomplete_host_backup(host: Host, missing: str) -> None:
    shutil.rmtree(host.fs_root / missing)
    proc = host.run()
    assert proc.returncode != 0
    assert f"/{missing}" in proc.stderr
    assert host.outputs() == []


def test_hostconf_failure_in_the_pipeline_leaves_no_file(host: Host) -> None:
    write_exe(host.bin_dir / "zstd", "#!/bin/sh\ncat >/dev/null\nexit 3\n")
    proc = host.run()
    assert proc.returncode != 0
    assert host.outputs() == []


def test_hostconf_does_not_touch_existing_backups(host: Host) -> None:
    keep = host.backups / "20200101T000000Z-hourly.tar.zst.age"
    keep.write_bytes(AGE_HEADER)
    assert host.run().returncode == 0
    assert keep.read_bytes() == AGE_HEADER
    assert len(host.outputs()) == 2


def test_hostconf_needs_its_backups_directory(host: Host) -> None:
    shutil.rmtree(host.backups)
    proc = host.run()
    assert proc.returncode != 0
    assert "does not exist" in proc.stderr


# --- install-control -------------------------------------------------------------------------

STUB_LOGGER = '#!/bin/sh\necho "{name} $*" >> "$FAKE_LOG"\n'


@dataclass
class Installer:
    tmp: Path
    tree: Path
    root: Path
    bin_dir: Path
    log: Path

    @property
    def script(self) -> Path:
        return self.tree / "deploy" / "control" / "install-control.sh"

    def run(self, *args: str, **extra: str) -> subprocess.CompletedProcess[str]:
        env = script_env(
            self.bin_dir,
            MTPANEL_INSTALL_TEST_ROOT=str(self.root),
            FAKE_LOG=str(self.log),
            **extra,
        )
        return run(["bash", str(self.script), *args], env=env)

    def calls(self, name: str) -> list[str]:
        if not self.log.exists():
            return []
        prefix = f"{name} "
        return [
            ln[len(prefix) :] for ln in self.log.read_text().splitlines() if ln.startswith(prefix)
        ]

    def release(self, version: str) -> Path:
        return self.root / "opt" / "mtpanel" / "releases" / version

    @property
    def key(self) -> Path:
        return self.root / "etc" / "mtpanel" / "master.key"


@pytest.fixture
def installer(tmp_path: Path, needs_python3: None) -> Installer:
    tree = tmp_path / "release-tree"
    shutil.copytree(
        CONTROL,
        tree / "deploy" / "control",
        ignore=shutil.ignore_patterns("__pycache__"),
    )
    (tree / "pyproject.toml").write_text('[project]\nname = "x"\nversion = "1.2.3"\n')
    (tree / "README.md").write_text("readme\n")
    (tree / "src" / "mtpanel").mkdir(parents=True)
    (tree / "src" / "mtpanel" / "__init__.py").write_text("")
    (tree / ".git").mkdir()
    (tree / ".git" / "HEAD").write_text("ref: refs/heads/x\n")
    (tree / "pkg" / "__pycache__").mkdir(parents=True)
    (tree / "pkg" / "__pycache__" / "a.pyc").write_bytes(b"x")
    (tree / ".venv").mkdir()
    (tree / ".venv" / "leftover").write_text("old venv\n")
    bin_dir = tmp_path / "bin"
    for name in ("systemctl", "systemd-sysusers", "systemd-tmpfiles", "sysctl"):
        write_exe(bin_dir / name, STUB_LOGGER.format(name=name))
    write_exe(
        bin_dir / "getent",
        STUB_LOGGER.format(name="getent") + 'exit "${FAKE_GETENT_RC:-0}"\n',
    )
    write_exe(
        bin_dir / "runuser",
        STUB_LOGGER.format(name="runuser") + 'exit "${FAKE_RUNUSER_RC:-0}"\n',
    )
    write_exe(
        bin_dir / "uv",
        STUB_LOGGER.format(name="uv").replace(
            '$*"',
            "$* UV_PYTHON_INSTALL_DIR=$UV_PYTHON_INSTALL_DIR"
            ' UV_PYTHON_PREFERENCE=$UV_PYTHON_PREFERENCE UV_COMPILE_BYTECODE=$UV_COMPILE_BYTECODE"',
        )
        + '[ -z "${FAKE_UV_FAIL:-}" ] || exit 1\n'
        # uv unpacks the interpreter through a private temporary directory: mode 0700 everywhere
        'mkdir -p "$UV_PYTHON_INSTALL_DIR/cpython-fake/bin"\n'
        "printf '#!/bin/sh\\nexit 0\\n' > \"$UV_PYTHON_INSTALL_DIR/cpython-fake/bin/python3.12\"\n"
        'chmod 700 "$UV_PYTHON_INSTALL_DIR/cpython-fake/bin/python3.12"\n'
        'chmod 700 "$UV_PYTHON_INSTALL_DIR/cpython-fake/bin" "$UV_PYTHON_INSTALL_DIR/cpython-fake"'
        ' "$UV_PYTHON_INSTALL_DIR"\n'
        "mkdir -p .venv/bin\n"
        "printf '#!/bin/sh\\nexit 0\\n' > .venv/bin/python\n"
        "chmod +x .venv/bin/python\n",
    )
    root = tmp_path / "root"
    root.mkdir()
    return Installer(tmp_path, tree, root, bin_dir, tmp_path / "calls.log")


def test_installer_first_run(installer: Installer) -> None:
    proc = installer.run("--version", "r1")
    assert proc.returncode == 0, proc.stderr
    root = installer.root

    # master key: 32 bytes, 0400
    assert installer.key.stat().st_size == 32
    assert stat.S_IMODE(installer.key.stat().st_mode) == 0o400
    assert "A NEW master key was created" in proc.stdout
    fingerprint = hashlib.sha256(installer.key.read_bytes()).hexdigest()[:16]
    assert f"Its sha256 starts with {fingerprint}" in proc.stdout
    leftovers = [p.name for p in installer.key.parent.iterdir() if p.name.startswith(".master")]
    assert leftovers == []

    # release: copy of the tree without VCS/caches/old venv, a fresh venv, marker, symlink
    release = installer.release("r1")
    assert (release / "pyproject.toml").is_file()
    assert (release / "deploy" / "control" / "upload.sh").is_file()
    assert os.access(release / "deploy" / "control" / "upload.sh", os.X_OK)
    assert os.access(release / "deploy" / "control" / "notify-if-failed.sh", os.X_OK)
    assert not (release / ".git").exists()
    assert not (release / "pkg" / "__pycache__").exists()
    assert not (release / ".venv" / "leftover").exists()
    assert (release / ".venv" / "bin" / "python").is_file()
    assert (release / ".install-complete").is_file()
    assert not (release.stat().st_mode & stat.S_IWOTH)
    current = root / "opt" / "mtpanel" / "current"
    assert current.is_symlink()
    assert current.resolve() == release.resolve()
    (uv_call,) = installer.calls("uv")
    assert uv_call.startswith("sync --frozen --no-dev --python 3.12")
    assert f"UV_PYTHON_INSTALL_DIR={root}/opt/mtpanel/python" in uv_call
    assert "UV_PYTHON_PREFERENCE=only-managed" in uv_call
    assert "UV_COMPILE_BYTECODE=1" in uv_call

    # users, directories, units
    (sysusers,) = installer.calls("systemd-sysusers")
    assert sysusers == f"{root}/etc/sysusers.d/mtpanel.conf"
    assert (root / "etc/sysusers.d/mtpanel.conf").read_text() == (
        CONTROL / "sysusers.d" / "mtpanel.conf"
    ).read_text()
    (tmpfiles,) = installer.calls("systemd-tmpfiles")
    assert tmpfiles == f"--create {root}/etc/tmpfiles.d/mtpanel.conf"
    assert installer.calls("getent") == ["group caddy"]
    units = sorted(p.name for p in (root / "etc/systemd/system").glob("*.*") if p.is_file())
    assert units == sorted([*SERVICES, *TIMERS])
    for name in units:
        assert (root / "etc/systemd/system" / name).read_text() == (SYSTEMD / name).read_text()
    assert (root / "etc/systemd/system/caddy.service.d/mtpanel.conf").is_file()
    wrapper = root / "usr/local/bin/mtpanel"
    assert wrapper.read_text() == (CONTROL / "mtpanel").read_text()
    assert os.access(wrapper, os.X_OK)
    assert (root / "etc/sysctl.d/90-mtpanel.conf").is_file()
    assert installer.calls("sysctl") == [f"-q -p {root}/etc/sysctl.d/90-mtpanel.conf"]

    # enable, never start; the config is left for the admin
    assert installer.calls("systemctl")[0] == "daemon-reload"
    enables = [c for c in installer.calls("systemctl") if c.startswith("enable")]
    assert len(enables) == 1
    enabled = set(enables[0].split()[1:])
    wanted = {
        name
        for name in [*SERVICES, *TIMERS]
        if load_unit(name).sections.get("Install") and "@" not in name and name != TRIAL
    }
    # the trial API (T16) is installed here but only the colocated profile enables it (a dedicated
    # control VM has no listener address for it)
    assert enabled == wanted
    assert all(c.split()[0] in ("daemon-reload", "enable") for c in installer.calls("systemctl"))
    assert not (root / "etc/mtpanel/mtpanel.toml").exists()
    assert not (root / "etc/mtpanel/failure-notify.env").exists()
    assert "Remaining manual steps" in proc.stdout
    assert "COPY THE MASTER KEY OFFLINE" in proc.stdout
    assert "render.sh" in proc.stdout
    assert "nft -c -f" in proc.stdout


def test_installer_makes_the_release_readable_for_the_service_users(installer: Installer) -> None:
    """A checkout made under umask 077 must not leave the sources unreadable for the service
    users; group and world must never be able to write to the release."""
    package = installer.tree / "src" / "mtpanel"
    (package / "__init__.py").chmod(0o600)
    sub = package / "sub"
    sub.mkdir()
    (sub / "mod.py").write_text("x = 1\n")
    (sub / "mod.py").chmod(0o600)
    sub.chmod(0o700)
    loose = installer.tree / "world-writable.txt"
    loose.write_text("x\n")
    loose.chmod(0o666)
    proc = installer.run("--version", "r1")
    assert proc.returncode == 0, proc.stderr
    release = installer.release("r1")
    checked = 0
    for path in [release, *release.rglob("*")]:
        if path.is_symlink():
            continue
        mode = stat.S_IMODE(path.stat().st_mode)
        want = 0o005 if path.is_dir() else 0o004
        assert mode & want == want, f"{path.relative_to(release)} is {oct(mode)}: not readable"
        assert not mode & 0o022, f"{path.relative_to(release)} is {oct(mode)}: group/world writable"
        checked += 1
    assert checked > 10
    assert (release / "src" / "mtpanel" / "sub" / "mod.py").is_file()


def test_installer_checks_that_the_service_user_can_run_the_release(installer: Installer) -> None:
    proc = installer.run("--version", "r1")
    assert proc.returncode == 0, proc.stderr
    release = installer.release("r1")
    assert installer.calls("runuser") == [
        f"-u mtpanel -- {release}/.venv/bin/python -I -c import mtpanel"
    ]


def test_installer_stops_when_the_service_user_cannot_run_the_release(
    installer: Installer,
) -> None:
    """Root can run anything, so only the service user's own check proves the release works."""
    proc = installer.run("--version", "r1", FAKE_RUNUSER_RC="1")
    assert proc.returncode != 0
    assert "mtpanel user cannot run" in proc.stderr
    assert not (installer.release("r1") / ".install-complete").exists()
    assert not (installer.root / "opt/mtpanel/current").exists()
    assert installer.calls("systemctl") == [], "units must not be enabled for an unusable release"


def test_installer_makes_the_interpreter_that_uv_installed_usable_for_other_users(
    installer: Installer,
) -> None:
    """uv unpacks the interpreter via a private temp directory, which can leave it at 0700."""
    proc = installer.run("--version", "r1")
    assert proc.returncode == 0, proc.stderr
    python_dir = installer.root / "opt" / "mtpanel" / "python"
    interpreter = python_dir / "cpython-fake" / "bin" / "python3.12"
    assert interpreter.is_file()
    for path in [python_dir, *python_dir.rglob("*")]:
        mode = stat.S_IMODE(path.stat().st_mode)
        assert mode & 0o005 == 0o005, f"{path.relative_to(python_dir)} is {oct(mode)}"
    assert stat.S_IMODE(interpreter.stat().st_mode) & 0o001, "the interpreter must be executable"


def test_installer_is_idempotent_and_never_touches_an_existing_key(installer: Installer) -> None:
    assert installer.run("--version", "r1").returncode == 0
    key = installer.key.read_bytes()
    config = installer.root / "etc" / "mtpanel" / "mtpanel.toml"
    config.write_text("# operator edits\n")
    marker = installer.release("r1") / "operator-file"
    marker.write_text("kept\n")
    installer.log.unlink()

    proc = installer.run("--version", "r1")
    assert proc.returncode == 0, proc.stderr
    assert installer.key.read_bytes() == key
    assert "A NEW master key was created" not in proc.stdout
    assert "master.key already exists" in proc.stderr
    assert config.read_text() == "# operator edits\n"
    assert marker.read_text() == "kept\n", "an installed release must not be rebuilt"
    assert installer.calls("uv") == []
    assert "already installed" in proc.stderr
    assert (installer.root / "opt/mtpanel/current").resolve() == installer.release("r1").resolve()


def test_installer_generates_a_different_key_for_every_machine(
    installer: Installer, tmp_path: Path
) -> None:
    assert installer.run("--version", "r1").returncode == 0
    first = installer.key.read_bytes()
    shutil.rmtree(installer.root)
    installer.root.mkdir()
    assert installer.run("--version", "r1").returncode == 0
    assert installer.key.read_bytes() != first


def test_installer_does_not_repoint_current_without_switch(installer: Installer) -> None:
    assert installer.run("--version", "r1").returncode == 0
    proc = installer.run("--version", "r2")
    assert proc.returncode == 0, proc.stderr
    current = installer.root / "opt/mtpanel/current"
    assert current.resolve() == installer.release("r1").resolve()
    assert installer.release("r2").is_dir()
    assert "--switch" in proc.stderr
    assert installer.run("--version", "r2", "--switch").returncode == 0
    assert current.resolve() == installer.release("r2").resolve()
    assert not (installer.root / "opt/mtpanel/current.new").exists()


def test_installer_rebuilds_an_incomplete_release(installer: Installer) -> None:
    release = installer.release("r1")
    release.mkdir(parents=True)
    (release / "half-copied").write_text("junk")
    proc = installer.run("--version", "r1")
    assert proc.returncode == 0, proc.stderr
    assert not (release / "half-copied").exists()
    assert (release / ".install-complete").is_file()


def test_installer_leaves_no_current_link_when_the_venv_build_fails(installer: Installer) -> None:
    proc = installer.run("--version", "r1", FAKE_UV_FAIL="1")
    assert proc.returncode != 0
    assert not (installer.release("r1") / ".install-complete").exists()
    assert not (installer.root / "opt/mtpanel/current").exists()
    assert installer.calls("systemctl") == [], "units must not be enabled for a broken release"
    again = installer.run("--version", "r1")
    assert again.returncode == 0, again.stderr
    assert (installer.release("r1") / ".install-complete").is_file()


def test_installer_stops_when_caddy_is_not_installed_yet(installer: Installer) -> None:
    proc = installer.run("--version", "r1", FAKE_GETENT_RC="2")
    assert proc.returncode != 0
    assert "install Caddy" in proc.stderr
    assert installer.calls("systemd-tmpfiles") == []
    assert not installer.key.exists()
    assert installer.calls("systemctl") == []


def test_installer_refuses_a_master_key_of_the_wrong_size(installer: Installer) -> None:
    installer.key.parent.mkdir(parents=True)
    installer.key.write_bytes(b"too short")
    proc = installer.run("--version", "r1")
    assert proc.returncode != 0
    assert "not 32 bytes" in proc.stderr
    assert installer.key.read_bytes() == b"too short"
    assert installer.calls("systemctl") == []


def test_installer_tightens_the_mode_of_an_existing_key_but_not_its_content(
    installer: Installer,
) -> None:
    installer.key.parent.mkdir(parents=True)
    installer.key.write_bytes(b"k" * 32)
    installer.key.chmod(0o644)
    assert installer.run("--version", "r1").returncode == 0
    assert installer.key.read_bytes() == b"k" * 32
    assert stat.S_IMODE(installer.key.stat().st_mode) == 0o400


@pytest.mark.parametrize(
    "version", ["..", ".", ".hidden", "a/b", "a b", "", "x" * 65, "../../etc", "v1;rm", "-rf"]
)
def test_installer_rejects_unsafe_release_names(installer: Installer, version: str) -> None:
    proc = installer.run("--version", version)
    assert proc.returncode != 0
    assert not installer.key.exists()
    assert list(installer.root.rglob("*")) == [], "nothing may be created for a bad name"


def test_installer_default_version_comes_from_the_project(installer: Installer) -> None:
    proc = installer.run()
    assert proc.returncode == 0, proc.stderr
    names = [p.name for p in (installer.root / "opt/mtpanel/releases").iterdir()]
    assert len(names) == 1
    assert re.fullmatch(r"1\.2\.3-\d{8}T\d{6}Z", names[0])


def test_installer_rejects_a_tree_that_is_not_a_release(installer: Installer) -> None:
    (installer.tree / "pyproject.toml").unlink()
    proc = installer.run("--version", "r1")
    assert proc.returncode != 0
    assert "release tree" in proc.stderr


def test_installer_rejects_unknown_arguments_and_prints_help(installer: Installer) -> None:
    bad = installer.run("--bogus")
    assert bad.returncode != 0
    assert "unknown argument" in bad.stderr
    missing = installer.run("--version")
    assert missing.returncode != 0
    helped = installer.run("--help")
    assert helped.returncode == 0
    assert "First-time installer" in helped.stdout
    assert "master.key" in helped.stdout
    assert installer.calls("systemctl") == []


@pytest.mark.skipif(os.geteuid() == 0, reason="the non-root refusal cannot be shown as root")
def test_installer_refuses_to_run_unprivileged_outside_the_test_root(installer: Installer) -> None:
    env = script_env(installer.bin_dir, FAKE_LOG=str(installer.log))
    proc = run(["bash", str(installer.script), "--version", "r1"], env=env)
    assert proc.returncode != 0
    assert "must run as root" in proc.stderr


def test_web_unit_and_dev_server_hide_the_server_header_and_ignore_proxy_headers() -> None:
    """uvicorn would add `server: uvicorn` and trust forwarded headers (web core review)."""
    unit = (ROOT / "deploy" / "control" / "systemd" / "mtpanel-web.service").read_text()
    dev = (ROOT / "deploy" / "dev" / "remote.sh").read_text()
    for text in (unit, dev):
        assert "--no-server-header" in text
        assert "--no-proxy-headers" in text
