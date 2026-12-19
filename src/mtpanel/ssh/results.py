"""Typed results of the helper verbs and the parsers that build them from stdout.

``facts`` and ``status`` answer with one JSON line; every other verb answers with fixed ``ok ...``
text lines (see ``deploy/node/mtpanel-node``). A parser that does not recognise the output raises
:class:`ProtocolError` without echoing it. Results whose payload can be large or sensitive
(``read-config`` text, journal lines) hide it from ``repr``.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Final

from mtpanel.redact import redact_text
from mtpanel.ssh.errors import ProtocolError

__all__ = [
    "ActionResult",
    "ActivateResult",
    "ConfigText",
    "Facts",
    "FirewallResult",
    "InstallUnitResult",
    "JournalResult",
    "PutBinaryResult",
    "PutFileResult",
    "ServiceStatus",
    "parse_action",
    "parse_activate",
    "parse_facts",
    "parse_firewall",
    "parse_install_unit",
    "parse_journal",
    "parse_put_binary",
    "parse_put_file",
    "parse_read_config",
    "parse_status",
]

_SAFE_TEXT_RE: Final = re.compile(r"[A-Za-z0-9._:,=/ -]{0,200}")


def _json_object(text: str, what: str) -> dict[str, Any]:
    stripped = text.strip()
    try:
        value = json.loads(stripped)
    except (ValueError, RecursionError):
        raise ProtocolError(f"{what}: the output is not valid JSON") from None
    if not isinstance(value, dict):
        raise ProtocolError(f"{what}: the output is not a JSON object")
    return value


def _str_or_none(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _int_or_none(value: object) -> int | None:
    return value if type(value) is int else None


def _lines(text: str) -> list[str]:
    return [line for line in text.splitlines() if line.strip()]


# ---------------------------------------------------------------------------------------- facts
@dataclass(frozen=True)
class Facts:
    """The ``facts`` verb. ``raw`` is the full decoded object (no secrets by the helper's rules)."""

    helper_version: str
    arch: str | None
    kernel: str | None
    systemd_version: int | None
    sudo_present: bool
    layout: str | None
    current_version: str | None
    installed_versions: tuple[str, ...]
    config_sha256: str | None
    config_prev_sha256: str | None
    access_sha256: str | None
    legacy_config_sha256: str | None
    listening_ports: tuple[int, ...]
    telemt_unit: dict[str, Any]
    firewall: dict[str, Any]
    raw: dict[str, Any] = field(repr=False, compare=False)


def parse_facts(stdout: str) -> Facts:
    data = _json_object(stdout, "facts")
    helper_version = data.get("helper_version")
    telemt = data.get("telemt")
    if not isinstance(helper_version, str) or not helper_version or not isinstance(telemt, dict):
        raise ProtocolError("facts: the output lacks the required fields")
    versions = telemt.get("versions")
    ports = data.get("listening_ports")
    sudo = data.get("sudo")
    unit = data.get("telemt_unit")
    firewall = data.get("firewall")
    return Facts(
        helper_version=helper_version,
        arch=_str_or_none(data.get("arch")),
        kernel=_str_or_none(data.get("kernel")),
        systemd_version=_int_or_none(data.get("systemd_version")),
        sudo_present=bool(sudo.get("present")) if isinstance(sudo, dict) else False,
        layout=_str_or_none(telemt.get("layout")),
        current_version=_str_or_none(telemt.get("current_version")),
        installed_versions=tuple(v for v in versions if isinstance(v, str))
        if isinstance(versions, list)
        else (),
        config_sha256=_str_or_none(telemt.get("config_sha256")),
        config_prev_sha256=_str_or_none(telemt.get("config_prev_sha256")),
        access_sha256=_str_or_none(telemt.get("access_sha256")),
        legacy_config_sha256=_str_or_none(telemt.get("legacy_config_sha256")),
        listening_ports=tuple(p for p in ports if type(p) is int)
        if isinstance(ports, list)
        else (),
        telemt_unit=dict(unit) if isinstance(unit, dict) else {},
        firewall=dict(firewall) if isinstance(firewall, dict) else {},
        raw=data,
    )


# ---------------------------------------------------------------------------------------- status
@dataclass(frozen=True)
class ServiceStatus:
    unit: str
    load_state: str
    active_state: str
    sub_state: str
    unit_file_state: str
    main_pid: int | None
    n_restarts: int | None
    exec_main_status: int | None
    active_enter_timestamp: str

    @property
    def active(self) -> bool:
        return self.active_state == "active"


def parse_status(stdout: str) -> ServiceStatus:
    data = _json_object(stdout, "status")
    unit = data.get("unit")
    active_state = data.get("ActiveState")
    if not isinstance(unit, str) or not isinstance(active_state, str):
        raise ProtocolError("status: the output lacks the required fields")

    def text(key: str) -> str:
        value = data.get(key)
        return value if isinstance(value, str) else ""

    return ServiceStatus(
        unit=unit,
        load_state=text("LoadState"),
        active_state=active_state,
        sub_state=text("SubState"),
        unit_file_state=text("UnitFileState"),
        main_pid=_int_or_none(data.get("MainPID")),
        n_restarts=_int_or_none(data.get("NRestarts")),
        exec_main_status=_int_or_none(data.get("ExecMainStatus")),
        active_enter_timestamp=text("ActiveEnterTimestamp"),
    )


# ------------------------------------------------------------------------------------ put verbs
@dataclass(frozen=True)
class PutBinaryResult:
    version: str
    sha256: str
    reported_version: str


def parse_put_binary(stdout: str, *, version: str, sha: str) -> PutBinaryResult:
    lines = _lines(stdout)
    if not lines or lines[0].strip() != f"ok put-binary {version} {sha}":
        raise ProtocolError("put-binary: unexpected confirmation")
    reported = ""
    for line in lines[1:]:
        if line.startswith("version:"):
            reported = redact_text(line[len("version:") :].strip())[:100]
    return PutBinaryResult(version=version, sha256=sha, reported_version=reported)


@dataclass(frozen=True)
class PutFileResult:
    """``put-config`` / ``put-access``. ``unchanged``: the node already had these exact bytes."""

    verb: str
    sha256: str
    unchanged: bool


def parse_put_file(stdout: str, *, verb: str, sha: str) -> PutFileResult:
    lines = _lines(stdout)
    if lines:
        first = lines[0].strip()
        if first == f"ok {verb} {sha}":
            return PutFileResult(verb, sha, False)
        if first == f"ok {verb} {sha} unchanged":
            return PutFileResult(verb, sha, True)
    raise ProtocolError(f"{verb}: unexpected confirmation")


# ------------------------------------------------------------------------------- read / journal
@dataclass(frozen=True)
class ConfigText:
    """The root telemt config as the helper prints it (``access*`` dropped, secrets masked)."""

    text: str = field(repr=False)

    def __repr__(self) -> str:
        return f"ConfigText(<{len(self.text)} chars hidden>)"


def parse_read_config(stdout: str) -> ConfigText:
    return ConfigText(stdout)


@dataclass(frozen=True)
class JournalResult:
    lines: tuple[str, ...] = field(repr=False)

    def __repr__(self) -> str:
        return f"JournalResult(<{len(self.lines)} lines hidden>)"


def parse_journal(stdout: str, *, limit: int) -> JournalResult:
    # The helper already masks; scrubbing again is idempotent and costs nothing.
    lines = [redact_text(line) for line in stdout.splitlines()]
    return JournalResult(tuple(lines[-limit:]))


# ------------------------------------------------------------------------------ simple actions
@dataclass(frozen=True)
class ActionResult:
    """A verb that only confirms: ``ok <action>``."""

    verb: str


def parse_action(stdout: str, *, expected: str) -> ActionResult:
    lines = _lines(stdout)
    if not lines or lines[0].strip() != expected:
        raise ProtocolError(f"{expected.removeprefix('ok ')}: unexpected confirmation")
    return ActionResult(expected.removeprefix("ok ").split()[0])


@dataclass(frozen=True)
class InstallUnitResult:
    written: tuple[str, ...]
    legacy_renamed: bool


def parse_install_unit(stdout: str) -> InstallUnitResult:
    lines = [line.strip() for line in _lines(stdout)]
    if not lines or lines[0] != "ok install-unit":
        raise ProtocolError("install-unit: unexpected confirmation")
    written: tuple[str, ...] = ()
    legacy = False
    for line in lines[1:]:
        if line.startswith("written:"):
            names = line[len("written:") :].strip()
            written = () if names in ("", "none") else tuple(n for n in names.split(",") if n)
            if not all(_SAFE_TEXT_RE.fullmatch(n) for n in written):
                raise ProtocolError("install-unit: unexpected output")
        elif line.startswith("legacy:"):
            legacy = True
    return InstallUnitResult(written, legacy)


@dataclass(frozen=True)
class ActivateResult:
    version: str
    previous: str | None
    pruned: tuple[str, ...]


_ACTIVATE_RE: Final = re.compile(
    r"ok activate (?P<v>[0-9]+\.[0-9]+\.[0-9]+) previous=(?P<p>\S+) pruned=(?P<r>\S+)", re.ASCII
)
_VERSION_ONLY_RE: Final = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+", re.ASCII)


def parse_activate(stdout: str, *, version: str) -> ActivateResult:
    lines = _lines(stdout)
    match = _ACTIVATE_RE.fullmatch(lines[0].strip()) if lines else None
    if match is None or match["v"] != version:
        raise ProtocolError("activate: unexpected confirmation")
    previous = match["p"]
    pruned = match["r"]
    if previous != "none" and not _VERSION_ONLY_RE.fullmatch(previous):
        raise ProtocolError("activate: unexpected confirmation")
    pruned_list = () if pruned == "none" else tuple(pruned.split(","))
    if not all(_VERSION_ONLY_RE.fullmatch(p) for p in pruned_list):
        raise ProtocolError("activate: unexpected confirmation")
    return ActivateResult(version, None if previous == "none" else previous, pruned_list)


@dataclass(frozen=True)
class FirewallResult:
    listen_port: int
    mirror_port: int
    mirror_ip_count: int


_FIREWALL_RE: Final = re.compile(
    r"ok apply-firewall listen=(?P<l>[0-9]+) mirror=(?P<m>[0-9]+) ips=(?P<n>[0-9]+)", re.ASCII
)


def parse_firewall(
    stdout: str, *, listen_port: int, mirror_port: int, mirror_ip_count: int
) -> FirewallResult:
    lines = _lines(stdout)
    match = _FIREWALL_RE.fullmatch(lines[0].strip()) if lines else None
    if (
        match is None
        or int(match["l"]) != listen_port
        or int(match["m"]) != mirror_port
        or int(match["n"]) != mirror_ip_count
    ):
        raise ProtocolError("apply-firewall: unexpected confirmation")
    return FirewallResult(listen_port, mirror_port, mirror_ip_count)
