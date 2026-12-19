"""Renderer of ``cutover-node.sh``, the script that cuts one legacy node over (design 12.3 step 3).

:func:`render_script` splits the node's legacy ``telemt.toml`` (:mod:`mtpanel.cutover.layout`),
embeds the two resulting files, the node helper and the unit texts (read from ``deploy/node`` of
the repository at render time) in a bash script built from ``templates/cutover-node.sh.tmpl``.
The script is self-contained: it needs bash, GNU coreutils, systemd, curl, sudo and python3 on
the node. See the header of the template for what it does and for its exit codes (0 done or
already cut over, 1 failed and rolled back, 2 refused to start, 3 the legacy config changed since
the panel imported it, 4 telemt did not become healthy and was rolled back, 5 a cleanup step
failed). It follows the conventions of :mod:`mtpanel.shadow.script`: environment overrides for
tests, a sha256 check of the input, rollback traps, mode 0600, fake-binary integration tests.

Security
--------
* The script holds EVERY user secret, the node's ``api_auth`` and the helper:
  :class:`RenderedCutover` keeps ``contains_secrets = True``, hides ``text`` from ``repr`` and the
  header of the script says so. Callers write it with mode 0600 and never log it.
* The ``api_auth`` is embedded ONLY because the caller passes it (the CLI reads it from
  ``--api-auth-file``); it is validated like :func:`mtpanel.domain.nodes._validate_api_auth`.
* Every value that reaches bash goes through :func:`~mtpanel.shadow.script.bash_quote`, after a
  validation stricter than quoting needs (unit names, absolute paths made of a conservative
  alphabet, the SSH key line). Text embedded as a here-document is checked not to contain its own
  delimiter.
* Warnings and errors never contain a value of the telemt.toml or the key.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import os
import re
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from importlib import resources
from pathlib import Path
from typing import Any, Final

from mtpanel.cutover.layout import ApiSettings, LayoutError, plan_layout, replace_access_tables
from mtpanel.shadow.script import (
    _check_path,
    _check_port,
    _check_unit,
    _check_units,
    _comment,
    _stamp,
    _wrap,
    bash_quote,
)

__all__ = [
    "DROPIN_NAME",
    "EXIT_CODES",
    "CutoverError",
    "NodeAssets",
    "RenderedCutover",
    "RenderedRollback",
    "load_node_assets",
    "render_dropin",
    "render_rollback_script",
    "render_script",
    "sudoers_text",
]

#: What the script's exit codes mean (documented in the script header and in
#: docs/operations/migration.md).
EXIT_CODES: Final[Mapping[int, str]] = {
    0: "done, or already cut over (nothing changed)",
    1: "a step failed; everything done so far was rolled back, legacy units restarted",
    2: (
        "refused to start (not root, command/binary/unit missing, symlinked config, bad option, "
        "or a drop-in/.path unit of the host still names the old config path)"
    ),
    3: "the legacy config on the node is not the file the panel imported (or is missing)",
    4: "telemt did not answer /v1/health within 60 s; rolled back",
    5: "a cleanup step failed (rollback or restarting a legacy unit): manual action required",
}

#: The drop-in of the cutover. ``95-`` sorts after the shadow drop-in ``90-mtpanel-shadow.conf``.
DROPIN_NAME: Final = "95-mtpanel-cutover.conf"

_SHA_RE: Final = re.compile(r"[0-9a-f]{64}")
_PLACEHOLDER_RE: Final = re.compile(r"@@([A-Z_]+)@@")
_SAFE_PATH_RE: Final = re.compile(r"/[A-Za-z0-9_./+-]*")
_SSH_KEY_RE: Final = re.compile(
    r"ssh-ed25519 AAAA[A-Za-z0-9+/]{20,400}={0,3}(?: [A-Za-z0-9@._-]{1,64})?"
)
_DEFAULT_KEY_COMMENT: Final = "mtpanel@control"
_BLOB_DELIMITERS: Final = (
    "MTPANEL_ROOT_END",
    "MTPANEL_ACCESS_END",
    "MTPANEL_HELPER_END",
    "MTPANEL_DROPIN_END",
    "MTPANEL_SERVICE_END",
    "MTPANEL_TIMER_END",
    "MTPANEL_SUDOERS_END",
    "MTPANEL_KEYS_END",
    "MTPANEL_JOURNALD_END",
    "MTPANEL_MERGED_END",
)
_MANAGED_MARKER: Final = "# Managed by mtpanel-node install-unit"
_HELPER_PATH: Final = "/usr/local/sbin/mtpanel-node"
#: Units the cutover and rollback scripts must never stop, disable or start: the mask relay that
#: ``mask_host = 127.0.0.1`` / ``mask_port = 8447`` of every node depends on.
_PROTECTED_UNIT_PREFIXES: Final = ("telemt-mask-relay",)
#: telemt's default MTProto listen address (what the old config binds without `listeners`).
_WILDCARD_V4: Final = "0.0.0.0"  # noqa: S104 - a value to look for in `ss`, not a bind
_API_AUTH_MIN: Final = 16
_API_AUTH_MAX: Final = 128


class CutoverError(ValueError):
    """The script cannot be rendered. The message never contains a value of the telemt.toml."""


@dataclass(frozen=True, slots=True)
class NodeAssets:
    """The node-side files embedded in the script (read from ``deploy/node``)."""

    helper: bytes = field(repr=False)
    expire_service: str
    expire_timer: str


@dataclass(frozen=True, slots=True)
class RenderedCutover:
    """The generated script. ``text`` holds user secrets: never log it, write it with mode 0600."""

    text: str = field(repr=False)
    old_sha256: str
    root_sha256: str
    access_sha256: str
    helper_sha256: str
    users: int
    warnings: list[str]
    changes: list[str]
    contains_secrets: bool = True


# ---------------------------------------------------------------------------
# Inputs
# ---------------------------------------------------------------------------


def _default_node_dir() -> Path:
    override = os.environ.get("MTPANEL_NODE_ASSETS_DIR")
    if override:
        return Path(override)
    return Path(__file__).resolve().parents[3] / "deploy" / "node"


def load_node_assets(node_dir: Path | None = None) -> NodeAssets:
    """Read the helper and the expire units from ``deploy/node`` (``node_dir`` overrides).

    The default is ``deploy/node`` of the repository checkout, or ``$MTPANEL_NODE_ASSETS_DIR``.
    """
    base = node_dir if node_dir is not None else _default_node_dir()
    try:
        helper = (base / "mtpanel-node").read_bytes()
        service = (base / "units" / "mtpanel-expire.service").read_text(encoding="utf-8")
        timer = (base / "units" / "mtpanel-expire.timer").read_text(encoding="utf-8")
    except OSError as exc:
        raise CutoverError(
            f"cannot read the node assets from {base} ({type(exc).__name__}); run the command "
            "from a repository checkout or set MTPANEL_NODE_ASSETS_DIR to deploy/node"
        ) from None
    except UnicodeDecodeError:
        raise CutoverError(f"a unit file in {base} is not valid UTF-8") from None
    if not helper.startswith(b"#!/usr/bin/env python3\n") or b"HELPER_VERSION" not in helper:
        raise CutoverError("deploy/node/mtpanel-node does not look like the node helper")
    for name, text in (("service", service), ("timer", timer)):
        if _MANAGED_MARKER not in text or "\r" in text:
            raise CutoverError(f"the mtpanel-expire {name} unit is not a managed unit file")
    return NodeAssets(helper, service.rstrip("\n"), timer.rstrip("\n"))


def _refuse_protected(units: Sequence[str], what: str) -> None:
    for unit in units:
        if unit.startswith(_PROTECTED_UNIT_PREFIXES):
            raise CutoverError(f"{what}: {unit} is the mask relay; the scripts never touch it")


def _check_api_auth(value: str) -> str:
    ok = (
        isinstance(value, str)
        and _API_AUTH_MIN <= len(value) <= _API_AUTH_MAX
        and value == value.strip()
        and all(0x20 <= ord(c) <= 0x7E for c in value)
        and '"' not in value
        and "\\" not in value
    )
    if not ok:
        raise CutoverError(
            f"the API key must be {_API_AUTH_MIN}..{_API_AUTH_MAX} printable ASCII characters, "
            "without edge whitespace, quotes or backslashes"
        )
    return value


def _check_safe_path(value: str, what: str) -> str:
    try:
        _check_path(value, what)
    except ValueError as exc:
        raise CutoverError(str(exc)) from None
    if not _SAFE_PATH_RE.fullmatch(value) or "//" in value or "/../" in value + "/":
        raise CutoverError(
            f"{what} may use only letters, digits and . _ + - / (systemd splits at spaces)"
        )
    return value


def _check_ssh_key(line: str) -> str:
    """The panel's SSH public key as ONE ``authorized_keys`` entry body (ed25519 only)."""
    if not isinstance(line, str):
        raise CutoverError("the SSH public key must be a string")
    text = line.strip()
    if "\n" in text or "\r" in text or not _SSH_KEY_RE.fullmatch(text):
        raise CutoverError(
            "the SSH public key must be ONE line `ssh-ed25519 AAAA... [comment]` "
            "(no options, no other key types)"
        )
    if " " not in text.partition(" ")[2]:
        text = f"{text} {_DEFAULT_KEY_COMMENT}"
    return text


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sudoers_text() -> str:
    """``/etc/sudoers.d/mtpanel`` (design 10.1; the same two rules as the shipped example)."""
    return (
        "# managed by the mtpanel cutover script\n"
        f'Defaults!{_HELPER_PATH} env_keep += "SSH_ORIGINAL_COMMAND"\n'
        f"mtpanel ALL=(root) NOPASSWD: {_HELPER_PATH} --ssh"
    )


def _authorized_keys_line(hub_awg_ip: str, key: str) -> str:
    return f'restrict,from="{hub_awg_ip}",command="sudo -n {_HELPER_PATH} --ssh" {key}'


def render_dropin(telemt_bin: str, read_write_paths: Sequence[str] = ()) -> str:
    """The systemd drop-in that moves the legacy unit onto the managed layout (design 12.3)."""
    rw = [
        "/etc/telemt/access",
        "/etc/telemt/telemt.toml.lock",
        "/var/lib/telemt",
        *read_write_paths,
    ]
    return "\n".join(
        [
            "# Written by cutover-node.sh (mtpanel). Remove this file to return to the old",
            "# single-file config (see docs/operations/migration.md, rollback).",
            "[Service]",
            "User=telemt",
            "Group=telemt",
            "WorkingDirectory=/var/lib/telemt",
            "ExecStart=",
            f"ExecStart={telemt_bin} /etc/telemt/telemt.toml",
            "Environment=RUST_LOG=info,telemt::links=off",
            "AmbientCapabilities=CAP_NET_BIND_SERVICE",
            "ReadWritePaths=" + " ".join(rw),
        ]
    )


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


def _template() -> str:
    return (
        resources.files("mtpanel.cutover")
        .joinpath("templates", "cutover-node.sh.tmpl")
        .read_text(encoding="utf-8")
    )


def _fill(template: str, values: Mapping[str, str]) -> str:
    wanted = set(_PLACEHOLDER_RE.findall(template))
    if wanted != set(values):  # a template/renderer mismatch is a bug, not an input problem
        raise RuntimeError(f"template placeholders differ: {sorted(wanted ^ set(values))}")
    return _PLACEHOLDER_RE.sub(lambda m: values[m.group(1)], template)


def render_script(
    *,
    node_name: str,
    telemt_toml: str,
    hub_awg_ip: str,
    api_auth: str,
    ssh_public_key: str | None = None,
    telemt_bin: str,
    stop_units: Sequence[str] = (),
    disable_units: Sequence[str] = (),
    start_units: Sequence[str] | None = None,
    telemt_unit: str = "telemt.service",
    config_path: str = "/etc/telemt.toml",
    api_port: int = 9091,
    read_write_paths: Sequence[str] = (),
    install_packages: bool = False,
    ssh_provisioning: bool = True,
    expire_timer: bool = True,
    system_tuning: bool = True,
    rebind_api_listen: bool = False,
    generated_at: int | datetime,
    assets: NodeAssets | None = None,
) -> RenderedCutover:
    """Render ``cutover-node.sh`` for one node (see the module docstring).

    ``telemt_toml`` is the node's legacy config as the panel imported it; the script refuses
    (exit 3) when the file on the node differs by one byte. ``telemt_bin`` is the binary the
    legacy unit runs (``systemctl cat telemt``). ``start_units`` (default: ``stop_units``
    reversed) are started again only when the run FAILS. The script refuses a unit whose
    ExecStart is not exactly ``<telemt_bin> <config_path>``. ``disable_units`` are disabled and
    stopped (a timer that would come back after a reboot) and enabled again when the run fails.
    Optional host changes, all on by default: ``ssh_provisioning`` (user mtpanel, sudoers,
    forced-command key, /etc/mtpanel-node: only for the frozen M6), ``expire_timer``
    (mtpanel-expire units), ``system_tuning`` (timesyncd, journald limits). ``rebind_api_listen``
    (default off) rebinds the API to ``0.0.0.0:<api_port>`` for a node whose API is not reachable
    from the panel today; by default the node's own API ``listen`` is kept and the panel's address
    is added to the whitelist.
    Raises :class:`CutoverError` (a ``ValueError``) for anything that cannot be rendered safely;
    nothing in the exceptions or the warnings quotes the file or the key.
    """
    disable = _check_units(disable_units, "disable_units")
    stop = _check_units(stop_units, "stop_units")
    stop = [*disable, *(u for u in stop if u not in disable)]
    start = _check_units(
        list(reversed(stop)) if start_units is None else start_units, "start_units"
    )
    for what, units in (("stop_units", stop), ("start_units", start)):
        _refuse_protected(units, what)
    try:
        unit = _check_unit(telemt_unit, "telemt_unit", backslash=False)
        legacy_path = _check_path(config_path, "config_path")
        port = _check_port(api_port, "api_port")
    except ValueError as exc:
        raise CutoverError(str(exc)) from None
    if legacy_path == "/etc/telemt/telemt.toml":
        raise CutoverError("config_path is already the managed layout, not a legacy single file")
    binary = _check_safe_path(telemt_bin, "telemt_bin")
    rw_paths = [_check_safe_path(p, "read-write path") for p in read_write_paths]
    if not isinstance(node_name, str) or not node_name.strip() or "\x00" in node_name:
        raise CutoverError("node_name must be a non-empty string")
    key = _check_api_auth(api_auth)
    if ssh_provisioning and ssh_public_key is None:
        raise CutoverError("the SSH public key is required unless ssh_provisioning is off")
    ssh_key = _check_ssh_key(ssh_public_key or "") if ssh_provisioning else ""
    stamp = _stamp(generated_at)
    node_assets = assets if assets is not None else load_node_assets()

    try:
        layout = plan_layout(
            telemt_toml,
            api=ApiSettings(
                auth_header=key, hub_awg_ip=hub_awg_ip, port=port, rebind_listen=rebind_api_listen
            ),
        )
    except LayoutError as exc:
        raise CutoverError(str(exc)) from None
    hub = hub_awg_ip.strip()
    old_sha = _sha256(telemt_toml.encode("utf-8"))
    root_sha = _sha256(layout.root_text.encode("utf-8"))
    access_sha = _sha256(layout.access_text.encode("utf-8"))
    helper_sha = _sha256(node_assets.helper)

    wants_helper = ssh_provisioning or expire_timer
    texts = {
        "ROOT_BLOB": _wrap(base64.b64encode(layout.root_text.encode("utf-8")).decode("ascii")),
        "ACCESS_BLOB": _wrap(base64.b64encode(layout.access_text.encode("utf-8")).decode("ascii")),
        "HELPER_BLOB": (
            _wrap(base64.b64encode(node_assets.helper).decode("ascii")) if wants_helper else ""
        ),
        "DROPIN": render_dropin(binary, rw_paths),
        "EXPIRE_SERVICE": node_assets.expire_service if expire_timer else "",
        "EXPIRE_TIMER": node_assets.expire_timer if expire_timer else "",
        "SUDOERS": sudoers_text() if ssh_provisioning else "",
        "AUTHORIZED_KEYS": _authorized_keys_line(hub, ssh_key) if ssh_provisioning else "",
    }
    for name, text in texts.items():
        for delimiter in _BLOB_DELIMITERS:
            if re.search(rf"^{delimiter}$", text, re.MULTILINE):  # pragma: no cover
                raise CutoverError(f"{name} contains a here-document delimiter")
    for digest in (old_sha, root_sha, access_sha, helper_sha):
        if not _SHA_RE.fullmatch(digest):  # pragma: no cover - sha256 hexdigest
            raise RuntimeError("unexpected digest format")

    values = {
        "NODE_COMMENT": _comment(node_name),
        "GENERATED_AT": stamp,
        "CONFIG_COMMENT": _comment(f"{legacy_path}  sha256 {old_sha[:16]}..."),
        "NODE_NAME": bash_quote(node_name.strip()),
        "OLD_SHA": bash_quote(old_sha),
        "ROOT_SHA": bash_quote(root_sha),
        "ACCESS_SHA": bash_quote(access_sha),
        "HELPER_SHA": bash_quote(helper_sha),
        "LEGACY_PATH": bash_quote(legacy_path),
        "TELEMT_UNIT": bash_quote(unit),
        "TELEMT_BIN": bash_quote(binary),
        "API_PORT": str(port),
        "API_AUTH": bash_quote(key),
        "INSTALL_PACKAGES": "1" if install_packages else "0",
        "SSH_PROVISIONING": "1" if ssh_provisioning else "0",
        "EXPIRE_TIMER_FLAG": "1" if expire_timer else "0",
        "SYSTEM_TUNING": "1" if system_tuning else "0",
        "API_HOST": bash_quote(layout.api_host),
        "DISABLE_UNITS": " ".join(bash_quote(u) for u in disable),
        "STOP_UNITS": " ".join(bash_quote(u) for u in stop),
        "START_UNITS": " ".join(bash_quote(u) for u in start),
        **texts,
    }
    text = _fill(_template(), values)

    warnings = list(layout.warnings)
    unstarted = [u for u in stop if u not in start]
    if unstarted:
        warnings.append("stopped but never started again on failure: " + ", ".join(unstarted))
    warnings.append(
        "the legacy units named by --stop-unit are started again ONLY when the script fails; "
        "on success they stay stopped (freeze them with `systemctl disable --now` first)"
    )
    if not ssh_provisioning:
        warnings.append(
            "--no-ssh-provisioning: no user mtpanel, no sudoers file, no forced-command key and "
            "no /etc/mtpanel-node; the frozen M6 SSH provisioning cannot be used on this node"
        )
    if not expire_timer:
        warnings.append(
            "--no-expire-timer: no node-local expiry safety net (design 7.4); only the panel "
            "disables expired users"
        )
    if not system_tuning:
        warnings.append("--no-system-tuning: timesyncd and the journald limits are left alone")
    if not install_packages:
        warnings.append(
            "the script does not install packages: sudo, python3 (3.11+), curl and visudo "
            "must exist on the node (or generate it with --install-packages)"
        )
    return RenderedCutover(
        text=text,
        old_sha256=old_sha,
        root_sha256=root_sha,
        access_sha256=access_sha,
        helper_sha256=helper_sha,
        users=layout.users,
        warnings=warnings,
        changes=list(layout.changes),
    )


# ---------------------------------------------------------------------------
# Rollback script (design 12.4)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RenderedRollback:
    """The generated rollback script; it holds user secrets exactly like the cutover script."""

    text: str = field(repr=False)
    legacy_sha256: str
    merged_sha256: str
    warnings: list[str]
    #: Number of users in the merged ``[access.users]`` (``--check`` prints the count, no names).
    users: int = 0
    #: Users with ``user_enabled.<name> = false`` in the merged file (counted, never named).
    disabled: int = 0
    #: Users with an entry in ``[access.user_expirations]`` of the merged file.
    with_expiry: int = 0
    contains_secrets: bool = True


def render_rollback_script(
    *,
    node_name: str,
    legacy_toml: str,
    access_toml: str,
    start_units: Sequence[str] = (),
    telemt_unit: str = "telemt.service",
    config_path: str = "/etc/telemt.toml",
    api_port: int = 9091,
    generated_at: int | datetime,
) -> RenderedRollback:
    """Render ``rollback-node.sh`` (design 12.4 "after step 5").

    ``legacy_toml`` is a copy of the node's ``<config_path>.legacy`` (the file moved aside by the
    cutover script), ``access_toml`` the tables from
    :func:`mtpanel.cutover.export_legacy.render_access_toml`. The panel merges them
    (:func:`mtpanel.cutover.layout.replace_access_tables`) and the script writes the result as
    ``config_path``. The script refuses (exit 3) when the ``.legacy`` file on the node differs
    from ``legacy_toml`` by one byte. ``start_units`` are enabled and started after telemt is
    healthy again.
    """
    start = _check_units(start_units, "start_units")
    _refuse_protected(start, "start_units")
    try:
        unit = _check_unit(telemt_unit, "telemt_unit", backslash=False)
        path = _check_path(config_path, "config_path")
        port = _check_port(api_port, "api_port")
    except ValueError as exc:
        raise CutoverError(str(exc)) from None
    if not isinstance(node_name, str) or not node_name.strip() or "\x00" in node_name:
        raise CutoverError("node_name must be a non-empty string")
    stamp = _stamp(generated_at)
    try:
        merged = replace_access_tables(legacy_toml, access_toml)
    except LayoutError as exc:
        raise CutoverError(str(exc)) from None
    legacy_sha = _sha256(legacy_toml.encode("utf-8"))
    merged_sha = _sha256(merged.encode("utf-8"))
    blob = _wrap(base64.b64encode(merged.encode("utf-8")).decode("ascii"))
    probe = _legacy_api_probe(legacy_toml, port)
    listeners = _legacy_listeners(legacy_toml)
    merged_access = _load_toml(merged).get("access", {})
    merged_users = merged_access.get("users", {})
    user_count = len(merged_users) if isinstance(merged_users, dict) else 0
    flags = merged_access.get("user_enabled", {})
    disabled_count = sum(1 for v in flags.values() if v is False) if isinstance(flags, dict) else 0
    expiries = merged_access.get("user_expirations", {})
    expiry_count = len(expiries) if isinstance(expiries, dict) else 0
    if re.search(r"^MTPANEL_MERGED_END$", blob, re.MULTILINE):  # pragma: no cover
        raise CutoverError("the config contains a here-document delimiter")
    values = {
        "NODE_COMMENT": _comment(node_name),
        "GENERATED_AT": stamp,
        "CONFIG_COMMENT": _comment(f"{path}.legacy  sha256 {legacy_sha[:16]}..."),
        "NODE_NAME": bash_quote(node_name.strip()),
        "LEGACY_SHA": bash_quote(legacy_sha),
        "MERGED_SHA": bash_quote(merged_sha),
        "LEGACY_PATH": bash_quote(path),
        "TELEMT_UNIT": bash_quote(unit),
        "API_PORT": str(probe.port),
        "API_HOST": bash_quote(probe.host),
        "API_PROBE": bash_quote(probe.kind),
        "API_LISTEN_HOST": bash_quote(probe.listen_host),
        "API_FULL_CHECK": "1" if probe.whitelisted else "0",
        "LISTENERS": " ".join(bash_quote(f"{host}:{lport}") for host, lport in listeners),
        "USERS": str(user_count),
        "DISABLED": str(disabled_count),
        "WITH_EXPIRY": str(expiry_count),
        "DROPIN_NAME": bash_quote(DROPIN_NAME),
        "START_UNITS": " ".join(bash_quote(u) for u in start),
        "MERGED_BLOB": blob,
    }
    text = _fill(_rollback_template(), values)
    warnings = [
        "stop the worker on the control VM first (`systemctl stop mtpanel-worker`): it keeps "
        "writing to the node through the API until you do",
        "the merged file replaces the users of the old file with those of the panel database; "
        "per-user limit tables are dropped (the panel cleared them)",
    ]
    if not start:
        warnings.append(
            "no --start-unit given: the old panel and its timers must be started by hand"
        )
    return RenderedRollback(
        text, legacy_sha, merged_sha, warnings, user_count, disabled_count, expiry_count
    )


@dataclass(frozen=True, slots=True)
class _Probe:
    """How the rollback script checks that the OLD config is serving."""

    #: ``http`` (the old config has an API) or ``unit`` (it has none).
    kind: str
    #: The address the script connects to (a wildcard or loopback listen is probed on 127.0.0.1).
    host: str
    port: int
    #: The ``listen`` host as written in the old file (what ``ss`` must show), ``-`` if none.
    listen_host: str
    #: ``True`` when the probe's source address (the same as ``host``: connecting to an address of
    #: the node itself) is in the old ``whitelist``, so the full HTTP check can succeed.
    whitelisted: bool


def _load_toml(text: str) -> dict[str, Any]:
    try:
        return tomllib.loads(text.removeprefix("﻿"))
    except tomllib.TOMLDecodeError:
        return {}


def _whitelist_allows(table: Mapping[str, Any], source: str) -> bool:
    """Would telemt's API whitelist (``table["whitelist"]``) let ``source`` in?

    A missing key is telemt's default ``127.0.0.0/8``. Anything unreadable (not a list, an
    entry that is not a CIDR) never allows: the caller then uses the checks that do not need an
    answer from the API.
    """
    address = ipaddress.IPv4Address(source)
    listed = table.get("whitelist", ["127.0.0.0/8"])
    if not isinstance(listed, list):
        return False
    for entry in listed:
        if not isinstance(entry, str):
            continue
        try:
            network = ipaddress.ip_network(entry.strip(), strict=False)
        except ValueError:
            continue
        if address in network:
            return True
    return False


def _legacy_api_probe(legacy_toml: str, default_port: int) -> _Probe:
    """How the rollback script checks that the OLD config is serving.

    ``http`` when ``[server.api]`` (or ``admin_api``) of the legacy file is enabled with a
    ``listen = "HOST:PORT"`` (a wildcard or loopback host is probed on 127.0.0.1); ``unit`` when
    the file has no API (the script then waits for the unit to stay active). For ``http`` the
    probe also says whether the address the probe comes from is in the old whitelist: telemt
    answers a client outside it with an EMPTY reply (curl exit 52), never 401/403, so the script
    must not wait for an HTTP answer then (it checks the unit, the listeners and the port).
    """
    server = _load_toml(legacy_toml).get("server", {})
    table = server.get("api") if isinstance(server, dict) else None
    if not isinstance(table, dict) and isinstance(server, dict):
        table = server.get("admin_api")
    if not isinstance(table, dict) or table.get("enabled") is False:
        return _Probe("unit", "127.0.0.1", default_port, "-", False)
    host, port, listen_host = "127.0.0.1", default_port, "127.0.0.1"
    listen = table.get("listen")
    if isinstance(listen, str) and ":" in listen:
        raw_host, _, port_text = listen.rpartition(":")
        try:
            candidate = int(port_text)
            ip = None if raw_host == "[::]" else ipaddress.IPv4Address(raw_host)
        except ValueError:
            candidate, ip = 0, None
        if 1 <= candidate <= 65535:
            port, listen_host = candidate, raw_host
            if ip is not None and not (ip.is_unspecified or ip.is_loopback):
                host = str(ip)
    return _Probe("http", host, port, listen_host, _whitelist_allows(table, host))


def _legacy_listeners(legacy_toml: str) -> list[tuple[str, int]]:
    """The MTProto listeners telemt opens for the old config, as ``(host, port)``.

    With no ``[[server.listeners]]`` telemt opens one on ``server.listen_addr_ipv4`` (default
    ``0.0.0.0``), plus one on ``server.listen_addr_ipv6`` when that is set, all on ``server.port``
    (default 443); with any entry only the entries are opened
    (docs/design/research/telemt-api.md). The
    mask relay is a systemd socket, not a telemt listener, and is not listed. IPv6 hosts are
    returned in brackets, as ``ss`` prints them.
    """
    server = _load_toml(legacy_toml).get("server", {})
    if not isinstance(server, dict):
        return []
    default_port = server.get("port", 443)
    if not isinstance(default_port, int) or isinstance(default_port, bool):
        default_port = 443
    entries = server.get("listeners")
    found: list[tuple[Any, Any]] = []
    if isinstance(entries, list) and entries:
        for entry in entries:
            if isinstance(entry, dict):
                found.append((entry.get("ip"), entry.get("port", default_port)))
    else:
        found.append((server.get("listen_addr_ipv4", _WILDCARD_V4), default_port))
        if server.get("listen_addr_ipv6"):
            found.append((server["listen_addr_ipv6"], default_port))
    out: list[tuple[str, int]] = []
    for host, port in found:
        if not isinstance(host, str) or not isinstance(port, int) or isinstance(port, bool):
            continue
        if not 1 <= port <= 65535:
            continue
        try:
            ip = ipaddress.ip_address(host.strip())
        except ValueError:
            continue
        item = (f"[{ip}]" if ip.version == 6 else str(ip), port)
        if item not in out:
            out.append(item)
    return out


def _rollback_template() -> str:
    return (
        resources.files("mtpanel.cutover")
        .joinpath("templates", "rollback-node.sh.tmpl")
        .read_text(encoding="utf-8")
    )
