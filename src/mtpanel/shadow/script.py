"""Renderer of ``legacy-shadow.sh``, the script that puts a legacy node into shadow mode.

:func:`render_script` patches the node's ``telemt.toml`` (:mod:`mtpanel.shadow.patch`) and embeds
the result, base64-encoded, in a bash script built from ``templates/legacy-shadow.sh.tmpl``. The
script is self-contained: it needs only bash, GNU coreutils, systemd, nftables and curl on the
node. See the header of the template for what it does and for its exit codes (0 done or already
in shadow mode, 1 failed and rolled back, 2 refused to start, 3 the config changed since the panel
read it, 4 telemt did not become healthy and was rolled back, 5 a cleanup step failed).

Security
--------
* The script holds EVERY user secret (the whole ``telemt.toml``): :class:`RenderedScript` keeps
  ``contains_secrets = True``, hides ``text`` from ``repr`` and the header of the script says so.
  Callers write it with mode 0600 and never log it.
* Every value that reaches bash goes through :func:`bash_quote` (POSIX single quoting, so a value
  is always one literal word), after a validation that is stricter than quoting needs: unit names
  must be systemd unit names, paths must be absolute without control characters, the interface
  name must be a Linux interface name. Text that is embedded as a here-document (the base64
  blob, the nft table, the drop-in, the unit file) is checked not to contain its own delimiter.
* Warnings and errors never contain a value of the telemt.toml.
"""

from __future__ import annotations

import base64
import ipaddress
import re
import shlex
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from importlib import resources
from typing import Final

from mtpanel.shadow.patch import normalize_mirror_ips, patch_telemt_toml

__all__ = [
    "DROPIN_TEXT",
    "EXIT_CODES",
    "RenderedScript",
    "bash_quote",
    "render_nft_conf",
    "render_script",
]

#: What the script's exit codes mean (documented in the script header and in the runbook).
EXIT_CODES: Final[Mapping[int, str]] = {
    0: "done, or already in shadow mode (nothing changed)",
    1: "a step failed; everything done so far was rolled back, legacy units restarted",
    2: "refused to start (not root, a required command is missing, symlinked config, bad option)",
    3: "the config on the node is not the file the panel patched (or is missing); nothing changed",
    4: "telemt did not answer /v1/health within 60 s; rolled back",
    5: "a cleanup step failed (rollback or restarting a legacy unit): manual action required",
}

#: The systemd drop-in that keeps telemt from printing links (with secrets) into the journal.
DROPIN_TEXT: Final = "[Service]\nEnvironment=RUST_LOG=info,telemt::links=off\n"

_UNIT_RE: Final = re.compile(
    r"[A-Za-z0-9_][A-Za-z0-9:_.@\\-]*\.(?:service|timer|path|socket|target|mount|automount|slice)"
)
_IFACE_RE: Final = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}")
_SHA_RE: Final = re.compile(r"[0-9a-f]{64}")
_PLACEHOLDER_RE: Final = re.compile(r"@@([A-Z_]+)@@")
_COMMENT_UNSAFE_RE: Final = re.compile(r"[^A-Za-z0-9._:/@+=, -]")
_BLOB_WIDTH: Final = 76
_DELIMITERS: Final = (
    "MTPANEL_BLOB_END",
    "MTPANEL_NFT_END",
    "MTPANEL_DROPIN_END",
    "MTPANEL_UNIT_END",
)


@dataclass(frozen=True, slots=True)
class RenderedScript:
    """The generated script. ``text`` holds user secrets: never log it, write it with mode 0600."""

    text: str = field(repr=False)
    old_sha256: str
    new_sha256: str
    warnings: list[str]
    contains_secrets: bool = True
    changes: list[str] = field(default_factory=list)


def bash_quote(value: str) -> str:
    """``value`` as ONE literal bash word (single-quoted); NUL cannot be passed to bash."""
    if "\x00" in value:
        raise ValueError("a NUL character cannot be put into a bash script")
    return shlex.quote(value)


def _comment(value: str, limit: int = 100) -> str:
    """A value made safe for a ``#`` comment line: no newline, no odd character."""
    return _COMMENT_UNSAFE_RE.sub("?", value)[:limit]


def _check_unit(value: str, what: str, *, backslash: bool = True) -> str:
    if (
        not isinstance(value, str)
        or not _UNIT_RE.fullmatch(value)
        or len(value) > 255
        or (not backslash and "\\" in value)
    ):
        raise ValueError(f"{what} is not a valid systemd unit name")
    return value


def _check_path(value: str, what: str) -> str:
    ok = (
        isinstance(value, str)
        and value.startswith("/")
        and not value.endswith("/")
        and not any(ord(c) < 0x20 or ord(c) == 0x7F for c in value)
        and len(value) <= 4096
    )
    if not ok:
        raise ValueError(f"{what} must be an absolute path without control characters")
    return value


def _check_port(value: int, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise ValueError(f"{what} must be a TCP port (1..65535)")
    return value


def _check_units(values: Sequence[str], what: str) -> list[str]:
    if isinstance(values, str):
        raise TypeError(f"{what} must be a sequence of unit names, not one string")
    return [_check_unit(v, f"{what} entry") for v in values]


def _stamp(value: int | datetime) -> str:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            raise ValueError("generated_at must be timezone-aware")
        return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError("generated_at must be an epoch int or an aware datetime")
    return datetime.fromtimestamp(value, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def render_nft_conf(
    *,
    hub_awg_ip: str,
    api_port: int,
    mirror_cidrs: Sequence[str],
    mirror_port: int,
    awg_iface: str = "awg0",
) -> str:
    """The node's ``inet mtpanel`` table (design 1.4). Never filters SSH or the AWG port.

    ``table inet mtpanel {}`` plus ``flush table inet mtpanel`` come first, so loading the file
    again replaces the table instead of stacking rules. The mirror rules exist only when
    ``mirror_cidrs`` is not empty. ``ip saddr`` matches IPv4 packets only, so each address family
    gets its own rule (and an empty family drops everything of that family on the mirror port).
    """
    try:
        hub = ipaddress.IPv4Address(hub_awg_ip)
    except ValueError:
        raise ValueError("hub_awg_ip is not an IPv4 address") from None
    _check_port(api_port, "api_port")
    if not _IFACE_RE.fullmatch(awg_iface):
        raise ValueError("awg_iface is not a Linux interface name")
    lines = [
        "# mtpanel node firewall for shadow mode (generated; design 1.4).",
        "# Filters ONLY the API port and the mirror port; SSH, the AWG port and the rest are",
        "# never touched. Declaring, flushing and redefining the table makes a reload idempotent.",
        "table inet mtpanel {}",
        "flush table inet mtpanel",
        "table inet mtpanel {",
        "\tchain input {",
        "\t\ttype filter hook input priority 0; policy accept;",
        f'\t\ttcp dport {api_port} iifname != {{ "lo", "{awg_iface}" }} drop',
        f'\t\ttcp dport {api_port} iifname "{awg_iface}" ip saddr != {hub} drop',
    ]
    if mirror_cidrs:
        port = _check_port(mirror_port, "mirror_port")
        v4 = [
            str(n.network_address)
            for c in mirror_cidrs
            if (n := ipaddress.ip_network(c)).version == 4
        ]
        v6 = [
            str(n.network_address)
            for c in mirror_cidrs
            if (n := ipaddress.ip_network(c)).version == 6
        ]
        if v4:
            lines.append(f"\t\ttcp dport {port} ip saddr != {{ {', '.join(v4)} }} drop")
        else:
            lines.append(f"\t\tmeta nfproto ipv4 tcp dport {port} drop")
        if v6:
            lines.append(f"\t\ttcp dport {port} ip6 saddr != {{ {', '.join(v6)} }} drop")
        else:
            lines.append(f"\t\tmeta nfproto ipv6 tcp dport {port} drop")
    lines += ["\t}", "}"]
    return "\n".join(lines)


def _nft_unit_text(telemt_unit: str) -> str:
    """The oneshot unit that loads the table at boot, before telemt.

    ``${nft_bin}`` is expanded by the script (the real path of ``nft`` on the node).
    """
    return "\n".join(
        [
            "[Unit]",
            "Description=mtpanel node firewall table (shadow mode)",
            f"Before={telemt_unit}",
            "",
            "[Service]",
            "Type=oneshot",
            "RemainAfterExit=yes",
            "ExecStart=${nft_bin} -f /etc/mtpanel-node/nft.conf",
            "",
            "[Install]",
            "WantedBy=multi-user.target",
        ]
    )


def _wrap(blob: str) -> str:
    return "\n".join(blob[i : i + _BLOB_WIDTH] for i in range(0, len(blob), _BLOB_WIDTH))


def _template() -> str:
    return (
        resources.files("mtpanel.shadow")
        .joinpath("templates", "legacy-shadow.sh.tmpl")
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
    mirror_source_ips: Sequence[str],
    mirror_listen_port: int,
    stop_units: Sequence[str],
    start_units: Sequence[str],
    telemt_unit: str = "telemt.service",
    config_path: str = "/etc/telemt.toml",
    api_port: int = 9091,
    vacuum_journal: bool = False,
    generated_at: int | datetime,
    awg_iface: str = "awg0",
) -> RenderedScript:
    """Render ``legacy-shadow.sh`` for one node (see the module docstring).

    ``telemt_toml`` is the node's current ``/etc/telemt.toml`` as the panel read it; the script
    refuses (exit 3) when the file on the node differs by one byte. Raises
    :class:`~mtpanel.shadow.patch.ShadowPatchError` when the file cannot be patched, and
    ``ValueError`` for an invalid unit name, path, port or interface name. Nothing in the
    exceptions or in ``warnings`` quotes the file.
    """
    stop = _check_units(stop_units, "stop_units")
    start = _check_units(start_units, "start_units")
    unit = _check_unit(telemt_unit, "telemt_unit", backslash=False)
    path = _check_path(config_path, "config_path")
    port = _check_port(api_port, "api_port")
    mirror_port = _check_port(mirror_listen_port, "mirror_listen_port")
    if not isinstance(node_name, str) or not node_name.strip() or "\x00" in node_name:
        raise ValueError("node_name must be a non-empty string")
    stamp = _stamp(generated_at)

    patch = patch_telemt_toml(
        telemt_toml,
        hub_awg_ip=hub_awg_ip,
        mirror_source_ips=mirror_source_ips,
        mirror_listen_port=mirror_port,
        api_port=port,
    )
    cidrs = normalize_mirror_ips(mirror_source_ips)
    nft_conf = render_nft_conf(
        hub_awg_ip=hub_awg_ip,
        api_port=port,
        mirror_cidrs=cidrs,
        mirror_port=mirror_port,
        awg_iface=awg_iface,
    )
    blob = _wrap(base64.b64encode(patch.new_text.encode("utf-8")).decode("ascii"))
    texts = {
        "BLOB": blob,
        "NFT_CONF": nft_conf,
        "DROPIN": DROPIN_TEXT.rstrip("\n"),
        "NFT_UNIT": _nft_unit_text(unit),
    }
    for name, text in texts.items():
        for delimiter in _DELIMITERS:
            if re.search(rf"^{delimiter}$", text, re.MULTILINE):  # pragma: no cover - unreachable
                raise RuntimeError(f"{name} contains a here-document delimiter")
    if not (_SHA_RE.fullmatch(patch.old_sha256) and _SHA_RE.fullmatch(patch.new_sha256)):
        raise RuntimeError("unexpected digest format")  # pragma: no cover

    values = {
        "NODE_COMMENT": _comment(node_name),
        "GENERATED_AT": stamp,
        "CONFIG_COMMENT": _comment(
            f"{path}  sha256 {patch.old_sha256[:16]}... -> {patch.new_sha256[:16]}..."
        ),
        "NODE_NAME": bash_quote(node_name.strip()),
        "OLD_SHA": bash_quote(patch.old_sha256),
        "NEW_SHA": bash_quote(patch.new_sha256),
        "CONFIG_PATH": bash_quote(path),
        "TELEMT_UNIT": bash_quote(unit),
        "API_PORT": str(port),
        "VACUUM": "1" if vacuum_journal else "0",
        "STOP_UNITS": " ".join(bash_quote(u) for u in stop),
        "START_UNITS": " ".join(bash_quote(u) for u in start),
        **texts,
    }
    text = _fill(_template(), values)

    warnings = list(patch.warnings)
    if patch.is_noop:
        warnings.append(
            "the telemt.toml already holds every shadow setting: the script will find the "
            "patched checksum, change nothing and restart nothing (the drop-in and the "
            "firewall table are NOT installed by it in that case)"
        )
    unstarted = [u for u in stop if u not in start]
    if unstarted:
        warnings.append("stopped but never started again by the script: " + ", ".join(unstarted))
    if vacuum_journal:
        warnings.append(
            "the script will run `journalctl --rotate && journalctl --vacuum-time=1s`: it "
            "deletes ALL journal history on the node (the legacy journals hold every link)"
        )
    else:
        warnings.append(
            "the legacy journals still contain all the links (with secrets); to remove them "
            "run `journalctl --rotate && journalctl --vacuum-time=1s` on the node (it deletes "
            "ALL journal history) or generate the script with --vacuum-journal"
        )
    return RenderedScript(
        text=text,
        old_sha256=patch.old_sha256,
        new_sha256=patch.new_sha256,
        warnings=warnings,
        changes=list(patch.changes),
    )
