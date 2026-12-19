"""Shared pieces of the node bootstrap script and ``install.sh`` (design 10.1, 10.4).

Both scripts are assembled from the same bash library (``templates/lib.sh``) and the same node
assets (the helper and the unit files of ``deploy/node``). This module holds what they share:

* the strict validators every generated value goes through (names, addresses, ports, the PUBLIC
  half of the SSH key, versions, digests); a value that does not match is refused, nothing is
  "escaped into place";
* the here-document safety checks (the text must not contain its own delimiter as a line, no
  NUL, no CR, final newline);
* :class:`RenderedScript`, the result object of both renderers (text, digests, fields);
* :func:`load_node_assets`, which reads the helper and the units from ``deploy/node``.

Everything here is pure (the only I/O is :func:`load_node_assets`). The script text never reaches
an exception message or a ``repr``.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from importlib import resources
from pathlib import Path
from typing import Final

from mtpanel.domain.nodes import NODE_NAME_RE
from mtpanel.shadow.script import bash_quote

__all__ = [
    "AUTHORIZED_KEYS_COMMAND",
    "HELPER_PATH",
    "KNOWN_ARCHES",
    "NodeAssets",
    "ProvisionError",
    "RenderedScript",
    "authorized_keys_line",
    "bash_quote",
    "check_arch",
    "check_hub_ip",
    "check_node_name",
    "check_port",
    "check_sha256",
    "check_ssh_public_key",
    "check_version",
    "fill",
    "helper_version_of",
    "load_node_assets",
    "read_template",
    "sha256_hex",
    "sudoers_text",
    "text_blob",
]

HELPER_PATH: Final = "/usr/local/sbin/mtpanel-node"
#: The forced command of design 10.1 (the ``command="..."`` value of the key line).
AUTHORIZED_KEYS_COMMAND: Final = f"sudo -n {HELPER_PATH} --ssh"
MANAGED_MARKER: Final = "# Managed by mtpanel-node install-unit"
#: Architectures a telemt release asset exists for (``telemt-<arch>-linux-musl.tar.gz``).
KNOWN_ARCHES: Final = ("x86_64", "aarch64")

_PLACEHOLDER_RE: Final = re.compile(r"@@([A-Z_]+)@@")
_SHA_RE: Final = re.compile(r"[0-9a-f]{64}")
_VERSION_RE: Final = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
_KEY_RE: Final = re.compile(
    r"ssh-ed25519 (AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43})(?: ([A-Za-z0-9@._-]{1,64}))?"
)
_DEFAULT_KEY_COMMENT: Final = "mtpanel@control"
_ED25519_PREFIX: Final = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
_HELPER_VERSION_RE: Final = re.compile(
    rb'^HELPER_VERSION = "([0-9]+\.[0-9]+\.[0-9]+)"$', re.MULTILINE
)
_UNIT_FILES: Final = (
    "telemt.service",
    "mtpanel-nft.service",
    "mtpanel-expire.service",
    "mtpanel-expire.timer",
)
_BLOB_BYTES_MAX: Final = 4 * 1024 * 1024


class ProvisionError(ValueError):
    """A script cannot be rendered. The message never contains the script or a secret."""


# ---------------------------------------------------------------------------
# Validators
# ---------------------------------------------------------------------------


def check_node_name(value: object) -> str:
    """A node name as the registry stores it: a lowercase slug, 1-32 characters."""
    if not isinstance(value, str) or not NODE_NAME_RE.fullmatch(value):
        raise ProvisionError(
            "node name must be 1-32 characters: lowercase letters, digits, '-' and '_', "
            "starting with a letter or a digit"
        )
    return value


def check_hub_ip(value: object, what: str = "the control host's AWG address") -> str:
    """A canonical dotted IPv4 address (no leading zeros, no mask, no IPv6, not unspecified)."""
    if not isinstance(value, str) or not value.isascii():
        raise ProvisionError(f"{what} must be an IPv4 address")
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        raise ProvisionError(f"{what} must be an IPv4 address") from None
    if str(ip) != value or ip.is_unspecified or ip.is_multicast or ip.is_loopback:
        raise ProvisionError(f"{what} must be a canonical, routable-inside-AWG IPv4 address")
    return value


def check_port(value: object, what: str) -> int:
    """A TCP port, 1..65535 (a ``bool`` is not a port)."""
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise ProvisionError(f"{what} must be a TCP port (1..65535)")
    return value


def check_version(value: object) -> str:
    """A telemt version, ``X.Y.Z`` (the same pattern as the node helper)."""
    if not isinstance(value, str) or not _VERSION_RE.fullmatch(value) or len(value) > 32:
        raise ProvisionError("version must look like 1.2.3")
    return value


def check_sha256(value: object, what: str) -> str:
    """A lowercase hex SHA-256 digest."""
    if not isinstance(value, str) or not _SHA_RE.fullmatch(value):
        raise ProvisionError(f"{what} must be 64 lowercase hex digits")
    return value


def check_arch(value: object) -> str:
    """An architecture of a telemt release asset."""
    if value not in KNOWN_ARCHES:
        raise ProvisionError(f"architecture must be one of {', '.join(KNOWN_ARCHES)}")
    return str(value)


def check_ssh_public_key(value: object) -> str:
    """The PUBLIC half of the panel's ed25519 key as one ``authorized_keys`` key field.

    The shape is checked exactly: ``ssh-ed25519``, a base64 blob that decodes to the ed25519 wire
    format (type string + 32 key bytes), an optional comment of ``[A-Za-z0-9@._-]``. No options
    (``command=``, ``from=``...), no other key types, no private key. A missing comment becomes
    ``mtpanel@control``.
    """
    if not isinstance(value, str):
        raise ProvisionError("the SSH public key must be a string")
    text = value.strip()
    match = _KEY_RE.fullmatch(text) if text.isascii() else None
    if match is None:
        raise ProvisionError(
            "the SSH public key must be ONE line `ssh-ed25519 AAAA... [comment]` "
            "(the public half only; no options, no other key types)"
        )
    try:
        blob = base64.b64decode(match.group(1), validate=True)
    except (binascii.Error, ValueError):
        raise ProvisionError("the SSH public key is not valid base64") from None
    if len(blob) != len(_ED25519_PREFIX) + 32 or not blob.startswith(_ED25519_PREFIX):
        raise ProvisionError("the SSH public key is not an ed25519 key")
    return f"ssh-ed25519 {match.group(1)} {match.group(2) or _DEFAULT_KEY_COMMENT}"


def authorized_keys_line(hub_awg_ip: str, key: str) -> str:
    """The forced-command line of design 10.1 (inputs already validated)."""
    return f'restrict,from="{hub_awg_ip}",command="{AUTHORIZED_KEYS_COMMAND}" {key}'


def sudoers_text() -> str:
    """``/etc/sudoers.d/mtpanel`` (design 10.1, the same two rules as the shipped example)."""
    return (
        "# managed by the mtpanel node bootstrap\n"
        f'Defaults!{HELPER_PATH} env_keep += "SSH_ORIGINAL_COMMAND"\n'
        f"mtpanel ALL=(root) NOPASSWD: {HELPER_PATH} --ssh\n"
    )


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# Here-documents and templates
# ---------------------------------------------------------------------------


def text_blob(
    text: str, what: str, delimiters: Sequence[str], *, require_newline: bool = False
) -> str:
    """``text`` as it must appear inside a quoted here-document, or :class:`ProvisionError`.

    A here-document delivers the text byte for byte (quoted delimiter: no expansion) provided
    that no line equals the delimiter, there is no NUL and no CR, and the text ends with exactly
    one newline (the here-document appends its own). The text is returned unchanged when it
    already ends with a newline; one is added otherwise (an error with ``require_newline``, for
    files whose digest is fixed elsewhere), so the caller hashes the RETURNED value.
    ``delimiters`` are ALL delimiters of the script: none may appear as a line of any blob.
    """
    if not isinstance(text, str):
        raise ProvisionError(f"{what} must be text")
    if "\x00" in text or "\r" in text:
        raise ProvisionError(f"{what} must not contain NUL or carriage return characters")
    if len(text.encode("utf-8", "surrogatepass")) > _BLOB_BYTES_MAX:
        raise ProvisionError(f"{what} is larger than 4 MiB")
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        raise ProvisionError(f"{what} is not valid UTF-8 text") from None
    if require_newline and not text.endswith("\n"):
        raise ProvisionError(f"{what} must end with a newline")
    body = text if text.endswith("\n") else text + "\n"
    lines = set(body.split("\n"))
    clash = [d for d in delimiters if d in lines]
    if clash:
        raise ProvisionError(f"{what} contains a here-document delimiter line")
    return body


def read_template(name: str) -> str:
    """A template of this package (``templates/<name>``)."""
    return (
        resources.files("mtpanel.provision").joinpath("templates", name).read_text(encoding="utf-8")
    )


def fill(template: str, values: Mapping[str, str]) -> str:
    """Replace every ``@@NAME@@`` once (a placeholder mismatch is a bug, not an input error)."""
    wanted = set(_PLACEHOLDER_RE.findall(template))
    if wanted != set(values):
        raise RuntimeError(f"template placeholders differ: {sorted(wanted ^ set(values))}")
    return _PLACEHOLDER_RE.sub(lambda m: values[m.group(1)], template)


# ---------------------------------------------------------------------------
# Node assets
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class NodeAssets:
    """The node-side files embedded in the scripts (read from ``deploy/node``)."""

    helper: bytes = field(repr=False)
    units: Mapping[str, str] = field(repr=False)

    @property
    def helper_sha256(self) -> str:
        return sha256_hex(self.helper)

    @property
    def helper_version(self) -> str:
        return helper_version_of(self.helper)


def helper_version_of(helper: bytes) -> str:
    """``HELPER_VERSION`` of the helper source (the value ``facts`` reports)."""
    match = _HELPER_VERSION_RE.search(helper)
    if match is None:
        raise ProvisionError("the node helper has no HELPER_VERSION line")
    return match.group(1).decode("ascii")


def _default_node_dir() -> Path:
    override = os.environ.get("MTPANEL_NODE_ASSETS_DIR")
    if override:
        return Path(override)
    return Path(__file__).resolve().parents[3] / "deploy" / "node"


def load_node_assets(node_dir: Path | None = None) -> NodeAssets:
    """Read the helper and the four unit files from ``deploy/node`` (``node_dir`` overrides).

    The default is ``deploy/node`` of the repository checkout, or ``$MTPANEL_NODE_ASSETS_DIR``.
    The helper must look like the helper and every unit must carry the managed marker.
    """
    base = node_dir if node_dir is not None else _default_node_dir()
    try:
        helper = (base / "mtpanel-node").read_bytes()
        units = {name: (base / "units" / name).read_text(encoding="utf-8") for name in _UNIT_FILES}
    except OSError as exc:
        raise ProvisionError(
            f"cannot read the node assets from {base} ({type(exc).__name__}); run the command "
            "from a repository checkout or set MTPANEL_NODE_ASSETS_DIR to deploy/node"
        ) from None
    except UnicodeDecodeError:
        raise ProvisionError(f"a unit file in {base} is not valid UTF-8") from None
    if not helper.startswith(b"#!/usr/bin/env python3\n"):
        raise ProvisionError("deploy/node/mtpanel-node does not look like the node helper")
    helper_version_of(helper)
    for name, text in units.items():
        if MANAGED_MARKER not in text or "\r" in text:
            raise ProvisionError(f"{name} is not a managed unit file")
    return NodeAssets(helper, units)


# ---------------------------------------------------------------------------
# Result
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RenderedScript:
    """A generated script and its metadata.

    ``text`` is hidden from ``repr``. ``contains_secrets`` is true when the script embeds a
    secret (the API key of the node, user secrets): such a script is written with mode 0600 and
    never printed without an explicit ``--stdout``. ``fields`` holds the validated values the
    script was built from (never a secret).
    """

    text: str = field(repr=False)
    kind: str
    script_sha256: str
    helper_sha256: str
    helper_version: str
    fields: Mapping[str, str]
    contains_secrets: bool
    warnings: tuple[str, ...] = ()


def stamp(generated_at: int | datetime) -> str:
    """An aware datetime or epoch seconds as ``YYYY-MM-DDTHH:MM:SSZ``."""
    from mtpanel.shadow.script import _stamp

    try:
        return _stamp(generated_at)
    except (TypeError, ValueError, OverflowError, OSError) as exc:
        raise ProvisionError(f"generated_at is not usable: {type(exc).__name__}") from None


def comment(value: str, limit: int = 100) -> str:
    """A value made safe for a ``#`` comment line."""
    from mtpanel.shadow.script import _comment

    return _comment(value, limit)
