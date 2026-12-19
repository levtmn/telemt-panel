"""The pinned host key of a node (design 10.1): parsing and the algorithm allow-list.

The admin pastes the key printed by bootstrap, either as a bare ``ssh-ed25519 AAAA...`` line or as
a full ``known_hosts`` line (any host field is ignored: the pin is bound to the node's own AWG
address and SSH port, which are rebuilt here). Nothing is learned from the network: an empty,
missing, malformed, marker-carrying (``@cert-authority``, ``@revoked``) or unsupported pin raises
:class:`HostKeyNotPinned` before any connection is attempted.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
from typing import Final

import asyncssh

from mtpanel.ssh.errors import HostKeyNotPinned

__all__ = ["PinnedHostKeys", "parse_pinned_host_keys"]

MAX_PIN_CHARS: Final = 16 * 1024
MAX_PINNED_KEYS: Final = 8

# Host key types a node may be pinned with, and the signature algorithms we then allow.
_SIGNATURE_ALGS: Final[dict[str, tuple[str, ...]]] = {
    "ssh-ed25519": ("ssh-ed25519",),
    "ecdsa-sha2-nistp256": ("ecdsa-sha2-nistp256",),
    "ecdsa-sha2-nistp384": ("ecdsa-sha2-nistp384",),
    "ecdsa-sha2-nistp521": ("ecdsa-sha2-nistp521",),
    "ssh-rsa": ("rsa-sha2-512", "rsa-sha2-256"),
}


@dataclass(frozen=True)
class PinnedHostKeys:
    """What the connection is checked against."""

    known_hosts_text: str
    fingerprints: tuple[str, ...]
    algorithms: tuple[str, ...]

    @property
    def fingerprint(self) -> str | None:
        return ", ".join(self.fingerprints) if self.fingerprints else None


def _known_hosts_host(host: str, port: int) -> str:
    return host if port == 22 else f"[{host}]:{port}"


def parse_pinned_host_keys(text: str | None, *, host: str, port: int) -> PinnedHostKeys:
    """Validate the stored pin and rebuild a ``known_hosts`` text bound to ``host``/``port``."""
    if text is None or not isinstance(text, str) or not text.strip():
        raise HostKeyNotPinned("the SSH host key of this node is not pinned")
    if len(text) > MAX_PIN_CHARS or "\x00" in text:
        raise HostKeyNotPinned("the pinned SSH host key is malformed")
    lines: list[str] = []
    fingerprints: list[str] = []
    algorithms: list[str] = []
    seen: set[str] = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        tokens = line.split()
        if tokens[0].startswith("@"):
            raise HostKeyNotPinned("the pinned SSH host key is malformed")
        index = next((i for i, tok in enumerate(tokens) if tok in _SIGNATURE_ALGS), None)
        if index is None or index + 1 >= len(tokens):
            raise HostKeyNotPinned("the pinned SSH host key is malformed or of an unsupported type")
        key_type, blob = tokens[index], tokens[index + 1]
        try:
            base64.b64decode(blob, validate=True)
            key = asyncssh.import_public_key(f"{key_type} {blob}")
        except (binascii.Error, ValueError, asyncssh.KeyImportError):
            raise HostKeyNotPinned("the pinned SSH host key is malformed") from None
        if key.get_algorithm() != key_type:
            raise HostKeyNotPinned("the pinned SSH host key is malformed")
        if f"{key_type} {blob}" in seen:
            continue
        seen.add(f"{key_type} {blob}")
        lines.append(f"{_known_hosts_host(host, port)} {key_type} {blob}")
        fingerprints.append(key.get_fingerprint())
        for alg in _SIGNATURE_ALGS[key_type]:
            if alg not in algorithms:
                algorithms.append(alg)
    if not lines:
        raise HostKeyNotPinned("the SSH host key of this node is not pinned")
    if len(lines) > MAX_PINNED_KEYS:
        raise HostKeyNotPinned("too many pinned SSH host keys")
    return PinnedHostKeys("\n".join(lines) + "\n", tuple(fingerprints), tuple(algorithms))
