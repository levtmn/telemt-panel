"""Error taxonomy of the SSH client layer (design 10.1, 10.2).

Every error derives from :class:`SshError` and carries ``retryable``: whether repeating the same
operation later may succeed without a human changing something. Messages are fixed texts plus,
at most, a public host-key fingerprint, an exit code and a *scrubbed, truncated* stderr tail of
the remote helper. They never contain the private key, the uploaded bytes (config, binary) or the
rejected argument value, and the base class scrubs its message once more on construction
(:func:`mtpanel.channels.scrub_text`), so even a careless caller cannot leak a secret through it.
"""

from __future__ import annotations

from typing import Final

from mtpanel.channels import scrub_text

__all__ = [
    "AuthFailed",
    "HostKeyMismatch",
    "HostKeyNotPinned",
    "InvalidArgument",
    "ProtocolError",
    "RemoteRefused",
    "RemoteTimeout",
    "SshError",
    "Unreachable",
    "remote_exit_retryable",
]

MAX_MESSAGE_CHARS: Final = 400

# Exit codes of mtpanel-node (see docs/operations/node-helper.md):
# 1 failed, 2 refused (bad verb/arguments), 3 refused (precondition: busy, telemt active,
# missing file), 4 input rejected (size/sha/content).
_RETRYABLE_EXIT_CODES: Final = frozenset({1, 3})


def remote_exit_retryable(exit_code: int) -> bool:
    """Exit 1 (a transient system failure) and 3 (busy / state precondition) may pass later.

    Exit 2 (the helper refused the arguments) and 4 (the input was rejected) are deterministic: the
    same call fails the same way. Any other status (a signal, 255, an unknown code) is not retried
    blindly.
    """
    return exit_code in _RETRYABLE_EXIT_CODES


class SshError(Exception):
    """Base class. ``retryable`` is part of the contract; ``str(exc)`` is safe to log and store."""

    retryable: bool

    def __init__(self, message: str, *, retryable: bool) -> None:
        safe = scrub_text(message, limit=MAX_MESSAGE_CHARS)
        super().__init__(safe)
        self.retryable = retryable

    @property
    def message(self) -> str:
        return str(self.args[0]) if self.args else ""


class Unreachable(SshError):
    """TCP connect failed or timed out, the connection dropped, or the SSH handshake died."""

    def __init__(
        self, message: str = "the node is unreachable over SSH", *, retryable: bool = True
    ):
        super().__init__(message, retryable=retryable)


class HostKeyMismatch(SshError):
    """The node presented a key other than the pinned one (or only an unpinned key type).

    ``fingerprint`` is the public ``SHA256:...`` fingerprint of the PINNED key(s) the connection
    was checked against (asyncssh does not reveal the presented key when verification fails). It
    is public information and the only key-related value ever shown. Never retryable: a human must
    re-pin or investigate.
    """

    def __init__(self, fingerprint: str | None = None) -> None:
        self.fingerprint = fingerprint
        suffix = f" (pinned {fingerprint})" if fingerprint else ""
        super().__init__(
            f"the SSH host key of the node does not match the pinned key{suffix}", retryable=False
        )


class HostKeyNotPinned(SshError):
    """No usable pinned host key: refused before any network traffic (no trust on first use)."""

    def __init__(self, message: str = "no usable pinned SSH host key for this node") -> None:
        super().__init__(message, retryable=False)


class AuthFailed(SshError):
    """The node rejected our key, or the key we hold is unusable."""

    def __init__(self, message: str = "SSH authentication failed") -> None:
        super().__init__(message, retryable=False)


class RemoteRefused(SshError):
    """The helper ran and exited non-zero. ``message`` is a scrubbed tail of its stderr."""

    def __init__(self, exit_code: int, message: str = "") -> None:
        self.exit_code = exit_code
        text = f"the node helper exited with status {exit_code}" + (
            f": {message}" if message else ""
        )
        super().__init__(text, retryable=remote_exit_retryable(exit_code))


class RemoteTimeout(SshError):
    """A command (or an upload that stopped making progress) took too long. State unknown."""

    def __init__(self, message: str = "the node did not finish the command in time") -> None:
        super().__init__(message, retryable=True)


class ProtocolError(SshError):
    """The remote answered, but not in the documented shape (non-JSON, too large, wrong echo)."""

    def __init__(self, message: str = "the node answered with an unexpected output") -> None:
        super().__init__(message, retryable=False)


class InvalidArgument(SshError):
    """A client-side argument check failed; nothing was sent. The value is never echoed."""

    def __init__(self, message: str = "invalid argument") -> None:
        super().__init__(message, retryable=False)
