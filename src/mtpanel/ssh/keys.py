"""The control VM's SSH private key: sealing context and loading.

The key lives in ``ssh_keys.private_key_enc`` sealed with :class:`mtpanel.crypto.SecretBox` under
the context :func:`ssh_key_context`. The decrypted PEM exists only inside :class:`NodeSsh`.
"""

from __future__ import annotations

import asyncssh

from mtpanel.ssh.errors import AuthFailed

__all__ = ["load_ed25519_key", "ssh_key_context"]


def ssh_key_context(key_id: int) -> str:
    """The SecretBox context label of ``ssh_keys.private_key_enc`` for row ``key_id``."""
    return f"ssh_keys.private_key:{key_id}"


def load_ed25519_key(pem: bytes | str) -> asyncssh.SSHKey:
    """Parse an unencrypted OpenSSH/PEM ed25519 private key; anything else is :class:`AuthFailed`.

    The error never carries the key text or the parser's message.
    """
    try:
        key = asyncssh.import_private_key(pem)
    except Exception:
        raise AuthFailed("the SSH private key is unusable") from None
    if key.get_algorithm() != "ssh-ed25519":
        raise AuthFailed("the SSH private key is not an ed25519 key")
    return key
