"""Master key and authenticated encryption of infra secrets (design section 11.5).

What is encrypted with this module: the SSH key, ``api_auth``, bot tokens, the SMTP password and
``deadman_url`` (``*_enc BLOB`` columns / ``settings.value_enc``). User secrets are *not* encrypted
(design section C); backups use age, not this module.

Master key
----------
32 raw bytes (no hex, no trailing newline). ``load_master_key`` reads
``$CREDENTIALS_DIRECTORY/master.key`` (systemd ``LoadCredential``) and, when that file does not
exist, the file named by ``$MTPANEL_MASTER_KEY_FILE`` (development, tests, CLI tools). Any other
length is an error; the key is never echoed in an error message or ``repr``.

Blob format ``v1``
------------------
::

    b"v1" || nonce (12 random bytes) || ciphertext || GCM tag (16 bytes)

* AES-256-GCM; a fresh random 96-bit nonce per ``seal`` (the key encrypts only a few hundred
  values, far below the birthday bound for random nonces).
* Associated data = ``b"v1\\x00" + context.encode("utf-8")``. The *context* is a caller-chosen label
  such as ``"nodes.api_auth:12"``; a blob only opens with the same context, so a ciphertext cannot
  be copied into another column/row and still decrypt. The version tag is part of the AAD, so it
  cannot be altered without detection either.
* The shortest valid blob (empty plaintext) is 2 + 12 + 16 = 30 bytes; anything shorter is
  "truncated".

Every failure (wrong key, wrong context, truncated, corrupted, unknown version) raises
:class:`CryptoError`; nothing ever returns garbage.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import re
import stat
from collections.abc import Mapping
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

__all__ = [
    "CREDENTIALS_ENV",
    "KEY_FILE_ENV",
    "KEY_SIZE",
    "MASTER_KEY_FILENAME",
    "CryptoError",
    "SecretBox",
    "generate_master_key",
    "load_master_key",
    "secret_fingerprint",
]

KEY_SIZE = 32
CREDENTIALS_ENV = "CREDENTIALS_DIRECTORY"
KEY_FILE_ENV = "MTPANEL_MASTER_KEY_FILE"
MASTER_KEY_FILENAME = "master.key"

_VERSION_TAG = b"v1"
_NONCE_SIZE = 12
_TAG_SIZE = 16
_MIN_BLOB_SIZE = len(_VERSION_TAG) + _NONCE_SIZE + _TAG_SIZE
_FINGERPRINT_LEN = 16
_HEX32_RE = re.compile(r"[0-9a-fA-F]{32}")

_log = logging.getLogger(__name__)


class CryptoError(Exception):
    """Key loading, encryption or decryption failed. Messages never contain key material."""


def generate_master_key() -> bytes:
    """A new random 32-byte master key (from the OS CSPRNG)."""
    return os.urandom(KEY_SIZE)


def _read_key_file(path: Path) -> bytes:
    try:
        with path.open("rb") as fh:
            data = fh.read(KEY_SIZE + 1)  # one byte more than needed, to detect an oversized file
    except OSError as exc:
        raise CryptoError(f"cannot read master key file {path}: {exc.strerror or exc}") from exc
    if len(data) != KEY_SIZE:
        shown = f"{len(data)}" if len(data) <= KEY_SIZE else f"more than {KEY_SIZE}"
        raise CryptoError(f"master key file {path} must hold exactly {KEY_SIZE} bytes, got {shown}")
    return data


def load_master_key(environ: Mapping[str, str] = os.environ) -> bytes:
    """Read the 32-byte master key.

    Order: ``$CREDENTIALS_DIRECTORY/master.key`` if that file exists, else the file named by
    ``$MTPANEL_MASTER_KEY_FILE``. A world-accessible key file only produces a warning (the
    permissions of the credential file are the deployment's job); a wrong size, a missing or an
    unreadable file raises :class:`CryptoError`.
    """
    credentials_dir = environ.get(CREDENTIALS_ENV)
    if credentials_dir:
        candidate = Path(credentials_dir) / MASTER_KEY_FILENAME
        try:
            present = candidate.is_file()
        except OSError as exc:  # e.g. EACCES on the directory: Path.is_file() only hides ENOENT
            raise CryptoError(
                f"cannot access master key file {candidate}: {exc.strerror or exc}"
            ) from exc
        if present:
            return _read_key_file(candidate)
    key_file = environ.get(KEY_FILE_ENV)
    if key_file:
        path = Path(key_file)
        key = _read_key_file(path)
        try:
            mode = path.stat().st_mode
        except OSError:
            mode = 0
        if mode & stat.S_IRWXO:
            _log.warning("master key file %s is accessible by other users", path)
        return key
    raise CryptoError(
        f"no master key: {CREDENTIALS_ENV}/{MASTER_KEY_FILENAME} does not exist and "
        f"{KEY_FILE_ENV} is not set"
    )


def _new_nonce() -> bytes:
    return os.urandom(_NONCE_SIZE)


def _aad(context: str) -> bytes:
    if not isinstance(context, str) or not context:
        raise CryptoError("encryption context must be a non-empty string")
    return _VERSION_TAG + b"\x00" + context.encode("utf-8")


class SecretBox:
    """AES-256-GCM sealing of small secrets with a context label bound as associated data."""

    def __init__(self, key: bytes) -> None:
        if not isinstance(key, bytes | bytearray) or len(key) != KEY_SIZE:
            raise CryptoError(f"master key must be exactly {KEY_SIZE} bytes")
        self._aead = AESGCM(bytes(key))
        # Only a one-way root for subkeys is kept, never the master key itself (it must not be
        # reachable through the object's attributes; see test_crypto).
        self._derive_root = hmac.new(bytes(key), b"mtpanel-derive-root-v1", "sha256").digest()

    def derive(self, label: str) -> bytes:
        """A 32-byte subkey for ``label`` (HMAC-SHA256 of a versioned label under the master key).

        For keyed hashes that must not share the encryption key itself (the Telegram link codes use
        ``"telegram-link-code"``). Different labels give unrelated keys.
        """
        if not isinstance(label, str) or not label:
            raise CryptoError("derivation label must be a non-empty string")
        return hmac.new(
            self._derive_root, b"mtpanel-derive-v1\x00" + label.encode("utf-8"), "sha256"
        ).digest()

    def __repr__(self) -> str:
        return "SecretBox(<key hidden>)"

    def seal(self, plaintext: str | bytes, context: str) -> bytes:
        """Encrypt ``plaintext`` (a str is encoded as UTF-8) into a ``v1`` blob for ``context``."""
        if isinstance(plaintext, str):
            data = plaintext.encode("utf-8")
        elif isinstance(plaintext, bytes | bytearray | memoryview):
            data = bytes(plaintext)
        else:  # bytes(5) would silently be five zero bytes
            raise TypeError("plaintext must be str or bytes")
        nonce = _new_nonce()
        return _VERSION_TAG + nonce + self._aead.encrypt(nonce, data, _aad(context))

    def open(self, blob: bytes, context: str) -> bytes:
        """Decrypt a blob made by :meth:`seal` with the same key and context."""
        aad = _aad(context)
        if not isinstance(blob, bytes | bytearray | memoryview):
            raise CryptoError("encrypted value must be bytes")
        raw = bytes(blob)
        if len(raw) < _MIN_BLOB_SIZE:
            raise CryptoError("encrypted value is truncated")
        if raw[: len(_VERSION_TAG)] != _VERSION_TAG:
            raise CryptoError("encrypted value has an unknown format version")
        nonce = raw[len(_VERSION_TAG) : len(_VERSION_TAG) + _NONCE_SIZE]
        body = raw[len(_VERSION_TAG) + _NONCE_SIZE :]
        try:
            return self._aead.decrypt(nonce, body, aad)
        except InvalidTag:
            raise CryptoError(
                "decryption failed: wrong key, wrong context or corrupted value"
            ) from None

    def open_str(self, blob: bytes, context: str) -> str:
        """:meth:`open` and decode as UTF-8 (a non-UTF-8 plaintext raises :class:`CryptoError`)."""
        data = self.open(blob, context)
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            raise CryptoError("decrypted value is not valid UTF-8") from None


def secret_fingerprint(secret: str) -> str:
    """Short, non-reversible identifier of a user secret: ``sha256(lowercase secret)[:16]`` in hex.

    Used for ``node_user_state.obs_secret_fp`` (compare the desired secret with the one observed
    on a node without storing the observed one) and for audit entries of secret rotations. The
    input is the 32-hex user secret, lowercased first so ``ABC...`` and ``abc...`` agree; anything
    else raises ``ValueError``. 64 bits of a SHA-256 digest reveal nothing usable about a 128-bit
    random secret, but are plenty to detect a mismatch (a collision would need ~2**32 secrets
    and would at worst hide a drift, never leak anything). It is deliberately unkeyed so that it
    is stable across master-key rotations and can be recomputed anywhere.
    """
    if not isinstance(secret, str) or not _HEX32_RE.fullmatch(secret):
        raise ValueError("a user secret is exactly 32 hex characters")
    digest = hashlib.sha256(secret.lower().encode("ascii")).hexdigest()
    return digest[:_FINGERPRINT_LEN]
