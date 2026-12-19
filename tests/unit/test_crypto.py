"""Unit tests for mtpanel.crypto (design section 11.5)."""

from __future__ import annotations

import hashlib
import logging
import os
import stat
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from hypothesis import given, settings
from hypothesis import strategies as st

from mtpanel import crypto
from mtpanel.crypto import (
    CREDENTIALS_ENV,
    KEY_FILE_ENV,
    KEY_SIZE,
    CryptoError,
    SecretBox,
    generate_master_key,
    load_master_key,
    secret_fingerprint,
)

PROP = settings(max_examples=200, deadline=None, derandomize=True)

KEY = bytes(range(32))  # obviously fake
OTHER_KEY = bytes(range(1, 33))
SECRET = "00112233445566778899aabbccddeeff"


def write_key(path: Path, data: bytes, mode: int = 0o600) -> Path:
    path.write_bytes(data)
    path.chmod(mode)
    return path


# ---------------------------------------------------------------------------
# generate_master_key
# ---------------------------------------------------------------------------


def test_generate_master_key_is_32_random_bytes() -> None:
    keys = {generate_master_key() for _ in range(10)}
    assert len(keys) == 10
    assert all(isinstance(k, bytes) and len(k) == KEY_SIZE == 32 for k in keys)


def test_generated_key_is_usable_by_secretbox() -> None:
    box = SecretBox(generate_master_key())
    assert box.open_str(box.seal("x", "ctx"), "ctx") == "x"


# ---------------------------------------------------------------------------
# load_master_key
# ---------------------------------------------------------------------------


def test_load_from_credentials_directory(tmp_path: Path) -> None:
    write_key(tmp_path / "master.key", KEY, 0o400)
    assert load_master_key({CREDENTIALS_ENV: str(tmp_path)}) == KEY


def test_load_from_key_file_variable(tmp_path: Path) -> None:
    path = write_key(tmp_path / "dev.key", KEY)
    assert load_master_key({KEY_FILE_ENV: str(path)}) == KEY


def test_credentials_directory_wins_over_key_file(tmp_path: Path) -> None:
    creds = tmp_path / "creds"
    creds.mkdir()
    write_key(creds / "master.key", KEY)
    other = write_key(tmp_path / "other.key", OTHER_KEY)
    env = {CREDENTIALS_ENV: str(creds), KEY_FILE_ENV: str(other)}
    assert load_master_key(env) == KEY


def test_key_file_is_the_fallback_when_credentials_dir_has_no_master_key(tmp_path: Path) -> None:
    creds = tmp_path / "creds"
    creds.mkdir()
    (creds / "something-else").write_bytes(b"x")
    other = write_key(tmp_path / "other.key", OTHER_KEY)
    env = {CREDENTIALS_ENV: str(creds), KEY_FILE_ENV: str(other)}
    assert load_master_key(env) == OTHER_KEY


def test_present_but_invalid_credentials_key_is_an_error_not_a_silent_fallback(
    tmp_path: Path,
) -> None:
    creds = tmp_path / "creds"
    creds.mkdir()
    write_key(creds / "master.key", b"short")
    other = write_key(tmp_path / "other.key", KEY)
    with pytest.raises(CryptoError, match="exactly 32 bytes"):
        load_master_key({CREDENTIALS_ENV: str(creds), KEY_FILE_ENV: str(other)})


def test_no_source_configured() -> None:
    with pytest.raises(CryptoError, match="no master key"):
        load_master_key({})


def test_empty_variables_count_as_unset(tmp_path: Path) -> None:
    with pytest.raises(CryptoError, match="no master key"):
        load_master_key({CREDENTIALS_ENV: "", KEY_FILE_ENV: ""})


def test_credentials_dir_without_file_and_no_fallback(tmp_path: Path) -> None:
    with pytest.raises(CryptoError, match="no master key"):
        load_master_key({CREDENTIALS_ENV: str(tmp_path)})


def test_missing_key_file(tmp_path: Path) -> None:
    with pytest.raises(CryptoError, match="cannot read master key file"):
        load_master_key({KEY_FILE_ENV: str(tmp_path / "missing.key")})


def test_key_file_is_a_directory(tmp_path: Path) -> None:
    with pytest.raises(CryptoError, match="cannot read master key file"):
        load_master_key({KEY_FILE_ENV: str(tmp_path)})


def test_key_path_below_a_regular_file(tmp_path: Path) -> None:
    (tmp_path / "plain").write_bytes(b"x")
    with pytest.raises(CryptoError, match="cannot read master key file"):
        load_master_key({KEY_FILE_ENV: str(tmp_path / "plain" / "master.key")})


def test_credentials_dir_that_cannot_be_inspected_is_a_crypto_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Path.is_file() hides ENOENT/ENOTDIR but lets EACCES through: that must not escape as a bare
    # PermissionError, and must not fall back to the key-file variable (fail closed).
    fallback = write_key(tmp_path / "fallback.key", KEY)
    real_is_file = Path.is_file

    def is_file(self: Path) -> bool:
        if self.name == "master.key":
            raise PermissionError(13, "Permission denied")
        return real_is_file(self)

    monkeypatch.setattr(Path, "is_file", is_file)
    with pytest.raises(CryptoError, match=r"cannot access master key file.*Permission denied"):
        load_master_key({CREDENTIALS_ENV: str(tmp_path), KEY_FILE_ENV: str(fallback)})


@pytest.mark.skipif(os.geteuid() == 0, reason="root can traverse any directory")
def test_credentials_dir_without_search_permission(tmp_path: Path) -> None:
    locked = tmp_path / "creds"
    locked.mkdir()
    write_key(locked / "master.key", KEY)
    locked.chmod(0o000)
    try:
        with pytest.raises(CryptoError, match="cannot access master key file"):
            load_master_key({CREDENTIALS_ENV: str(locked)})
    finally:
        locked.chmod(0o700)


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read any file")
def test_unreadable_key_file(tmp_path: Path) -> None:
    path = write_key(tmp_path / "locked.key", KEY, 0o000)
    with pytest.raises(CryptoError, match="cannot read master key file"):
        load_master_key({KEY_FILE_ENV: str(path)})


@pytest.mark.parametrize("size", [0, 1, 16, 31, 33, 64, 1000])
def test_wrong_key_length_is_rejected(tmp_path: Path, size: int) -> None:
    path = write_key(tmp_path / "bad.key", b"k" * size)
    with pytest.raises(CryptoError, match="exactly 32 bytes"):
        load_master_key({KEY_FILE_ENV: str(path)})


def test_trailing_newline_is_not_stripped(tmp_path: Path) -> None:
    # `echo key > file` style files must not silently produce a different key
    path = write_key(tmp_path / "nl.key", KEY + b"\n")
    with pytest.raises(CryptoError, match="exactly 32 bytes"):
        load_master_key({KEY_FILE_ENV: str(path)})


def test_hex_encoded_key_file_is_rejected(tmp_path: Path) -> None:
    path = write_key(tmp_path / "hex.key", KEY.hex().encode())
    with pytest.raises(CryptoError, match="exactly 32 bytes"):
        load_master_key({KEY_FILE_ENV: str(path)})


def test_error_messages_never_contain_key_bytes(tmp_path: Path) -> None:
    secretish = b"SUPERSECRETKEYMATERIAL-too-long-to-be-a-key!!"
    path = write_key(tmp_path / "bad.key", secretish)
    with pytest.raises(CryptoError) as info:
        load_master_key({KEY_FILE_ENV: str(path)})
    assert "SUPERSECRET" not in str(info.value)


def test_world_readable_key_file_warns_but_loads(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    path = write_key(tmp_path / "open.key", KEY, 0o644)
    with caplog.at_level(logging.WARNING, logger="mtpanel.crypto"):
        assert load_master_key({KEY_FILE_ENV: str(path)}) == KEY
    assert "accessible by other users" in caplog.text
    assert KEY.hex() not in caplog.text


def test_stat_failure_after_reading_does_not_break_loading(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = write_key(tmp_path / "raced.key", KEY)

    def boom(self: Path, *args: object, **kwargs: object) -> os.stat_result:
        raise PermissionError("stat denied")

    with monkeypatch.context() as m:
        m.setattr(Path, "stat", boom)
        assert load_master_key({KEY_FILE_ENV: str(path)}) == KEY


def test_private_key_file_does_not_warn(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    path = write_key(tmp_path / "ok.key", KEY, 0o600)
    with caplog.at_level(logging.WARNING, logger="mtpanel.crypto"):
        load_master_key({KEY_FILE_ENV: str(path)})
    assert caplog.text == ""
    assert not path.stat().st_mode & stat.S_IRWXO


def test_load_master_key_reads_the_process_environment_by_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = write_key(tmp_path / "env.key", KEY)
    monkeypatch.delenv(CREDENTIALS_ENV, raising=False)
    monkeypatch.setenv(KEY_FILE_ENV, str(path))
    assert load_master_key() == KEY


# ---------------------------------------------------------------------------
# SecretBox: format
# ---------------------------------------------------------------------------


def test_blob_format_v1_is_pinned(monkeypatch: pytest.MonkeyPatch) -> None:
    """b"v1" || nonce(12) || ciphertext || tag(16), AAD = b"v1\\x00" + context (stored data!)."""
    nonce = bytes(range(100, 112))
    monkeypatch.setattr(crypto, "_new_nonce", lambda: nonce)
    blob = SecretBox(KEY).seal("hello", "nodes.api_auth:1")
    expected_body = AESGCM(KEY).encrypt(nonce, b"hello", b"v1\x00nodes.api_auth:1")
    assert blob == b"v1" + nonce + expected_body
    assert blob[:2] == b"v1"
    assert blob[2:14] == nonce
    assert len(blob) == 2 + 12 + len(b"hello") + 16


def test_known_answer_vector_opens() -> None:
    # frozen blob produced by the v1 implementation: guards against accidental format changes
    nonce = bytes(range(100, 112))
    blob = (
        b"v1"
        + nonce
        + AESGCM(KEY).encrypt(nonce, b"stored-secret", b"v1\x00settings:smtp_password")
    )
    box = SecretBox(KEY)
    assert box.open(blob, "settings:smtp_password") == b"stored-secret"
    assert box.open_str(blob, "settings:smtp_password") == "stored-secret"


def test_each_seal_uses_a_fresh_nonce() -> None:
    box = SecretBox(KEY)
    blobs = {box.seal("same", "ctx") for _ in range(50)}
    assert len(blobs) == 50
    assert len({b[2:14] for b in blobs}) == 50


def test_nonce_comes_from_the_os_csprng(monkeypatch: pytest.MonkeyPatch) -> None:
    requested: list[int] = []

    def fake_urandom(n: int) -> bytes:
        requested.append(n)
        return b"\x07" * n

    monkeypatch.setattr(crypto.os, "urandom", fake_urandom)
    blob = SecretBox(KEY).seal("x", "ctx")
    assert requested == [12]
    assert blob[2:14] == b"\x07" * 12


# ---------------------------------------------------------------------------
# SecretBox: round trips
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "plaintext",
    [
        "",
        "x",
        "api-auth-header with spaces",
        "пароль SMTP ☃",
        "\x00\x01 binary-ish",
        "x" * 100_000,
        "-----BEGIN OPENSSH PRIVATE KEY-----\nfake\n-----END OPENSSH PRIVATE KEY-----\n",
    ],
)
def test_roundtrip_str(plaintext: str) -> None:
    box = SecretBox(KEY)
    blob = box.seal(plaintext, "ctx")
    assert box.open(blob, "ctx") == plaintext.encode()
    assert box.open_str(blob, "ctx") == plaintext


@pytest.mark.parametrize("plaintext", [b"", b"\x00", bytes(range(256)), os.urandom(4096)])
def test_roundtrip_bytes(plaintext: bytes) -> None:
    box = SecretBox(KEY)
    assert box.open(box.seal(plaintext, "ctx"), "ctx") == plaintext


@given(st.binary(max_size=2000), st.text(min_size=1, max_size=40))
@PROP
def test_roundtrip_property(plaintext: bytes, context: str) -> None:
    box = SecretBox(KEY)
    blob = box.seal(plaintext, context)
    assert len(blob) == 2 + 12 + len(plaintext) + 16
    assert box.open(blob, context) == plaintext


def test_open_accepts_bytearray_and_memoryview() -> None:
    box = SecretBox(KEY)
    blob = box.seal("v", "ctx")
    assert box.open(bytearray(blob), "ctx") == b"v"
    assert box.open(memoryview(blob), "ctx") == b"v"


def test_secretbox_accepts_bytearray_key() -> None:
    blob = SecretBox(bytearray(KEY)).seal("v", "ctx")
    assert SecretBox(KEY).open(blob, "ctx") == b"v"


# ---------------------------------------------------------------------------
# SecretBox: failure paths (never garbage)
# ---------------------------------------------------------------------------


def test_wrong_key() -> None:
    blob = SecretBox(KEY).seal("secret", "ctx")
    with pytest.raises(CryptoError, match="wrong key, wrong context or corrupted"):
        SecretBox(OTHER_KEY).open(blob, "ctx")


def test_wrong_context() -> None:
    box = SecretBox(KEY)
    blob = box.seal("secret", "nodes.api_auth:1")
    for wrong in (
        "nodes.api_auth:2",
        "nodes.api_auth:",
        "nodes.api_auth:1 ",
        "NODES.api_auth:1",
        "x",
    ):
        with pytest.raises(CryptoError, match="wrong key, wrong context or corrupted"):
            box.open(blob, wrong)


def test_ciphertext_cannot_be_moved_between_rows() -> None:
    box = SecretBox(KEY)
    blob_for_node_1 = box.seal("node-1-auth", "nodes.api_auth:1")
    with pytest.raises(CryptoError):
        box.open(blob_for_node_1, "nodes.api_auth:2")


@pytest.mark.parametrize("context", ["", None, 5, b"ctx"])
def test_context_must_be_a_non_empty_string(context: object) -> None:
    box = SecretBox(KEY)
    with pytest.raises(CryptoError, match="non-empty string"):
        box.seal("x", context)  # type: ignore[arg-type]
    with pytest.raises(CryptoError, match="non-empty string"):
        box.open(box.seal("x", "ctx"), context)  # type: ignore[arg-type]


def test_every_truncation_is_rejected() -> None:
    box = SecretBox(KEY)
    blob = box.seal("some secret value", "ctx")
    for cut in range(len(blob)):
        with pytest.raises(CryptoError):
            box.open(blob[:cut], "ctx")


def test_too_short_blobs_say_truncated() -> None:
    box = SecretBox(KEY)
    for blob in (b"", b"v", b"v1", b"v1" + b"\x00" * 27):
        with pytest.raises(CryptoError, match="truncated"):
            box.open(blob, "ctx")


def test_every_single_bit_flip_is_rejected() -> None:
    box = SecretBox(KEY)
    blob = box.seal("abc", "ctx")
    for index in range(len(blob)):
        for bit in range(8):
            mutated = bytearray(blob)
            mutated[index] ^= 1 << bit
            with pytest.raises(CryptoError):
                box.open(bytes(mutated), "ctx")


def test_appended_data_is_rejected() -> None:
    box = SecretBox(KEY)
    blob = box.seal("abc", "ctx")
    with pytest.raises(CryptoError):
        box.open(blob + b"\x00", "ctx")


@pytest.mark.parametrize("tag", [b"v0", b"v2", b"V1", b"v ", b"\x01\x00", b"xx", b"\x00\x00"])
def test_unknown_version_is_rejected(tag: bytes) -> None:
    box = SecretBox(KEY)
    blob = box.seal("abc", "ctx")
    with pytest.raises(CryptoError, match="unknown format version"):
        box.open(tag + blob[2:], "ctx")


def test_version_tag_is_authenticated() -> None:
    # even if a future "v2" decoder reused the same body, the v1 AAD would not verify
    box = SecretBox(KEY)
    nonce = bytes(12)
    forged = b"v1" + nonce + AESGCM(KEY).encrypt(nonce, b"x", b"v2\x00ctx")
    with pytest.raises(CryptoError):
        box.open(forged, "ctx")


def test_plaintext_not_in_blob() -> None:
    blob = SecretBox(KEY).seal("very-distinctive-plaintext", "ctx")
    assert b"very-distinctive-plaintext" not in blob


@pytest.mark.parametrize("bad", [None, "a string", 12345.5, object(), ["v1"]])
def test_non_bytes_blob(bad: object) -> None:
    with pytest.raises(CryptoError):
        SecretBox(KEY).open(bad, "ctx")  # type: ignore[arg-type]


def test_open_str_rejects_non_utf8_plaintext() -> None:
    box = SecretBox(KEY)
    blob = box.seal(b"\xff\xfe\xfd", "ctx")
    assert box.open(blob, "ctx") == b"\xff\xfe\xfd"
    with pytest.raises(CryptoError, match="not valid UTF-8"):
        box.open_str(blob, "ctx")


@pytest.mark.parametrize("size", [0, 1, 16, 31, 33, 64])
def test_secretbox_rejects_wrong_key_sizes(size: int) -> None:
    with pytest.raises(CryptoError, match="exactly 32 bytes"):
        SecretBox(b"k" * size)


@pytest.mark.parametrize("bad", ["k" * 32, None, 32, [0] * 32])
def test_secretbox_rejects_non_bytes_keys(bad: object) -> None:
    with pytest.raises(CryptoError, match="exactly 32 bytes"):
        SecretBox(bad)  # type: ignore[arg-type]


def test_secretbox_repr_and_attributes_do_not_expose_the_key() -> None:
    box = SecretBox(KEY)
    assert KEY.hex() not in repr(box)
    assert str(KEY) not in repr(box)
    assert KEY not in vars(box).values()
    assert repr(box) == "SecretBox(<key hidden>)"
    # the subkey root kept for derive() is neither the key nor a derived key
    assert all(KEY not in bytes(v) for v in vars(box).values() if isinstance(v, bytes | bytearray))
    assert box.derive("x") not in vars(box).values()


def test_derived_keys_are_stable_distinct_and_not_the_master_key() -> None:
    box = SecretBox(KEY)
    a, b = box.derive("telegram-link-code"), box.derive("other")
    assert a == SecretBox(KEY).derive("telegram-link-code")
    assert len(a) == 32
    assert a != b
    assert KEY not in (a, b)
    assert SecretBox(bytes(32)).derive("telegram-link-code") != a
    for bad in ("", None, 1):
        with pytest.raises(CryptoError):
            box.derive(bad)  # type: ignore[arg-type]


@pytest.mark.parametrize("bad", [12345, None, 1.5, ["a"], {"a": 1}])
def test_seal_of_unsupported_type_fails_loudly(bad: object) -> None:
    # bytes(12345) would silently be 12345 zero bytes
    with pytest.raises(TypeError, match="str or bytes"):
        SecretBox(KEY).seal(bad, "ctx")  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# secret_fingerprint
# ---------------------------------------------------------------------------


def test_fingerprint_is_sha256_prefix_of_the_lowercase_secret() -> None:
    expected = hashlib.sha256(SECRET.encode()).hexdigest()[:16]
    assert secret_fingerprint(SECRET) == expected
    assert len(expected) == 16


@pytest.mark.parametrize(
    ("secret", "fingerprint"),
    [
        (SECRET, "5947d7c33d783f94"),
        ("0" * 32, "84e0c0eafaa95a34"),
    ],
)
def test_fingerprint_known_vectors(secret: str, fingerprint: str) -> None:
    # pinned: obs_secret_fp / audit rows must never silently change meaning
    assert secret_fingerprint(secret) == fingerprint


def test_fingerprint_is_case_insensitive() -> None:
    assert secret_fingerprint(SECRET.upper()) == secret_fingerprint(SECRET)
    assert secret_fingerprint("aB" * 16) == secret_fingerprint("ab" * 16)


def test_fingerprint_differs_for_different_secrets() -> None:
    assert secret_fingerprint(SECRET) != secret_fingerprint("ffeeddccbbaa99887766554433221100")


def test_fingerprint_does_not_contain_the_secret() -> None:
    fp = secret_fingerprint(SECRET)
    assert fp not in SECRET
    assert SECRET[:8] not in fp


@pytest.mark.parametrize(
    "bad", ["", "abc", "g" * 32, SECRET + "0", SECRET[:-1], SECRET + "\n", None, 5, b"0" * 32]
)
def test_fingerprint_rejects_non_secrets(bad: object) -> None:
    with pytest.raises(ValueError, match="32 hex"):
        secret_fingerprint(bad)  # type: ignore[arg-type]


@given(st.from_regex(r"[0-9a-fA-F]{32}", fullmatch=True))
@PROP
def test_fingerprint_property(secret: str) -> None:
    fp = secret_fingerprint(secret)
    assert len(fp) == 16
    assert all(c in "0123456789abcdef" for c in fp)
    assert secret_fingerprint(secret.upper()) == fp == secret_fingerprint(secret.lower())


def test_fingerprint_is_short_enough_to_survive_log_redaction() -> None:
    # a fingerprint may be logged or written to the audit trail: it must not look like a secret
    from mtpanel.redact import redact_text

    fp = secret_fingerprint(SECRET)
    assert redact_text(f"secret rotated fp {fp}") == f"secret rotated fp {fp}"
