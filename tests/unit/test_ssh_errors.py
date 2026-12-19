"""The SSH error taxonomy: retryable flags, scrubbing, safe reprs."""

from __future__ import annotations

import pytest

from mtpanel.ssh import errors as e

SECRET = "00112233445566778899aabbccddeeff"


def test_retryable_flags_per_class() -> None:
    assert e.Unreachable().retryable is True
    assert e.Unreachable(retryable=False).retryable is False
    assert e.RemoteTimeout().retryable is True
    assert e.HostKeyMismatch("SHA256:abc").retryable is False
    assert e.HostKeyNotPinned().retryable is False
    assert e.AuthFailed().retryable is False
    assert e.ProtocolError().retryable is False
    assert e.InvalidArgument().retryable is False


@pytest.mark.parametrize(
    ("code", "retryable"),
    [
        (0, False),
        (1, True),
        (2, False),
        (3, True),
        (4, False),
        (5, False),
        (126, False),
        (127, False),
        (130, False),
        (255, False),
        (-1, False),
    ],
)
def test_remote_refused_retryable_by_exit_code(code: int, retryable: bool) -> None:
    assert e.RemoteRefused(code, "x").retryable is retryable
    assert e.remote_exit_retryable(code) is retryable


def test_all_errors_share_the_base() -> None:
    for exc in (
        e.Unreachable(),
        e.HostKeyMismatch(None),
        e.HostKeyNotPinned(),
        e.AuthFailed(),
        e.RemoteRefused(1, ""),
        e.RemoteTimeout(),
        e.ProtocolError(),
        e.InvalidArgument(),
    ):
        assert isinstance(exc, e.SshError)
        assert isinstance(exc.retryable, bool)


def test_remote_refused_carries_the_exit_code_and_message() -> None:
    exc = e.RemoteRefused(3, "another operation is in progress")
    assert exc.exit_code == 3
    assert "status 3" in str(exc)
    assert "another operation is in progress" in str(exc)


def test_host_key_mismatch_exposes_only_the_fingerprint() -> None:
    exc = e.HostKeyMismatch("SHA256:AbCdEf")
    assert exc.fingerprint == "SHA256:AbCdEf"
    assert "SHA256:AbCdEf" in str(exc)
    assert e.HostKeyMismatch(None).fingerprint is None


def test_messages_are_scrubbed_on_construction() -> None:
    exc = e.RemoteRefused(1, f"secret={SECRET} and ee{SECRET} and Bearer abcdef")
    text = str(exc) + repr(exc)
    assert SECRET not in text
    assert "abcdef" not in text


def test_messages_are_bounded() -> None:
    exc = e.ProtocolError("x" * 10_000)
    assert len(str(exc)) <= e.MAX_MESSAGE_CHARS


def test_messages_are_single_line() -> None:
    assert "\n" not in str(e.RemoteRefused(1, "a\nb\r\nc"))
