"""Channel basics: ChannelError, scrub_text, RateLimiter (injected clock and sleeper), factories."""

from __future__ import annotations

import asyncio
import pickle
from types import SimpleNamespace

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from mtpanel.channels import (
    MAX_ERROR_CHARS,
    MAX_RETRY_AFTER_S,
    ChannelError,
    OutgoingMessage,
    RateLimiter,
    build_channels,
    scrub_text,
)
from mtpanel.channels.email import EmailChannel, UnsafeHeaderError
from mtpanel.channels.telegram import TelegramChannel
from tests.unit.test_outbox_support import FAKE_SECRET, FAKE_TOKEN


class FakeTime:
    """A monotonic clock plus a sleeper that advances it and records every sleep."""

    def __init__(self, start: float = 100.0) -> None:
        self.t = start
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.t

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.t += seconds


def limiter(ft: FakeTime, max_events: int, per_seconds: float) -> RateLimiter:
    return RateLimiter(max_events, per_seconds, monotonic=ft.monotonic, sleep=ft.sleep)


# --- scrub_text -----------------------------------------------------------------------------


def test_scrub_replaces_explicit_secrets_in_every_form() -> None:
    quoted = "pa ss/word"
    text = f"fail {quoted} and pa%20ss%2Fword and pa%20ss/word"
    out = scrub_text(text, quoted)
    assert quoted not in out
    assert "pa%20ss%2Fword" not in out
    assert "pa%20ss/word" not in out
    assert out.count("[REDACTED]") == 3


def test_scrub_removes_a_bot_token_and_its_secret_part() -> None:
    out = scrub_text(f"GET /bot{FAKE_TOKEN}/sendMessage {FAKE_TOKEN.split(':')[1]}", FAKE_TOKEN)
    assert FAKE_TOKEN not in out
    assert FAKE_TOKEN.split(":")[1] not in out


def test_scrub_short_token_tail_is_kept_only_when_shorter_than_eight() -> None:
    # The tail of "1:abcdefg" is 7 characters: too short to replace on its own (it would mangle
    # ordinary words), but the whole token is still replaced.
    assert scrub_text("x abcdefg y 1:abcdefg", "1:abcdefg") == "x abcdefg y [REDACTED]"
    assert scrub_text("x abcdefgh y 1:abcdefgh", "1:abcdefgh") == "x [REDACTED] y [REDACTED]"


def test_scrub_replaces_everything_after_the_first_colon_of_a_token_like_secret() -> None:
    # Only the first colon splits "<id>:<secret>"; a secret part that itself contains a colon is
    # replaced whole, not just up to its second colon.
    secret = "12345:abcdefgh:ijklmnop"
    assert scrub_text("seen abcdefgh:ijklmnop here", secret) == "seen [REDACTED] here"


def test_error_texts_are_bounded_to_three_hundred_characters() -> None:
    assert MAX_ERROR_CHARS == 300
    assert len(str(ChannelError("transient", "x" * 299))) == 299
    assert len(str(ChannelError("transient", "x" * 300))) == 300
    long_error = ChannelError("transient", "x" * 301)
    assert len(long_error.message) == 300
    assert long_error.message.endswith("…")


def test_scrub_ignores_empty_and_none_secrets() -> None:
    assert scrub_text("plain text", None, "") == "plain text"


def test_scrub_applies_generic_patterns_without_explicit_secrets() -> None:
    out = scrub_text(f"link ee{FAKE_SECRET}7777 and Bearer abc123 and secret=zzz")
    assert FAKE_SECRET not in out
    assert "abc123" not in out
    assert "zzz" not in out


def test_scrub_collapses_whitespace_and_line_breaks() -> None:
    assert scrub_text("a\r\nb\n\n  c\t d") == "a b c d"


def test_scrub_truncates_to_the_limit_exactly() -> None:
    exact = "x" * MAX_ERROR_CHARS
    assert scrub_text(exact) == exact
    cut = scrub_text("x" * (MAX_ERROR_CHARS + 1))
    assert len(cut) == MAX_ERROR_CHARS
    assert cut.endswith("…")
    assert scrub_text("abcdef", limit=4) == "abc…"


# --- ChannelError ---------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["transient", "permanent", "rate_limited"])
def test_error_keeps_kind_and_message(kind: str) -> None:
    err = ChannelError(kind, "boom")  # type: ignore[arg-type]
    assert err.kind == kind
    assert str(err) == "boom"
    assert err.message == "boom"
    assert err.retry_after is None
    assert isinstance(err, Exception)


def test_error_rejects_an_unknown_kind() -> None:
    with pytest.raises(ValueError, match="unknown channel error kind"):
        ChannelError("fatal", "x")  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("given", "expected"),
    [
        (None, None),
        (0, 1),
        (-5, 1),
        (1, 1),
        (30, 30),
        (MAX_RETRY_AFTER_S, MAX_RETRY_AFTER_S),
        (MAX_RETRY_AFTER_S + 1, MAX_RETRY_AFTER_S),
        (10**9, MAX_RETRY_AFTER_S),
    ],
)
def test_retry_after_is_clamped(given: int | None, expected: int | None) -> None:
    assert ChannelError("rate_limited", "x", retry_after=given).retry_after == expected


def test_error_message_is_scrubbed_on_construction() -> None:
    err = ChannelError("transient", f"failed at https://api.telegram.org/bot{FAKE_TOKEN}/x")
    assert FAKE_TOKEN not in str(err)
    assert FAKE_TOKEN not in repr(err)
    assert FAKE_TOKEN.split(":")[1] not in repr(err)
    assert repr(err).startswith("ChannelError(kind='transient'")


def test_error_roundtrips_through_pickle() -> None:
    err = ChannelError("rate_limited", "slow down", retry_after=7)
    clone = pickle.loads(pickle.dumps(err))  # noqa: S301 - our own object
    assert (clone.kind, clone.message, clone.retry_after) == ("rate_limited", "slow down", 7)
    header = UnsafeHeaderError("Subject")
    clone2 = pickle.loads(pickle.dumps(header))  # noqa: S301
    assert isinstance(clone2, UnsafeHeaderError)
    assert clone2.header == "Subject"
    assert clone2.kind == "permanent"


def test_outgoing_message_repr_hides_the_body() -> None:
    msg = OutgoingMessage(recipient="1", body=f"link ee{FAKE_SECRET}", notification_id=4)
    assert FAKE_SECRET not in repr(msg)
    assert "notification_id=4" in repr(msg)


# --- RateLimiter ----------------------------------------------------------------------------


async def test_email_limit_is_one_message_per_two_seconds() -> None:
    ft = FakeTime()
    lim = limiter(ft, 1, 2.0)
    waited = [await lim.acquire() for _ in range(3)]
    assert ft.sleeps == [2.0, 2.0]
    assert waited == [0.0, 2.0, 2.0]
    assert ft.t == 104.0


async def test_telegram_limit_is_twenty_per_second() -> None:
    ft = FakeTime()
    lim = limiter(ft, 20, 1.0)
    for _ in range(20):
        await lim.acquire()
    assert ft.sleeps == []
    await lim.acquire()
    assert ft.sleeps == [1.0]
    assert ft.t == 101.0


async def test_no_wait_when_the_window_has_passed() -> None:
    ft = FakeTime()
    lim = limiter(ft, 1, 2.0)
    await lim.acquire()
    ft.t += 2.0  # exactly the window: the slot is free again
    await lim.acquire()
    assert ft.sleeps == []


async def test_wait_is_the_remainder_of_the_window() -> None:
    ft = FakeTime()
    lim = limiter(ft, 1, 2.0)
    await lim.acquire()
    ft.t += 0.5
    await lim.acquire()
    assert ft.sleeps == [1.5]
    ft.t += 1.999
    await lim.acquire()
    assert ft.sleeps[-1] == pytest.approx(0.001, abs=1e-9)


async def test_sliding_window_of_three_per_ten_seconds() -> None:
    ft = FakeTime(0.0)
    lim = limiter(ft, 3, 10.0)
    for offset in (0.0, 1.0, 1.0):  # events at t=0, 1, 2
        ft.t += offset
        await lim.acquire()
    await lim.acquire()  # 4th at t=2: waits until the 1st leaves the window (t=10)
    assert ft.sleeps == [8.0]
    assert ft.t == 10.0
    await lim.acquire()  # 5th: the oldest slot is now t=1 -> t=11
    assert ft.sleeps == [8.0, 1.0]


async def test_concurrent_callers_are_spaced_by_the_limit() -> None:
    ft = FakeTime()
    lim = limiter(ft, 1, 2.0)
    stamps: list[float] = []

    async def worker() -> None:
        await lim.acquire()
        stamps.append(ft.t)

    await asyncio.gather(*(worker() for _ in range(4)))
    assert stamps == [100.0, 102.0, 104.0, 106.0]


@pytest.mark.parametrize(("max_events", "per_seconds"), [(0, 1.0), (-1, 1.0), (1, 0), (1, -2.0)])
def test_limiter_rejects_nonsense(max_events: int, per_seconds: float) -> None:
    with pytest.raises(ValueError, match="must"):
        RateLimiter(max_events, per_seconds)


def test_limiter_exposes_its_configuration() -> None:
    lim = RateLimiter(20, 1.0)
    assert (lim.max_events, lim.per_seconds) == (20, 1.0)


@settings(derandomize=True, max_examples=60, deadline=None)
@given(
    max_events=st.integers(1, 5),
    per_seconds=st.sampled_from([0.5, 1.0, 2.0]),
    gaps=st.lists(st.floats(0.0, 3.0, allow_nan=False), min_size=1, max_size=40),
)
def test_property_never_more_than_max_events_per_window(
    max_events: int, per_seconds: float, gaps: list[float]
) -> None:
    async def run() -> list[float]:
        ft = FakeTime(0.0)
        lim = limiter(ft, max_events, per_seconds)
        times: list[float] = []
        for gap in gaps:
            ft.t += gap
            await lim.acquire()
            times.append(ft.t)
        return times

    times = asyncio.run(run())
    assert times == sorted(times)
    for i in range(len(times) - max_events):
        assert times[i + max_events] - times[i] >= per_seconds - 1e-9


# --- build_channels -------------------------------------------------------------------------


def smtp(**overrides: object) -> SimpleNamespace:
    values: dict[str, object] = {
        "host": "smtp.example.com",
        "port": 587,
        "starttls": True,
        "user": None,
        "from_addr": "panel@example.com",
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def test_build_channels_with_everything() -> None:
    channels = build_channels(bot_token=FAKE_TOKEN, smtp=smtp(), smtp_password=None)
    assert set(channels) == {"tg_admin", "tg_user", "email_admin", "email_user"}
    assert isinstance(channels["tg_admin"], TelegramChannel)
    assert channels["tg_admin"] is channels["tg_user"]  # one limiter per bot token
    assert isinstance(channels["email_admin"], EmailChannel)
    assert channels["email_admin"] is channels["email_user"]


def test_build_channels_only_what_is_configured() -> None:
    only_tg = build_channels(bot_token=FAKE_TOKEN, smtp=None, smtp_password=None)
    assert set(only_tg) == {"tg_admin", "tg_user"}
    only_mail = build_channels(bot_token=None, smtp=smtp(), smtp_password="pw")
    assert set(only_mail) == {"email_admin", "email_user"}
    assert build_channels(bot_token="", smtp=None, smtp_password=None) == {}


@pytest.mark.parametrize("missing", [{"host": None}, {"host": ""}, {"from_addr": None}])
def test_build_channels_needs_host_and_sender_for_email(missing: dict[str, object]) -> None:
    assert build_channels(bot_token=None, smtp=smtp(**missing), smtp_password="pw") == {}
