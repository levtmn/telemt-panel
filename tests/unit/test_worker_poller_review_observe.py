"""Review: the node-supplied values the pollers must bound before they store them."""

from __future__ import annotations

import math

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from mtpanel.domain.classify import Discrepancy, DiscrepancyClass
from mtpanel.telemt import UserInfo
from mtpanel.worker import observe as ob

PROP = settings(max_examples=100, deadline=None, derandomize=True)
I64 = 2**63 - 1
U64 = 2**64 - 1


# ---------------------------------------------------------------------------
# process start
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("value", [0, 1, 1_767_225_600, I64 - 1, I64])
def test_a_storable_process_start_passes_unchanged(value: int) -> None:
    assert ob.check_process_start(value) == value


@pytest.mark.parametrize("value", [-1, I64 + 1, U64, 2**64, True, 1.5, "1", None])
def test_a_process_start_the_database_cannot_hold_is_refused(value: object) -> None:
    with pytest.raises(ValueError, match=r"^process_started_at is outside the range") as caught:
        ob.check_process_start(value)  # type: ignore[arg-type]
    assert str(caught.value) == "process_started_at is outside the range the panel can store"


# ---------------------------------------------------------------------------
# counters
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [(-5, 0), (0, 0), (1, 1), (I64 - 1, I64 - 1), (I64, I64), (I64 + 1, I64), (U64, I64)],
)
def test_clamp_count_is_the_sqlite_range(value: int, expected: int) -> None:
    assert ob.clamp_count(value) == expected
    assert ob.clamp_octets(value) == expected


def test_observed_user_clamps_both_counters() -> None:
    info = UserInfo.model_validate(
        {
            "username": "alice",
            "enabled": True,
            "in_runtime": True,
            "current_connections": U64,
            "active_unique_ips": 0,
            "active_unique_ips_list": [],
            "total_octets": U64,
        }
    )
    observed = ob.observed_user(info)
    assert (observed.current_connections, observed.total_octets) == (I64, I64)


@PROP
@given(st.integers(min_value=-(2**70), max_value=2**70))
def test_clamp_count_always_lands_in_the_sqlite_range(value: int) -> None:
    clamped = ob.clamp_count(value)
    assert 0 <= clamped <= I64
    assert clamped == value or value < 0 or value > I64


# ---------------------------------------------------------------------------
# clock skew
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("started", "uptime", "sent_at", "rtt", "expected"),
    [
        (1000, 500.0, 1500, 0.0, 0.0),
        (1000, 505.0, 1500, 0.0, 5.0),
        (1000, 495.0, 1500, 0.0, -5.0),
        (1000, 500.0, 1500, 2.0, -1.0),  # half the round trip is subtracted
        (1000, 500.0, 1500, -3.0, 0.0),  # a negative round trip counts as zero
        (1000, 500.0, 1500, math.inf, 0.0),
        (1000, 500.0, 1500, math.nan, 0.0),
        (0, 1e308, 0, 0.0, ob.MAX_SKEW_S),
        (0, math.inf, 0, 0.0, ob.MAX_SKEW_S),
        (0, math.nan, 0, 0.0, ob.MAX_SKEW_S),
        (0, 0.0, 10**12, 0.0, -ob.MAX_SKEW_S),
        (0, 0.0, 10**9, 0.0, -ob.MAX_SKEW_S),
        (0, 0.0, 10**9 - 1, 0.0, -(ob.MAX_SKEW_S - 1)),
        (I64, 0.0, 0, 0.0, ob.MAX_SKEW_S),
    ],
)
def test_clock_skew_is_corrected_bounded_and_finite(
    started: int, uptime: float, sent_at: int, rtt: float, expected: float
) -> None:
    assert ob.clock_skew_s(started, uptime, sent_at, rtt) == expected


@PROP
@given(
    st.integers(min_value=0, max_value=U64),
    st.floats(min_value=0, allow_infinity=False, allow_nan=False),
    st.integers(min_value=0, max_value=2**40),
    st.floats(allow_nan=True, allow_infinity=True),
)
def test_clock_skew_is_always_finite_and_within_the_bound(
    started: int, uptime: float, sent_at: int, rtt: float
) -> None:
    skew = ob.clock_skew_s(started, uptime, sent_at, rtt)
    assert math.isfinite(skew)
    assert abs(skew) <= ob.MAX_SKEW_S


# ---------------------------------------------------------------------------
# revisions
# ---------------------------------------------------------------------------

REAL = "0123456789abcdef" * 4


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (REAL, REAL),
        ("", ""),
        ("r" * 128, "r" * 128),
        ("r" * 129, "r" * 128),
        ("r" * 100_000, "r" * 128),
        ("a\nb\x00c‮d", "a?b?c?d"),
        ("é" * 3, "???"),
    ],
)
def test_sanitize_revision(raw: str, expected: str) -> None:
    assert ob.sanitize_revision(raw) == expected


@PROP
@given(st.text(max_size=400))
def test_a_sanitized_revision_is_short_printable_ascii_and_idempotent(raw: str) -> None:
    clean = ob.sanitize_revision(raw)
    assert len(clean) <= ob.MAX_REVISION_CHARS
    assert clean.isascii()
    assert clean.isprintable()
    assert ob.sanitize_revision(clean) == clean


@pytest.mark.parametrize(
    ("seen", "stored", "own", "expected"),
    [
        (REAL, REAL, None, False),
        (REAL, "x" * 64, None, True),
        (REAL, "x" * 64, REAL, False),  # our own mutation produced it
        ("a" * 200, "a" * 200, None, False),  # equal after the same bounding
        ("a" * 200, "a" * 128, None, False),  # the stored value is the bounded one
        ("a" * 200, "b" * 128, "a" * 300, False),  # the own revision is compared bounded too
        ("a" * 200, "b" * 128, "c" * 300, True),
        (None, REAL, None, False),
        (REAL, None, None, False),
    ],
)
def test_revision_changed_compares_bounded_values(
    seen: str | None, stored: str | None, own: str | None, expected: bool
) -> None:
    assert ob.revision_changed(seen, stored, own) is expected


# ---------------------------------------------------------------------------
# names in the summary
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("alice", "alice"),
        ("a" * 64, "a" * 64),
        ("a" * 65, "a" * 63 + "…"),
        ("a" * 10_000, "a" * 63 + "…"),
        ("tab\there", "tab?here"),
        ("nul\x00", "nul?"),
        ("‮evil", "?evil"),
        ("ünïcode-имя", "ünïcode-имя"),
        ("", ""),
    ],
)
def test_sample_name(raw: str, expected: str) -> None:
    assert ob.sample_name(raw) == expected


@PROP
@given(st.text(max_size=300))
def test_a_sample_name_is_short_and_printable(raw: str) -> None:
    clean = ob.sample_name(raw)
    assert len(clean) <= ob.MAX_SAMPLE_CHARS
    assert clean.isprintable()


def test_the_summary_lists_bounded_names_and_counts_all() -> None:
    found = [
        Discrepancy(username="x" * 5000, kind=DiscrepancyClass.UNKNOWN_USER),
        Discrepancy(username="alice", kind=DiscrepancyClass.MISSING_USER),
    ]
    summary = ob.build_observation_summary(7, found, 1)
    assert summary["counts"]["unknown_user"] == 1
    assert summary["samples"] == {"unknown_user": ["x" * 63 + "…"], "missing_user": ["alice"]}


# ---------------------------------------------------------------------------
# the poller's guard around the process start
# ---------------------------------------------------------------------------


def test_an_unstorable_process_start_is_a_bad_response_without_the_value() -> None:
    from mtpanel.telemt import TelemtServerError
    from mtpanel.worker.poller import _checked_process_start

    assert _checked_process_start(I64) == I64
    with pytest.raises(TelemtServerError) as caught:
        _checked_process_start(U64)
    error = caught.value
    assert (error.status, error.endpoint) == (200, "GET /v1/system/info")
    assert str(U64) not in str(error)
    assert error.__cause__ is None
    assert ob.classify_error(error) == "bad_response"
