"""Unit tests for mtpanel.timeutil (design section 7.1)."""

from __future__ import annotations

import calendar
from datetime import UTC, date, datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
import tomlkit
from hypothesis import given, settings
from hypothesis import strategies as st

from mtpanel import timeutil
from mtpanel.timeutil import (
    EXPIRY_HOUR,
    EXPIRY_MINUTE,
    FAKE_CLOCK_START,
    MSK,
    Clock,
    FakeClock,
    SystemClock,
    add_period,
    days_left,
    expiry_date,
    expiry_ts,
    is_standard_expiry,
    msk_day,
    msk_dt,
    parse_telemt_time,
    tick_floor,
    to_telemt_rfc3339,
    today_msk,
)

PROP = settings(max_examples=300, deadline=None, derandomize=True)


def utc(*args: int) -> int:
    """Epoch seconds of a UTC wall-clock time (independent of the code under test)."""
    return int(datetime(*args, tzinfo=UTC).timestamp())


# ---------------------------------------------------------------------------
# constants, clocks
# ---------------------------------------------------------------------------


def test_constants() -> None:
    assert (EXPIRY_HOUR, EXPIRY_MINUTE) == (23, 59)
    assert str(MSK) == "Europe/Moscow"
    assert datetime(2026, 10, 5, 12, tzinfo=MSK).utcoffset() == timedelta(hours=3)


def test_fake_clock_default_start_is_fixed() -> None:
    clock = FakeClock()
    assert clock.now() == utc(2026, 1, 1, 0, 0, 0) == 1767225600
    assert datetime(2026, 1, 1, tzinfo=UTC) == FAKE_CLOCK_START
    assert FakeClock().now() == clock.now()


def test_fake_clock_start_forms() -> None:
    assert FakeClock(1_700_000_000).now() == 1_700_000_000
    assert FakeClock(datetime(2026, 10, 5, 20, 59, tzinfo=UTC)).now() == utc(2026, 10, 5, 20, 59)
    assert FakeClock(datetime(2026, 10, 5, 23, 59, tzinfo=MSK)).now() == utc(2026, 10, 5, 20, 59)
    # naive datetimes are UTC
    assert FakeClock(datetime(2026, 10, 5, 20, 59)).now() == utc(2026, 10, 5, 20, 59)


def test_fake_clock_advance_and_set() -> None:
    clock = FakeClock(1000)
    clock.advance(60)
    assert clock.now() == 1060
    clock.advance(-100)  # wall-clock jump backwards, used by the clock-guard tests
    assert clock.now() == 960
    clock.set(5)
    assert clock.now() == 5
    clock.set(datetime(2030, 1, 1, tzinfo=UTC))
    assert clock.now() == utc(2030, 1, 1)
    assert "2030-01-01T00:00:00Z" in repr(clock)


def test_clock_protocol_conformance() -> None:
    assert isinstance(FakeClock(), Clock)
    assert isinstance(SystemClock(), Clock)
    assert not isinstance(object(), Clock)


def test_system_clock_reads_wall_clock_truncated(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(timeutil, "_time", SimpleNamespace(time=lambda: 1_700_000_000.987))
    now = SystemClock().now()
    assert now == 1_700_000_000
    assert isinstance(now, int)


# ---------------------------------------------------------------------------
# expiry_ts / expiry_date / is_standard_expiry
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("d", "expected"),
    [
        (date(2026, 10, 5), utc(2026, 10, 5, 20, 59)),
        (date(2026, 1, 1), utc(2026, 1, 1, 20, 59)),
        (date(2024, 2, 29), utc(2024, 2, 29, 20, 59)),
        (date(2026, 12, 31), utc(2026, 12, 31, 20, 59)),
        (date(1970, 1, 1), 20 * 3600 + 59 * 60),
    ],
)
def test_expiry_ts_known_values(d: date, expected: int) -> None:
    assert expiry_ts(d) == expected


def test_expiry_ts_matches_legacy_string_convention() -> None:
    # v1-panel/app.py wrote f"{date}T20:59:00Z"
    assert to_telemt_rfc3339(expiry_ts(date(2026, 10, 5))) == "2026-10-05T20:59:00Z"


def test_expiry_ts_and_date_are_inverse_for_every_day_2024_to_2027() -> None:
    d = date(2024, 1, 1)
    end = date(2027, 12, 31)
    n = 0
    while d <= end:
        ts = expiry_ts(d)
        assert expiry_date(ts) == d
        assert is_standard_expiry(ts)
        assert msk_day(ts) == d.isoformat()
        # one second later is still the same Moscow day, one minute later is the next day
        assert expiry_date(ts + 59) == d
        assert expiry_date(ts + 60) == d + timedelta(days=1)
        assert not is_standard_expiry(ts + 1)
        assert not is_standard_expiry(ts - 1)
        d += timedelta(days=1)
        n += 1
    assert n == 1461


@given(st.dates(min_value=date(1971, 1, 1), max_value=date(2100, 1, 1)))
@PROP
def test_expiry_roundtrip_property(d: date) -> None:
    assert expiry_date(expiry_ts(d)) == d
    assert expiry_ts(d) % 60 == 0


def test_expiry_functions_reject_datetime() -> None:
    with pytest.raises(TypeError, match="datetime"):
        expiry_ts(datetime(2026, 10, 5, tzinfo=UTC))  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="datetime"):
        add_period(datetime(2026, 10, 5), "day", 1)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("ts", "standard"),
    [
        (utc(2026, 10, 5, 20, 59, 0), True),
        (utc(2026, 10, 5, 20, 59, 1), False),
        (utc(2026, 10, 5, 20, 58, 59), False),
        (utc(2026, 10, 5, 21, 0, 0), False),  # midnight MSK
        (utc(2026, 10, 5, 0, 0, 0), False),  # 03:00 MSK, typical imported moment
        (utc(2026, 10, 5, 23, 59, 0), False),  # 23:59 UTC is not 23:59 MSK
    ],
)
def test_is_standard_expiry(ts: int, standard: bool) -> None:
    assert is_standard_expiry(ts) is standard


# ---------------------------------------------------------------------------
# msk_day / msk_dt / today_msk / tick_floor
# ---------------------------------------------------------------------------


def test_msk_dt_is_aware_moscow() -> None:
    dt = msk_dt(utc(2026, 10, 5, 20, 59))
    assert dt.tzinfo is MSK
    assert (dt.year, dt.month, dt.day, dt.hour, dt.minute) == (2026, 10, 5, 23, 59)


@pytest.mark.parametrize(
    ("ts", "day"),
    [
        (utc(2026, 10, 5, 20, 59, 59), "2026-10-05"),
        (utc(2026, 10, 5, 21, 0, 0), "2026-10-06"),
        (utc(2026, 12, 31, 21, 0, 0), "2027-01-01"),
        (utc(2026, 1, 1, 0, 0, 0), "2026-01-01"),
        (0, "1970-01-01"),
    ],
)
def test_msk_day(ts: int, day: str) -> None:
    assert msk_day(ts) == day


def test_today_msk_follows_the_clock() -> None:
    clock = FakeClock(datetime(2026, 10, 5, 20, 59, 59, tzinfo=UTC))
    assert today_msk(clock) == date(2026, 10, 5)
    clock.advance(1)
    assert today_msk(clock) == date(2026, 10, 6)
    clock.advance(-1)
    assert today_msk(clock) == date(2026, 10, 5)


@pytest.mark.parametrize(
    ("ts", "step", "expected"),
    [
        (0, 60, 0),
        (59, 60, 0),
        (60, 60, 60),
        (125, 60, 120),
        (125, 10, 120),
        (125, 1, 125),
        (1_700_000_059, 60, 1_700_000_040),
        (-1, 60, -60),
        (-60, 60, -60),
    ],
)
def test_tick_floor(ts: int, step: int, expected: int) -> None:
    assert tick_floor(ts, step) == expected


def test_tick_floor_default_step_is_one_minute() -> None:
    assert tick_floor(1_700_000_059) == 1_700_000_059 - 1_700_000_059 % 60


@pytest.mark.parametrize("step", [0, -5])
def test_tick_floor_rejects_non_positive_step(step: int) -> None:
    with pytest.raises(ValueError, match="positive"):
        tick_floor(100, step)


@given(st.integers(min_value=-(10**10), max_value=10**10), st.integers(min_value=1, max_value=3600))
@PROP
def test_tick_floor_property(ts: int, step: int) -> None:
    result = tick_floor(ts, step)
    assert result % step == 0
    assert result <= ts < result + step


# ---------------------------------------------------------------------------
# add_period
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("base", "unit", "count", "expected"),
    [
        # end-of-month clamping
        (date(2026, 1, 31), "month", 1, date(2026, 2, 28)),
        (date(2024, 1, 31), "month", 1, date(2024, 2, 29)),
        (date(2026, 3, 31), "month", 1, date(2026, 4, 30)),
        (date(2026, 3, 31), "month", -1, date(2026, 2, 28)),
        (date(2024, 3, 31), "month", -1, date(2024, 2, 29)),
        (date(2026, 8, 31), "month", 1, date(2026, 9, 30)),
        (date(2026, 1, 30), "month", 1, date(2026, 2, 28)),
        (date(2026, 1, 29), "month", 1, date(2026, 2, 28)),
        (date(2026, 1, 28), "month", 1, date(2026, 2, 28)),
        # leap day
        (date(2024, 2, 29), "month", 12, date(2025, 2, 28)),
        (date(2024, 2, 29), "month", 48, date(2028, 2, 29)),
        (date(2024, 2, 29), "month", -12, date(2023, 2, 28)),
        # ordinary months and year boundaries
        (date(2026, 10, 5), "month", 1, date(2026, 11, 5)),
        (date(2026, 12, 15), "month", 1, date(2027, 1, 15)),
        (date(2026, 1, 15), "month", -1, date(2025, 12, 15)),
        (date(2026, 10, 5), "month", 12, date(2027, 10, 5)),
        (date(2026, 10, 5), "month", 3, date(2027, 1, 5)),
        (date(2026, 10, 5), "month", 0, date(2026, 10, 5)),
        (date(2026, 10, 5), "month", 25, date(2028, 11, 5)),
        (date(2026, 10, 5), "month", -120, date(2016, 10, 5)),
        # days
        (date(2026, 10, 5), "day", 3, date(2026, 10, 8)),
        (date(2026, 10, 30), "day", 3, date(2026, 11, 2)),
        (date(2026, 12, 30), "day", 3, date(2027, 1, 2)),
        (date(2026, 3, 1), "day", -1, date(2026, 2, 28)),
        (date(2024, 3, 1), "day", -1, date(2024, 2, 29)),
        (date(2026, 10, 5), "day", 0, date(2026, 10, 5)),
        (date(2026, 10, 5), "day", 365, date(2027, 10, 5)),
        (date(2026, 10, 5), "day", -3, date(2026, 10, 2)),
    ],
)
def test_add_period_table(base: date, unit: str, count: int, expected: date) -> None:
    assert add_period(base, unit, count) == expected  # type: ignore[arg-type]


def test_add_period_unknown_unit() -> None:
    with pytest.raises(ValueError, match="unknown period unit"):
        add_period(date(2026, 1, 1), "year", 1)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="unknown period unit"):
        add_period(date(2026, 1, 1), "months", 1)  # type: ignore[arg-type]


def test_add_period_out_of_range_is_value_error() -> None:
    with pytest.raises(ValueError, match="out of range"):
        add_period(date(9999, 12, 31), "day", 1)
    with pytest.raises(ValueError, match="out of range"):
        add_period(date(9999, 12, 31), "month", 1)
    with pytest.raises(ValueError, match="out of range"):
        add_period(date(1, 1, 1), "month", -1)
    with pytest.raises(ValueError, match="out of range"):
        add_period(date(2026, 1, 1), "day", 10**12)


@given(
    st.dates(min_value=date(1900, 1, 1), max_value=date(2200, 12, 31)),
    st.integers(min_value=-2400, max_value=2400),
)
@PROP
def test_add_period_month_property(base: date, count: int) -> None:
    result = add_period(base, "month", count)
    # the month is exactly `count` months away
    assert (result.year * 12 + result.month) - (base.year * 12 + base.month) == count
    # the day-of-month is kept unless the target month is shorter, and never exceeds its length
    month_len = calendar.monthrange(result.year, result.month)[1]
    assert result.day <= month_len
    assert result.day == min(base.day, month_len)


@given(
    st.dates(min_value=date(1900, 1, 1), max_value=date(2200, 12, 31)).filter(
        lambda d: d.day <= 28
    ),
    st.integers(min_value=-2400, max_value=2400),
)
@PROP
def test_add_period_month_roundtrip_when_unambiguous(base: date, count: int) -> None:
    # days 1..28 exist in every month, so there is no clamping and the operation is reversible
    assert add_period(add_period(base, "month", count), "month", -count) == base


@given(
    st.dates(min_value=date(1900, 1, 1), max_value=date(2200, 12, 31)),
    st.integers(min_value=-100_000, max_value=100_000),
)
@PROP
def test_add_period_day_roundtrip(base: date, count: int) -> None:
    moved = add_period(base, "day", count)
    assert (moved - base).days == count
    assert add_period(moved, "day", -count) == base


@given(
    st.dates(min_value=date(1900, 1, 1), max_value=date(2200, 12, 31)),
    st.integers(min_value=0, max_value=2400),
)
@PROP
def test_add_period_month_is_monotonic(base: date, count: int) -> None:
    assert add_period(base, "month", count) <= add_period(base, "month", count + 1)


def test_clamping_is_not_reversible_and_documented() -> None:
    assert add_period(add_period(date(2026, 1, 31), "month", 1), "month", -1) == date(2026, 1, 28)


# ---------------------------------------------------------------------------
# days_left
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("expires_at", "now", "expected"),
    [
        # expiry 2026-10-05 23:59 MSK
        (utc(2026, 10, 5, 20, 59), utc(2026, 10, 5, 0, 0), 0),  # 03:00 MSK on the expiry day
        (utc(2026, 10, 5, 20, 59), utc(2026, 10, 5, 20, 59), 0),  # the cut moment itself
        (utc(2026, 10, 5, 20, 59), utc(2026, 10, 5, 20, 59, 59), 0),
        (utc(2026, 10, 5, 20, 59), utc(2026, 10, 5, 21, 0), -1),  # midnight MSK
        (utc(2026, 10, 5, 20, 59), utc(2026, 10, 4, 21, 0), 0),  # 00:00 MSK on the expiry day
        (utc(2026, 10, 5, 20, 59), utc(2026, 10, 4, 20, 59, 59), 1),  # 23:59:59 MSK the day before
        (utc(2026, 10, 5, 20, 59), utc(2026, 10, 2, 12, 0), 3),
        (utc(2026, 10, 5, 20, 59), utc(2026, 10, 8, 12, 0), -3),
        (utc(2026, 10, 5, 20, 59), utc(2026, 9, 5, 12, 0), 30),
        (utc(2027, 1, 1, 20, 59), utc(2026, 12, 31, 12, 0), 1),  # across a year boundary
        (utc(2024, 3, 1, 20, 59), utc(2024, 2, 28, 12, 0), 2),  # leap day in between
    ],
)
def test_days_left_table(expires_at: int, now: int, expected: int) -> None:
    assert days_left(expires_at, now) == expected


@given(st.dates(min_value=date(2000, 1, 1), max_value=date(2100, 1, 1)), st.integers(-500, 500))
@PROP
def test_days_left_matches_date_difference(d: date, offset: int) -> None:
    now_day = d + timedelta(days=offset)
    # noon Moscow time on now_day
    now = expiry_ts(now_day) - (11 * 3600 + 59 * 60)
    assert days_left(expiry_ts(d), now) == -offset


# ---------------------------------------------------------------------------
# telemt timestamps
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("ts", "text"),
    [
        (0, "1970-01-01T00:00:00Z"),
        (utc(2026, 10, 5, 20, 59), "2026-10-05T20:59:00Z"),
        (utc(2026, 1, 1, 0, 0, 1), "2026-01-01T00:00:01Z"),
        (1_767_225_600, "2026-01-01T00:00:00Z"),
        (utc(2099, 12, 31, 23, 59, 59), "2099-12-31T23:59:59Z"),
        (-1, "1969-12-31T23:59:59Z"),
    ],
)
def test_to_telemt_rfc3339(ts: int, text: str) -> None:
    assert to_telemt_rfc3339(ts) == text


def test_to_telemt_rfc3339_pads_early_years() -> None:
    assert to_telemt_rfc3339(utc(1, 1, 1, 0, 0, 0)) == "0001-01-01T00:00:00Z"


def test_msk_dt_out_of_range() -> None:
    # 9999-12-31T23:00:00Z is already 10000-01-01 in Moscow
    with pytest.raises(ValueError, match="out of range"):
        msk_dt(utc(9999, 12, 31, 23, 0, 0))
    assert msk_dt(utc(1, 1, 1, 0, 0, 0)).year == 1
    with pytest.raises(ValueError, match="out of range"):
        msk_dt(10**13)


def test_parse_telemt_time_extreme_datetimes_do_not_overflow() -> None:
    far_west = datetime(1, 1, 1, tzinfo=timezone(timedelta(hours=23)))
    far_east = datetime(9999, 12, 31, 23, 59, 59, tzinfo=timezone(timedelta(hours=-23)))
    assert parse_telemt_time(far_west) < 0 < parse_telemt_time(far_east)


def test_to_telemt_rfc3339_out_of_range() -> None:
    with pytest.raises(ValueError, match="out of range"):
        to_telemt_rfc3339(10**13)


@pytest.mark.parametrize(
    "text",
    [
        "2026-10-05T20:59:00Z",
        "2026-10-05T20:59:00z",
        "2026-10-05T20:59:00+00:00",
        "2026-10-05T20:59:00-00:00",
        "2026-10-05T23:59:00+03:00",
        "2026-10-05T15:29:00-05:30",
        "2026-10-05T20:59:00.000Z",
        "2026-10-05T20:59:00.999999999Z",
        "2026-10-05T20:59:00.5+00:00",
        "2026-10-05t20:59:00Z",
        "2026-10-05 20:59:00Z",
        "  2026-10-05T20:59:00Z\n",
    ],
)
def test_parse_telemt_time_equivalent_forms(text: str) -> None:
    assert parse_telemt_time(text) == utc(2026, 10, 5, 20, 59)


def test_parse_telemt_time_z_and_plus_zero_agree_with_expiry_ts() -> None:
    expected = expiry_ts(date(2026, 10, 5))
    assert parse_telemt_time("2026-10-05T20:59:00Z") == expected  # TOML form
    assert parse_telemt_time("2026-10-05T20:59:00+00:00") == expected  # API form


def test_parse_telemt_time_drops_fractions_by_flooring() -> None:
    assert parse_telemt_time("2026-10-05T20:59:00.999Z") == utc(2026, 10, 5, 20, 59, 0)
    assert parse_telemt_time("1969-12-31T23:59:59.9Z") == -1


def test_parse_telemt_time_datetime_objects() -> None:
    expected = utc(2026, 10, 5, 20, 59)
    assert parse_telemt_time(datetime(2026, 10, 5, 20, 59, tzinfo=UTC)) == expected
    assert parse_telemt_time(datetime(2026, 10, 5, 23, 59, tzinfo=MSK)) == expected
    assert (
        parse_telemt_time(datetime(2026, 10, 5, 23, 59, tzinfo=timezone(timedelta(hours=3))))
        == expected
    )
    # naive = UTC
    assert parse_telemt_time(datetime(2026, 10, 5, 20, 59)) == expected
    assert parse_telemt_time(datetime(2026, 10, 5, 20, 59, 0, 999_999)) == expected


def test_parse_telemt_time_tomlkit_values() -> None:
    doc = tomlkit.parse("aware = 2026-10-05T20:59:00Z\nnaive = 2026-10-05T20:59:00\n")
    expected = utc(2026, 10, 5, 20, 59)
    assert parse_telemt_time(doc["aware"]) == expected  # type: ignore[arg-type]
    assert parse_telemt_time(doc["naive"]) == expected  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "garbage",
    [
        "",
        "   ",
        "garbage",
        "2026-10-05",  # date only
        "2026-10-05T20:59:00",  # no offset: ambiguous, rejected
        "2026-10-05T20:59",  # no seconds
        "20261005T205900Z",  # basic format
        "2026-13-01T00:00:00Z",
        "2026-02-30T00:00:00Z",
        "2026-10-05T25:00:00Z",
        "2026-10-05T20:59:60Z",
        "2026-10-05T20:59:00+24:00",
        "2026-10-05T20:59:00+25:00",
        "2026-10-05T20:59:00+03:60",  # datetime.fromisoformat accepts 60 offset minutes
        "2026-10-05T20:59:00-12:99",
        "2026-10-05T20:59:00+0300",  # offset needs a colon
        "2026-10-05T20:59:00+3:00",
        "2026-10-05T20:59:00 UTC",
        "\uff12\uff10\uff12\uff16-10-05T20:59:00Z",  # full-width digits
        "2026-10-05T20:59:00Z extra",
        "1767225600",
        "now",
    ],
)
def test_parse_telemt_time_rejects_garbage(garbage: str) -> None:
    with pytest.raises(ValueError, match="RFC 3339"):
        parse_telemt_time(garbage)


@pytest.mark.parametrize(
    ("text", "hours"), [("+23:59", 23 + 59 / 60), ("-23:59", -(23 + 59 / 60)), ("+00:00", 0)]
)
def test_parse_telemt_time_accepts_the_extreme_valid_offsets(text: str, hours: float) -> None:
    base = utc(2026, 10, 5, 20, 59)
    assert parse_telemt_time("2026-10-05T20:59:00" + text) == base - round(hours * 3600)


@pytest.mark.parametrize(
    "bad", [None, 12345, 1.5, True, b"2026-10-05T20:59:00Z", date(2026, 10, 5)]
)
def test_parse_telemt_time_rejects_other_types(bad: object) -> None:
    with pytest.raises(ValueError, match="not a telemt time value"):
        parse_telemt_time(bad)  # type: ignore[arg-type]


@given(st.integers(min_value=-62_135_596_800, max_value=253_402_300_799))
@PROP
def test_format_parse_roundtrip(ts: int) -> None:
    assert parse_telemt_time(to_telemt_rfc3339(ts)) == ts


@given(
    st.integers(min_value=0, max_value=4_102_444_800),
    st.integers(-23, 23),
    st.sampled_from([0, 30, 45]),
)
@PROP
def test_parse_is_offset_independent(ts: int, hours: int, minutes: int) -> None:
    tz = timezone(timedelta(hours=hours, minutes=minutes if hours >= 0 else -minutes))
    local = datetime.fromtimestamp(ts, tz)
    text = local.isoformat()
    assert parse_telemt_time(text) == ts
    assert parse_telemt_time(local) == ts
