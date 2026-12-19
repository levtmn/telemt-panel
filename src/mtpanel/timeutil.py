"""Time rules of the panel (design section 7.1).

Everything the panel stores is UTC epoch seconds (``*_at INTEGER``). A user's expiry is always the
instant 23:59:00 Europe/Moscow of a calendar date, i.e. ``YYYY-MM-DDT20:59:00Z`` (Moscow is a fixed
UTC+3 since 2014, but the conversion goes through ``zoneinfo`` so historic dates stay correct).

Conventions
-----------
* Functions that take a *date* reject ``datetime`` instances (``TypeError``): a ``datetime`` is a
  ``date`` subclass, and silently dropping its time zone is exactly the kind of off-by-one-day bug
  this module exists to prevent.
* Out-of-range input (year < 1 or > 9999 after conversion) raises ``ValueError``.
* Time is never read from the wall clock directly: callers take a :class:`Clock`, tests pass a
  :class:`FakeClock`.
"""

from __future__ import annotations

import calendar
import re
import time as _time
from datetime import MAXYEAR, MINYEAR, UTC, date, datetime, timedelta
from datetime import time as dtime
from typing import Literal, Protocol, runtime_checkable
from zoneinfo import ZoneInfo

__all__ = [
    "EXPIRY_HOUR",
    "EXPIRY_MINUTE",
    "FAKE_CLOCK_START",
    "MSK",
    "Clock",
    "FakeClock",
    "SystemClock",
    "add_period",
    "days_left",
    "expiry_date",
    "expiry_ts",
    "is_standard_expiry",
    "msk_day",
    "msk_dt",
    "parse_telemt_time",
    "tick_floor",
    "to_telemt_rfc3339",
    "today_msk",
]

MSK = ZoneInfo("Europe/Moscow")
EXPIRY_HOUR = 23
EXPIRY_MINUTE = 59

_EXPIRY_TIME = dtime(EXPIRY_HOUR, EXPIRY_MINUTE)
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)

#: Start instant of :class:`FakeClock` when none is given: 2026-01-01T00:00:00Z.
FAKE_CLOCK_START = datetime(2026, 1, 1, tzinfo=UTC)

# RFC 3339 timestamp with an explicit offset. telemt writes ``...Z`` into TOML and returns
# ``...+00:00`` from the API (docs/design/research/telemt-api.md); both must parse to the same
# instant.
# The pattern is deliberately strict (ASCII digits only, offset mandatory): a value without an
# offset is ambiguous and a wrong guess shifts an expiry by hours.
_RFC3339_RE = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt ][0-9]{2}:[0-9]{2}:[0-9]{2}"  # date, separator, time
    r"(?:\.[0-9]+)?"  # optional fraction
    r"(?:[Zz]|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])",  # mandatory offset, hh 00-23, mm 00-59
    re.ASCII,
)


# ---------------------------------------------------------------------------
# Clocks
# ---------------------------------------------------------------------------


@runtime_checkable
class Clock(Protocol):
    """Source of "now" as UTC epoch seconds."""

    def now(self) -> int: ...


class SystemClock:
    """The real clock (whole seconds, truncated)."""

    def now(self) -> int:
        return int(_time.time())


def _coerce_instant(value: int | datetime) -> int:
    """Epoch seconds for an int or a datetime (naive datetimes are taken as UTC)."""
    if isinstance(value, datetime):
        return _datetime_to_epoch(value)
    return int(value)


class FakeClock:
    """Deterministic, manually driven clock for tests.

    ``start`` is an epoch int or a datetime (naive datetimes are UTC); the default is
    :data:`FAKE_CLOCK_START`. The clock may be moved backwards (``advance(-n)`` / ``set``) to
    simulate a wall-clock jump for the clock guard.
    """

    def __init__(self, start: int | datetime = FAKE_CLOCK_START) -> None:
        self._now = _coerce_instant(start)

    def now(self) -> int:
        return self._now

    def advance(self, seconds: int) -> None:
        """Move the clock by ``seconds`` (negative allowed)."""
        self._now += int(seconds)

    def set(self, ts: int | datetime) -> None:
        """Jump to an absolute instant."""
        self._now = _coerce_instant(ts)

    def __repr__(self) -> str:
        return f"FakeClock({to_telemt_rfc3339(self._now)})"


# ---------------------------------------------------------------------------
# Conversions
# ---------------------------------------------------------------------------


def _datetime_to_epoch(value: datetime) -> int:
    """Epoch seconds of ``value`` (floor; naive datetimes are taken as UTC)."""
    if value.tzinfo is None or value.utcoffset() is None:
        value = value.replace(tzinfo=UTC)
    delta = value - _EPOCH  # a timedelta: cannot overflow for any datetime
    # days/seconds are floor-normalised by timedelta (seconds is always >= 0), so this is a floor
    # for instants before 1970 as well; sub-second parts are dropped.
    return delta.days * 86400 + delta.seconds


def _utc_dt(ts: int) -> datetime:
    try:
        return _EPOCH + timedelta(seconds=ts)
    except OverflowError as exc:
        raise ValueError(f"timestamp out of range: {ts!r}") from exc


def msk_dt(ts: int) -> datetime:
    """Aware datetime in Europe/Moscow for the epoch second ``ts``."""
    try:
        return _utc_dt(ts).astimezone(MSK)
    except OverflowError as exc:
        raise ValueError(f"timestamp out of range: {ts!r}") from exc


def msk_day(ts: int) -> str:
    """``'YYYY-MM-DD'`` of the Moscow calendar day containing ``ts`` (the ``day TEXT`` columns)."""
    return msk_dt(ts).date().isoformat()


def today_msk(clock: Clock) -> date:
    """The current Moscow calendar date according to ``clock``."""
    return expiry_date(clock.now())


def tick_floor(ts: int, step: int = 60) -> int:
    """Round ``ts`` down to a multiple of ``step`` seconds (default: the start of the minute)."""
    if step <= 0:
        raise ValueError("step must be positive")
    return ts - ts % step


# ---------------------------------------------------------------------------
# Expiry semantics (design 7.1)
# ---------------------------------------------------------------------------


def _reject_datetime(d: date) -> None:
    if isinstance(d, datetime):
        raise TypeError("expected a date, got a datetime; convert it to a Moscow date explicitly")


def expiry_ts(d: date) -> int:
    """Epoch of 23:59:00 Moscow time on ``d`` (== ``dT20:59:00Z``)."""
    _reject_datetime(d)
    return _datetime_to_epoch(datetime.combine(d, _EXPIRY_TIME, tzinfo=MSK))


def expiry_date(ts: int) -> date:
    """The Moscow calendar date containing ``ts`` (inverse of :func:`expiry_ts` on 23:59:00)."""
    return msk_dt(ts).date()


def is_standard_expiry(ts: int) -> bool:
    """True when ``ts`` is exactly 23:59:00 Moscow time (not an imported "nonstandard" moment)."""
    return ts == expiry_ts(expiry_date(ts))


def add_period(base: date, unit: Literal["day", "month"], count: int) -> date:
    """``base`` plus ``count`` days or months; ``count`` may be negative.

    Month arithmetic clamps to the end of the target month (Jan 31 + 1 month = Feb 28/29), the
    same as ``dateutil.relativedelta``. Clamping is not reversible: Jan 31 + 1 month - 1 month is
    Jan 28, so callers must not assume ``add(add(d, n), -n) == d`` for days 29..31.
    """
    _reject_datetime(base)
    if unit == "day":
        try:
            return base + timedelta(days=count)
        except OverflowError as exc:
            raise ValueError(f"date out of range: {base} + {count} days") from exc
    if unit == "month":
        year, month0 = divmod(base.year * 12 + (base.month - 1) + count, 12)
        if not MINYEAR <= year <= MAXYEAR:
            raise ValueError(f"date out of range: {base} + {count} months")
        month = month0 + 1
        day = min(base.day, calendar.monthrange(year, month)[1])
        return date(year, month, day)
    raise ValueError(f"unknown period unit: {unit!r}")


def days_left(expires_at: int, now: int) -> int:
    """Calendar days (Moscow) from ``now`` to the expiry date.

    ``0`` on the expiry day itself (even after the cut), negative afterwards. This is a *date*
    difference, not ``(expires_at - now) // 86400``: at 10:00 on 4 Oct a 5 Oct 23:59 expiry is
    "1 day left".
    """
    return (expiry_date(expires_at) - expiry_date(now)).days


# ---------------------------------------------------------------------------
# telemt timestamps
# ---------------------------------------------------------------------------


def to_telemt_rfc3339(ts: int) -> str:
    """``'YYYY-MM-DDTHH:MM:SSZ'`` (UTC), the format telemt writes and the panel sends."""
    return _utc_dt(ts).replace(tzinfo=None).isoformat(timespec="seconds") + "Z"


def parse_telemt_time(value: str | datetime) -> int:
    """Epoch seconds for a telemt time value.

    Accepts RFC 3339 strings with ``Z`` (TOML) or any numeric offset such as ``+00:00`` (API),
    optional fractional seconds (dropped), and datetime objects as produced by stdlib or
    ``tomlkit``; a *naive* datetime is taken as UTC. A *string* without an offset is rejected: it
    is ambiguous and telemt itself never emits one. Anything else raises ``ValueError``.
    """
    if isinstance(value, datetime):
        return _datetime_to_epoch(value)
    if not isinstance(value, str):
        raise ValueError(f"not a telemt time value: {type(value).__name__}")
    text = value.strip()
    if not _RFC3339_RE.fullmatch(text):
        raise ValueError(f"not an RFC 3339 timestamp: {value!r}")
    if text[-1] in "zZ":
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(f"not an RFC 3339 timestamp: {value!r}") from exc
    return _datetime_to_epoch(parsed)
