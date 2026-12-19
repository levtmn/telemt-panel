"""Reading the expiry a node prints: ``UserInfo.expires_at`` beyond Python's ``datetime``.

A real telemt 3.5.11 accepts, stores and prints back ``0000-01-01T00:00:00+00:00`` and a leap
second (``...T20:59:60+00:00``); Python's ``datetime`` can represent neither. ``_node_epoch``
reads them with calendar arithmetic and must agree with ``parse_telemt_time`` everywhere else.
"""

from __future__ import annotations

import calendar
from datetime import date, datetime

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from pydantic import ValidationError

from mtpanel.telemt import UserInfo
from mtpanel.telemt.models import _days_from_civil, _days_in_month, _node_epoch
from mtpanel.timeutil import parse_telemt_time
from tests.unit.test_telemt_models import user_json

PROP = settings(max_examples=400, deadline=None, derandomize=True)
EPOCH_OF_YEAR_0 = -62167219200  # 0000-01-01T00:00:00Z, the proleptic Gregorian calendar


@given(st.dates())
@PROP
def test_days_from_civil_matches_the_calendar(day: date) -> None:
    assert (
        _days_from_civil(day.year, day.month, day.day)
        == day.toordinal() - date(1970, 1, 1).toordinal()
    )


@pytest.mark.parametrize(
    ("year", "month", "day", "days"),
    [
        (1970, 1, 1, 0),
        (1969, 12, 31, -1),
        (2000, 3, 1, 11017),
        (2000, 2, 29, 11016),
        (1900, 3, 1, -25508),
        (1, 1, 1, -719162),
        (0, 1, 1, -719528),
        (0, 2, 29, -719528 + 59),
        (0, 3, 1, -719528 + 60),
        (0, 12, 31, -719528 + 365),
        (-1, 12, 31, -719529),
        (9999, 12, 31, 2932896),
    ],
)
def test_days_from_civil_known_dates(year: int, month: int, day: int, days: int) -> None:
    assert _days_from_civil(year, month, day) == days


@pytest.mark.parametrize(
    ("year", "month", "length"),
    [
        (2026, 1, 31),
        (2026, 2, 28),
        (2024, 2, 29),
        (1900, 2, 28),
        (2000, 2, 29),
        (0, 2, 29),
        (1, 2, 28),
        (2026, 3, 31),
        (2026, 4, 30),
        (2026, 5, 31),
        (2026, 6, 30),
        (2026, 7, 31),
        (2026, 8, 31),
        (2026, 9, 30),
        (2026, 10, 31),
        (2026, 11, 30),
        (2026, 12, 31),
    ],
)
def test_days_in_month(year: int, month: int, length: int) -> None:
    assert _days_in_month(year, month) == length


@pytest.mark.parametrize(
    ("text", "epoch"),
    [
        ("0000-01-01T00:00:00+00:00", EPOCH_OF_YEAR_0),
        ("0000-01-01T00:00:00Z", EPOCH_OF_YEAR_0),
        ("0000-01-01t00:00:00z", EPOCH_OF_YEAR_0),
        ("0000-01-01 00:00:00Z", EPOCH_OF_YEAR_0),
        ("0000-01-01T00:00:00.999999999+00:00", EPOCH_OF_YEAR_0),
        ("0000-01-01T03:00:00+03:00", EPOCH_OF_YEAR_0),
        ("0000-01-01T00:00:00-03:30", EPOCH_OF_YEAR_0 + 3 * 3600 + 30 * 60),
        ("0000-02-29T00:00:00Z", EPOCH_OF_YEAR_0 + 59 * 86400),
        ("0000-12-31T23:59:59Z", EPOCH_OF_YEAR_0 + 366 * 86400 - 1),
        ("2026-12-31T20:59:60+00:00", calendar.timegm((2026, 12, 31, 20, 59, 59, 0, 0, 0))),
        ("2026-12-31T20:59:60Z", calendar.timegm((2026, 12, 31, 20, 59, 59, 0, 0, 0))),
        ("2026-12-31T23:59:60+03:00", calendar.timegm((2026, 12, 31, 20, 59, 59, 0, 0, 0))),
        ("2016-12-31T23:59:60.5Z", calendar.timegm((2016, 12, 31, 23, 59, 59, 0, 0, 0))),
        ("0000-01-01T00:00:60Z", EPOCH_OF_YEAR_0 + 59),
    ],
)
def test_stamps_python_cannot_read(text: str, epoch: int) -> None:
    with pytest.raises(ValueError, match="RFC 3339"):
        parse_telemt_time(text)
    assert _node_epoch(text) == epoch


@pytest.mark.parametrize(
    "text",
    [
        "0000-13-01T00:00:00Z",
        "0000-00-01T00:00:00Z",
        "0000-01-00T00:00:00Z",
        "0000-01-32T00:00:00Z",
        "0000-04-31T00:00:00Z",
        "0001-02-29T00:00:00Z",  # year 1 is not a leap year, year 0 is
        "2026-02-29T00:00:00Z",
        "1900-02-29T00:00:00Z",
        "0000-01-01T24:00:00Z",
        "0000-01-01T00:60:00Z",
        "0000-01-01T00:00:61Z",
        "0000-01-01T00:00:00",  # no offset
        "0000-01-01T00:00:00+0000",
        "0000-01-01T00:00:00+24:00",
        "0000-01-01T00:00:00+00:60",
        " 0000-01-01T00:00:00Z",  # chrono accepts no whitespace
        "0000-01-01T00:00:00Z ",
        "0000-01-01",
        "soon",
        "",
        "００００-01-01T00:00:00Z",
    ],
)
def test_what_does_not_exist_still_fails(text: str) -> None:
    with pytest.raises(ValueError, match=r"^not an RFC 3339 timestamp$"):
        _node_epoch(text)


@given(st.datetimes(min_value=datetime(1, 1, 2), max_value=datetime(9999, 12, 30)))
@PROP
def test_the_fallback_agrees_with_parse_telemt_time(moment: datetime) -> None:
    text = moment.isoformat() + "Z"
    expected = parse_telemt_time(text)
    assert _node_epoch(text) == expected
    # the calendar arithmetic gives the same number without datetime
    head, _, clock = text[:-1].partition("T")
    year, month, day = (int(part) for part in head.split("-"))
    hour, minute, second = (int(part) for part in clock.split(".")[0].split(":"))
    assert (
        _days_from_civil(year, month, day) * 86400 + hour * 3600 + minute * 60 + second == expected
    )


def test_user_info_reads_both_stamps_and_keeps_the_text() -> None:
    for text, epoch in (
        ("0000-01-01T00:00:00+00:00", EPOCH_OF_YEAR_0),
        ("2026-12-31T20:59:60+00:00", 1798750799),
    ):
        user = UserInfo.model_validate(user_json(expiration_rfc3339=text))
        assert user.expiration_rfc3339 == text
        assert user.expires_at == epoch


@pytest.mark.parametrize("text", ["0000-13-01T00:00:00+00:00", "0001-02-29T00:00:00+00:00", "soon"])
def test_user_info_still_refuses_what_is_not_a_time(text: str) -> None:
    with pytest.raises(ValidationError) as caught:
        UserInfo.model_validate(user_json(expiration_rfc3339=text))
    assert [e["msg"] for e in caught.value.errors(include_input=False)] == [
        "Value error, not an RFC 3339 timestamp"
    ]
