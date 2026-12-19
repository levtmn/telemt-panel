"""Unit tests for mtpanel.i18n.ru."""

from __future__ import annotations

import re
from datetime import UTC, date, datetime
from decimal import Decimal

import pytest
from babel.numbers import format_currency
from hypothesis import given, settings
from hypothesis import strategies as st

from mtpanel.i18n.ru import (
    MONTHS_GENITIVE,
    NBSP,
    count_ru,
    days_left_text,
    format_bytes_ru,
    format_date_ru,
    format_dt_msk,
    format_expiry_ru,
    format_money_minor,
    plural_ru,
)
from mtpanel.timeutil import expiry_ts

PROP = settings(max_examples=300, deadline=None, derandomize=True)

DAY = ("день", "дня", "дней")


def utc(*args: int) -> int:
    return int(datetime(*args, tzinfo=UTC).timestamp())


# ---------------------------------------------------------------------------
# plural_ru
# ---------------------------------------------------------------------------


def reference_form(n: int) -> str:
    """Independent, string-based statement of the Russian cardinal rule (returns the slot name)."""
    s = str(abs(n))
    if s.endswith(("11", "12", "13", "14")):
        return "many"
    if s.endswith("1"):
        return "one"
    if s[-1] in "234":
        return "few"
    return "many"


@pytest.mark.parametrize("n", range(0, 201))
def test_plural_ru_exhaustive_0_to_200(n: int) -> None:
    forms = {"one": "день", "few": "дня", "many": "дней"}
    assert plural_ru(n, "день", "дня", "дней") == forms[reference_form(n)]


@pytest.mark.parametrize(
    ("n", "word"),
    [
        (0, "дней"),
        (1, "день"),
        (2, "дня"),
        (3, "дня"),
        (4, "дня"),
        (5, "дней"),
        (9, "дней"),
        (10, "дней"),
        (11, "дней"),
        (12, "дней"),
        (13, "дней"),
        (14, "дней"),
        (15, "дней"),
        (19, "дней"),
        (20, "дней"),
        (21, "день"),
        (22, "дня"),
        (24, "дня"),
        (25, "дней"),
        (100, "дней"),
        (101, "день"),
        (102, "дня"),
        (111, "дней"),
        (112, "дней"),
        (121, "день"),
        (1000, "дней"),
        (1001, "день"),
        (1011, "дней"),
        (1_000_001, "день"),
        (2_000_012, "дней"),
    ],
)
def test_plural_ru_table(n: int, word: str) -> None:
    assert plural_ru(n, *DAY) == word


@pytest.mark.parametrize("n", [-1, -2, -4, -5, -11, -12, -21, -22, -111, -100])
def test_plural_ru_negative_numbers_use_the_absolute_value(n: int) -> None:
    assert plural_ru(n, "день", "дня", "дней") == plural_ru(-n, "день", "дня", "дней")


@pytest.mark.parametrize(
    ("n", "word"),
    [
        (1.0, "день"),
        (2.0, "дня"),
        (5.0, "дней"),
        (11.0, "дней"),
        (1.5, "дня"),
        (0.5, "дня"),
        (21.5, "дня"),
        (5.25, "дня"),
    ],
)
def test_plural_ru_floats(n: float, word: str) -> None:
    assert plural_ru(n, *DAY) == word


def test_plural_ru_other_nouns() -> None:
    assert [plural_ru(n, "устройство", "устройства", "устройств") for n in (1, 2, 5)] == [
        "устройство",
        "устройства",
        "устройств",
    ]
    assert [
        plural_ru(n, "пользователь", "пользователя", "пользователей") for n in (1, 3, 11, 21)
    ] == [
        "пользователь",
        "пользователя",
        "пользователей",
        "пользователь",
    ]


@given(st.integers(min_value=-(10**12), max_value=10**12))
@PROP
def test_plural_ru_matches_reference_property(n: int) -> None:
    forms = {"one": "1", "few": "2", "many": "5"}
    assert plural_ru(n, "1", "2", "5") == forms[reference_form(n)]


def test_count_ru() -> None:
    assert count_ru(1, *DAY) == "1 день"
    assert count_ru(3, *DAY) == "3 дня"
    assert count_ru(11, *DAY) == "11 дней"
    assert count_ru(0, *DAY) == "0 дней"


# ---------------------------------------------------------------------------
# format_date_ru
# ---------------------------------------------------------------------------


def test_format_date_ru_spec_example() -> None:
    assert format_date_ru(date(2026, 10, 5)) == "5 октября 2026"


@pytest.mark.parametrize(
    ("month", "name"),
    [
        (1, "января"),
        (2, "февраля"),
        (3, "марта"),
        (4, "апреля"),
        (5, "мая"),
        (6, "июня"),
        (7, "июля"),
        (8, "августа"),
        (9, "сентября"),
        (10, "октября"),
        (11, "ноября"),
        (12, "декабря"),
    ],
)
def test_format_date_ru_months_are_genitive(month: int, name: str) -> None:
    assert format_date_ru(date(2026, month, 15)) == f"15 {name} 2026"
    assert MONTHS_GENITIVE[month - 1] == name


@pytest.mark.parametrize(
    ("d", "text"),
    [
        (date(2027, 1, 1), "1 января 2027"),  # no zero padding
        (date(2026, 12, 31), "31 декабря 2026"),
        (date(2024, 2, 29), "29 февраля 2024"),
        (date(2026, 3, 8), "8 марта 2026"),
        (date(999, 5, 9), "9 мая 999"),
    ],
)
def test_format_date_ru_table(d: date, text: str) -> None:
    assert format_date_ru(d) == text


def test_format_date_ru_matches_babel_for_every_day_of_a_year() -> None:
    from babel.dates import format_date

    d = date(2026, 1, 1)
    while d.year == 2026:
        assert format_date_ru(d) == format_date(d, "d MMMM y", locale="ru_RU")
        d = date.fromordinal(d.toordinal() + 1)


def test_format_date_ru_rejects_datetime() -> None:
    with pytest.raises(TypeError, match="datetime"):
        format_date_ru(datetime(2026, 10, 5, tzinfo=UTC))  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# format_dt_msk / format_expiry_ru
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("ts", "text"),
    [
        (utc(2026, 10, 5, 20, 59), "05.10.2026 23:59 МСК"),
        (utc(2026, 10, 5, 21, 0), "06.10.2026 00:00 МСК"),  # crosses midnight in Moscow
        (utc(2026, 10, 5, 20, 59, 30), "05.10.2026 23:59:30 МСК"),  # seconds only when non-zero
        (utc(2026, 1, 1, 0, 0), "01.01.2026 03:00 МСК"),
        (utc(2026, 12, 31, 21, 0), "01.01.2027 00:00 МСК"),
        (0, "01.01.1970 03:00 МСК"),
        (utc(2026, 3, 8, 9, 5), "08.03.2026 12:05 МСК"),  # zero padding of day, month and minute
    ],
)
def test_format_dt_msk(ts: int, text: str) -> None:
    assert format_dt_msk(ts) == text


@pytest.mark.parametrize(
    ("expires_at", "text"),
    [
        (None, "бессрочно"),
        (expiry_ts(date(2026, 10, 5)), "05.10.2026 (23:59 МСК)"),
        (expiry_ts(date(2027, 1, 1)), "01.01.2027 (23:59 МСК)"),
        (utc(2026, 10, 5, 0, 0), "05.10.2026 (03:00 МСК)"),  # nonstandard imported moment
        (utc(2026, 10, 5, 20, 59, 7), "05.10.2026 (23:59:07 МСК)"),
    ],
)
def test_format_expiry_ru(expires_at: int | None, text: str) -> None:
    assert format_expiry_ru(expires_at) == text


# ---------------------------------------------------------------------------
# format_money_minor
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("minor", "text"),
    [
        (150_000, f"1{NBSP}500{NBSP}₽"),
        (0, f"0{NBSP}₽"),
        (100, f"1{NBSP}₽"),
        (99, f"0,99{NBSP}₽"),
        (5, f"0,05{NBSP}₽"),
        (150_050, f"1{NBSP}500,50{NBSP}₽"),
        (150_005, f"1{NBSP}500,05{NBSP}₽"),
        (99_999, f"999,99{NBSP}₽"),
        (100_000, f"1{NBSP}000{NBSP}₽"),
        (123_456_789, f"1{NBSP}234{NBSP}567,89{NBSP}₽"),
        (100_000_000, f"1{NBSP}000{NBSP}000{NBSP}₽"),
        (30_000, f"300{NBSP}₽"),
        (-150_000, f"-1{NBSP}500{NBSP}₽"),
        (-50, f"-0,50{NBSP}₽"),
        (-1, f"-0,01{NBSP}₽"),
    ],
)
def test_format_money_rub(minor: int, text: str) -> None:
    assert format_money_minor(minor) == text
    assert format_money_minor(minor, "RUB") == text


def test_format_money_spec_example() -> None:
    # '1 500 ₽' with U+00A0 as thousands separator and before the symbol (see module docstring)
    assert format_money_minor(150_000) == "1 500 ₽"


@pytest.mark.parametrize(
    ("currency", "text"),
    [
        ("USD", f"12{NBSP}$"),
        ("EUR", f"12{NBSP}€"),
        ("KZT", f"12{NBSP}₸"),
        ("UAH", f"12{NBSP}₴"),
        ("GBP", f"12{NBSP}£"),
        ("rub", f"12{NBSP}₽"),
        (" rub ", f"12{NBSP}₽"),
        ("CHF", f"12{NBSP}CHF"),  # unknown code: printed as is
        ("xyz", f"12{NBSP}xyz"),
    ],
)
def test_format_money_currencies(currency: str, text: str) -> None:
    assert format_money_minor(1200, currency) == text


def test_format_money_never_uses_an_ordinary_space() -> None:
    assert " " not in format_money_minor(123_456_789)
    assert " " not in format_money_minor(123_456_789)


@given(st.integers(min_value=0, max_value=10**11))
@PROP
def test_format_money_agrees_with_babel_ru_locale(minor: int) -> None:
    babel_text = format_currency(Decimal(minor) / 100, "RUB", locale="ru_RU")
    # Babel always prints two decimals; we drop ",00"
    expected = babel_text.replace(f",00{NBSP}", NBSP)
    assert format_money_minor(minor) == expected


@given(st.integers(min_value=-(10**11), max_value=10**11))
@PROP
def test_format_money_roundtrips_to_the_amount(minor: int) -> None:
    text = format_money_minor(minor)
    number = text.removesuffix(f"{NBSP}₽").replace(NBSP, "").replace(",", ".")
    assert Decimal(number) * 100 == minor


# ---------------------------------------------------------------------------
# format_bytes_ru
# ---------------------------------------------------------------------------

KIB, MIB, GIB, TIB = 1024, 1024**2, 1024**3, 1024**4


@pytest.mark.parametrize(
    ("n", "text"),
    [
        (0, f"0{NBSP}Б"),
        (1, f"1{NBSP}Б"),
        (512, f"512{NBSP}Б"),
        (1023, f"1023{NBSP}Б"),
        (KIB, f"1{NBSP}КБ"),
        (1536, f"1,5{NBSP}КБ"),
        (10 * KIB, f"10{NBSP}КБ"),
        (1075, f"1{NBSP}КБ"),  # 1.0498 КБ rounds down to 1,0, trailing ",0" dropped
        (1076, f"1,1{NBSP}КБ"),
        (MIB - 1, f"1{NBSP}МБ"),  # 1023.999 КБ must roll over, not show "1024 КБ"
        (MIB, f"1{NBSP}МБ"),
        (MIB + MIB // 2, f"1,5{NBSP}МБ"),
        (12 * MIB, f"12{NBSP}МБ"),
        (GIB - 1, f"1{NBSP}ГБ"),
        (GIB, f"1{NBSP}ГБ"),
        (int(3.2 * GIB), f"3,2{NBSP}ГБ"),
        (100 * GIB, f"100{NBSP}ГБ"),
        (TIB - 1, f"1{NBSP}ТБ"),
        (TIB, f"1{NBSP}ТБ"),
        (int(2.5 * TIB), f"2,5{NBSP}ТБ"),
        (1500 * TIB, f"1{NBSP}500{NBSP}ТБ"),  # beyond TB stays in TB, thousands grouped
        (-KIB, f"-1{NBSP}КБ"),
        (-512, f"-512{NBSP}Б"),
    ],
)
def test_format_bytes_ru(n: int, text: str) -> None:
    assert format_bytes_ru(n) == text


UNIT_FACTORS = {"Б": 1, "КБ": KIB, "МБ": MIB, "ГБ": GIB, "ТБ": TIB}


@given(st.integers(min_value=0, max_value=10**16))
@PROP
def test_format_bytes_roundtrip_within_rounding(n: int) -> None:
    text = format_bytes_ru(n)
    match = re.fullmatch(rf"([\d{NBSP}]+(?:,\d)?){NBSP}(Б|КБ|МБ|ГБ|ТБ)", text)
    assert match, text
    number = Decimal(match[1].replace(NBSP, "").replace(",", "."))
    factor = UNIT_FACTORS[match[2]]
    assert abs(number * factor - n) <= Decimal(factor) / 20 + 1  # at most half a tenth of the unit
    if match[2] != "ТБ":
        assert number < 1024  # never "1024 КБ"
    if match[2] != "Б":
        assert number >= 1  # a smaller value would have been shown in the unit below


@given(st.integers(min_value=0, max_value=10**15), st.integers(min_value=0, max_value=10**15))
@PROP
def test_format_bytes_is_monotonic_in_the_represented_value(a: int, b: int) -> None:
    def value(n: int) -> Decimal:
        m = re.fullmatch(rf"([\d{NBSP}]+(?:,\d)?){NBSP}(\S+)", format_bytes_ru(n))
        assert m
        return Decimal(m[1].replace(NBSP, "").replace(",", ".")) * UNIT_FACTORS[m[2]]

    lo, hi = sorted((a, b))
    assert value(lo) <= value(hi)


# ---------------------------------------------------------------------------
# days_left_text
# ---------------------------------------------------------------------------

EXPIRES = expiry_ts(date(2026, 10, 5))  # 2026-10-05T20:59:00Z


@pytest.mark.parametrize(
    ("now", "text"),
    [
        # days before the expiry date (noon Moscow time = 09:00Z)
        (utc(2026, 9, 14, 9, 0), "остался 21 день"),
        (utc(2026, 9, 24, 9, 0), "осталось 11 дней"),
        (utc(2026, 9, 25, 9, 0), "осталось 10 дней"),
        (utc(2026, 9, 30, 9, 0), "осталось 5 дней"),
        (utc(2026, 10, 1, 9, 0), "осталось 4 дня"),
        (utc(2026, 10, 2, 9, 0), "осталось 3 дня"),
        (utc(2026, 10, 3, 9, 0), "осталось 2 дня"),
        (utc(2026, 10, 4, 9, 0), "остался 1 день"),
        (utc(2026, 9, 13, 9, 0), "осталось 22 дня"),
        # the expiry day, before the cut
        (utc(2026, 10, 4, 21, 0), "сегодня последний день"),  # 00:00 MSK
        (utc(2026, 10, 5, 6, 0), "сегодня последний день"),
        (utc(2026, 10, 5, 20, 58, 59), "сегодня последний день"),  # one second before the cut
        # the cut moment and the rest of the expiry day: already expired
        (utc(2026, 10, 5, 20, 59, 0), "истёк сегодня"),
        (utc(2026, 10, 5, 20, 59, 30), "истёк сегодня"),
        (utc(2026, 10, 5, 20, 59, 59), "истёк сегодня"),
        # following days
        (utc(2026, 10, 5, 21, 0, 0), "истёк 1 день назад"),
        (utc(2026, 10, 6, 9, 0), "истёк 1 день назад"),
        (utc(2026, 10, 7, 9, 0), "истёк 2 дня назад"),
        (utc(2026, 10, 10, 9, 0), "истёк 5 дней назад"),
        (utc(2026, 10, 16, 9, 0), "истёк 11 дней назад"),
        (utc(2026, 10, 26, 9, 0), "истёк 21 день назад"),
    ],
)
def test_days_left_text(now: int, text: str) -> None:
    assert days_left_text(EXPIRES, now) == text


@pytest.mark.parametrize("now", [0, utc(2026, 10, 5, 9, 0), utc(2099, 1, 1)])
def test_days_left_text_unlimited(now: int) -> None:
    assert days_left_text(None, now) == "бессрочно"


def test_days_left_text_nonstandard_imported_moment_expires_earlier_than_23_59() -> None:
    # imported moment 05.10.2026 03:00 MSK: at 08:00 MSK the access is already off
    imported = utc(2026, 10, 5, 0, 0)
    assert days_left_text(imported, utc(2026, 10, 4, 12, 0)) == "остался 1 день"
    assert (
        days_left_text(imported, utc(2026, 10, 4, 22, 0)) == "сегодня последний день"
    )  # 01:00 MSK
    assert days_left_text(imported, utc(2026, 10, 5, 0, 0)) == "истёк сегодня"
    assert days_left_text(imported, utc(2026, 10, 5, 5, 0)) == "истёк сегодня"
    assert days_left_text(imported, utc(2026, 10, 6, 5, 0)) == "истёк 1 день назад"


@given(st.integers(min_value=EXPIRES - 40 * 86400, max_value=EXPIRES + 40 * 86400))
@PROP
def test_days_left_text_is_consistent_with_the_hard_cut(now: int) -> None:
    text = days_left_text(EXPIRES, now)
    expired = now >= EXPIRES
    assert text.startswith("истёк") is expired
    assert text.startswith(("осталось", "остался", "сегодня")) is not expired
    assert (text == "сегодня последний день") is (
        not expired and now >= EXPIRES - 23 * 3600 - 59 * 60
    )


def test_days_left_text_uses_proper_plurals_for_every_count() -> None:
    for days in range(1, 60):
        now = expiry_ts(date.fromordinal(date(2026, 10, 5).toordinal() - days)) - 12 * 3600
        form = {"one": "день", "few": "дня", "many": "дней"}[reference_form(days)]
        verb = "остался" if reference_form(days) == "one" else "осталось"
        assert days_left_text(EXPIRES, now) == f"{verb} {days} {form}"
        now_after = expiry_ts(date.fromordinal(date(2026, 10, 5).toordinal() + days)) - 12 * 3600
        assert days_left_text(EXPIRES, now_after) == f"истёк {days} {form} назад"
