"""Russian text helpers for the UI, e-mails and bot messages (design sections 3 and 7).

Hand-rolled instead of Babel where that is simpler and fully deterministic: Russian plural rules,
genitive month names, ``dd.mm.yyyy`` timestamps. The output matches Babel's ``ru_RU`` data
(``1 500,50 ₽``) so a template may use either.

Whitespace policy
-----------------
A number must never be separated from its unit by a line break, and thousands groups must not
split. Therefore money and byte sizes use U+00A0 NO-BREAK SPACE both as the thousands separator
and between the number and the unit, exactly what Babel's ``ru_RU`` currency formatting emits.
U+202F NARROW NO-BREAK SPACE (used by some newer CLDR tables) is deliberately *not* produced:
several fonts and e-mail clients render it as a box. Dates and times use ordinary spaces
(``05.10.2026 23:59 МСК``). The minus sign is ASCII ``-``.

All times are shown in Moscow time (МСК); the callers pass UTC epoch seconds.
"""

from __future__ import annotations

from datetime import date, datetime

from mtpanel.timeutil import days_left, msk_dt

__all__ = [
    "MONTHS_GENITIVE",
    "NBSP",
    "count_ru",
    "days_left_text",
    "format_bytes_ru",
    "format_date_ru",
    "format_dt_msk",
    "format_expiry_ru",
    "format_money_minor",
    "plural_ru",
]

NBSP = " "

MONTHS_GENITIVE = (
    "января",
    "февраля",
    "марта",
    "апреля",
    "мая",
    "июня",
    "июля",
    "августа",
    "сентября",
    "октября",
    "ноября",
    "декабря",
)

_DAY_FORMS = ("день", "дня", "дней")
_BYTE_UNITS = ("Б", "КБ", "МБ", "ГБ", "ТБ")
_CURRENCY_SYMBOLS = {
    "RUB": "₽",
    "USD": "$",
    "EUR": "€",
    "KZT": "₸",
    "UAH": "₴",
    "GBP": "£",
    "BYN": "Br",
}
_UNIT_STEP = 1024


def plural_ru(n: int | float, one: str, few: str, many: str) -> str:
    """The noun form that agrees with ``n``: 1 день, 2 дня, 5 дней, 21 день, 11 дней.

    Negative numbers use their absolute value; a non-integral float takes the *few* form
    ("1,5 дня"), the genitive singular Russian uses for fractions.
    """
    if isinstance(n, float) and not n.is_integer():
        return few
    value = abs(int(n))
    last_two = value % 100
    last = value % 10
    if last == 1 and last_two != 11:
        return one
    if 2 <= last <= 4 and not 12 <= last_two <= 14:
        return few
    return many


def count_ru(n: int, one: str, few: str, many: str) -> str:
    """``"3 дня"``: the number followed by the agreeing noun form."""
    return f"{n} {plural_ru(n, one, few, many)}"


def _group_thousands(value: int) -> str:
    return f"{value:,}".replace(",", NBSP)


def format_date_ru(d: date) -> str:
    """``date(2026, 10, 5)`` -> ``'5 октября 2026'``."""
    if isinstance(d, datetime):
        raise TypeError("expected a date, got a datetime; convert it to a Moscow date explicitly")
    return f"{d.day} {MONTHS_GENITIVE[d.month - 1]} {d.year}"


def format_dt_msk(ts: int) -> str:
    """Epoch seconds -> ``'05.10.2026 23:59 МСК'`` (seconds are shown only when non-zero)."""
    dt = msk_dt(ts)
    clock = dt.strftime("%H:%M:%S") if dt.second else dt.strftime("%H:%M")
    return f"{dt:%d.%m.%Y} {clock} МСК"


def format_expiry_ru(expires_at: int | None) -> str:
    """The expiry as the UI shows it: ``'05.10.2026 (23:59 МСК)'`` or ``'бессрочно'``.

    A standard expiry shows ``(23:59 МСК)``; a nonstandard imported moment (design 7.1) shows its
    own exact time in the same place.
    """
    if expires_at is None:
        return "бессрочно"
    dt = msk_dt(expires_at)
    clock = dt.strftime("%H:%M:%S") if dt.second else dt.strftime("%H:%M")
    return f"{dt:%d.%m.%Y} ({clock} МСК)"


def format_money_minor(minor: int, currency: str = "RUB") -> str:
    """Amount in minor units (kopecks) -> ``'1 500 ₽'`` / ``'1 500,50 ₽'``.

    Fractions are shown only when non-zero; the decimal separator is a comma. Thousands groups
    and the gap before the symbol are U+00A0 (see the module docstring). A currency code without
    a known symbol is printed as the code itself (``'12 CHF'``). Every supported currency is
    assumed to have 100 minor units.
    """
    sign = "-" if minor < 0 else ""
    major, fraction = divmod(abs(int(minor)), 100)
    number = _group_thousands(major)
    if fraction:
        number += f",{fraction:02d}"
    symbol = _CURRENCY_SYMBOLS.get(currency.strip().upper(), currency.strip())
    return f"{sign}{number}{NBSP}{symbol}"


def format_bytes_ru(n: int) -> str:
    """Byte count -> ``'512 Б'``, ``'1,5 КБ'``, ``'12 МБ'``, ``'3,2 ГБ'``, ``'1 ТБ'`` (base 1024).

    One decimal place, rounded half up, a trailing ``,0`` is dropped; 1023.96 КБ rolls over to
    ``'1 МБ'``. Sizes beyond terabytes stay in ТБ.
    """
    sign = "-" if n < 0 else ""
    value = abs(int(n))
    if value < _UNIT_STEP:
        return f"{sign}{value}{NBSP}{_BYTE_UNITS[0]}"
    index, unit = 1, _UNIT_STEP
    while index < len(_BYTE_UNITS) - 1 and value >= unit * _UNIT_STEP:
        index += 1
        unit *= _UNIT_STEP
    tenths = (value * 10 + unit // 2) // unit
    if tenths >= _UNIT_STEP * 10 and index < len(_BYTE_UNITS) - 1:
        index += 1
        unit *= _UNIT_STEP
        tenths = (value * 10 + unit // 2) // unit
    whole, frac = divmod(tenths, 10)
    number = _group_thousands(whole) + (f",{frac}" if frac else "")
    return f"{sign}{number}{NBSP}{_BYTE_UNITS[index]}"


def days_left_text(expires_at: int | None, now: int) -> str:
    """Human text for the time left until ``expires_at``.

    * ``None`` -> ``'бессрочно'``;
    * not yet expired: ``'осталось 3 дня'`` (``'остался 1 день'``, ``'остался 21 день'``),
      or ``'сегодня последний день'`` on the expiry date;
    * expired: ``'истёк 2 дня назад'`` or, on the expiry date itself, ``'истёк сегодня'``.

    "Expired" follows the hard cut (``expires_at <= now``), not the calendar: between 23:59:00 and
    midnight of the expiry date, and after a nonstandard imported moment earlier that day, the
    access is already off, so ``'сегодня последний день'`` would be wrong.
    """
    if expires_at is None:
        return "бессрочно"
    days = days_left(expires_at, now)
    if expires_at <= now:
        if days >= 0:  # same calendar day as the (already passed) expiry
            return "истёк сегодня"
        return f"истёк {count_ru(-days, *_DAY_FORMS)} назад"
    if days <= 0:
        return "сегодня последний день"
    verb = "остался" if days % 10 == 1 and days % 100 != 11 else "осталось"
    return f"{verb} {count_ru(days, *_DAY_FORMS)}"
