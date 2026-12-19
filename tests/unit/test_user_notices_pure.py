"""Pure rules of the user messages: quiet hours, send times, plurals, context, delivery choice."""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from mtpanel.db.enums import NotificationChannel
from mtpanel.domain import user_notices as un
from mtpanel.timeutil import MSK, expiry_ts, msk_dt


def at(y: int, mo: int, d: int, h: int = 0, mi: int = 0, s: int = 0) -> int:
    return int(datetime(y, mo, d, h, mi, s, tzinfo=MSK).timestamp())


# --- quiet hours: 22:00:00 (inclusive) .. 09:00:00 (exclusive) ------------------------------------


@pytest.mark.parametrize(
    ("hour", "minute", "second", "quiet"),
    [
        (21, 59, 59, False),
        (22, 0, 0, True),
        (23, 59, 59, True),
        (0, 0, 0, True),
        (8, 59, 59, True),
        (9, 0, 0, False),
        (10, 0, 0, False),
        (12, 0, 0, False),
    ],
)
def test_quiet_hours_boundaries(hour: int, minute: int, second: int, quiet: bool) -> None:
    assert un.in_quiet_hours(at(2026, 10, 7, hour, minute, second)) is quiet


@pytest.mark.parametrize(
    ("given", "expected"),
    [
        (at(2026, 10, 7, 21, 59, 59), at(2026, 10, 7, 21, 59, 59)),
        (at(2026, 10, 7, 22, 0, 0), at(2026, 10, 8, 9, 0, 0)),
        (at(2026, 10, 7, 23, 59, 0), at(2026, 10, 8, 9, 0, 0)),
        (at(2026, 10, 8, 0, 0, 0), at(2026, 10, 8, 9, 0, 0)),
        (at(2026, 10, 8, 8, 59, 59), at(2026, 10, 8, 9, 0, 0)),
        (at(2026, 10, 8, 9, 0, 0), at(2026, 10, 8, 9, 0, 0)),
        (at(2026, 12, 31, 23, 0, 0), at(2027, 1, 1, 9, 0, 0)),  # across a year
    ],
)
def test_defer_quiet(given: int, expected: int) -> None:
    assert un.defer_quiet(given) == expected


@settings(derandomize=True, max_examples=300)
@given(ts=st.integers(min_value=1_700_000_000, max_value=2_100_000_000))
def test_defer_quiet_properties(ts: int) -> None:
    out = un.defer_quiet(ts)
    assert out >= ts
    assert not un.in_quiet_hours(out)
    assert out - ts <= 11 * 3600  # never more than one night
    if not un.in_quiet_hours(ts):
        assert out == ts


# --- next 10:00 --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("given", "expected"),
    [
        (at(2026, 10, 5, 23, 59, 0), at(2026, 10, 6, 10, 0, 0)),  # the standard expiry
        (at(2026, 10, 6, 9, 59, 59), at(2026, 10, 6, 10, 0, 0)),
        (at(2026, 10, 6, 10, 0, 0), at(2026, 10, 6, 10, 0, 0)),  # exactly 10:00 is "at"
        (at(2026, 10, 6, 10, 0, 1), at(2026, 10, 7, 10, 0, 0)),
        (at(2026, 10, 6, 0, 0, 0), at(2026, 10, 6, 10, 0, 0)),
    ],
)
def test_next_ten_oclock(given: int, expected: int) -> None:
    assert un.next_ten_oclock(given) == expected


def test_expired_not_before_standard_expiry_is_next_morning_ten() -> None:
    exp = at(2026, 10, 5, 23, 59, 0)
    assert exp == expiry_ts(datetime(2026, 10, 5).date())
    assert un.expired_not_before(exp, exp + 1) == at(2026, 10, 6, 10, 0, 0)


def test_expired_not_before_late_cut_is_not_in_the_past_or_the_night() -> None:
    exp = at(2026, 10, 5, 23, 59, 0)
    assert un.expired_not_before(exp, at(2026, 10, 6, 11, 0, 0)) == at(2026, 10, 6, 11, 0, 0)
    assert un.expired_not_before(exp, at(2026, 10, 6, 22, 0, 0)) == at(2026, 10, 7, 9, 0, 0)
    assert un.expired_not_before(exp, at(2026, 10, 6, 21, 59, 59)) == at(2026, 10, 6, 21, 59, 59)


def test_expired_not_before_nonstandard_expiry_in_the_morning() -> None:
    exp = at(2026, 10, 5, 8, 30, 0)
    assert un.expired_not_before(exp, exp) == at(2026, 10, 5, 10, 0, 0)


# --- Russian plurals ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("n", "word"),
    [
        (0, "дней"),
        (1, "день"),
        (2, "дня"),
        (3, "дня"),
        (4, "дня"),
        (5, "дней"),
        (10, "дней"),
        (11, "дней"),
        (12, "дней"),
        (14, "дней"),
        (15, "дней"),
        (21, "день"),
        (22, "дня"),
        (25, "дней"),
        (100, "дней"),
        (101, "день"),
        (111, "дней"),
        (112, "дней"),
        (-1, "день"),
    ],
)
def test_days_word(n: int, word: str) -> None:
    assert un.days_word(n) == word


# --- the template context -------------------------------------------------------------------------


def test_user_context_for_a_standard_expiry() -> None:
    exp = at(2026, 10, 5, 23, 59, 0)
    ctx = un.user_context(
        username="ivan",
        display_name="Иван Петров",
        expires_at=exp,
        now=at(2026, 10, 4, 12, 0, 0),
        plan_name="Платный",
        plan_price_minor=30000,
        admin_contact="@admin",
        amount_minor=30000,
    )
    assert ctx["name"] == "Иван Петров"
    assert ctx["username"] == "ivan"
    assert ctx["expires_date"] == "05.10.2026"
    assert ctx["expires_human"] == "05.10.2026 (23:59 МСК)"
    assert ctx["days_left"] == 1
    assert ctx["days_word"] == "день"
    assert ctx["plan_name"] == "Платный"
    assert ctx["plan_price"] == "300 ₽"
    assert ctx["amount"] == "300 ₽"
    assert ctx["admin_contact"] == "@admin"
    assert ctx["links"] == []
    assert ctx["bot_link"] == ""
    assert ctx["reason"] == ""


def test_user_context_defines_every_documented_variable() -> None:
    from mtpanel.channels.render import USER_VARIABLES

    ctx = un.user_context(username="u", display_name=None, expires_at=None, now=0)
    assert set(USER_VARIABLES) <= set(ctx)


def test_user_context_name_falls_back_to_the_username() -> None:
    for display in (None, "", "   "):
        ctx = un.user_context(username="ivan", display_name=display, expires_at=None, now=0)
        assert ctx["name"] == "ivan"


def test_user_context_without_expiry_and_plan() -> None:
    ctx = un.user_context(username="u", display_name="U", expires_at=None, now=1_800_000_000)
    assert ctx["expires_date"] == "бессрочно"
    assert ctx["expires_human"] == "бессрочно"
    assert ctx["plan_name"] == ""
    assert ctx["plan_price"] == ""
    assert ctx["amount"] == ""


def test_user_context_nonstandard_expiry_shows_its_own_time() -> None:
    exp = at(2026, 10, 5, 8, 30, 0)
    ctx = un.user_context(username="u", display_name="U", expires_at=exp, now=exp - 3600)
    assert ctx["expires_human"] == "05.10.2026 (08:30 МСК)"
    assert ctx["expires_date"] == "05.10.2026"


@pytest.mark.parametrize(
    ("now_args", "left", "word"),
    [
        ((2026, 10, 5, 0, 0, 0), 0, "дней"),  # the expiry day itself
        ((2026, 10, 5, 23, 59, 0), 0, "дней"),
        ((2026, 10, 6, 0, 0, 0), -1, "день"),  # the next Moscow day
        ((2026, 10, 4, 23, 59, 59), 1, "день"),
        ((2026, 10, 3, 12, 0, 0), 2, "дня"),
        ((2026, 9, 30, 12, 0, 0), 5, "дней"),
    ],
)
def test_days_left_is_a_moscow_date_difference(
    now_args: tuple[int, ...], left: int, word: str
) -> None:
    exp = at(2026, 10, 5, 23, 59, 0)
    ctx = un.user_context(username="u", display_name="U", expires_at=exp, now=at(*now_args))
    assert (ctx["days_left"], ctx["days_word"]) == (left, word)


def test_the_context_holds_no_link_or_secret_field() -> None:
    ctx = un.user_context(username="u", display_name="U", expires_at=10, now=0)
    assert "secret" not in ctx
    assert ctx["links"] == []


# --- delivery choice ------------------------------------------------------------------------------


def test_delivery_to_an_email() -> None:
    d = un.resolve_delivery("user@example.com", True)
    assert (d.channel, d.recipient, d.suppress_reason, d.suppressed) == (
        NotificationChannel.EMAIL_USER,
        "user@example.com",
        None,
        False,
    )


def test_delivery_trims_the_address() -> None:
    assert un.resolve_delivery("  user@example.com ", True).recipient == "user@example.com"


@pytest.mark.parametrize("email", [None, "", "   "])
def test_delivery_without_an_address_is_suppressed(email: str | None) -> None:
    d = un.resolve_delivery(email, True)
    assert d.suppressed
    assert d.recipient == ""
    assert d.suppress_reason == "у пользователя не указана почта"


def test_delivery_with_the_switch_off_is_suppressed() -> None:
    d = un.resolve_delivery("user@example.com", False)
    assert d.suppressed
    assert d.suppress_reason == "почтовые уведомления отключены у пользователя"


def test_delivery_no_address_beats_the_switch() -> None:
    assert un.resolve_delivery(None, False).suppress_reason == "у пользователя не указана почта"


@pytest.mark.parametrize(
    "email",
    [
        "no-at-sign",
        "a@@b.c",
        "@b.c",
        "a@",
        "a b@c.d",
        "a@b.c\r\nBcc: x@y.z",
        "a@b.c,d@e.f",
        "a" * 250 + "@b.cd",
    ],
)
def test_delivery_rejects_a_malformed_address(email: str) -> None:
    d = un.resolve_delivery(email, True)
    assert d.suppressed
    assert d.suppress_reason == "адрес почты пользователя некорректен"


# --- rule parsing ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [("12:00", (12, 0)), ("00:00", (0, 0)), ("23:59", (23, 59)), (" 09:05 ", (9, 5))],
)
def test_parse_send_at(text: str, expected: tuple[int, int]) -> None:
    assert un.parse_send_at(text) == expected


@pytest.mark.parametrize("text", ["24:00", "12:60", "9:00", "12", "", "12:00:00", "ab:cd", "-1:00"])
def test_parse_send_at_rejects(text: str) -> None:
    with pytest.raises(ValueError, match="HH:MM"):
        un.parse_send_at(text)


def test_parse_plan_kinds() -> None:
    assert un.parse_plan_kinds("paid,trial,free") == {"paid", "trial", "free"}
    assert un.parse_plan_kinds(" paid , bogus ") == {"paid"}
    assert un.parse_plan_kinds("") == frozenset()


# --- reminder_due: the truth table of design 8.3 -----------------------------------------------


def rule(**kw: object) -> un.ReminderRuleSpec:
    fields: dict[str, object] = {
        "id": 1,
        "offset_days": -1,
        "send_at": (12, 0),
        "plan_kinds": frozenset({"paid", "trial", "free"}),
        "template_key": "user.reminder",
    }
    fields.update(kw)
    return un.ReminderRuleSpec(**fields)  # type: ignore[arg-type]


EXP = at(2026, 10, 5, 23, 59, 0)  # expires on the 5th


@pytest.mark.parametrize(
    ("now", "due"),
    [
        (at(2026, 10, 3, 12, 0, 0), False),  # two days before
        (at(2026, 10, 4, 11, 59, 59), False),  # the day before, one second before send_at
        (at(2026, 10, 4, 12, 0, 0), True),  # exactly send_at
        (at(2026, 10, 4, 18, 30, 0), True),  # a missed window is sent late the same day
        (at(2026, 10, 4, 21, 59, 59), True),  # last second before the quiet hours
        (at(2026, 10, 4, 22, 0, 0), False),  # quiet hours: not sent, and the day then passes
        (at(2026, 10, 4, 23, 59, 59), False),
        (at(2026, 10, 5, 0, 0, 0), False),  # the day has passed: skipped
        (at(2026, 10, 5, 12, 0, 0), False),
    ],
)
def test_reminder_due_one_day_before(now: int, due: bool) -> None:
    assert un.reminder_due(rule(), EXP, "paid", now) is due


@pytest.mark.parametrize(
    ("offset", "now", "due"),
    [
        (0, at(2026, 10, 5, 12, 0, 0), True),  # on the expiry day
        (0, at(2026, 10, 4, 12, 0, 0), False),
        (-3, at(2026, 10, 2, 12, 0, 0), True),
        (-3, at(2026, 10, 3, 12, 0, 0), False),
        (1, at(2026, 10, 6, 12, 0, 0), True),  # a day after (the cut leaves status active)
        (1, at(2026, 10, 5, 12, 0, 0), False),
    ],
)
def test_reminder_due_other_offsets(offset: int, now: int, due: bool) -> None:
    assert un.reminder_due(rule(offset_days=offset), EXP, "paid", now) is due


def test_reminder_due_early_send_time_waits_for_the_end_of_the_quiet_hours() -> None:
    early = rule(send_at=(7, 0))
    assert not un.reminder_due(early, EXP, "paid", at(2026, 10, 4, 8, 59, 59))
    assert un.reminder_due(early, EXP, "paid", at(2026, 10, 4, 9, 0, 0))
    assert not un.reminder_due(early, EXP, "paid", at(2026, 10, 4, 6, 59, 59))


def test_reminder_due_late_send_time_inside_the_quiet_hours_never_fires() -> None:
    late = rule(send_at=(23, 0))
    for h in range(24):
        assert not un.reminder_due(late, EXP, "paid", at(2026, 10, 4, h, 30, 0))


@pytest.mark.parametrize(
    ("kinds", "kind", "due"),
    [
        ({"paid"}, "paid", True),
        ({"paid"}, "trial", False),
        ({"paid", "trial", "free"}, "free", True),
        ({"paid"}, None, False),
        (set(), "paid", False),
    ],
)
def test_reminder_due_plan_kinds(kinds: set[str], kind: str | None, due: bool) -> None:
    r = rule(plan_kinds=frozenset(kinds))
    assert un.reminder_due(r, EXP, kind, at(2026, 10, 4, 13, 0, 0)) is due


def test_reminder_due_needs_an_expiry() -> None:
    assert not un.reminder_due(rule(), None, "paid", at(2026, 10, 4, 13, 0, 0))


def test_reminder_due_disabled_or_admin_audience() -> None:
    now = at(2026, 10, 4, 13, 0, 0)
    assert not un.reminder_due(rule(enabled=False), EXP, "paid", now)
    assert not un.reminder_due(rule(audience="admin"), EXP, "paid", now)


def test_reminder_due_uses_the_moscow_date_not_utc() -> None:
    # 2026-10-04 21:30 UTC is already the 5th in Moscow (00:30): the window of the 4th has passed
    now = at(2026, 10, 5, 0, 30, 0)
    assert msk_dt(now).day == 5
    assert not un.reminder_due(rule(), EXP, "paid", now)


@pytest.mark.parametrize("offset", [999_999, 10**9, -999_999_999])
def test_reminder_target_date_out_of_range_is_none(offset: int) -> None:
    assert un.reminder_target_date(rule(offset_days=offset), at(2026, 10, 4, 12)) is None
    assert not un.reminder_due(rule(offset_days=offset), EXP, "paid", at(2026, 10, 4, 13))


def test_reminder_target_date_is_today_minus_the_offset() -> None:
    from datetime import date

    now = at(2026, 10, 4, 12)
    assert un.reminder_target_date(rule(offset_days=-1), now) == date(2026, 10, 5)
    assert un.reminder_target_date(rule(offset_days=0), now) == date(2026, 10, 4)
    assert un.reminder_target_date(rule(offset_days=2), now) == date(2026, 10, 2)


@settings(derandomize=True, max_examples=200)
@given(
    exp_day=st.integers(min_value=0, max_value=400),
    offset=st.integers(min_value=-5, max_value=3),
    now_offset=st.integers(min_value=0, max_value=86400 * 8),
)
def test_reminder_due_at_most_one_day_per_expiry(
    exp_day: int, offset: int, now_offset: int
) -> None:
    """For a fixed expiry, the days on which a reminder is due are exactly one calendar day."""
    base = at(2026, 1, 1, 0, 0, 0)
    exp = base + exp_day * 86400 + 23 * 3600 + 59 * 60
    r = rule(offset_days=offset)
    due_days = set()
    for step in range(0, 86400 * 8, 3600 * 5):
        t = base + exp_day * 86400 - 5 * 86400 + step
        if un.reminder_due(r, exp, "paid", t):
            due_days.add(msk_dt(t).date())
    assert len(due_days) <= 1
    t = base + exp_day * 86400 - 5 * 86400 + now_offset
    if un.reminder_due(r, exp, "paid", t):
        # a reminder is only ever due on the date expiry_date + offset
        assert msk_dt(exp).date() + timedelta(days=offset) == msk_dt(t).date()


def test_dedup_key_format() -> None:
    assert un.reminder_dedup_key(3, 17, 1_800_000_000) == "rem:3:17:1800000000"
