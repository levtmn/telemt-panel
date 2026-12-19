"""The daily admin digest: selection (Moscow days), formatting, limits, dedup (design 8.2, 8.3)."""

from __future__ import annotations

from datetime import date, datetime, timedelta

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.channels.render import TEMPLATE_VARIABLES, render
from mtpanel.db.models import DeviceOverage, Plan
from mtpanel.domain.outbox import (
    DIGEST_LIST_LIMIT,
    DigestAlert,
    DigestData,
    DigestOverage,
    DigestUser,
    collect_digest,
    digest_context,
    enqueue_digest,
)
from mtpanel.timeutil import MSK, expiry_ts
from tests.unit.test_outbox_support import (
    ADMIN,
    ADMIN_EMAIL_ONLY,
    FAKE_SECRET,
    T0,
    add_alert,
    add_user,
    all_rows,
)

TODAY = date(2026, 10, 7)
DAY_START = int(datetime(2026, 10, 7, 0, 0, tzinfo=MSK).timestamp())
DAY_END = int(datetime(2026, 10, 8, 0, 0, tzinfo=MSK).timestamp())


def at(day: date, hh: int = 23, mm: int = 59, ss: int = 0) -> int:
    return int(datetime(day.year, day.month, day.day, hh, mm, ss, tzinfo=MSK).timestamp())


async def add_plan(session: AsyncSession, name: str = "Платный") -> Plan:
    plan = Plan(
        code=name.lower(),
        name=name,
        kind="paid",
        devices=3,
        period_unit="month",
        period_count=1,
        price_minor=30000,
        created_at=T0,
        updated_at=T0,
    )
    session.add(plan)
    await session.flush()
    return plan


async def add_overage(
    session: AsyncSession,
    user_id: int,
    *,
    devices: int = 4,
    allowed: int = 3,
    ended_at: int | None = None,
) -> DeviceOverage:
    episode = DeviceOverage(
        user_id=user_id,
        started_at=T0 - 1200,
        ended_at=ended_at,
        allowed=allowed,
        max_sustained=devices,
    )
    session.add(episode)
    await session.flush()
    return episode


# --- collect_digest: selection by Moscow day ---------------------------------------------------


async def test_users_are_grouped_by_their_moscow_expiry_day(session: AsyncSession) -> None:
    await add_user(session, "today", expires_at=expiry_ts(TODAY))
    await add_user(session, "tomorrow", expires_at=expiry_ts(TODAY + timedelta(days=1)))
    await add_user(session, "yesterday", expires_at=expiry_ts(TODAY - timedelta(days=1)))
    await add_user(session, "later", expires_at=expiry_ts(TODAY + timedelta(days=2)))
    await add_user(session, "earlier", expires_at=expiry_ts(TODAY - timedelta(days=2)))
    await add_user(session, "unlimited", expires_at=None)
    data = await collect_digest(session, T0)
    assert data.day == TODAY
    assert [u.username for u in data.expiring_today] == ["today"]
    assert [u.username for u in data.expiring_tomorrow] == ["tomorrow"]
    assert [u.username for u in data.expired_yesterday] == ["yesterday"]


@pytest.mark.parametrize(
    ("expires_at", "bucket"),
    [
        (DAY_START - 1, "yesterday"),  # 23:59:59 the day before
        (DAY_START, "today"),  # exactly 00:00 MSK
        (DAY_END - 1, "today"),  # 23:59:59
        (DAY_END, "tomorrow"),  # exactly 00:00 of the next day
        (DAY_END + 86400 - 1, "tomorrow"),
        (DAY_END + 86400, None),
        (DAY_START - 86400, "yesterday"),
        (DAY_START - 86400 - 1, None),
    ],
)
async def test_the_day_boundaries_are_moscow_midnight(
    session: AsyncSession, expires_at: int, bucket: str | None
) -> None:
    await add_user(session, "edge", expires_at=expires_at)
    data = await collect_digest(session, T0)
    found = {
        "today": [u.username for u in data.expiring_today],
        "tomorrow": [u.username for u in data.expiring_tomorrow],
        "yesterday": [u.username for u in data.expired_yesterday],
    }
    for name, usernames in found.items():
        assert usernames == (["edge"] if name == bucket else [])


async def test_the_day_is_the_moscow_day_of_now(session: AsyncSession) -> None:
    # 2026-10-08 01:30 in Moscow is still 2026-10-07 22:30 UTC.
    now = int(datetime(2026, 10, 8, 1, 30, tzinfo=MSK).timestamp())
    await add_user(session, "u", expires_at=expiry_ts(date(2026, 10, 8)))
    data = await collect_digest(session, now)
    assert data.day == date(2026, 10, 8)
    assert [u.username for u in data.expiring_today] == ["u"]


async def test_only_active_non_system_users_count(session: AsyncSession) -> None:
    exp = expiry_ts(TODAY)
    await add_user(session, "active", expires_at=exp)
    await add_user(session, "disabled", status="disabled", expires_at=exp)
    await add_user(session, "deleted", status="deleted", expires_at=exp)
    await add_user(session, "system", is_system=True, expires_at=exp)
    data = await collect_digest(session, T0)
    assert [u.username for u in data.expiring_today] == ["active"]


async def test_a_renewed_user_leaves_the_expired_yesterday_list(session: AsyncSession) -> None:
    user = await add_user(session, "renewed", expires_at=expiry_ts(TODAY - timedelta(days=1)))
    assert [u.username for u in (await collect_digest(session, T0)).expired_yesterday] == [
        "renewed"
    ]
    user.expires_at = expiry_ts(TODAY + timedelta(days=30))
    await session.flush()
    assert (await collect_digest(session, T0)).expired_yesterday == ()


async def test_users_are_ordered_by_expiry_then_name_and_carry_the_plan(
    session: AsyncSession,
) -> None:
    plan = await add_plan(session, "Платный (1 мес)")
    await add_user(session, "zed", display_name="Зед", expires_at=at(TODAY, 20, 0), plan_id=plan.id)
    await add_user(session, "bob", display_name="Боб", expires_at=at(TODAY, 23, 59))
    await add_user(session, "amy", display_name="", expires_at=at(TODAY, 23, 59))
    data = await collect_digest(session, T0)
    assert [(u.username, u.name, u.plan_name) for u in data.expiring_today] == [
        ("zed", "Зед", "Платный (1 мес)"),
        ("amy", "amy", None),  # an empty display name falls back to the username
        ("bob", "Боб", None),
    ]
    assert data.expiring_today[0].expires_at == at(TODAY, 20, 0)


async def test_open_overages_are_listed_closed_ones_are_not(session: AsyncSession) -> None:
    ivan = await add_user(session, "ivan", display_name="Иван")
    anna = await add_user(session, "anna", display_name="Анна")
    await add_overage(session, ivan.id, devices=5, allowed=3)
    await add_overage(session, anna.id, ended_at=T0 - 10)
    await add_overage(session, 99999, devices=2, allowed=1)  # the user row is gone
    data = await collect_digest(session, T0)
    assert [(o.name, o.username, o.devices, o.allowed) for o in data.overages] == [
        ("Иван", "ivan", 5, 3),
        ("user#99999", "99999", 2, 1),
    ]
    assert data.overages[0].started_at == T0 - 1200


async def test_only_firing_alerts_are_listed_most_severe_first(session: AsyncSession) -> None:
    await add_alert(
        session, rule="a", subject_key="1", severity="info", title="инфо", first_at=T0 - 50
    )
    await add_alert(
        session, rule="b", subject_key="1", severity="critical", title="крит 2", first_at=T0 - 40
    )
    await add_alert(
        session, rule="c", subject_key="1", severity="critical", title="крит 1", first_at=T0 - 90
    )
    await add_alert(
        session, rule="d", subject_key="1", severity="warning", title="пред", first_at=T0 - 10
    )
    await add_alert(session, rule="e", subject_key="1", state="resolved", title="решена")
    await add_alert(
        session, rule="f", subject_key="1", state="pending", title="ожидает", fired_at=None
    )
    data = await collect_digest(session, T0)
    assert [a.title for a in data.alerts] == ["крит 1", "крит 2", "пред", "инфо"]


async def test_alert_notes_and_start(session: AsyncSession) -> None:
    await add_alert(session, rule="a", subject_key="1", title="подтверждена", acked_at=T0 - 5)
    await add_alert(
        session, rule="b", subject_key="1", title="заглушена", muted_until=T0 + 1, first_at=T0 - 1
    )
    await add_alert(
        session, rule="c", subject_key="1", title="истёк мьют", muted_until=T0, first_at=T0 - 2
    )
    await add_alert(
        session, rule="d", subject_key="1", title="без fired", fired_at=None, first_at=T0 - 3
    )
    data = await collect_digest(session, T0)
    notes = {a.title: (a.state_note, a.since) for a in data.alerts}
    assert notes["подтверждена"] == ("подтверждена", T0 - 300)
    assert notes["заглушена"][0] == "заглушена"
    assert notes["истёк мьют"][0] == ""  # muted_until == now is no longer muted
    assert notes["без fired"] == ("", T0 - 3)  # falls back to first_at


async def test_an_empty_database_gives_a_quiet_digest(session: AsyncSession) -> None:
    data = await collect_digest(session, T0)
    assert data == DigestData(day=TODAY)
    assert data.is_quiet


# --- digest_context ----------------------------------------------------------------------------


def user(
    name: str = "Иван Петров",
    username: str = "ivan",
    hh: int = 23,
    mm: int = 59,
    plan: str | None = None,
) -> DigestUser:
    return DigestUser(name, username, at(TODAY, hh, mm), plan)


def test_digest_context_lines_and_counts() -> None:
    data = DigestData(
        day=TODAY,
        expiring_today=(user(plan="Платный"), user("Анна", "anna", 20, 0)),
        expiring_tomorrow=(user("Пётр", "petr"),),
        expired_yesterday=(user("Старый", "old"),),
        overages=(DigestOverage("Иван Петров", "ivan", 4, 3, T0 - 1200),),
        alerts=(DigestAlert("critical", "Узел de-1: API не отвечает", T0 - 300),),
    )
    ctx = digest_context(data)
    assert ctx["day_text"] == "7 октября 2026"
    assert ctx["quiet"] is False
    assert ctx["expiring_today"] == [
        "Иван Петров (ivan): 23:59 МСК, тариф «Платный»",
        "Анна (anna): 20:00 МСК",
    ]
    assert ctx["expiring_tomorrow"] == ["Пётр (petr): 23:59 МСК"]
    assert ctx["expired_yesterday"] == ["Старый (old): 23:59 МСК"]
    assert ctx["overages"] == [
        "Иван Петров (ivan): 4 устройства при лимите 3, с 07.10.2026 08:40 МСК"
    ]
    assert ctx["alerts"] == ["[!!] Узел de-1: API не отвечает (с 07.10.2026 08:55 МСК)"]
    assert (ctx["expiring_today_total"], ctx["expiring_tomorrow_total"]) == (2, 1)
    assert (ctx["expired_yesterday_total"], ctx["overages_total"], ctx["alerts_total"]) == (1, 1, 1)
    assert all(
        ctx[f"{n}_more"] == 0
        for n in ("expiring_today", "expiring_tomorrow", "expired_yesterday", "overages", "alerts")
    )
    assert ctx["headline"] == (
        "истекают сегодня: 2; завтра: 1; истекли вчера: 1; "
        "превышений устройств: 1; открытых тревог: 1"
    )


def test_the_context_matches_the_template_contract() -> None:
    assert set(digest_context(DigestData(day=TODAY))) == TEMPLATE_VARIABLES["admin.digest"]


def test_a_quiet_context() -> None:
    ctx = digest_context(DigestData(day=TODAY))
    assert ctx["quiet"] is True
    assert ctx["headline"] == ""
    assert ctx["expiring_today"] == []
    assert ctx["expiring_today_total"] == 0


@pytest.mark.parametrize(
    ("count", "shown", "more"), [(0, 0, 0), (1, 1, 0), (15, 15, 0), (16, 15, 1), (40, 15, 25)]
)
def test_lists_are_cut_at_the_limit(count: int, shown: int, more: int) -> None:
    assert DIGEST_LIST_LIMIT == 15
    users = tuple(user(f"U{i}", f"u{i}") for i in range(count))
    ctx = digest_context(DigestData(day=TODAY, expiring_today=users))
    assert len(ctx["expiring_today"]) == shown
    assert ctx["expiring_today_total"] == count
    assert ctx["expiring_today_more"] == more
    assert ctx["expiring_today"] == [f"U{i} (u{i}): 23:59 МСК" for i in range(shown)]


@pytest.mark.parametrize(
    ("severity", "mark"),
    [("critical", "[!!]"), ("warning", "[!]"), ("info", "[i]"), ("other", "[i]")],
)
def test_alert_lines_use_the_severity_mark(severity: str, mark: str) -> None:
    ctx = digest_context(
        DigestData(day=TODAY, alerts=(DigestAlert(severity, "T", T0 - 300, "подтверждена"),))
    )
    assert ctx["alerts"] == [f"{mark} T (с 07.10.2026 08:55 МСК, подтверждена)"]


@pytest.mark.parametrize(
    ("devices", "word"),
    [(1, "устройство"), (2, "устройства"), (5, "устройств"), (21, "устройство")],
)
def test_overage_lines_pluralise(devices: int, word: str) -> None:
    ctx = digest_context(DigestData(day=TODAY, overages=(DigestOverage("A", "a", devices, 1, T0),)))
    assert ctx["overages"][0].startswith(f"A (a): {devices} {word} при лимите 1")


def test_a_nonstandard_expiry_time_is_shown_as_it_is() -> None:
    ctx = digest_context(DigestData(day=TODAY, expiring_today=(user(hh=14, mm=5),)))
    assert ctx["expiring_today"] == ["Иван Петров (ivan): 14:05 МСК"]


def test_every_context_renders_with_the_default_template() -> None:
    data = DigestData(
        day=TODAY,
        expiring_today=tuple(user(f"U{i}", f"u{i}") for i in range(20)),
        alerts=(DigestAlert("warning", "Диск", T0),),
    )
    subject, body = render("admin.digest", "email", digest_context(data))
    assert subject == "Сводка на 7 октября 2026: истекают сегодня: 20; открытых тревог: 1"
    lines = body.splitlines()
    assert lines[0] == "Сводка на 7 октября 2026"
    assert "Истекают сегодня (20):" in lines
    assert "… и ещё 5" in lines
    assert sum(1 for line in lines if line.startswith("• ")) == 16  # 15 users + 1 alert


# --- enqueue_digest ----------------------------------------------------------------------------


async def test_enqueue_digest_builds_and_queues_the_message(session: AsyncSession) -> None:
    await add_user(session, "ivan", display_name="Иван", expires_at=expiry_ts(TODAY))
    row = await enqueue_digest(session, recipients=ADMIN, now=T0)
    assert row is not None
    assert row.dedup_key == "digest:2026-10-07"
    assert row.template_key == "admin.digest"
    assert (row.channel, row.priority, row.status) == ("tg_admin", 7, "pending")
    assert row.body == (
        "Сводка на 7 октября 2026\n\nИстекают сегодня (1):\n• Иван (ivan): 23:59 МСК"
    )


async def test_the_digest_is_sent_once_per_moscow_day(session: AsyncSession) -> None:
    assert await enqueue_digest(session, recipients=ADMIN, now=T0) is not None
    assert await enqueue_digest(session, recipients=ADMIN, now=T0 + 3600) is None
    next_day = await enqueue_digest(session, recipients=ADMIN, now=T0 + 86400)
    assert next_day is not None
    assert next_day.dedup_key == "digest:2026-10-08"
    # 21:00 UTC is already the next Moscow day.
    late = int(datetime(2026, 10, 9, 0, 5, tzinfo=MSK).timestamp())
    third = await enqueue_digest(session, recipients=ADMIN, now=late)
    assert third is not None
    assert third.dedup_key == "digest:2026-10-09"
    assert len(await all_rows(session)) == 3


async def test_a_quiet_digest_is_still_sent(session: AsyncSession) -> None:
    row = await enqueue_digest(session, recipients=ADMIN, now=T0)
    assert row is not None
    assert (
        row.body
        == "Сводка на 7 октября 2026\n\nНичего срочного: сроков, превышений и открытых тревог нет."
    )


async def test_the_digest_by_email(session: AsyncSession) -> None:
    row = await enqueue_digest(session, recipients=ADMIN_EMAIL_ONLY, now=T0)
    assert row is not None
    assert row.channel == "email_admin"
    assert row.subject == "Сводка на 7 октября 2026"


async def test_the_digest_without_recipients_is_skipped(
    session: AsyncSession, caplog: pytest.LogCaptureFixture
) -> None:
    from mtpanel.domain.outbox import AdminRecipients

    with caplog.at_level("WARNING", logger="mtpanel.domain.outbox"):
        assert await enqueue_digest(session, recipients=AdminRecipients(), now=T0) is None
    assert "no admin recipient" in caplog.text
    assert await all_rows(session) == []


async def test_user_names_with_secrets_are_masked_in_the_digest(session: AsyncSession) -> None:
    await add_user(session, "ivan", display_name=f"ee{FAKE_SECRET}", expires_at=expiry_ts(TODAY))
    row = await enqueue_digest(session, recipients=ADMIN, now=T0)
    assert row is not None
    assert FAKE_SECRET not in row.body + row.context_json
