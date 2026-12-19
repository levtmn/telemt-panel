"""Reminder rule validation, storage, preview and the no-resend guarantees (design 8.3)."""

from __future__ import annotations

from datetime import date, datetime

import pytest
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.models import AuditLog, Notification, Plan, ReminderRule, User
from mtpanel.domain import notify_config as nc
from mtpanel.domain import user_notices as un
from mtpanel.domain.errors import NotFound
from mtpanel.timeutil import MSK
from tests.unit.test_domain_support import make_plan, make_user

ACTOR = "admin:1"


def at(y: int, mo: int, d: int, h: int = 0, mi: int = 0) -> int:
    return int(datetime(y, mo, d, h, mi, tzinfo=MSK).timestamp())


NOW = at(2026, 10, 7, 12, 0)  # the day before the 8th, at the default send time

GOOD: dict[str, object] = {
    "offset_days": -1,
    "send_at_local": "12:00",
    "audience": "user",
    "template_key": "user.reminder",
    "plan_kinds": "paid,trial,free",
    "enabled": True,
}


def check(**changes: object) -> nc.RuleFields:
    return nc.check_rule_fields(**{**GOOD, **changes})  # type: ignore[arg-type]


def errors_of(**changes: object) -> dict[str, str]:
    with pytest.raises(nc.RuleInvalid) as caught:
        check(**changes)
    return caught.value.errors


# --- field validation (pure) ------------------------------------------------------------------


def test_the_default_definition_is_valid_and_canonical() -> None:
    fields = check()
    assert fields == nc.RuleFields(
        -1, "12:00", "user", "user.reminder", ("paid", "trial", "free"), True
    )
    assert fields.plan_kinds_text == "paid,trial,free"


@pytest.mark.parametrize("offset", [-30, -29, -1, 0, 1, 29, 30, "-30", "30", " 5 ", "+3", "007"])
def test_valid_offsets(offset: object) -> None:
    assert check(offset_days=offset).offset_days == int(str(offset))


@pytest.mark.parametrize(
    "offset",
    [-31, 31, 100, -1000, "-31", "31", "", "abc", "1.5", "1e1", None, True, False, [1], "٣"],
)
def test_invalid_offsets(offset: object) -> None:
    assert set(errors_of(offset_days=offset)) == {"offset_days"}


def test_offset_message_names_the_range() -> None:
    assert errors_of(offset_days=31)["offset_days"] == "Смещение должно быть от -30 до 30 дней."


@pytest.mark.parametrize("time_text", ["00:00", "00:01", "08:59", "09:00", "12:00", "21:59"])
def test_valid_times(time_text: str) -> None:
    assert check(send_at_local=time_text).send_at_local == time_text


@pytest.mark.parametrize("time_text", ["22:00", "22:01", "23:00", "23:59"])
def test_times_in_the_quiet_evening_are_refused_because_they_never_fire(time_text: str) -> None:
    message = errors_of(send_at_local=time_text)["send_at_local"]
    assert "тихие часы" in message
    assert time_text in message


@pytest.mark.parametrize(
    "time_text",
    [
        "24:00",
        "25:00",
        "12:60",
        "12:5",
        "9:00",
        "1200",
        "12-00",
        "",
        " 12:00",
        "12:00 ",
        "12:00\n",
        "١٢:٠٠",
        "ab:cd",
        "12:00:00",
        None,
        1200,
        "-1:00",
    ],
)
def test_malformed_times(time_text: object) -> None:
    errors = errors_of(send_at_local=time_text)
    assert set(errors) == {"send_at_local"}
    assert "ЧЧ:ММ" in errors["send_at_local"]


@pytest.mark.parametrize("audience", ["user", "admin"])
def test_audiences(audience: str) -> None:
    key = f"{audience}.{'reminder' if audience == 'user' else 'digest'}"
    assert check(audience=audience, template_key=key).audience == audience


@pytest.mark.parametrize("audience", ["", "USER", "all", None, "user ", 1])
def test_invalid_audience(audience: object) -> None:
    assert "audience" in errors_of(audience=audience)


@pytest.mark.parametrize(
    ("audience", "key", "ok"),
    [
        ("user", "user.reminder", True),
        ("user", "user.expired", False),
        ("user", "user.renewed", False),
        ("user", "admin.digest", False),
        ("admin", "admin.digest", True),
        ("admin", "user.reminder", False),
        ("user", "user.nothing", False),
        ("user", "", False),
        ("user", None, False),
        ("user", "../user.reminder", False),
    ],
)
def test_template_key_must_exist_and_match_the_audience(
    audience: str, key: object, ok: bool
) -> None:
    if ok:
        assert check(audience=audience, template_key=key).template_key == key
    else:
        assert "template_key" in errors_of(audience=audience, template_key=key)


@pytest.mark.parametrize(
    ("kinds", "expected"),
    [
        ("paid", ("paid",)),
        ("free,paid", ("paid", "free")),
        (" trial , paid ", ("paid", "trial")),
        (["free", "trial", "paid"], ("paid", "trial", "free")),
        (("paid", "paid"), ("paid",)),
        ({"trial"}, ("trial",)),
        ("paid,,trial", ("paid", "trial")),
    ],
)
def test_valid_plan_kinds_are_stored_in_canonical_order(
    kinds: object, expected: tuple[str, ...]
) -> None:
    assert check(plan_kinds=kinds).plan_kinds == expected


@pytest.mark.parametrize(
    "kinds", ["", "  ", ",", [], (), "vip", "paid,vip", ["paid", 3], None, 5, "PAID"]
)
def test_invalid_plan_kinds(kinds: object) -> None:
    assert set(errors_of(plan_kinds=kinds)) == {"plan_kinds"}


def test_every_bad_field_is_reported_together() -> None:
    errors = errors_of(
        offset_days=99, send_at_local="25:00", audience="x", template_key="nope", plan_kinds=""
    )
    assert set(errors) == {"offset_days", "send_at_local", "audience", "template_key", "plan_kinds"}


def test_enabled_is_coerced_to_a_bool() -> None:
    assert check(enabled=0).enabled is False
    assert check(enabled="x").enabled is True


# --- labels and warnings ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("offset", "label"),
    [
        (-1, "за 1 день до окончания, 12:00 МСК"),
        (-2, "за 2 дня до окончания, 12:00 МСК"),
        (-5, "за 5 дней до окончания, 12:00 МСК"),
        (-11, "за 11 дней до окончания, 12:00 МСК"),
        (-21, "за 21 день до окончания, 12:00 МСК"),
        (0, "в день окончания, 12:00 МСК"),
        (1, "через 1 день после окончания, 12:00 МСК"),
        (3, "через 3 дня после окончания, 12:00 МСК"),
        (30, "через 30 дней после окончания, 12:00 МСК"),
    ],
)
def test_rule_label(offset: int, label: str) -> None:
    assert nc.rule_label(offset, "12:00") == label


@pytest.mark.parametrize(
    ("offset", "time_text", "audience", "key", "is_default"),
    [
        (-1, "12:00", "user", "user.reminder", True),
        (-2, "12:00", "user", "user.reminder", False),
        (-1, "12:01", "user", "user.reminder", False),
        (-1, "12:00", "admin", "user.reminder", False),
        (-1, "12:00", "user", "user.expired", False),
    ],
)
def test_is_default_rule(
    offset: int, time_text: str, audience: str, key: str, is_default: bool
) -> None:
    assert nc.is_default_rule(offset, time_text, audience, key) is is_default


def test_warnings() -> None:
    assert nc.rule_warnings(check()) == []
    early = nc.rule_warnings(check(send_at_local="08:59"))
    assert len(early) == 1
    assert "09:00" in early[0]
    assert nc.rule_warnings(check(send_at_local="09:00")) == []
    admin = nc.rule_warnings(check(audience="admin", template_key="admin.digest"))
    assert len(admin) == 1
    assert "администратора" in admin[0]


# --- storage ----------------------------------------------------------------------------------


async def audit_rows(session: AsyncSession, action: str) -> list[AuditLog]:
    return list(await session.scalars(select(AuditLog).where(AuditLog.action == action)))


async def make_rule(session: AsyncSession, **changes: object) -> nc.RuleRow:
    return await nc.create_rule(session, actor=ACTOR, fields=check(**changes), now=NOW)


async def test_create_stores_and_audits(session: AsyncSession) -> None:
    row = await make_rule(session, plan_kinds=["free", "paid"])
    assert (row.offset_days, row.send_at_local, row.audience, row.template_key) == (
        -1,
        "12:00",
        "user",
        "user.reminder",
    )
    assert row.plan_kinds == ("paid", "free")
    assert row.enabled
    assert row.is_default
    stored = await session.get(ReminderRule, row.id)
    assert stored is not None
    assert stored.plan_kinds == "paid,free"
    (entry,) = await audit_rows(session, "reminder_rule.create")
    assert (entry.actor, entry.entity_type, entry.entity_id) == (ACTOR, "reminder_rule", row.id)
    assert entry.diff_json is not None
    assert '"offset_days":-1' in entry.diff_json


async def test_list_orders_by_id_and_counts_history(session: AsyncSession) -> None:
    first = await make_rule(session)
    second = await make_rule(session, offset_days=-3)
    plan = await make_plan(session)
    user = await make_user(session, plan, "ivan", expires_on=date(2026, 10, 8), email="i@x.org")
    await un.plan_reminders(session, NOW)
    rows = await nc.list_rules(session)
    assert [r.id for r in rows] == [first.id, second.id]
    assert [r.queued_total for r in rows] == [1, 0]
    assert user.id  # the user exists
    assert (await nc.get_rule(session, first.id)).queued_total == 1


async def test_get_unknown_rule(session: AsyncSession) -> None:
    for bad in (999, 0, -1):
        with pytest.raises(NotFound):
            await nc.get_rule(session, bad)


async def test_overlapping_rules_are_refused(session: AsyncSession) -> None:
    await make_rule(session, plan_kinds="paid,trial")
    # same audience, template and offset, kinds overlap on "trial": the user would be told twice
    with pytest.raises(nc.RuleInvalid) as caught:
        await make_rule(session, plan_kinds="trial,free", send_at_local="15:00")
    assert set(caught.value.errors) == {"offset_days"}
    assert "дважды" in caught.value.errors["offset_days"]
    assert len(await nc.list_rules(session)) == 1
    assert await audit_rows(session, "reminder_rule.create") != []
    assert len(await audit_rows(session, "reminder_rule.create")) == 1


@pytest.mark.parametrize(
    "changes",
    [
        {"plan_kinds": "free"},  # kinds do not overlap
        {"offset_days": -2},
        {"audience": "admin", "template_key": "admin.digest"},
    ],
)
async def test_similar_but_distinct_rules_are_allowed(
    session: AsyncSession, changes: dict[str, object]
) -> None:
    await make_rule(session, plan_kinds="paid,trial")
    await make_rule(session, **changes)
    assert len(await nc.list_rules(session)) == 2


async def test_update_changes_fields_keeps_id_and_audits_before_and_after(
    session: AsyncSession,
) -> None:
    row = await make_rule(session)
    updated = await nc.update_rule(
        session,
        row.id,
        actor=ACTOR,
        fields=check(offset_days=-3, send_at_local="10:30"),
        now=NOW + 5,
    )
    assert updated.id == row.id
    assert (updated.offset_days, updated.send_at_local) == (-3, "10:30")
    assert updated.is_default is False
    (entry,) = await audit_rows(session, "reminder_rule.update")
    assert entry.diff_json is not None
    assert '"before":' in entry.diff_json
    assert '"after":' in entry.diff_json
    assert '"offset_days":-3' in entry.diff_json
    assert '"offset_days":-1' in entry.diff_json


async def test_update_may_keep_its_own_values_without_clashing_with_itself(
    session: AsyncSession,
) -> None:
    row = await make_rule(session)
    await nc.update_rule(session, row.id, actor=ACTOR, fields=check(send_at_local="13:00"), now=NOW)
    other = await make_rule(session, offset_days=-3)
    with pytest.raises(nc.RuleInvalid):  # now it would collide with the first rule
        await nc.update_rule(session, other.id, actor=ACTOR, fields=check(), now=NOW)


async def test_update_of_an_unknown_rule(session: AsyncSession) -> None:
    with pytest.raises(NotFound):
        await nc.update_rule(session, 77, actor=ACTOR, fields=check(), now=NOW)


async def test_switching_the_default_rule_off_needs_confirmation(session: AsyncSession) -> None:
    row = await make_rule(session)
    with pytest.raises(nc.RuleInvalid) as caught:
        await nc.set_rule_enabled(session, row.id, actor=ACTOR, enabled=False, now=NOW)
    assert set(caught.value.errors) == {"enabled"}
    assert "основное правило" in caught.value.errors["enabled"]
    assert (await nc.get_rule(session, row.id)).enabled
    assert await audit_rows(session, "reminder_rule.disable") == []
    with pytest.raises(nc.RuleInvalid):
        await nc.update_rule(session, row.id, actor=ACTOR, fields=check(enabled=False), now=NOW)
    assert await nc.set_rule_enabled(
        session, row.id, actor=ACTOR, enabled=False, now=NOW, confirm=True
    )
    assert not (await nc.get_rule(session, row.id)).enabled
    assert len(await audit_rows(session, "reminder_rule.disable")) == 1


async def test_a_confirmed_edit_may_switch_the_default_off(session: AsyncSession) -> None:
    row = await make_rule(session)
    result = await nc.update_rule(
        session,
        row.id,
        actor=ACTOR,
        fields=check(enabled=False),
        now=NOW,
        confirm_disable_default=True,
    )
    assert result.enabled is False


async def test_enable_and_disable_of_an_ordinary_rule_are_idempotent(session: AsyncSession) -> None:
    row = await make_rule(session, offset_days=-3)
    assert await nc.set_rule_enabled(session, row.id, actor=ACTOR, enabled=False, now=NOW)
    assert not await nc.set_rule_enabled(session, row.id, actor=ACTOR, enabled=False, now=NOW)
    assert await nc.set_rule_enabled(session, row.id, actor=ACTOR, enabled=True, now=NOW)
    assert not await nc.set_rule_enabled(session, row.id, actor=ACTOR, enabled=True, now=NOW)
    assert len(await audit_rows(session, "reminder_rule.disable")) == 1
    assert len(await audit_rows(session, "reminder_rule.enable")) == 1
    with pytest.raises(NotFound):
        await nc.set_rule_enabled(session, 999, actor=ACTOR, enabled=True, now=NOW)


async def test_enabling_the_default_rule_never_needs_confirmation(session: AsyncSession) -> None:
    row = await make_rule(session, enabled=False)
    assert await nc.set_rule_enabled(session, row.id, actor=ACTOR, enabled=True, now=NOW)


async def test_delete_needs_confirmation_for_the_default_rule(session: AsyncSession) -> None:
    row = await make_rule(session)
    with pytest.raises(nc.RuleInvalid):
        await nc.delete_rule(session, row.id, actor=ACTOR, now=NOW)
    assert await session.get(ReminderRule, row.id) is not None
    gone = await nc.delete_rule(session, row.id, actor=ACTOR, now=NOW, confirm=True)
    assert gone.id == row.id
    assert await session.get(ReminderRule, row.id) is None
    (entry,) = await audit_rows(session, "reminder_rule.delete")
    assert entry.entity_id == row.id
    with pytest.raises(NotFound):
        await nc.delete_rule(session, row.id, actor=ACTOR, now=NOW, confirm=True)


async def test_deleting_an_ordinary_rule_needs_no_flag(session: AsyncSession) -> None:
    row = await make_rule(session, offset_days=-3)
    await nc.delete_rule(session, row.id, actor=ACTOR, now=NOW)
    assert await nc.list_rules(session) == []


async def test_deleting_a_rule_keeps_its_notifications(session: AsyncSession) -> None:
    row = await make_rule(session)
    plan = await make_plan(session)
    await make_user(session, plan, "ivan", expires_on=date(2026, 10, 8), email="i@x.org")
    await un.plan_reminders(session, NOW)
    (before,) = list(await session.scalars(select(Notification)))
    await nc.delete_rule(session, row.id, actor=ACTOR, now=NOW, confirm=True)
    (after,) = list(await session.scalars(select(Notification)))
    assert (after.id, after.status, after.body, after.dedup_key) == (
        before.id,
        before.status,
        before.body,
        before.dedup_key,
    )


async def test_a_new_rule_never_reuses_an_id_seen_in_a_dedup_key(session: AsyncSession) -> None:
    row = await make_rule(session)
    plan = await make_plan(session)
    await make_user(session, plan, "ivan", expires_on=date(2026, 10, 8), email="i@x.org")
    await un.plan_reminders(session, NOW)
    await nc.delete_rule(session, row.id, actor=ACTOR, now=NOW, confirm=True)
    # SQLite would hand out the freed id again; the history says it was used
    newer = await make_rule(session)
    assert newer.id > row.id
    assert newer.queued_total == 0


async def test_ids_follow_the_table_when_there_is_no_history(session: AsyncSession) -> None:
    first = await make_rule(session)
    second = await make_rule(session, offset_days=-3)
    third = await make_rule(session, offset_days=-4)
    assert (first.id, second.id, third.id) == (1, 2, 3)


# --- who would be reminded today --------------------------------------------------------------


async def target_world(session: AsyncSession) -> tuple[nc.RuleRow, Plan]:
    rule = await make_rule(session)
    plan = await make_plan(session)
    return rule, plan


async def test_preview_counts_the_users_expiring_tomorrow(session: AsyncSession) -> None:
    rule, plan = await target_world(session)
    for name in ("anna", "boris"):
        await make_user(session, plan, name, expires_on=date(2026, 10, 8), email=f"{name}@x.org")
    await make_user(session, plan, "late", expires_on=date(2026, 10, 9), email="l@x.org")
    await make_user(session, plan, "early", expires_on=date(2026, 10, 7), email="e@x.org")
    result = await nc.preview_targets(session, rule.id, NOW)
    assert result.target_date == date(2026, 10, 8)
    assert (result.total, result.more, result.without_mailbox, result.already_queued) == (
        2,
        0,
        0,
        0,
    )
    assert result.names == ("Anna", "Boris")


async def test_preview_follows_the_offset(session: AsyncSession) -> None:
    rule = await make_rule(session, offset_days=-3)
    plan = await make_plan(session)
    await make_user(session, plan, "three", expires_on=date(2026, 10, 10))
    await make_user(session, plan, "one", expires_on=date(2026, 10, 8))
    result = await nc.preview_targets(session, rule.id, NOW)
    assert result.target_date == date(2026, 10, 10)
    assert result.names == ("Three",)
    after = await make_rule(session, offset_days=2)
    late = await nc.preview_targets(session, after.id, NOW)
    assert late.target_date == date(2026, 10, 5)


async def test_preview_names_are_limited_to_twenty(session: AsyncSession) -> None:
    rule, plan = await target_world(session)
    for i in range(25):
        await make_user(session, plan, f"user{i:02d}", expires_on=date(2026, 10, 8))
    result = await nc.preview_targets(session, rule.id, NOW)
    assert result.total == 25
    assert len(result.names) == nc.PREVIEW_NAMES == 20
    assert result.more == 5
    assert result.names[0] == "User00"
    assert result.names[-1] == "User19"


async def test_preview_skips_inactive_system_other_kinds_and_expired_moments(
    session: AsyncSession,
) -> None:
    rule = await make_rule(session, plan_kinds="paid")
    paid = await make_plan(session)
    free = await make_plan(
        session,
        code="free-1",
        name="Свободный",
        kind="free",
        devices=None,
        period_unit=None,
        period_count=None,
        price_minor=0,
    )
    await make_user(session, paid, "kept", expires_on=date(2026, 10, 8))
    await make_user(session, free, "freebie", expires_on=date(2026, 10, 8))
    off = await make_user(session, paid, "off", expires_on=date(2026, 10, 8))
    system = await make_user(session, paid, "sys", expires_on=date(2026, 10, 8))
    await session.execute(update(User).where(User.id == off.id).values(status="disabled"))
    await session.execute(update(User).where(User.id == system.id).values(is_system=True))
    result = await nc.preview_targets(session, rule.id, NOW)
    assert result.names == ("Kept",)
    assert result.total == 1
    # a rule on the expiry day itself skips an expiry moment that has already passed
    today = await make_rule(session, offset_days=0, plan_kinds="paid", send_at_local="09:00")
    await session.execute(
        update(User).where(User.username == "kept").values(expires_at=at(2026, 10, 8, 0, 10))
    )
    assert (await nc.preview_targets(session, today.id, at(2026, 10, 8, 0, 5))).total == 1
    assert (await nc.preview_targets(session, today.id, at(2026, 10, 8, 0, 10))).total == 0
    assert (await nc.preview_targets(session, today.id, at(2026, 10, 8, 0, 30))).total == 0


async def test_preview_reports_mailboxes_and_what_was_already_queued(session: AsyncSession) -> None:
    rule, plan = await target_world(session)
    await make_user(session, plan, "mail", expires_on=date(2026, 10, 8), email="m@x.org")
    await make_user(session, plan, "nomail", expires_on=date(2026, 10, 8))
    before = await nc.preview_targets(session, rule.id, NOW)
    assert (before.total, before.without_mailbox, before.already_queued) == (2, 1, 0)
    await un.plan_reminders(session, NOW)
    after = await nc.preview_targets(session, rule.id, NOW)
    assert (after.total, after.already_queued) == (2, 2)


async def test_preview_does_not_write(session: AsyncSession) -> None:
    rule, plan = await target_world(session)
    await make_user(session, plan, "mail", expires_on=date(2026, 10, 8), email="m@x.org")
    await nc.preview_targets(session, rule.id, NOW)
    assert await session.scalar(select(func.count()).select_from(Notification)) == 0


async def test_preview_of_an_unknown_rule(session: AsyncSession) -> None:
    with pytest.raises(NotFound):
        await nc.preview_targets(session, 5, NOW)


async def test_preview_agrees_with_the_scheduler(session: AsyncSession) -> None:
    """The preview and ``plan_reminders`` pick the same users (guards a drift between the two)."""
    rule, plan = await target_world(session)
    for i, day in enumerate((7, 8, 8, 9, 8)):
        await make_user(session, plan, f"u{i}", expires_on=date(2026, 10, day), email=f"u{i}@x.org")
    preview = await nc.preview_targets(session, rule.id, NOW)
    report = await un.plan_reminders(session, NOW)
    assert preview.total == report.candidates == 3


# --- changes never re-send --------------------------------------------------------------------


async def snapshot(session: AsyncSession) -> list[tuple[object, ...]]:
    rows = await session.scalars(select(Notification).order_by(Notification.id))
    return [
        (n.id, n.dedup_key, n.status, n.subject, n.body, n.template_key, n.not_before, n.created_at)
        for n in rows
    ]


async def reminder_world(session: AsyncSession) -> nc.RuleRow:
    rule = await make_rule(session)
    plan = await make_plan(session)
    await make_user(session, plan, "ivan", expires_on=date(2026, 10, 8), email="i@x.org")
    return rule


async def test_editing_the_send_time_does_not_send_again(session: AsyncSession) -> None:
    rule = await reminder_world(session)
    first = await un.plan_reminders(session, NOW)
    assert first.queued == 1
    queued = await snapshot(session)
    await nc.update_rule(
        session, rule.id, actor=ACTOR, fields=check(send_at_local="13:00"), now=NOW
    )
    later = await un.plan_reminders(session, at(2026, 10, 7, 13, 5))
    assert (later.queued, later.duplicates) == (0, 1)
    assert await snapshot(session) == queued


async def test_editing_kinds_template_and_offset_back_and_forth_never_duplicates(
    session: AsyncSession,
) -> None:
    rule = await reminder_world(session)
    await un.plan_reminders(session, NOW)
    queued = await snapshot(session)
    steps = [
        check(plan_kinds="paid"),
        check(audience="admin", template_key="admin.digest"),
        check(offset_days=-2),
        check(offset_days=-1, template_key="user.reminder", send_at_local="12:30"),
    ]
    for step, fields in enumerate(steps):
        await nc.update_rule(session, rule.id, actor=ACTOR, fields=fields, now=NOW)
        await un.plan_reminders(session, at(2026, 10, 7, 12, 40 + step))
    assert await snapshot(session) == queued


async def test_disabling_and_enabling_does_not_send_again(session: AsyncSession) -> None:
    rule = await reminder_world(session)
    await un.plan_reminders(session, NOW)
    queued = await snapshot(session)
    await nc.set_rule_enabled(session, rule.id, actor=ACTOR, enabled=False, now=NOW, confirm=True)
    await un.plan_reminders(session, NOW + 60)
    await nc.set_rule_enabled(session, rule.id, actor=ACTOR, enabled=True, now=NOW)
    await un.plan_reminders(session, NOW + 120)
    assert await snapshot(session) == queued


async def test_a_disabled_rule_sends_nothing(session: AsyncSession) -> None:
    rule = await reminder_world(session)
    await nc.set_rule_enabled(session, rule.id, actor=ACTOR, enabled=False, now=NOW, confirm=True)
    assert (await un.plan_reminders(session, NOW)).queued == 0
    assert await snapshot(session) == []


async def test_a_new_rule_produces_reminders_for_the_users_it_covers(session: AsyncSession) -> None:
    await reminder_world(session)
    plan = (await session.scalars(select(Plan))).one()
    await make_user(session, plan, "petr", expires_on=date(2026, 10, 9), email="p@x.org")
    await un.plan_reminders(session, NOW)
    extra = await make_rule(session, offset_days=-2, plan_kinds="paid")
    report = await un.plan_reminders(session, at(2026, 10, 7, 12, 5))
    assert report.queued == 1  # petr: the two-day rule, once
    again = await un.plan_reminders(session, at(2026, 10, 7, 12, 10))
    assert (again.queued, again.duplicates) == (0, 2)
    assert extra.id != 1


async def test_delete_then_recreate_is_a_new_rule_and_reminds_again(session: AsyncSession) -> None:
    """Documented behaviour: only edits and the on/off switch are guaranteed not to re-send."""
    rule = await reminder_world(session)
    await un.plan_reminders(session, NOW)
    await nc.delete_rule(session, rule.id, actor=ACTOR, now=NOW, confirm=True)
    fresh = await make_rule(session)
    assert fresh.id != rule.id
    report = await un.plan_reminders(session, at(2026, 10, 7, 12, 5))
    assert report.queued == 1
    assert await session.scalar(select(func.count()).select_from(Notification)) == 2


async def test_queued_rows_are_not_touched_by_deleting_their_rule(session: AsyncSession) -> None:
    rule = await reminder_world(session)
    await un.plan_reminders(session, NOW)
    queued = await snapshot(session)
    await nc.delete_rule(session, rule.id, actor=ACTOR, now=NOW, confirm=True)
    assert await snapshot(session) == queued
