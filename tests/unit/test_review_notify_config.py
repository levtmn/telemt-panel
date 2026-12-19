"""Review of the template editor and the reminder rules: sandbox and send safety.

Every test here fails on the first implementation of ``mtpanel.domain.notify_config``: a text that
passed validation but printed a Python object, divided by zero for one user, or a rule whose
template said "your term is over" to a user whose term was running.
"""

from __future__ import annotations

import time
from datetime import date, datetime

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.channels.render import MAX_TEMPLATE_CHARS
from mtpanel.db.engine import write_tx
from mtpanel.db.models import Notification, Plan
from mtpanel.domain import notify_config as nc
from mtpanel.domain import user_notices as un
from mtpanel.domain.outbox import run_sender_once
from mtpanel.timeutil import MSK, FakeClock
from mtpanel.worker.reminders import ReminderLoop
from tests.unit.test_domain_support import make_plan, make_user
from tests.unit.test_outbox_support import FakeChannel

ACTOR = "admin:1"


def at(y: int, mo: int, d: int, h: int = 0, mi: int = 0) -> int:
    return int(datetime(y, mo, d, h, mi, tzinfo=MSK).timestamp())


NOW = at(2026, 10, 7, 12, 0)


def problems(body: str, *, key: str = "user.reminder", channel: str = "email") -> list[str]:
    subject = "Напоминание" if channel == "email" else None
    return nc.validate_template_text(key, channel, subject, body)


# --- printing Python objects instead of data -------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        "{{ name.upper }}",
        "{{ name.format }}",
        "{{ name.title }} привет",
        "{% for l in links %}{{ l.items }}{% endfor %} текст",
        "{% for l in links %}{{ l.keys }}{% endfor %} текст",
        "{{ links[0]['items'] }} текст",
        "{{ name['upper'] }} текст",
        "{{ username.__class__ }}",
        "{% for l in links %}{{ loop }}{% endfor %} текст",
        "{{ links }} текст",
        "{{ links|first }} текст",
    ],
)
def test_a_text_that_prints_a_python_object_is_refused(body: str) -> None:
    found = problems(body)
    assert found, body
    assert all("0x" not in line for line in found)


@pytest.mark.parametrize(
    "body",
    [
        "{% for l in links %}{{ l.label }}: {{ l.url }} / {{ l['https_url'] }}{% endfor %}"
        " {{ name }}",
        "{% for l in links %}{{ loop.index }}/{{ loop.length }} {{ l.url }}{% endfor %} {{ name }}",
        "{% for l in links %}{% if loop.first %}первая{% endif %}{% if loop.last %}и всё{% endif %}"
        "{% endfor %} {{ name }}",
        "{{ links|length }} {{ name|upper }}",
        "{{ name }}",
    ],
)
def test_reading_link_fields_and_loop_members_is_fine(body: str) -> None:
    assert problems(body) == []


def test_an_admin_list_cannot_be_printed_whole() -> None:
    found = problems("x {{ details_lines }}", key="admin.alert_fired", channel="telegram")
    assert found
    assert "details_lines" in found[0]


def test_an_admin_list_is_fine_in_a_loop() -> None:
    body = "x {% for line in details_lines %}{{ loop.index }}. {{ line }}\n{% endfor %}"
    assert problems(body, key="admin.alert_fired", channel="telegram") == []


# --- passes on the sample, fails for some real user ---------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        "x {{ 10 // (days_left - 3) }}",
        "x {{ 10 / (days_left - 3) }}",
        "x {{ days_left % (days_left - 3) }}",
        "x {{ 10 // (days_left + 31) }}",  # -31: the lower end of the sweep
        "x {{ 10 // (days_left - 31) }}",  # 31: the upper end of the sweep
        "x {{ 10 // (days_left - 30) }}",
        "x {{ 10 // (days_left + 30) }}",
        "x {% if days_left > 1 %}{{ links[0].url }}{% endif %}",
        "x {{ name[3] }}",
        "x {{ plan_name[0] }}",
        "x {{ links|first }}",
    ],
)
def test_a_text_that_breaks_for_some_real_data_is_refused(body: str) -> None:
    assert problems(body) != [], body


@pytest.mark.parametrize(
    "body",
    [
        "x {{ 10 // (days_left - 32) }}",  # past the sweep: reminders reach -30..30 days
        "x {{ 10 // (days_left + 32) }}",
        "x {{ days_left }} {{ days_word }}{% if days_left > 1 %}!{% endif %}",
        "x {% if links %}{{ links[0].url }}{% endif %}",
        "x {% if plan_name %}{{ plan_name[0] }}{% endif %}",
    ],
)
def test_guarded_or_out_of_range_texts_are_fine(body: str) -> None:
    assert problems(body) == [], body


def test_the_zero_division_message_says_what_is_wrong() -> None:
    (message,) = problems("x {{ 10 // (days_left - 3) }}")
    assert "делит на ноль" in message


def test_an_admin_text_that_needs_a_line_the_alert_does_not_have_is_refused() -> None:
    found = problems("x {{ details_lines[1] }}", key="admin.alert_fired", channel="telegram")
    assert found
    guarded = "x {% if details_lines|length > 1 %}{{ details_lines[1] }}{% endif %}"
    assert problems(guarded, key="admin.alert_fired", channel="telegram") == []


def test_a_flag_flipped_by_the_producer_cannot_break_an_admin_text() -> None:
    # escalated is False in the sample and True for a grown overage
    body = "x {{ name }} {% if escalated %}{{ 1 // 0 }}{% endif %}"
    assert problems(body, key="admin.device_over", channel="telegram") != []


def test_the_sweep_is_cheap_enough_for_a_request() -> None:
    started = time.perf_counter()
    for _ in range(5):
        assert problems("Здравствуйте, {{ name }}! Осталось {{ days_left }} {{ days_word }}.") == []
    assert time.perf_counter() - started < 5.0


# --- text hygiene ------------------------------------------------------------------------------


@pytest.mark.parametrize("char", ["‪", "‫", "‬", "‭", "‮", "⁦", "⁩"])
def test_bidi_controls_are_refused_in_body_and_subject(char: str) -> None:
    assert problems(f"Привет {char}{{{{ name }}}}") != []
    assert nc.validate_template_text("user.reminder", "email", f"Тема {char}", "Привет") != []


@pytest.mark.parametrize("char", ["‍", "‎", "‏"])
def test_joiners_and_direction_marks_stay_allowed(char: str) -> None:
    assert problems(f"Привет {char}{{{{ name }}}}") == []


def test_a_huge_text_is_refused_at_once_with_one_message() -> None:
    started = time.perf_counter()
    found = nc.validate_template_text(
        "user.reminder", "email", "Тема", "a:" * (MAX_TEMPLATE_CHARS * 20)
    )
    assert len(found) == 1
    assert str(MAX_TEMPLATE_CHARS) in found[0]
    assert time.perf_counter() - started < 1.0


def test_a_huge_subject_is_refused_at_once() -> None:
    found = nc.validate_template_text(
        "user.reminder", "email", "т" * (MAX_TEMPLATE_CHARS * 3), "Привет"
    )
    assert len(found) == 1


def test_a_body_just_over_the_limit_gets_only_the_length_message() -> None:
    found = problems("a" * (MAX_TEMPLATE_CHARS + 1))
    assert found == [f"Текст сообщения слишком длинный: не более {MAX_TEMPLATE_CHARS} символов."]


@settings(derandomize=True, max_examples=60, deadline=None)
@given(st.text(max_size=300))
def test_property_validation_and_preview_of_any_text_never_raise(text: str) -> None:
    for key, channel in (("user.reminder", "email"), ("admin.digest", "telegram")):
        found = nc.validate_template_text(key, channel, "Тема", text)
        assert isinstance(found, list)
        preview = nc.build_preview(key, channel, "Тема", text)
        assert preview.ok == (not found)


# --- reminder rules: only the reminder is a reminder --------------------------------------------


@pytest.mark.parametrize("key", ["user.expired", "user.renewed"])
def test_a_user_rule_cannot_use_the_expired_or_renewed_message(key: str) -> None:
    with pytest.raises(nc.RuleInvalid) as caught:
        nc.check_rule_fields(
            offset_days=-1,
            send_at_local="12:00",
            audience="user",
            template_key=key,
            plan_kinds="paid",
        )
    assert set(caught.value.errors) == {"template_key"}
    assert "user.reminder" in caught.value.errors["template_key"]


def test_the_user_reminder_and_every_admin_template_stay_valid_for_their_audience() -> None:
    nc.check_rule_fields(
        offset_days=0,
        send_at_local="12:00",
        audience="user",
        template_key="user.reminder",
        plan_kinds="paid",
    )
    for key in nc.TEMPLATE_CHANNELS:
        if key.startswith("admin."):
            nc.check_rule_fields(
                offset_days=0,
                send_at_local="12:00",
                audience="admin",
                template_key=key,
                plan_kinds="paid",
            )


def test_a_stored_rule_with_a_wrong_template_gets_a_warning() -> None:
    fields = nc.RuleFields(-1, "12:00", "user", "user.renewed", ("paid",), True)
    notes = nc.rule_warnings(fields)
    assert any("user.reminder" in note for note in notes)
    ok = nc.RuleFields(-1, "12:00", "user", "user.reminder", ("paid",), True)
    assert nc.rule_warnings(ok) == []


@pytest.mark.parametrize(
    ("time_text", "warned"),
    [("21:49", False), ("21:50", False), ("21:51", True), ("21:59", True), ("12:00", False)],
)
def test_a_time_just_before_the_quiet_hours_warns_about_a_missed_window(
    time_text: str, warned: bool
) -> None:
    fields = nc.RuleFields(-1, time_text, "user", "user.reminder", ("paid",), True)
    notes = nc.rule_warnings(fields)
    assert any("упирается" in note for note in notes) is warned


def test_the_morning_quiet_warning_and_the_evening_one_do_not_overlap() -> None:
    notes = nc.rule_warnings(nc.RuleFields(-1, "08:59", "user", "user.reminder", ("paid",), True))
    assert len(notes) == 1
    assert "тихие часы" in notes[0]


# --- the worker, the sender and a restart: one message per user --------------------------------


SM = async_sessionmaker[AsyncSession]


async def count_notifications(sm: SM) -> int:
    async with sm() as session:
        return int(await session.scalar(select(func.count()).select_from(Notification)) or 0)


async def test_edits_switches_and_restarts_send_exactly_one_message(sessionmaker: SM) -> None:
    """Real loop + real sender + FakeClock: nothing a rule edit does produces a second message."""
    clock = FakeClock(NOW)
    channel = FakeChannel()
    channels = {"email_user": channel}
    async with write_tx(sessionmaker) as session:
        await un.ensure_default_reminder_rules(session)
        plan = await make_plan(session)
        await make_user(session, plan, "ivan", expires_on=date(2026, 10, 8), email="i@x.org")
        await make_user(session, plan, "anna", expires_on=date(2026, 10, 8), email="a@x.org")
    rule_id = 1

    async def cycle() -> None:
        clock.advance(300)
        await ReminderLoop(sessionmaker, clock).step()  # a fresh loop: a restarted worker
        await run_sender_once(sessionmaker, channels, clock)

    clock.advance(-300)
    await cycle()
    assert len(channel.sent) == 2

    async def change(coro_factory) -> None:  # type: ignore[no-untyped-def]
        async with write_tx(sessionmaker) as session:
            await coro_factory(session)

    def fields(**changes: object) -> nc.RuleFields:
        base: dict[str, object] = {
            "offset_days": -1,
            "send_at_local": "12:00",
            "audience": "user",
            "template_key": "user.reminder",
            "plan_kinds": "paid,trial,free",
            "enabled": True,
        }
        return nc.check_rule_fields(**{**base, **changes})  # type: ignore[arg-type]

    steps = [
        lambda s: nc.update_rule(
            s, rule_id, actor=ACTOR, fields=fields(send_at_local="12:30"), now=NOW
        ),
        lambda s: nc.update_rule(
            s, rule_id, actor=ACTOR, fields=fields(plan_kinds="free"), now=NOW
        ),
        lambda s: nc.update_rule(
            s, rule_id, actor=ACTOR, fields=fields(plan_kinds="paid"), now=NOW
        ),
        lambda s: nc.set_rule_enabled(
            s, rule_id, actor=ACTOR, enabled=False, now=NOW, confirm=True
        ),
        lambda s: nc.set_rule_enabled(s, rule_id, actor=ACTOR, enabled=True, now=NOW),
        lambda s: nc.update_rule(s, rule_id, actor=ACTOR, fields=fields(offset_days=-2), now=NOW),
        lambda s: nc.update_rule(s, rule_id, actor=ACTOR, fields=fields(offset_days=-1), now=NOW),
    ]
    for step in steps:
        await change(step)
        await cycle()
        await cycle()
    assert len(channel.sent) == 2
    assert await count_notifications(sessionmaker) == 2

    await change(lambda s: nc.delete_rule(s, rule_id, actor=ACTOR, now=NOW, confirm=True))
    await cycle()
    assert len(channel.sent) == 2
    assert await count_notifications(sessionmaker) == 2


async def test_the_preview_and_the_scheduler_pick_the_same_users_at_every_offset(
    session: AsyncSession,
) -> None:
    plan = await make_plan(session)
    for index, day in enumerate((5, 6, 7, 7, 8, 9, 9, 9, 10, 12)):
        await make_user(session, plan, f"u{index}", expires_on=date(2026, 10, day), email="u@x.org")
    for offset in (-2, -1, 0, 1, 2):
        row = await nc.create_rule(
            session,
            actor=ACTOR,
            fields=nc.check_rule_fields(
                offset_days=offset,
                send_at_local="12:00",
                audience="user",
                template_key="user.reminder",
                plan_kinds="paid,trial,free",
            ),
            now=NOW,
        )
        preview = await nc.preview_targets(session, row.id, NOW)
        before = await session.scalar(select(func.count()).select_from(Notification)) or 0
        await un.plan_reminders(session, NOW)
        after = await session.scalar(select(func.count()).select_from(Notification)) or 0
        created = int(after) - int(before)
        # the other rules of this loop already queued their own users: count only this rule's
        mine = await session.scalar(
            select(func.count())
            .select_from(Notification)
            .where(Notification.dedup_key.like(f"rem:{row.id}:%"))
        )
        assert mine == preview.total, offset
        assert created >= preview.total
    assert (await session.scalars(select(Plan.id))).first() == plan.id
