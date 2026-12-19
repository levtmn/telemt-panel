"""The Telegram side of a user: ids, the e-mail code flow, links and the status card (T11)."""

# ruff: noqa: PT018

from __future__ import annotations

import json
from datetime import date
from typing import Any

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.models import AuditLog, Notification, Plan, TelegramLinkCode, User
from mtpanel.domain import telegram_users as tg
from mtpanel.domain import users as users_domain
from mtpanel.domain.errors import Conflict, Forbidden, NotFound, ValidationError
from tests.unit.test_domain_support import (
    SECRET_A,
    make_box,
    make_clock,
    make_entry,
    make_node,
    make_plan,
    make_user,
)

NOW = 1_790_000_000
ACTOR = "admin:1"
TG = 555_000_111


async def person(
    session: AsyncSession,
    name: str = "ivan",
    *,
    email: str | None = "ivan@example.com",
    **extra: Any,
) -> User:
    plan = await session.scalar(select(Plan).where(Plan.code == "paid-1"))
    if plan is None:
        plan = await make_plan(session)
    return await make_user(session, plan, name, email=email, expires_on=date(2026, 12, 1), **extra)


async def mails(session: AsyncSession) -> list[Notification]:
    return list(
        (
            await session.scalars(
                select(Notification)
                .where(Notification.template_key == tg.TPL_LINK_CODE)
                .order_by(Notification.id)
            )
        ).all()
    )


BOX = make_box()


async def start(session: AsyncSession, *args: Any, **kwargs: Any) -> tg.StartResult:
    """``start_link`` with the test master key (a code is only issued with one)."""
    kwargs.setdefault("box", BOX)
    return await tg.start_link(session, *args, **kwargs)


def code_of(mail: Notification) -> str:
    """The code, opened from the sealed context (the stored body only shows a mask)."""
    sealed = json.loads(mail.context_json)["code_enc"]
    return tg.open_code(BOX, sealed, int(mail.dedup_key.split(":")[1]))


async def actions(session: AsyncSession) -> list[tuple[str, str]]:
    rows = await session.execute(select(AuditLog.actor, AuditLog.action).order_by(AuditLog.id))
    return [(a, b) for a, b in rows.all()]


# --- pure helpers ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "valid"),
    [
        (1, True),
        (2**63 - 1, True),
        (0, False),
        (-5, False),
        (2**63, False),
        (True, False),
        ("5", False),
        (None, False),
        (1.5, False),
    ],
)
def test_telegram_id_validity(value: object, valid: bool) -> None:
    assert tg.is_valid_telegram_id(value) is valid


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Ivan@Example.COM", "ivan@example.com"),
        ("  ivan@example.com \n", "ivan@example.com"),
        ("ivan@example", None),
        ("two words@example.com", None),
        ("a@b@example.com", None),
        ("a,b@example.com", None),
        ("", None),
        ("x" * 250 + "@example.com", None),
        (123456, None),
        ("123456", None),
    ],
)
def test_normalize_email(text: object, expected: str | None) -> None:
    assert tg.normalize_email(text) == expected


@pytest.mark.parametrize(
    ("text", "blocked"),
    [
        ("telegram HTTP 403: Forbidden: bot was blocked by the user", True),
        ("telegram HTTP 403: Forbidden: user is deactivated", True),
        ("telegram HTTP 400: Bad Request: chat not found", True),
        ("telegram HTTP 400: Bad Request: message is too long", False),
        ("telegram HTTP 401: Unauthorized", False),
        ("telegram request timed out (ConnectTimeout)", False),
    ],
)
def test_blocked_error_detection(text: str, blocked: bool) -> None:
    assert tg.is_blocked_error(text) is blocked


# --- set_telegram_id ---------------------------------------------------------------------------


async def test_set_telegram_id_links_and_audits(session: AsyncSession) -> None:
    user = await person(session)
    await tg.set_telegram_id(session, user.id, TG, actor=ACTOR, now=NOW)
    assert (user.telegram_user_id, user.telegram_state) == (TG, "linked")
    assert (user.telegram_linked_at, user.telegram_seen_at) == (NOW, None)
    assert ("admin:1", "user.telegram_link") in await actions(session)


@pytest.mark.parametrize("bad", [0, -1, 2**63, True, "12", 1.0])
async def test_set_telegram_id_refuses_bad_values(session: AsyncSession, bad: Any) -> None:
    user = await person(session)
    with pytest.raises(ValidationError) as exc:
        await tg.set_telegram_id(session, user.id, bad, actor=ACTOR, now=NOW)
    assert exc.value.field == "telegram_user_id"
    assert user.telegram_user_id is None


async def test_another_live_user_cannot_have_the_same_id(session: AsyncSession) -> None:
    first = await person(session, "first", email="first@example.com")
    second = await person(session, "second", email="second@example.com")
    await tg.set_telegram_id(session, first.id, TG, actor=ACTOR, now=NOW)
    with pytest.raises(tg.TelegramIdTaken) as exc:
        await tg.set_telegram_id(session, second.id, TG, actor=ACTOR, now=NOW)
    assert isinstance(exc.value, Conflict)
    assert (exc.value.user_id, exc.value.username) == (first.id, "first")
    assert "first" in exc.value.message
    assert second.telegram_user_id is None


async def test_the_id_of_a_deleted_user_can_be_used_again(session: AsyncSession) -> None:
    first = await person(session, "first", email="first@example.com")
    second = await person(session, "second", email="second@example.com")
    await tg.set_telegram_id(session, first.id, TG, actor=ACTOR, now=NOW)
    await users_domain.soft_delete_user(session, first.id, actor=ACTOR, clock=make_clock())
    await tg.set_telegram_id(session, second.id, TG, actor=ACTOR, now=NOW)
    assert second.telegram_user_id == TG
    found = await tg.user_for_telegram(session, TG)
    assert found is not None and found.id == second.id  # the live user wins over the deleted one


async def test_clearing_unlinks_and_resetting_the_same_id_is_quiet(session: AsyncSession) -> None:
    user = await person(session)
    await tg.set_telegram_id(session, user.id, TG, actor=ACTOR, now=NOW)
    before = len(await actions(session))
    await tg.set_telegram_id(session, user.id, TG, actor=ACTOR, now=NOW + 5)  # same id: no-op
    assert len(await actions(session)) == before
    await tg.set_telegram_id(session, user.id, None, actor=ACTOR, now=NOW + 10)
    assert (user.telegram_user_id, user.telegram_state, user.telegram_linked_at) == (
        None,
        None,
        None,
    )
    assert (await actions(session))[-1] == ("admin:1", "user.telegram_unlink")
    count = len(await actions(session))
    await tg.set_telegram_id(session, user.id, None, actor=ACTOR, now=NOW + 11)  # nothing to clear
    assert len(await actions(session)) == count


async def test_changing_the_id_keeps_one_link(session: AsyncSession) -> None:
    user = await person(session)
    await tg.set_telegram_id(session, user.id, TG, actor=ACTOR, now=NOW)
    await tg.touch_seen(session, user, NOW + 1)
    await tg.set_telegram_id(session, user.id, TG + 1, actor=ACTOR, now=NOW + 2)
    assert (user.telegram_user_id, user.telegram_state, user.telegram_seen_at) == (
        TG + 1,
        "linked",
        None,
    )


async def test_set_telegram_id_refuses_missing_system_and_deleted(session: AsyncSession) -> None:
    user = await person(session)
    with pytest.raises(NotFound):
        await tg.set_telegram_id(session, 99999, TG, actor=ACTOR, now=NOW)
    with pytest.raises(NotFound):
        await tg.set_telegram_id(session, 2**70, TG, actor=ACTOR, now=NOW)
    await users_domain.soft_delete_user(session, user.id, actor=ACTOR, clock=make_clock())
    with pytest.raises(Conflict):
        await tg.set_telegram_id(session, user.id, TG, actor=ACTOR, now=NOW)
    system = await person(session, "sys", email=None)
    system.is_system = True
    await session.flush()
    with pytest.raises(Forbidden):
        await tg.set_telegram_id(session, system.id, TG, actor=ACTOR, now=NOW)


# --- lookups, seen, blocked --------------------------------------------------------------------


async def test_user_for_telegram_touch_and_block(session: AsyncSession) -> None:
    user = await person(session)
    assert await tg.user_for_telegram(session, TG) is None
    assert await tg.user_for_telegram(session, "x") is None  # type: ignore[arg-type]
    await tg.set_telegram_id(session, user.id, TG, actor=ACTOR, now=NOW)
    found = await tg.user_for_telegram(session, TG)
    assert found is not None and found.id == user.id
    assert await tg.mark_blocked(session, TG, NOW + 1) == 1
    assert user.telegram_state == "blocked"
    await tg.touch_seen(session, user, NOW + 2)
    assert (user.telegram_state, user.telegram_seen_at) == ("started", NOW + 2)
    assert await tg.mark_blocked(session, 12345, NOW) == 0
    assert await tg.mark_blocked(session, -1, NOW) == 0


async def test_a_deleted_user_is_still_found_for_its_card(session: AsyncSession) -> None:
    user = await person(session)
    await tg.set_telegram_id(session, user.id, TG, actor=ACTOR, now=NOW)
    await users_domain.soft_delete_user(session, user.id, actor=ACTOR, clock=make_clock())
    found = await tg.user_for_telegram(session, TG)
    assert found is not None and found.status == "deleted"
    assert await tg.mark_blocked(session, TG, NOW) == 0  # a deleted user is left alone


# --- start_link --------------------------------------------------------------------------------


async def test_a_known_address_gets_a_mail_and_an_unknown_one_does_not(
    session: AsyncSession,
) -> None:
    await person(session)
    known = await start(session, TG, "Ivan@Example.com", NOW)
    unknown = await start(session, TG + 1, "nobody@example.com", NOW)
    assert known == unknown == tg.StartResult("neutral")  # the answer cannot tell them apart
    (mail,) = await mails(session)
    assert mail.channel == "email_user"
    assert mail.recipient == "ivan@example.com"
    assert len(code_of(mail)) == 6
    assert "15" in mail.body
    assert code_of(mail) not in mail.body and tg.CODE_MASK in mail.body
    # every request left exactly one row: a code for the known one, a spent row for the other
    rows = list(
        (await session.scalars(select(TelegramLinkCode).order_by(TelegramLinkCode.id))).all()
    )
    assert [(r.telegram_user_id, r.user_id is not None) for r in rows] == [
        (TG, True),
        (TG + 1, False),
    ]
    assert rows[1].used_at == NOW and rows[1].code_hash == ""


async def test_without_a_master_key_no_code_is_issued(session: AsyncSession) -> None:
    await person(session)
    result = await tg.start_link(session, TG, "ivan@example.com", NOW)
    assert result == tg.StartResult("neutral")
    assert await mails(session) == []


async def test_the_stored_message_never_holds_the_code(session: AsyncSession) -> None:
    await person(session)
    await start(session, TG, "ivan@example.com", NOW)
    (mail,) = await mails(session)
    code = code_of(mail)
    for stored in (mail.body, mail.subject or "", mail.context_json, mail.last_error or ""):
        assert code not in stored
    assert tg.CODE_MASK in mail.body
    assert json.loads(mail.context_json)["code"] == tg.CODE_MASK


async def test_the_code_is_stored_only_as_a_keyed_hash(session: AsyncSession) -> None:
    await person(session)
    await start(session, TG, "ivan@example.com", NOW)
    (mail,) = await mails(session)
    (row,) = (await session.scalars(select(TelegramLinkCode))).all()
    assert row.code_hash.startswith("h1$")
    assert code_of(mail) not in row.code_hash
    assert row.expires_at == NOW + tg.CODE_TTL_S


@pytest.mark.parametrize(
    "case",
    ["other_tg", "disabled_ok", "deleted", "two_users", "no_smtp", "bad_stored_email"],
)
async def test_when_no_code_is_issued(session: AsyncSession, case: str) -> None:
    user = await person(session)
    smtp = True
    expect_mail = False
    if case == "other_tg":
        await tg.set_telegram_id(session, user.id, TG + 99, actor=ACTOR, now=NOW)
    elif case == "disabled_ok":
        await users_domain.set_status(
            session, user.id, actor=ACTOR, status="disabled", reason="admin", clock=make_clock()
        )
        expect_mail = True
    elif case == "deleted":
        await users_domain.soft_delete_user(session, user.id, actor=ACTOR, clock=make_clock())
    elif case == "two_users":
        await person(session, "ivan2", email="IVAN@example.com")
    elif case == "no_smtp":
        smtp = False
    elif case == "bad_stored_email":
        user.email = "not an address"
        await session.flush()
    result = await start(session, TG, "ivan@example.com", NOW, smtp_configured=smtp)
    assert result == tg.StartResult("neutral")
    assert bool(await mails(session)) is expect_mail
    assert (await session.scalar(select(func.count()).select_from(TelegramLinkCode))) == 1


async def test_the_observe_mode_switch_and_notify_email_do_not_block_the_code(
    session: AsyncSession,
) -> None:
    user = await person(session)
    user.notify_email = False
    await make_node(session)  # a node that only observes: broadcasts are off
    await session.flush()
    await start(session, TG, "ivan@example.com", NOW)
    assert len(await mails(session)) == 1


async def test_a_new_request_supersedes_the_old_code(session: AsyncSession) -> None:
    await person(session)
    await start(session, TG, "ivan@example.com", NOW)
    await start(session, TG, "ivan@example.com", NOW + 60)
    first, second = await session.scalars(select(TelegramLinkCode).order_by(TelegramLinkCode.id))
    assert first.used_at == NOW + 60  # the old code was retired by the new request
    assert second.used_at is None


@pytest.mark.parametrize("bad", ["", "ivan", "ivan@", "ivan@example", "123456"])
async def test_a_text_that_is_not_an_address_is_invalid(session: AsyncSession, bad: str) -> None:
    assert (await start(session, TG, bad, NOW)).status == "invalid"
    assert (await start(session, 0, "ivan@example.com", NOW)).status == "invalid"
    assert (await session.scalar(select(func.count()).select_from(TelegramLinkCode))) == 0


async def test_rate_limit_per_telegram_id_at_the_exact_boundaries(session: AsyncSession) -> None:
    results = [
        (await start(session, TG, "nobody@example.com", NOW + 10 * i)).status for i in range(4)
    ]
    assert results == ["neutral", "neutral", "neutral", "rate_limited"]  # 3 per hour
    # the oldest row (NOW) still counts until a full hour has passed ...
    assert (await start(session, TG, "x@example.com", NOW + 3599)).status == "rate_limited"
    # ... and not at NOW + 3600 (the window is (now - 3600, now]); the other two still do
    assert (await start(session, TG, "x@example.com", NOW + 3600)).status == "neutral"
    assert (await start(session, TG, "x@example.com", NOW + 3600)).status == "rate_limited"
    # a refused request is not recorded: nothing extends the penalty
    assert (await session.scalar(select(func.count()).select_from(TelegramLinkCode))) == 4


async def test_global_rate_limit_at_the_exact_boundary(session: AsyncSession) -> None:
    session.add_all(
        TelegramLinkCode(
            telegram_user_id=10_000 + i,
            user_id=None,
            code_hash="",
            created_at=NOW,
            expires_at=NOW,
            used_at=NOW,
        )
        for i in range(tg.GLOBAL_PER_HOUR - 1)
    )
    await session.flush()
    assert (await start(session, TG, "a@example.com", NOW)).status == "neutral"  # the 200th
    assert (await start(session, TG + 1, "a@example.com", NOW)).status == "rate_limited"
    assert (await start(session, TG + 1, "a@example.com", NOW + 3600)).status == "neutral"


async def test_three_codes_per_address_per_hour_without_telling_the_asker(
    session: AsyncSession,
) -> None:
    await person(session)
    for i in range(4):  # four different Telegram ids ask for the same address
        result = await start(session, TG + i, "ivan@example.com", NOW + i)
        assert result == tg.StartResult("neutral")
    assert len(await mails(session)) == tg.PER_EMAIL_PER_HOUR
    await start(session, TG + 9, "ivan@example.com", NOW + 3601)  # an hour later: again
    assert len(await mails(session)) == tg.PER_EMAIL_PER_HOUR + 1


# --- verify_link -------------------------------------------------------------------------------


async def issue(session: AsyncSession, *, tg_id: int = TG, now: int = NOW, box: Any = BOX) -> str:
    await start(session, tg_id, "ivan@example.com", now, box=box)
    return code_of((await mails(session))[-1])


async def test_the_right_code_links_the_account(session: AsyncSession) -> None:
    box = BOX
    user = await person(session)
    code = await issue(session, box=box)
    result = await tg.verify_link(session, TG, code, NOW + 30, box=box)
    assert result == tg.VerifyResult(True, user.id)
    assert (user.telegram_user_id, user.telegram_state) == (TG, "started")
    assert (user.telegram_linked_at, user.telegram_seen_at) == (NOW + 30, NOW + 30)
    assert (f"tg:{TG}", "user.telegram_link") in await actions(session)
    # used once
    again = await tg.verify_link(session, TG, code, NOW + 31, box=box)
    assert again.ok is False


async def test_wrong_codes_count_and_the_fifth_attempt_is_the_last(session: AsyncSession) -> None:
    user = await person(session)
    code = await issue(session)
    wrong = "000000" if code != "000000" else "111111"
    for _ in range(4):
        assert (await tg.verify_link(session, TG, wrong, NOW + 5, box=BOX)).ok is False
    assert (await tg.verify_link(session, TG, code, NOW + 6, box=BOX)).ok is True  # the 5th attempt
    assert user.telegram_user_id == TG


async def test_after_five_attempts_even_the_right_code_is_refused(session: AsyncSession) -> None:
    user = await person(session)
    code = await issue(session)
    wrong = "000000" if code != "000000" else "111111"
    for _ in range(5):
        assert (await tg.verify_link(session, TG, wrong, NOW + 5, box=BOX)).ok is False
    assert (await tg.verify_link(session, TG, code, NOW + 6, box=BOX)).ok is False
    assert user.telegram_user_id is None
    (row,) = (await session.scalars(select(TelegramLinkCode))).all()
    assert row.attempts == tg.CODE_ATTEMPTS  # nothing counted beyond the limit


async def test_the_code_expires_after_fifteen_minutes(session: AsyncSession) -> None:
    await person(session)
    code = await issue(session)
    assert (
        await tg.verify_link(session, TG, code, NOW + tg.CODE_TTL_S, box=BOX)
    ).ok is False  # exactly
    code2 = await issue(session, now=NOW + 100)
    assert (
        await tg.verify_link(session, TG, code2, NOW + 100 + tg.CODE_TTL_S - 1, box=BOX)
    ).ok is True


async def test_a_code_of_another_telegram_id_does_not_work(session: AsyncSession) -> None:
    user = await person(session)
    code = await issue(session, tg_id=TG)
    assert (await tg.verify_link(session, TG + 1, code, NOW + 5, box=BOX)).ok is False
    assert user.telegram_user_id is None
    assert (
        await tg.verify_link(session, TG, code, NOW + 6, box=BOX)
    ).ok is True  # the owner still can


@pytest.mark.parametrize("bad", ["", "12345", "1234567", "12345a", " 123456", "١٢٣٤٥٦", "ab"])
async def test_malformed_codes_cost_nothing(session: AsyncSession, bad: str) -> None:
    await person(session)
    await issue(session)
    assert (await tg.verify_link(session, TG, bad, NOW + 5, box=BOX)).ok is False
    (row,) = (await session.scalars(select(TelegramLinkCode))).all()
    assert row.attempts == 0


async def test_linking_is_refused_when_the_situation_changed(session: AsyncSession) -> None:
    user = await person(session)
    code = await issue(session)
    await tg.set_telegram_id(session, user.id, TG + 7, actor=ACTOR, now=NOW + 1)  # admin was faster
    assert (await tg.verify_link(session, TG, code, NOW + 2, box=BOX)).ok is False
    assert user.telegram_user_id == TG + 7
    # and a user that is already linked gets no new code
    await start(session, TG + 20, "ivan@example.com", NOW + 3)
    assert len(await mails(session)) == 1


async def test_no_code_without_a_request(session: AsyncSession) -> None:
    await person(session)
    assert (await tg.verify_link(session, TG, "123456", NOW, box=BOX)).ok is False


# --- links and the status card -----------------------------------------------------------------


async def test_user_links_follow_the_entry_points(session: AsyncSession) -> None:
    node = await make_node(session)
    await make_entry(session, node.id, host="b.example.com", label="Второй", sort_order=20)
    await make_entry(session, node.id, host="a.example.com", label="Первый", sort_order=10)
    await make_entry(
        session, node.id, host="hidden.example.com", label="Скрытый", sort_order=5, in_links=False
    )
    user = await person(session, secret=SECRET_A)
    links = await tg.user_links(session, user)
    assert [link.label for link in links] == ["Первый", "Второй"]  # in sort order, in_links only
    assert all(link.url.startswith("tg://proxy?") and SECRET_A in link.url for link in links)
    assert all("hidden.example.com" not in link.url for link in links)


@pytest.mark.parametrize("status", ["disabled", "deleted"])
async def test_only_an_active_user_gets_links(session: AsyncSession, status: str) -> None:
    node = await make_node(session)
    await make_entry(session, node.id)
    user = await person(session)
    assert len(await tg.user_links(session, user)) == 1
    user.status = status
    await session.flush()
    assert await tg.user_links(session, user) == []


async def test_status_card_values(session: AsyncSession) -> None:
    user = await person(session, devices_override=None)
    card = await tg.user_status_card(session, user)
    assert (card.status, card.plan_name, card.devices) == (
        "active",
        "Платный (1 мес, 3 устройства)",
        3,
    )
    assert card.expires_at == user.expires_at
    user.devices_override = 7
    await session.flush()
    assert (await tg.user_status_card(session, user)).devices == 7


async def test_old_request_rows_are_purged(session: AsyncSession) -> None:
    session.add_all(
        TelegramLinkCode(
            telegram_user_id=900 + i,
            user_id=None,
            code_hash="",
            created_at=at,
            expires_at=at,
            used_at=at,
        )
        for i, at in enumerate((NOW - tg.PURGE_AFTER_S - 1, NOW - tg.PURGE_AFTER_S, NOW - 10))
    )
    await session.flush()
    await start(session, TG, "nobody@example.com", NOW)
    kept = sorted((await session.scalars(select(TelegramLinkCode.telegram_user_id))).all())
    assert kept == sorted([TG, 901, 902])  # strictly older than a week is gone
