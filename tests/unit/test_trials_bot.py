"""T16: the bot's trial path (unknown e-mail -> code -> trial user -> links in the chat)."""

from __future__ import annotations

from datetime import date
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.bot import user_side as us
from mtpanel.bot.types import BotReply
from mtpanel.bot.user_side import UserSide
from mtpanel.config import Settings
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import Node, Notification, Trial, TrialCode, User
from mtpanel.timeutil import FakeClock
from tests.unit.test_domain_support import make_plan, make_user
from tests.unit.trial_support import BOX, NOW, code_mails, code_of, managed_node, trial_settings

SM = async_sessionmaker[AsyncSession]
TG = 555_001
NEW = "newcomer@example.com"


def side(sm: SM, clock: FakeClock, settings: Settings | None) -> UserSide:
    return UserSide(sm, clock, box=BOX, settings=settings)


async def say(
    bot: UserSide, text: str, *, sender: int = TG, now: int | None = None
) -> list[BotReply]:
    message: dict[str, Any] = {"chat": {"id": sender, "type": "private"}, "text": text}
    return await bot.handle(sender, message, now if now is not None else NOW)


def joined(replies: list[BotReply]) -> str:
    return "\n".join(r.text for r in replies)


async def count(sm: SM, model: type) -> int:
    async with read_session(sm) as session:
        return int(await session.scalar(select(func.count()).select_from(model)) or 0)


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock(NOW)


@pytest.fixture
async def env(sessionmaker: SM, tmp_path: Path) -> Settings:
    settings = trial_settings(tmp_path)
    async with write_tx(sessionmaker) as session:
        await managed_node(session)
    return settings


async def pending_code(sm: SM) -> str:
    async with read_session(sm) as session:
        return code_of((await code_mails(session))[-1])


async def test_without_the_trial_feature_the_bot_creates_no_users(
    sessionmaker: SM, clock: FakeClock, env: Settings
) -> None:
    off = env.model_copy(update={"trial": env.trial.model_copy(update={"enabled": False})})
    for settings in (None, off):
        bot = side(sessionmaker, clock, settings)
        replies = await say(bot, NEW)
        assert joined(replies) == us.TEXT_NEUTRAL  # the old neutral answer
    assert await count(sessionmaker, Trial) == 0
    assert await count(sessionmaker, User) == 0
    assert await count(sessionmaker, Notification) == 0


async def test_an_unknown_address_gets_the_consent_line_and_a_code(
    sessionmaker: SM, clock: FakeClock, env: Settings
) -> None:
    bot = side(sessionmaker, clock, env)
    replies = await say(bot, NEW)
    text = joined(replies)
    assert us.TEXT_TRIAL_CONSENT in text
    assert us.TEXT_TRIAL_SENT in text
    async with read_session(sessionmaker) as session:
        (mail,) = await code_mails(session)
        assert mail.recipient == NEW
        row = await session.scalar(select(TrialCode))
        assert row is not None
        assert (row.source, row.telegram_user_id) == ("bot", TG)
    assert await count(sessionmaker, User) == 0  # nothing yet


async def test_the_right_code_creates_the_trial_links_the_account_and_shows_the_links(
    sessionmaker: SM, clock: FakeClock, env: Settings
) -> None:
    bot = side(sessionmaker, clock, env)
    await say(bot, NEW)
    code = await pending_code(sessionmaker)
    replies = await say(bot, code, now=NOW + 30)
    assert replies[0].keyboard == us.KEYBOARD  # the reply keyboard comes with «Адреса прокси»
    text = joined(replies)
    assert "Готово: пробный доступ выдан до 22.09.2026 17:13 МСК" in text
    assert "1. tg://proxy?" in text
    async with read_session(sessionmaker) as session:
        user = await session.scalar(select(User).where(User.username.like("tr_%")))
        assert user is not None
        assert (user.telegram_user_id, user.telegram_state, user.email) == (TG, "started", NEW)
        assert user.expires_at == NOW + 30 + 86400
        trial = await session.scalar(select(Trial))
        assert trial is not None
        assert (trial.source, trial.telegram_user_id, trial.user_id) == ("bot", TG, user.id)
        welcome = await session.scalar(
            select(Notification).where(Notification.template_key == "user.welcome")
        )
        assert welcome is not None
        assert (welcome.channel, welcome.recipient) == ("email_user", NEW)  # the mail, not Telegram
    # from now on the account is known: the ordinary user side answers
    again = await say(bot, us.BUTTON_TERM, now=NOW + 60)
    assert "Статус: активна" in joined(again)
    links = await say(bot, us.BUTTON_LINKS, now=NOW + 61)
    assert "tg://proxy?" in joined(links)


async def test_wrong_and_malformed_codes(sessionmaker: SM, clock: FakeClock, env: Settings) -> None:
    bot = side(sessionmaker, clock, env)
    await say(bot, NEW)
    code = await pending_code(sessionmaker)
    wrong = "000000" if code != "000000" else "111111"
    assert "Осталось попыток: 4" in joined(await say(bot, wrong, now=NOW + 1))
    assert "Осталось попыток: 3" in joined(await say(bot, wrong, now=NOW + 2))
    assert await count(sessionmaker, User) == 0
    # another Telegram account cannot use the code
    other = await say(bot, code, sender=TG + 1, now=NOW + 3)
    assert joined(other) == us.TEXT_CODE_FAILED
    assert await count(sessionmaker, User) == 0
    # a code after the TTL
    late = await say(bot, code, now=NOW + 900)
    assert joined(late) == us.TEXT_CODE_FAILED


async def test_an_address_of_an_existing_user_keeps_the_link_path_and_gets_no_trial(
    sessionmaker: SM, clock: FakeClock, env: Settings
) -> None:
    async with write_tx(sessionmaker) as session:
        plan = await make_plan(session)
        await make_user(
            session, plan, "ivan", email="ivan@example.com", expires_on=date(2026, 12, 1)
        )
    bot = side(sessionmaker, clock, env)
    replies = await say(bot, "Ivan@Example.com")
    assert joined(replies) == us.TEXT_NEUTRAL
    async with read_session(sessionmaker) as session:
        mails = (
            await session.scalars(
                select(Notification.template_key).where(
                    Notification.template_key.like("user.%code")
                )
            )
        ).all()
    assert list(mails) == [
        "user.link_code"
    ]  # the link-code mail of the existing flow, no trial code
    assert await count(sessionmaker, TrialCode) == 0
    assert await count(sessionmaker, Trial) == 0


async def test_an_address_that_already_had_a_trial_looks_like_any_other_request(
    sessionmaker: SM, clock: FakeClock, env: Settings
) -> None:
    async with write_tx(sessionmaker) as session:
        session.add(
            Trial(
                email_hash=__import__("mtpanel.domain.trials", fromlist=["x"]).email_hash(BOX, NEW),
                source="legacy",
                created_at=1,
                expires_at=2,
            )
        )
    bot = side(sessionmaker, clock, env)
    text = joined(await say(bot, NEW))
    assert us.TEXT_TRIAL_SENT in text  # the same answer as for a fresh address
    assert await count(sessionmaker, Notification) == 0  # but nothing was sent
    # and a code, whatever it is, answers the 409 text
    assert joined(await say(bot, "123456", now=NOW + 5)) == us.TEXT_CODE_FAILED


@pytest.mark.parametrize(
    ("address", "expected"),
    [
        ("x@mailinator.com", us.TEXT_TRIAL_DISPOSABLE),
    ],
)
async def test_refusals_have_their_own_texts(
    sessionmaker: SM, clock: FakeClock, env: Settings, address: str, expected: str
) -> None:
    bot = side(sessionmaker, clock, env)
    assert joined(await say(bot, address)) == expected
    assert await count(sessionmaker, Notification) == 0


async def test_the_resend_cooldown_and_the_limits_are_told(
    sessionmaker: SM, clock: FakeClock, env: Settings
) -> None:
    bot = side(sessionmaker, clock, env)
    await say(bot, NEW)
    assert joined(await say(bot, NEW, now=NOW + 5)) == us.TEXT_TRIAL_COOLDOWN
    await say(bot, NEW, now=NOW + 65)
    await say(bot, NEW, now=NOW + 130)
    assert joined(await say(bot, NEW, now=NOW + 200)) == us.TEXT_TOO_MANY


async def test_in_observe_mode_the_bot_says_trials_are_unavailable(
    sessionmaker: SM, clock: FakeClock, env: Settings
) -> None:
    async with write_tx(sessionmaker) as session:
        await session.execute(update(Node).values(mode="observe"))
    bot = side(sessionmaker, clock, env)
    assert joined(await say(bot, NEW)) == us.TEXT_TRIAL_UNAVAILABLE
    assert await count(sessionmaker, Notification) == 0


async def test_the_day_is_full(sessionmaker: SM, clock: FakeClock, env: Settings) -> None:
    full = env.model_copy(update={"trial": env.trial.model_copy(update={"trials_per_day": 1})})
    async with write_tx(sessionmaker) as session:
        session.add(Trial(email_hash="x", source="web", created_at=NOW - 10, expires_at=NOW + 10))
    bot = side(sessionmaker, clock, full)
    assert joined(await say(bot, NEW)) == us.TEXT_TRIAL_QUOTA


async def test_the_newest_request_decides_between_a_link_code_and_a_trial_code(
    sessionmaker: SM, clock: FakeClock, env: Settings
) -> None:
    from mtpanel.domain import telegram_users as tgu

    async with write_tx(sessionmaker) as session:
        plan = await make_plan(session)
        await make_user(
            session, plan, "ivan", email="ivan@example.com", expires_on=date(2026, 12, 1)
        )
    bot = side(sessionmaker, clock, env)

    async def link_code() -> str:
        async with read_session(sessionmaker) as session:
            mail = (
                await session.scalars(
                    select(Notification)
                    .where(Notification.template_key == "user.link_code")
                    .order_by(Notification.id.desc())
                )
            ).first()
            assert mail is not None
            sealed = __import__("json").loads(mail.context_json)["code_enc"]
            return tgu.open_code(BOX, sealed, int(mail.dedup_key.split(":")[1]))

    # trial first, then a link request: the link code is the newer one and takes the digits
    await say(bot, NEW, now=NOW)
    trial_code = await pending_code(sessionmaker)
    await say(bot, "ivan@example.com", now=NOW + 10)
    wrong = await say(bot, trial_code, now=NOW + 20)
    if trial_code != await link_code():
        assert joined(wrong) == us.TEXT_CODE_FAILED
    assert joined(await say(bot, await link_code(), now=NOW + 30)) == us.TEXT_LINKED
