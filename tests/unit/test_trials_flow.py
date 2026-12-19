"""T16: the trial flow of ``mtpanel.domain.trials``: request, verify and the limits."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.models import (
    AuditLog,
    Notification,
    Plan,
    SubscriptionPeriod,
    Trial,
    TrialCode,
    User,
)
from mtpanel.domain import trials
from mtpanel.domain.trials import RequestOutcome as R
from mtpanel.domain.trials import VerifyOutcome as V
from tests.unit.test_domain_support import make_plan, make_user
from tests.unit.trial_support import (
    BOX,
    CANON,
    EMAIL,
    FAKE_SECRET,
    NOW,
    ask,
    code_mails,
    code_of,
    managed_node,
    trial_settings,
    verify,
)


async def count(session: AsyncSession, model: type) -> int:
    return int(await session.scalar(select(func.count()).select_from(model)) or 0)


# --- request: the checks, in order ------------------------------------------------------------


async def test_a_request_queues_one_masked_code_mail(session: AsyncSession, tmp_path: Path) -> None:
    settings = trial_settings(tmp_path)
    await managed_node(session)
    assert (await ask(session, settings, NOW)).outcome is R.SENT
    (mail,) = await code_mails(session)
    assert mail.recipient == CANON  # the canonical address
    assert mail.channel == "email_user"
    code = code_of(mail)
    assert len(code) == 6
    assert code.isdigit()
    # neither the stored body nor the context nor the code row hold the code in the clear
    stored = f"{mail.body}{mail.subject}{mail.context_json}"
    assert code not in stored
    (row,) = (await session.scalars(select(TrialCode))).all()
    assert row.code_hash.startswith("h1$")
    assert code not in row.code_hash
    assert (row.expires_at - row.created_at, row.attempts, row.used_at) == (900, 0, None)


@pytest.mark.parametrize(
    ("kwargs", "outcome"),
    [
        ({"consent": False}, R.NO_CONSENT),
        ({"consent": None}, R.NO_CONSENT),
        ({"consent": "true"}, R.NO_CONSENT),
        ({"email": "not an address"}, R.BAD_EMAIL),
        ({"email": None}, R.BAD_EMAIL),
        ({"email": 12}, R.BAD_EMAIL),
        ({"email": "x@mailinator.com"}, R.DISPOSABLE),
        ({"email": "x@MAILINATOR.com"}, R.DISPOSABLE),
        ({"email": "x@sub.mailinator.com"}, R.DISPOSABLE),
        ({"email": "x@trash.example"}, R.DISPOSABLE),
        ({"email": "x@notmailinator.com"}, R.SENT),
        ({"email": "x@example.com"}, R.SENT),
    ],
)
async def test_request_validation(
    session: AsyncSession, tmp_path: Path, kwargs: dict[str, object], outcome: R
) -> None:
    settings = trial_settings(tmp_path)
    await managed_node(session)
    kwargs = {"email": EMAIL, **kwargs}
    email = kwargs.pop("email")
    assert (await ask(session, settings, NOW, email, **kwargs)).outcome is outcome
    assert len(await code_mails(session)) == int(outcome is R.SENT)


async def test_a_missing_disposable_list_is_a_send_failure_not_a_pass(
    session: AsyncSession, tmp_path: Path
) -> None:
    settings = trial_settings(tmp_path, disposable_domains_file=tmp_path / "missing.txt")
    await managed_node(session)
    assert (await ask(session, settings, NOW)).outcome is R.SEND_FAILED
    assert await code_mails(session) == []
    with pytest.raises(trials.TrialConfigError):
        trials.disposable_domains(tmp_path / "missing.txt")


def test_the_disposable_list_ignores_comments_and_blank_lines(tmp_path: Path) -> None:
    path = tmp_path / "list.txt"
    path.write_text("# c\n\nA.com  # trailing\n@b.org\nC.NET.\n", "utf-8")
    assert trials.disposable_domains(path) == {"a.com", "b.org", "c.net"}
    path.write_text("only.com\n", "utf-8")  # the cache follows the file
    assert trials.disposable_domains(path) == {"only.com"}


@pytest.mark.parametrize(
    ("elapsed", "outcome"), [(0, R.COOLDOWN), (59, R.COOLDOWN), (60, R.SENT), (61, R.SENT)]
)
async def test_the_resend_cooldown_boundary(
    session: AsyncSession, tmp_path: Path, elapsed: int, outcome: R
) -> None:
    settings = trial_settings(tmp_path)
    await managed_node(session)
    assert (await ask(session, settings, NOW)).outcome is R.SENT
    assert (await ask(session, settings, NOW + elapsed)).outcome is outcome


async def test_three_codes_per_address_per_hour_and_the_fourth_is_refused(
    session: AsyncSession, tmp_path: Path
) -> None:
    settings = trial_settings(tmp_path)
    await managed_node(session)
    for i in range(3):
        assert (await ask(session, settings, NOW + 60 * i)).outcome is R.SENT
    assert (await ask(session, settings, NOW + 180)).outcome is R.RATE_EMAIL
    # the window slides: the first request leaves it one hour (exclusive) after it was made
    assert (await ask(session, settings, NOW + 3599)).outcome is R.RATE_EMAIL
    assert (await ask(session, settings, NOW + 3600)).outcome is R.SENT
    assert len(await code_mails(session)) == 4


async def test_thirty_codes_per_hour_for_everybody_and_the_31st_is_refused(
    session: AsyncSession, tmp_path: Path
) -> None:
    settings = trial_settings(tmp_path)
    await managed_node(session)
    for i in range(30):
        assert (await ask(session, settings, NOW, f"user{i}@example.com")).outcome is R.SENT
    assert (await ask(session, settings, NOW, "user30@example.com")).outcome is R.RATE_GLOBAL
    assert (await ask(session, settings, NOW + 3599, "user30@example.com")).outcome is R.RATE_GLOBAL
    assert (await ask(session, settings, NOW + 3600, "user30@example.com")).outcome is R.SENT


async def _fill_trials_today(session: AsyncSession, count_: int, created_at: int) -> None:
    start = int(await session.scalar(select(func.count()).select_from(Trial)) or 0)
    for i in range(start, start + count_):
        session.add(
            Trial(
                email_hash=f"filler{i}",
                source="web",
                created_at=created_at,
                expires_at=created_at + 86400,
            )
        )
    await session.flush()


@pytest.mark.parametrize(
    ("existing", "outcome"), [(49, R.SENT), (50, R.DAILY_QUOTA), (51, R.DAILY_QUOTA)]
)
async def test_fifty_trials_per_day_boundary(
    session: AsyncSession, tmp_path: Path, existing: int, outcome: R
) -> None:
    settings = trial_settings(tmp_path)
    await managed_node(session)
    await _fill_trials_today(session, existing, NOW - 60)
    assert (await ask(session, settings, NOW)).outcome is outcome


async def test_the_quota_is_a_rolling_24_hours_and_not_the_moscow_day(
    session: AsyncSession, tmp_path: Path
) -> None:
    settings = trial_settings(tmp_path, trials_per_day=2)
    await managed_node(session)
    # NOW = 2026-09-21 14:13 UTC = 17:13 MSK; Moscow midnight was 2026-09-20T21:00:00Z. Trials
    # from before that midnight but inside the last 24 h still count (a calendar day would not).
    midnight = 1_789_938_000
    assert midnight < NOW - 3600
    await _fill_trials_today(session, 1, midnight - 1)
    session.add(Trial(email_hash="old", source="legacy", created_at=NOW - 5, expires_at=NOW + 5))
    await session.flush()
    assert (await ask(session, settings, NOW)).outcome is R.SENT  # legacy rows never count
    await _fill_trials_today(session, 1, midnight)
    assert (await ask(session, settings, NOW, "other@example.com")).outcome is R.DAILY_QUOTA


async def test_fifty_trials_in_the_last_24_hours_refuse_the_51st(
    session: AsyncSession, tmp_path: Path
) -> None:
    settings = trial_settings(tmp_path)
    await managed_node(session)
    await _fill_trials_today(session, 50, NOW - 86400 + 60)  # spread over the window's edge
    assert await trials._trials_last_24h(session, NOW) == 50
    assert (await ask(session, settings, NOW)).outcome is R.DAILY_QUOTA


async def test_a_trial_older_than_24_hours_no_longer_counts(
    session: AsyncSession, tmp_path: Path
) -> None:
    settings = trial_settings(tmp_path, trials_per_day=1)
    await managed_node(session)
    await _fill_trials_today(session, 1, NOW - 86400 - 1)  # 24 h + 1 s old
    assert await trials._trials_last_24h(session, NOW) == 0
    assert (await ask(session, settings, NOW)).outcome is R.SENT


async def test_a_trial_exactly_24_hours_old_still_counts(
    session: AsyncSession, tmp_path: Path
) -> None:
    """Pinned: the window is ``created_at >= now - 86400``, so the boundary second is inside."""
    settings = trial_settings(tmp_path, trials_per_day=1)
    await managed_node(session)
    await _fill_trials_today(session, 1, NOW - 86400)
    assert await trials._trials_last_24h(session, NOW) == 1
    assert (await ask(session, settings, NOW)).outcome is R.DAILY_QUOTA
    assert await trials._trials_last_24h(session, NOW + 1) == 0  # one second later it is gone


async def test_the_limits_apply_in_the_order_of_the_old_table(
    session: AsyncSession, tmp_path: Path
) -> None:
    """Global hour before cooldown before the address's hour before the day's quota."""
    settings = trial_settings(tmp_path, codes_global_hour=1, trials_per_day=1)
    await managed_node(session)
    await _fill_trials_today(session, 1, NOW)
    assert (await ask(session, settings, NOW)).outcome is R.DAILY_QUOTA
    session.add(
        TrialCode(email_hash="x", code_hash="", source="web", created_at=NOW, expires_at=NOW)
    )
    await session.flush()
    assert (await ask(session, settings, NOW)).outcome is R.RATE_GLOBAL


# --- availability -----------------------------------------------------------------------------


async def test_nothing_is_issued_while_trials_are_disabled_or_every_node_only_observes(
    session: AsyncSession, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    await managed_node(session, managed=False)
    on = trial_settings(tmp_path)
    caplog.set_level("INFO")
    assert (await ask(session, on, NOW)).outcome is R.SEND_FAILED  # observe mode
    assert "managed" in caplog.text
    assert await code_mails(session) == []
    off = trial_settings(tmp_path, enabled=False)
    assert (await ask(session, off, NOW)).outcome is R.SEND_FAILED
    assert "disabled" in caplog.text


async def test_without_a_master_key_or_smtp_no_code_is_issued(
    session: AsyncSession, tmp_path: Path
) -> None:
    settings = trial_settings(tmp_path)
    await managed_node(session)
    result = await trials.request_code(
        session, EMAIL, source="web", consent=True, now=NOW, box=None, settings=settings
    )
    assert result.outcome is R.SEND_FAILED
    no_smtp = settings.model_copy(update={"smtp": settings.smtp.model_copy(update={"host": None})})
    assert (await ask(session, no_smtp, NOW)).outcome is R.SEND_FAILED
    assert await code_mails(session) == []


# --- verify -----------------------------------------------------------------------------------


async def issue(session: AsyncSession, settings: object, now: int = NOW) -> str:
    await ask(session, settings, now)  # type: ignore[arg-type]
    return code_of((await code_mails(session))[-1])


async def test_the_right_code_creates_a_trial_user_with_the_exact_expiry(
    session: AsyncSession, tmp_path: Path
) -> None:
    settings = trial_settings(tmp_path)
    await managed_node(session)
    code = await issue(session, settings)
    result = await verify(session, settings, NOW + 30, code)
    assert result.outcome is V.OK
    expires = NOW + 30 + 24 * 3600
    assert result.expires_at == expires
    assert result.link is not None
    assert result.link.startswith("tg://proxy?")

    user = await session.get(User, result.user_id)
    assert user is not None
    assert user.username.startswith("tr_ivanpetrov_")
    assert len(user.username) == len("tr_ivanpetrov_") + 4
    assert (user.expires_at, user.expiry_nonstandard, user.status) == (expires, True, "active")
    assert user.email == CANON
    plan = await session.get(Plan, user.plan_id)
    assert plan is not None
    assert (plan.kind, plan.code, plan.price_minor) == ("trial", "trial", 0)
    (trial,) = (await session.scalars(select(Trial))).all()
    assert (trial.user_id, trial.source, trial.expires_at) == (user.id, "web", expires)
    assert trial.email == CANON
    assert trial.email_hash == trials.email_hash(BOX, CANON)
    period = await session.scalar(
        select(SubscriptionPeriod).where(SubscriptionPeriod.user_id == user.id)
    )
    assert period is not None
    assert (period.source, period.new_expires_at) == ("trial", expires)
    # the welcome mail with the links is queued, due now (also at night)
    welcome = await session.scalar(
        select(Notification).where(Notification.template_key == "user.welcome")
    )
    assert welcome is not None
    assert (welcome.recipient, welcome.not_before, welcome.include_links) == (CANON, NOW + 30, True)
    # the code is spent
    row = await session.scalar(select(TrialCode))
    assert row is not None
    assert row.used_at == NOW + 30
    assert (await verify(session, settings, NOW + 31, code)).outcome is V.EXISTS


async def test_the_link_is_the_first_one_not_marked_for_russia(
    session: AsyncSession, tmp_path: Path
) -> None:
    from sqlalchemy import update

    from mtpanel.db.models import EntryPoint
    from tests.unit.test_domain_support import make_entry

    settings = trial_settings(tmp_path)
    node_id = await managed_node(session)
    await session.execute(update(EntryPoint).values(ru_blocked=True))
    await make_entry(session, node_id, host="b.example.com", label="Второй", tls_domain="b.example")
    code = await issue(session, settings)
    result = await verify(session, settings, NOW + 1, code)
    assert result.link is not None
    assert "b.example.com" in result.link
    assert len(result.links) == 2
    assert result.links[0].host == "b.example.com"  # the user-facing order puts it first


@pytest.mark.parametrize(("elapsed", "outcome"), [(899, V.OK), (900, V.CODE_EXPIRED)])
async def test_the_code_lives_900_seconds(
    session: AsyncSession, tmp_path: Path, elapsed: int, outcome: V
) -> None:
    settings = trial_settings(tmp_path)
    await managed_node(session)
    code = await issue(session, settings)
    assert (await verify(session, settings, NOW + elapsed, code)).outcome is outcome


@pytest.mark.parametrize("bad", ["12345", "1234567", "12a456", "", " 123456", None, 123456])
async def test_a_malformed_code_is_refused_without_costing_an_attempt(
    session: AsyncSession, tmp_path: Path, bad: object
) -> None:
    settings = trial_settings(tmp_path)
    await managed_node(session)
    await issue(session, settings)
    assert (await verify(session, settings, NOW + 1, bad)).outcome is V.BAD_CODE_FORMAT
    row = await session.scalar(select(TrialCode))
    assert row is not None
    assert row.attempts == 0


async def test_five_wrong_guesses_then_the_code_is_spent(
    session: AsyncSession, tmp_path: Path
) -> None:
    settings = trial_settings(tmp_path)
    await managed_node(session)
    code = await issue(session, settings)
    wrong = "000000" if code != "000000" else "111111"
    for left in (4, 3, 2, 1, 0):
        result = await verify(session, settings, NOW + 1, wrong)
        assert (result.outcome, result.remaining) == (V.WRONG_CODE, left)
    # the sixth try finds the code spent, even with the right digits
    assert (await verify(session, settings, NOW + 2, code)).outcome is V.CODE_EXPIRED
    assert await count(session, User) == 0


async def test_four_wrong_guesses_and_then_the_right_code_still_works(
    session: AsyncSession, tmp_path: Path
) -> None:
    settings = trial_settings(tmp_path)
    await managed_node(session)
    code = await issue(session, settings)
    wrong = "000000" if code != "000000" else "111111"
    for _ in range(4):
        assert (await verify(session, settings, NOW + 1, wrong)).outcome is V.WRONG_CODE
    assert (await verify(session, settings, NOW + 2, code)).outcome is V.OK


async def test_a_new_code_replaces_the_old_one(session: AsyncSession, tmp_path: Path) -> None:
    settings = trial_settings(tmp_path)
    await managed_node(session)
    first = await issue(session, settings)
    second = await issue(session, settings, NOW + 60)
    if first != second:
        assert (await verify(session, settings, NOW + 61, first)).outcome is V.WRONG_CODE
    assert (await verify(session, settings, NOW + 62, second)).outcome is V.OK


async def test_verify_without_a_request_says_expired(session: AsyncSession, tmp_path: Path) -> None:
    settings = trial_settings(tmp_path)
    await managed_node(session)
    assert (await verify(session, settings, NOW, "123456")).outcome is V.CODE_EXPIRED
    assert (await verify(session, settings, NOW, "123456", "nonsense")).outcome is V.CODE_EXPIRED


async def test_a_code_from_the_web_does_not_work_for_the_bot_and_the_reverse(
    session: AsyncSession, tmp_path: Path
) -> None:
    settings = trial_settings(tmp_path)
    await managed_node(session)
    code = await issue(session, settings)
    assert (await verify(session, settings, NOW + 1, code, source="bot")).outcome is V.CODE_EXPIRED


# --- one trial per address and per Telegram id -----------------------------------------------


async def test_an_address_that_belongs_to_a_user_gets_no_code_and_a_409(
    session: AsyncSession, tmp_path: Path
) -> None:
    settings = trial_settings(tmp_path)
    await managed_node(session)
    plan = await make_plan(session)
    await make_user(
        session, plan, "ivan", email="  IVAN.petrov@example.COM ", expires_on=date(2026, 12, 1)
    )
    assert (await ask(session, settings, NOW)).outcome is R.QUIET  # "ok", nothing sent
    assert await code_mails(session) == []
    (spent,) = (await session.scalars(select(TrialCode))).all()
    assert (spent.code_hash, spent.used_at) == ("", NOW)
    assert (await verify(session, settings, NOW + 1, "123456")).outcome is V.EXISTS
    assert await count(session, Trial) == 0
    # the spent row counts towards the limits like a real request
    assert (await ask(session, settings, NOW + 5)).outcome is R.COOLDOWN


async def test_a_second_trial_for_the_same_address_is_refused(
    session: AsyncSession, tmp_path: Path
) -> None:
    settings = trial_settings(tmp_path)
    await managed_node(session)
    code = await issue(session, settings)
    assert (await verify(session, settings, NOW + 1, code)).outcome is V.OK
    assert (await ask(session, settings, NOW + 120, "IVAN.PETROV@example.com")).outcome is R.QUIET
    assert len(await code_mails(session)) == 1
    assert (await verify(session, settings, NOW + 121, "123456")).outcome is V.EXISTS
    assert await count(session, Trial) == 1


async def test_one_trial_per_telegram_id(session: AsyncSession, tmp_path: Path) -> None:
    settings = trial_settings(tmp_path)
    await managed_node(session)
    await ask(session, settings, NOW, "a@example.com", source="bot", telegram_user_id=777)
    code = code_of((await code_mails(session))[-1])
    done = await verify(
        session, settings, NOW + 1, code, "a@example.com", source="bot",
        telegram_user_id=777, link_telegram=True,
    )  # fmt: skip
    assert done.outcome is V.OK
    user = await session.get(User, done.user_id)
    assert user is not None
    assert (user.telegram_user_id, user.telegram_state) == (777, "started")
    # the same Telegram account with another address gets no code
    result = await ask(
        session, settings, NOW + 200, "b@example.com", source="bot", telegram_user_id=777
    )
    assert result.outcome is R.QUIET
    assert len(await code_mails(session)) == 1
    # another account is fine
    assert (
        await ask(session, settings, NOW + 300, "b@example.com", source="bot", telegram_user_id=778)
    ).outcome is R.SENT


# --- verify: unavailable / quota do not eat the code -------------------------------------------


async def test_the_code_survives_a_full_day_and_an_observe_mode(
    session: AsyncSession, tmp_path: Path
) -> None:
    settings = trial_settings(tmp_path, trials_per_day=1)
    node_id = await managed_node(session)
    code = await issue(session, settings)
    await _fill_trials_today(session, 1, NOW)
    assert (await verify(session, settings, NOW + 1, code)).outcome is V.DAILY_QUOTA
    from sqlalchemy import update

    from mtpanel.db.models import Node

    await session.execute(update(Node).where(Node.id == node_id).values(mode="observe"))
    await session.execute(
        update(Trial).where(Trial.email_hash == "filler0").values(created_at=NOW - 10**6)
    )
    assert (await verify(session, settings, NOW + 2, code)).outcome is V.CREATE_FAILED
    await session.execute(update(Node).where(Node.id == node_id).values(mode="managed"))
    assert (await verify(session, settings, NOW + 3, code)).outcome is V.OK


async def test_no_entry_point_means_no_trial(session: AsyncSession, tmp_path: Path) -> None:
    from tests.unit.test_domain_support import make_node

    settings = trial_settings(tmp_path)
    node = await make_node(session)
    from sqlalchemy import update

    from mtpanel.db.models import Node

    await session.execute(update(Node).where(Node.id == node.id).values(mode="managed"))
    code = await issue(session, settings)
    assert (await verify(session, settings, NOW + 1, code)).outcome is V.CREATE_FAILED
    assert await count(session, User) == 0


# --- nothing secret is kept or logged ---------------------------------------------------------


async def test_audit_and_logs_hold_neither_address_nor_code(
    session: AsyncSession, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level("DEBUG", logger="mtpanel")  # the SQL driver's own debug log is not ours
    settings = trial_settings(tmp_path)
    await managed_node(session)
    code = await issue(session, settings)
    result = await verify(session, settings, NOW + 1, code)
    assert result.outcome is V.OK
    await verify(session, settings, NOW + 2, "999999")
    audit = "\n".join(
        f"{a.actor}|{a.action}|{a.summary}|{a.diff_json}"
        for a in (await session.scalars(select(AuditLog))).all()
    )
    assert "trial.issue" in audit
    assert "trial:web" in audit
    for needle in (CANON, code, trials.email_hash(BOX, CANON), FAKE_SECRET):
        assert needle not in audit
        assert needle not in "\n".join(
            r.getMessage() for r in caplog.records if r.name.startswith("mtpanel")
        )
    user = await session.get(User, result.user_id)
    assert user is not None
    assert user.secret not in audit
    assert json.loads(next(iter(await code_mails(session))).context_json)["code"] == "******"
