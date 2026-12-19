"""Hypothesis properties of the outbox, the channels and the templates (deterministic).

Database properties share one migrated database and one event loop per test and clear the tables
between examples, so a run costs a few seconds. Everything uses ``derandomize=True``; time is a
fixed instant or a fake clock, never the wall clock.
"""

from __future__ import annotations

import asyncio
import json
import shutil
import string
from collections.abc import Coroutine, Iterator
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any, TypeVar

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.channels import ChannelError, scrub_text
from mtpanel.channels.email import UnsafeHeaderError, send
from mtpanel.channels.render import render, sample_context
from mtpanel.db.engine import make_engine, make_sessionmaker, read_session, write_tx
from mtpanel.db.models import Alert, Notification, User
from mtpanel.domain.outbox import (
    DIGEST_LIST_LIMIT,
    RETRY_DELAYS_S,
    DigestAlert,
    DigestData,
    DigestUser,
    FailureOutcome,
    claim_due,
    digest_context,
    enqueue,
    mark_failed,
    presend_check,
)
from tests.unit.test_channels_email import SpySend
from tests.unit.test_channels_email import settings as smtp_settings
from tests.unit.test_outbox_support import FAKE_SECRET, T0, add_row, add_user

T = TypeVar("T")

PROP = settings(
    derandomize=True,
    max_examples=40,
    deadline=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)


@dataclass
class PropDb:
    """One database + event loop for all examples of a property test."""

    loop: asyncio.AbstractEventLoop
    sm: async_sessionmaker[AsyncSession]

    def run(self, coro: Coroutine[Any, Any, T]) -> T:
        return self.loop.run_until_complete(coro)

    def reset(self) -> None:
        async def clear() -> None:
            async with write_tx(self.sm) as session:
                await session.execute(delete(Notification))
                await session.execute(delete(Alert))
                await session.execute(delete(User))

        self.run(clear())


@pytest.fixture
def prop_db(_template_db: Path, tmp_path: Path) -> Iterator[PropDb]:
    path = tmp_path / "prop.db"
    shutil.copy(_template_db, path)
    engine = make_engine(path)
    loop = asyncio.new_event_loop()
    try:
        yield PropDb(loop, make_sessionmaker(engine))
    finally:
        loop.run_until_complete(engine.dispose())
        loop.close()


# --- claim_due ------------------------------------------------------------------------------

_ROW = st.tuples(
    st.sampled_from(
        ["pending", "pending", "pending", "sending", "sent", "failed", "cancelled", "unknown"]
    ),
    st.integers(1, 9),  # priority
    st.integers(-5, 5),  # not_before relative to now
    st.one_of(st.none(), st.integers(-5, 5)),  # next_attempt_at relative to now
)


@PROP
@given(rows=st.lists(_ROW, max_size=14), limit=st.integers(1, 16))
def test_property_claim_due_takes_the_due_rows_most_urgent_first(
    prop_db: PropDb, rows: list[tuple[str, int, int, int | None]], limit: int
) -> None:
    prop_db.reset()

    async def scenario() -> None:
        async with write_tx(prop_db.sm) as session:
            made = [
                await add_row(
                    session,
                    status=status,
                    priority=priority,
                    not_before=T0 + not_before,
                    next_attempt_at=None if retry is None else T0 + retry,
                )
                for status, priority, not_before, retry in rows
            ]
        due = sorted(
            (row.priority, row.not_before, row.id)
            for row in made
            if row.status == "pending"
            and row.not_before <= T0
            and (row.next_attempt_at is None or row.next_attempt_at <= T0)
        )
        expected = [row_id for _, _, row_id in due]
        claimed: list[int] = []
        batches = 0
        while True:
            async with write_tx(prop_db.sm) as session:
                batch = [n.id for n in await claim_due(session, T0, limit)]
            if not batch:
                break
            assert len(batch) <= limit
            claimed.extend(batch)
            batches += 1
        assert claimed == expected  # consecutive slices of the urgency order, nothing twice
        assert batches == -(-len(expected) // limit)
        async with read_session(prop_db.sm) as session:
            stored = {n.id: n for n in (await session.scalars(select(Notification))).all()}
        for row_id, (status, *_rest) in zip((n.id for n in made), rows, strict=True):
            row = stored[row_id]
            if row_id in expected:
                assert (row.status, row.claimed_at) == ("sending", T0)
            else:
                assert row.status == status  # nothing else was touched

    prop_db.run(scenario())


# --- retry arithmetic -----------------------------------------------------------------------

_ERROR = st.tuples(
    st.sampled_from(["transient", "rate_limited", "permanent"]),
    st.one_of(st.none(), st.integers(1, 20_000)),
)


@PROP
@given(errors=st.lists(_ERROR, min_size=1, max_size=9))
def test_property_retry_timeline_follows_the_schedule(
    prop_db: PropDb, errors: list[tuple[str, int | None]]
) -> None:
    prop_db.reset()

    async def scenario() -> None:
        now = T0
        async with write_tx(prop_db.sm) as session:
            row = await add_row(session, status="sending", claimed_at=now, not_before=now)
        row_id = row.id
        attempts = 0
        final = False
        for kind, retry_after in errors:
            async with write_tx(prop_db.sm) as session:
                outcome = await mark_failed(
                    session,
                    row_id,
                    error="boom",
                    kind=kind,  # type: ignore[arg-type]
                    retry_after=retry_after,
                    now=now,
                )
            if final:
                assert outcome is None  # a finished row is never touched again
                continue
            attempts += 1
            if kind == "permanent" or attempts == 6:
                assert outcome == FailureOutcome("failed", attempts, None)
                final = True
                continue
            delay = RETRY_DELAYS_S[attempts - 1]
            if kind == "rate_limited" and retry_after:
                delay = max(delay, retry_after)
            assert outcome == FailureOutcome("pending", attempts, now + delay)
            async with write_tx(prop_db.sm) as session:
                assert await claim_due(session, now + delay - 1) == []  # not due yet
            async with write_tx(prop_db.sm) as session:
                claimed = await claim_due(session, now + delay)  # due exactly then
            assert [n.id for n in claimed] == [row_id]
            now += delay

    prop_db.run(scenario())


# --- secrets are never stored ---------------------------------------------------------------

_HEX = st.text(alphabet="0123456789abcdef", min_size=32, max_size=48)
_WORDS = st.text(alphabet=string.ascii_letters + " :=/", max_size=12)


@st.composite
def _text_with_secret(draw: st.DrawFn) -> tuple[str, str]:
    secret = draw(_HEX)
    prefix = draw(st.sampled_from(["", "ee", "dd", "secret=", "secret=ee"]))
    return f"{draw(_WORDS)}{prefix}{secret}{draw(_WORDS)}", secret


@PROP
@given(
    title=_text_with_secret(),
    lines=st.lists(_text_with_secret(), max_size=3),
    link=_HEX,
    channel=st.sampled_from(["tg_admin", "email_admin"]),
)
def test_property_no_secret_survives_enqueue(
    prop_db: PropDb,
    title: tuple[str, str],
    lines: list[tuple[str, str]],
    link: str,
    channel: str,
) -> None:
    prop_db.reset()
    context = sample_context("admin.alert_fired")
    context["title"] = title[0]
    context["details_lines"] = [text for text, _ in lines]
    context["links"] = [
        {
            "label": "Основной",
            "url": f"tg://proxy?server=h&port=443&secret=ee{link}",
            "https_url": f"https://t.me/proxy?server=h&port=443&secret=ee{link}",
        }
    ]
    secrets = [title[1], link, *(secret for _, secret in lines)]

    async def scenario() -> None:
        async with write_tx(prop_db.sm) as session:
            made = await enqueue(
                session,
                channel=channel,
                template_key="admin.alert_fired",
                context=context,
                dedup_key="prop:1",
                recipient="1" if channel == "tg_admin" else "admin@example.com",
                now=T0,
            )
            assert made is not None
        async with read_session(prop_db.sm) as session:
            row = (await session.scalars(select(Notification))).one()
        stored = "\n".join(
            part for part in (row.context_json, row.subject, row.body, row.recipient) if part
        )
        for secret in secrets:
            assert secret not in stored
        assert json.loads(row.context_json)["links"][0]["url"] == "ee3f…***"

    prop_db.run(scenario())


# --- templates are inert --------------------------------------------------------------------

_PAYLOADS = [
    "{{7*7}}",
    "{% if 1 %}x{% endif %}",
    "{{ ''.__class__.__mro__ }}",
    "${7*7}",
    "{{config}}",
    "{{ cycler }}",
    "{#",
    "#}",
    "{{",
    "}}",
    "{%",
    "%}",
    "{% raw %}",
]
_TITLE = st.lists(
    st.one_of(
        st.sampled_from(_PAYLOADS), st.from_regex(r"[A-Za-z0-9А-Яа-я._-]{1,6}", fullmatch=True)
    ),
    min_size=1,
    max_size=5,
).map("".join)


@PROP
@given(title=_TITLE, name=_TITLE)
def test_property_context_values_are_never_evaluated(title: str, name: str) -> None:
    context = sample_context("admin.alert_fired")
    context["title"] = title
    _, body = render("admin.alert_fired", "telegram", context)
    assert body.splitlines()[0] == f"[!!] КРИТИЧНО: {title}"
    subject, _ = render("admin.alert_fired", "email", context)
    assert subject == f"[!!] {title}"
    over = sample_context("admin.device_over")
    over["name"] = name
    _, over_body = render("admin.device_over", "telegram", over)
    assert f"Превышен лимит устройств: {name} (ivan)" in over_body


# --- header injection -----------------------------------------------------------------------


def _deliver(subject: str, to: str = "admin@example.com") -> SpySend:
    spy = SpySend()
    asyncio.run(send(smtp_settings(), None, to, subject, "Тело", smtp_send=spy))
    return spy


@PROP
@given(
    head=st.text(max_size=20),
    breaker=st.sampled_from(["\r", "\n", "\r\n", "\x0b", "\x0c", "\x1c", "\x85"]),
    tail=st.text(max_size=20),
    where=st.sampled_from(["subject", "to"]),
)
def test_property_a_line_break_in_a_header_is_refused(
    head: str, breaker: str, tail: str, where: str
) -> None:
    spy = SpySend()
    subject = "Тема"
    to = "admin@example.com"
    if where == "subject":
        subject = f"{head}{breaker}{tail}"
    else:
        to = f"{to}{breaker}Bcc: evil@example.com"
    with pytest.raises(UnsafeHeaderError):
        asyncio.run(send(smtp_settings(), None, to, subject, "Тело", smtp_send=spy))
    assert spy.calls == []  # nothing reached the SMTP layer


@PROP
@given(subject=st.text(alphabet=st.characters(blacklist_categories=("Cc", "Cs")), max_size=80))
def test_property_a_clean_subject_never_adds_headers(subject: str) -> None:
    spy = _deliver(subject)
    assert sorted(spy.message.keys()) == [
        "Auto-Submitted",
        "Content-Transfer-Encoding",
        "Content-Type",
        "Date",
        "From",
        "MIME-Version",
        "Message-ID",
        "Subject",
        "To",
    ]
    assert spy.kwargs["recipients"] == ["admin@example.com"]


# --- scrubbing ------------------------------------------------------------------------------


@PROP
@given(
    bot_id=st.integers(10_000_000, 9_999_999_999),
    tail=st.text(alphabet=string.ascii_letters + string.digits + "_-", min_size=35, max_size=40),
    before=st.text(max_size=30),
    after=st.text(max_size=30),
)
def test_property_a_bot_token_never_survives_scrubbing(
    bot_id: int, tail: str, before: str, after: str
) -> None:
    token = f"{bot_id}:{tail}"
    text = f"{before}/bot{token}/sendMessage{after}"
    for out in (scrub_text(text, token), scrub_text(text), ChannelError("transient", text).message):
        assert token not in out
        assert tail not in out
    assert "\n" not in scrub_text("a\nb\r\nc")


# --- presend --------------------------------------------------------------------------------

_REF = 1_800_000_000


@PROP
@given(
    delta=st.integers(-3, 3),
    status=st.sampled_from(["active", "disabled", "deleted"]),
    now_offset=st.integers(-3, 3),
    expired_template=st.booleans(),
)
def test_property_presend_cancels_exactly_when_the_premise_is_gone(
    prop_db: PropDb, delta: int, status: str, now_offset: int, expired_template: bool
) -> None:
    prop_db.reset()
    now = _REF + now_offset

    async def scenario() -> None:
        async with write_tx(prop_db.sm) as session:
            user = await add_user(session, status=status, expires_at=_REF + delta)
            row = await add_row(
                session,
                channel="email_user",
                template_key="user.expired" if expired_template else "user.reminder",
                user_id=user.id,
                ref_expires_at=_REF,
            )
        async with read_session(prop_db.sm) as session:
            fresh = await session.get(Notification, row.id)
            assert fresh is not None
            verdict = await presend_check(session, fresh, now)
        if delta != 0 or status != "active":
            assert verdict.cancelled  # a renewal, an edit or a block always cancels
        elif expired_template:
            assert verdict.valid == (now >= _REF)  # no announcement before the expiry moment
        else:
            assert verdict.valid  # an unchanged reminder is valid at any time

    prop_db.run(scenario())


# --- digest ---------------------------------------------------------------------------------

_DIGEST_USER = st.builds(
    DigestUser,
    name=st.just("Иван"),
    username=st.just("ivan"),
    expires_at=st.just(T0),
)


@PROP
@given(
    today=st.lists(_DIGEST_USER, max_size=40),
    tomorrow=st.lists(_DIGEST_USER, max_size=40),
    alerts=st.lists(
        st.builds(
            DigestAlert,
            severity=st.sampled_from(["critical", "warning", "info"]),
            title=st.just("Тревога"),
            since=st.just(T0),
        ),
        max_size=40,
    ),
)
def test_property_digest_lists_are_cut_and_counted(
    today: list[DigestUser], tomorrow: list[DigestUser], alerts: list[DigestAlert]
) -> None:
    data = DigestData(
        day=date(2026, 10, 7),
        expiring_today=tuple(today),
        expiring_tomorrow=tuple(tomorrow),
        alerts=tuple(alerts),
    )
    context = digest_context(data)
    for name, size in (
        ("expiring_today", len(today)),
        ("expiring_tomorrow", len(tomorrow)),
        ("alerts", len(alerts)),
        ("expired_yesterday", 0),
        ("overages", 0),
    ):
        assert len(context[name]) == min(size, DIGEST_LIST_LIMIT)
        assert context[f"{name}_total"] == size
        assert context[f"{name}_more"] == max(size - DIGEST_LIST_LIMIT, 0)
    assert context["quiet"] == (not (today or tomorrow or alerts))
    _, body = render("admin.digest", "telegram", context)
    assert body.count("•") == sum(
        len(context[n])
        for n in ("expiring_today", "expiring_tomorrow", "expired_yesterday", "overages", "alerts")
    )
    assert FAKE_SECRET not in body
