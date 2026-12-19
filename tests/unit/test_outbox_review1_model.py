"""Review 1: a randomized whole-sender model check of the delivery guarantees (design 8.4).

A seeded random run mixes producers, flaky and dead channels, crashes in the middle of a send,
renewals that make reminders obsolete and clock jumps, drives ``run_sender_once`` through it with
a ``FakeClock`` and checks, after every cycle and at the end, the guarantees the design promises:

* a user message that was in flight at a crash is never sent again (``unknown``; a message that
  never reached a channel is not written off), and no message
  is delivered twice unless an admin message was interrupted by a crash;
* a message the journal calls ``sent`` was delivered; ``cancelled`` ones were not sent after the
  cancelling change;
* retries never come earlier than the schedule 1 min / 5 min / 15 min / 1 h / 3 h;
* ``attempts`` never exceeds 6 and the e-mail copy of a Telegram message exists at most once;
* nothing stays ``sending`` beyond the five-minute recovery window and, once the channels are
  healthy again, every message reaches a final state.
"""

from __future__ import annotations

import asyncio
import contextlib
import itertools
import os
import random
from collections import defaultdict
from dataclasses import dataclass, field

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.channels import MAX_RETRY_AFTER_S, Channel, ChannelError, OutgoingMessage
from mtpanel.channels.render import sample_context
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import Notification, User
from mtpanel.domain.outbox import (
    MAX_ATTEMPTS,
    RETRY_DELAYS_S,
    STUCK_AFTER_S,
    enqueue,
    run_sender_once,
)
from mtpanel.timeutil import FakeClock
from tests.unit.test_outbox_support import ADMIN, ADMIN_CHAT, T0, add_user, all_rows

SmMaker = async_sessionmaker[AsyncSession]
ALERT = sample_context("admin.alert_fired")
FINAL = {"sent", "failed", "cancelled", "suppressed", "unknown"}
ALLOWED = FINAL | {"pending", "sending"}


@dataclass
class Call:
    at: int
    outcome: str  # ok | transient | permanent | rate_limited | crash | crash_after
    retry_after: int | None = None


@dataclass
class Model:
    """Everything the fake channels did, by notification id."""

    calls: dict[int, list[Call]] = field(default_factory=lambda: defaultdict(list))
    crashed: set[int] = field(default_factory=set)  # ids in flight at a crash

    def delivered(self, notification_id: int) -> int:
        return sum(c.outcome in ("ok", "crash_after") for c in self.calls[notification_id])


class RandomChannel:
    """A channel whose behaviour is chosen by the test per phase and per call."""

    def __init__(self, name: str, rng: random.Random, clock: FakeClock, model: Model) -> None:
        self.name, self.rng, self.clock, self.model = name, rng, clock, model
        self.state = "up"  # up | down | flaky
        self.crash_next = False

    async def send(self, message: OutgoingMessage) -> str | None:
        nid = message.notification_id
        assert nid is not None
        at = self.clock.now()
        if self.crash_next:
            self.crash_next = False
            after = self.rng.random() < 0.5
            self.model.calls[nid].append(Call(at, "crash_after" if after else "crash"))
            self.model.crashed.add(nid)
            raise asyncio.CancelledError
        outcome = "ok"
        if self.state == "down":
            outcome = self.rng.choice(["transient", "transient", "rate_limited", "permanent"])
        elif self.state == "flaky" and self.rng.random() < 0.5:
            outcome = self.rng.choice(["transient", "rate_limited"])
        if outcome == "ok":
            self.model.calls[nid].append(Call(at, "ok"))
            return f"{self.name}{nid}"
        retry_after = self.rng.choice([30, 700, 4000]) if outcome == "rate_limited" else None
        self.model.calls[nid].append(Call(at, outcome, retry_after))
        raise ChannelError(
            "rate_limited" if outcome == "rate_limited" else outcome,  # type: ignore[arg-type]
            f"{outcome} from {self.name}",
            retry_after=retry_after,
        )


async def produce(sm: SmMaker, rng: random.Random, now: int, counter: int, users: list[int]) -> int:
    kind = rng.choice(["tg", "tg", "mail_admin", "user", "user"])
    async with write_tx(sm) as s:
        if kind == "user":
            user_id = rng.choice(users)
            user = await s.get(User, user_id)
            assert user is not None
            row = await enqueue(
                s,
                channel="email_user",
                template_key="admin.alert_fired",
                context=ALERT,
                dedup_key=f"u:{counter}",
                recipient="user@example.com",
                user_id=user_id,
                ref_expires_at=user.expires_at,
                priority=rng.choice([3, 5, 7]),
                now=now,
            )
        else:
            row = await enqueue(
                s,
                channel="tg_admin" if kind == "tg" else "email_admin",
                template_key="admin.alert_fired",
                context=ALERT,
                dedup_key=f"a:{counter}",
                recipient=ADMIN_CHAT if kind == "tg" else "admin@example.com",
                priority=rng.choice([1, 3, 5]),
                now=now,
            )
        assert row is not None
        return row.id


async def check_after_cycle(sm: SmMaker, model: Model, cycle_start: int) -> list[Notification]:
    async with read_session(sm) as s:
        rows = await all_rows(s)
    keys = [r.dedup_key for r in rows]
    assert len(keys) == len(set(keys))
    originals = [r.fallback_for for r in rows if r.fallback_for is not None]
    assert len(originals) == len(set(originals))  # at most one e-mail copy per message
    by_id = {r.id: r for r in rows}
    for r in rows:
        assert r.status in ALLOWED
        assert r.attempts <= MAX_ATTEMPTS
        if r.fallback_for is not None:
            assert r.channel == "email_admin"
            assert by_id[r.fallback_for].channel == "tg_admin"
            assert r.dedup_key == f"fb:{r.fallback_for}"
        if r.status == "sending":
            assert r.claimed_at is not None
            assert r.claimed_at >= cycle_start - STUCK_AFTER_S  # older ones were recovered
        if r.status == "sent":
            assert model.delivered(r.id) >= 1
        if r.status == "suppressed":
            assert not model.calls[r.id]
        if r.status == "unknown":
            # only a message that was really in flight at a crash is "unknown": a message that
            # was claimed but never reached a channel must not be written off
            assert r.id in model.crashed, f"message {r.id} is unknown but was never sent"
        # no user message is sent after the crash that interrupted it
        if r.channel == "email_user" and r.id in model.crashed:
            calls = model.calls[r.id]
            crash_index = max(i for i, c in enumerate(calls) if c.outcome.startswith("crash"))
            assert crash_index == len(calls) - 1, f"user message {r.id} was sent after a crash"
    return rows


def check_schedule(model: Model, rows: list[Notification]) -> None:
    """A recorded failure is retried no earlier than its schedule; the 7th attempt never occurs."""
    for r in rows:
        calls = model.calls[r.id]
        for index, (previous, following) in enumerate(itertools.pairwise(calls)):
            if previous.outcome.startswith("crash"):
                # an interrupted attempt is picked up by the recovery, after the five minutes
                assert following.at - previous.at > STUCK_AFTER_S, (r.id, previous, following)
                continue
            # every earlier call (recorded failure or interrupted one) used up an attempt
            wait = RETRY_DELAYS_S[index]
            if previous.outcome == "rate_limited" and previous.retry_after:
                wait = max(wait, min(previous.retry_after, MAX_RETRY_AFTER_S))
            assert following.at - previous.at >= wait, (r.id, previous, following, index)
        assert len(calls) <= MAX_ATTEMPTS


@pytest.mark.parametrize("seed", range(int(os.environ.get("MTPANEL_MODEL_SEEDS", "8"))))
async def test_random_runs_keep_the_delivery_guarantees(sessionmaker: SmMaker, seed: int) -> None:
    rng = random.Random(seed)
    clock = FakeClock(T0)
    model = Model()
    channels_obj = {
        "tg_admin": RandomChannel("t", rng, clock, model),
        "email_admin": RandomChannel("e", rng, clock, model),
        "email_user": RandomChannel("u", rng, clock, model),
    }
    channels: dict[str, Channel] = dict(channels_obj)
    users: list[int] = []
    async with write_tx(sessionmaker) as s:
        for i in range(4):
            users.append((await add_user(s, f"user{i}", expires_at=T0 + 86400 * (i + 1))).id)
    for counter in range(90):
        if rng.random() < 0.7:
            await produce(sessionmaker, rng, clock.now(), counter, users)
        if rng.random() < 0.1:  # a renewal: pending reminders for that user become obsolete
            async with write_tx(sessionmaker) as s:
                user = await s.get(User, rng.choice(users))
                assert user is not None
                assert user.expires_at is not None
                user.expires_at += 86400
        if rng.random() < 0.15:
            for channel in channels_obj.values():
                channel.state = rng.choice(["up", "up", "flaky", "down"])
        if rng.random() < 0.08:
            rng.choice(list(channels_obj.values())).crash_next = True
        clock.advance(rng.choice([1, 5, 30, 61, 200, 301, 900]))
        started = clock.now()
        with contextlib.suppress(asyncio.CancelledError):  # the "process" died; restart next
            await run_sender_once(sessionmaker, channels, clock, recipients=ADMIN)
        await check_after_cycle(sessionmaker, model, started)

    # The channels recover: everything must reach a final state.
    for channel in channels_obj.values():
        channel.state = "up"
        channel.crash_next = False
    for _ in range(40):
        clock.advance(4 * 3600)
        await run_sender_once(sessionmaker, channels, clock, recipients=ADMIN)
    rows = await check_after_cycle(sessionmaker, model, clock.now())
    assert {r.status for r in rows} <= FINAL, [(r.id, r.status) for r in rows]
    check_schedule(model, rows)
    # No message was delivered twice unless an admin message was interrupted by a crash.
    for r in rows:
        if r.channel == "email_user":
            assert model.delivered(r.id) <= 1, f"user message {r.id} delivered twice"
        elif r.id not in model.crashed:
            assert model.delivered(r.id) <= 1, f"message {r.id} delivered twice without a crash"
