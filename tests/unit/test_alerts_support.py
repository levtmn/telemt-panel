"""Shared helpers of the alert-engine tests (no tests live here).

Time is always an explicit integer (``T0`` plus offsets); nothing reads a clock or sleeps.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.enums import AlertSeverity
from mtpanel.db.models.alerts import Alert
from mtpanel.domain.alerts import AlertManager, EvaluationReport, NotifyKind
from mtpanel.domain.alerts_rules import (
    DeviceEpisode,
    EntryFacts,
    ExpiredUserFact,
    Finding,
    HostFacts,
    NodeFacts,
    RuleInput,
    SuppressReason,
)

T0 = 1_800_000_000
MIN = 60
HOUR = 3600

CRIT = AlertSeverity.CRITICAL
WARN = AlertSeverity.WARNING
INFO = AlertSeverity.INFO

#: An obviously fake 32-hex user secret and its fake-TLS link form (never a real value).
FAKE_SECRET = "00112233445566778899aabbccddeeff"
FAKE_LINK = f"ee{FAKE_SECRET}7777772e676f6f676c652e636f6d"


def make_finding(
    rule: str = "node_api_down",
    subject: str = "node:1",
    *,
    met: bool = True,
    severity: AlertSeverity = CRIT,
    title: str | None = None,
    details: Mapping[str, Any] | None = None,
    pending: int = 0,
    clear_checks: int = 2,
    clear_after: int = 0,
    undecided: bool = False,
    node_id: int | None = None,
    suppress: SuppressReason | None = None,
) -> Finding:
    """A finding with sensible defaults; every knob of :class:`Finding` is a keyword."""
    return Finding(
        rule=rule,
        subject_key=subject,
        severity=severity,
        title_ru=title or f"Тестовая тревога {rule} {subject}",
        details={"k": 1} if details is None else details,
        condition_met=met,
        pending_for_s=pending,
        clear_checks=clear_checks,
        clear_after_s=clear_after,
        undecided=undecided,
        node_id=node_id,
        suppress=suppress,
    )


def met(**kwargs: Any) -> Finding:
    return make_finding(met=True, **kwargs)


def clear(**kwargs: Any) -> Finding:
    return make_finding(met=False, **kwargs)


def undecided(**kwargs: Any) -> Finding:
    return make_finding(met=False, undecided=True, **kwargs)


def node(node_id: int = 1, **kwargs: Any) -> NodeFacts:
    """An active node with healthy values unless a keyword says otherwise."""
    fields: dict[str, Any] = {"name": f"fra-{node_id}", "status": "active"}
    fields.update(kwargs)
    return NodeFacts(node_id=node_id, **fields)


def entry(entry_id: int = 1, node_id: int = 1, **kwargs: Any) -> EntryFacts:
    fields: dict[str, Any] = {
        "kind": "direct",
        "label": f"Прямой {entry_id}",
        "host": f"e{entry_id}.example.org",
        "tls_domain": "www.example.com",
    }
    fields.update(kwargs)
    return EntryFacts(entry_id=entry_id, node_id=node_id, **fields)


def episode(user_id: int = 1, **kwargs: Any) -> DeviceEpisode:
    fields: dict[str, Any] = {
        "username": f"user{user_id}",
        "started_at": T0,
        "allowed": 2,
        "max_sustained": 3,
    }
    fields.update(kwargs)
    return DeviceEpisode(user_id=user_id, **fields)


def expired_fact(user_id: int = 1, node_id: int = 1, **kwargs: Any) -> ExpiredUserFact:
    """A user who expired ten minutes before ``T0`` and is still enabled on the node."""
    fields: dict[str, Any] = {
        "username": f"user{user_id}",
        "expires_at": T0 - 600,
        "node_enabled": True,
    }
    fields.update(kwargs)
    return ExpiredUserFact(node_id=node_id, user_id=user_id, **fields)


def rule_input(
    now: int = T0,
    *,
    nodes: tuple[NodeFacts, ...] = (),
    entries: tuple[EntryFacts, ...] = (),
    episodes: tuple[DeviceEpisode, ...] = (),
    host: HostFacts | None = None,
    pinned: str | None = None,
    rollout: bool = False,
    expired: tuple[ExpiredUserFact, ...] = (),
) -> RuleInput:
    return RuleInput(
        now=now,
        nodes=nodes,
        entry_points=entries,
        device_episodes=episodes,
        host=host,
        pinned_version=pinned,
        rollout_active=rollout,
        expired_users=expired,
    )


# ---------------------------------------------------------------------------
# The in-memory notification sink
# ---------------------------------------------------------------------------


def dedup_key(kind: NotifyKind, alert_id: int, repeat_no: int | None) -> str:
    """The notification key of design 8.2 for a message."""
    if kind == "repeat":
        return f"alert:{alert_id}:repeat:{repeat_no}"
    return f"alert:{alert_id}:{kind}"


@dataclass(frozen=True, slots=True)
class Call:
    """One ``enqueue`` call as the sink saw it."""

    kind: NotifyKind
    alert_id: int
    repeat_no: int | None
    key: str
    severity: str
    state: str
    title: str
    tg_message_id: str | None


class FakeSink:
    """Records every call; it does **not** deduplicate, so a duplicate message is visible.

    ``on_fire`` optionally stores a Telegram message id on the alert, as the real sink does once
    the message is delivered.
    """

    def __init__(self) -> None:
        self.calls: list[Call] = []
        self.tg_id_on_fire: str | None = None

    async def enqueue(self, kind: NotifyKind, alert: Alert, repeat_no: int | None = None) -> None:
        if (kind == "repeat") != (repeat_no is not None):
            raise AssertionError(f"repeat_no must be set exactly for repeats: {kind} {repeat_no}")
        if alert.id is None:
            raise AssertionError("the alert must be flushed before the sink is called")
        self.calls.append(
            Call(
                kind,
                alert.id,
                repeat_no,
                dedup_key(kind, alert.id, repeat_no),
                alert.severity,
                alert.state,
                alert.title,
                alert.tg_message_id,
            )
        )
        if kind == "fire" and self.tg_id_on_fire is not None:
            alert.tg_message_id = self.tg_id_on_fire

    @property
    def keys(self) -> list[str]:
        return [call.key for call in self.calls]

    def kinds(self) -> list[str]:
        return [call.kind for call in self.calls]

    def count(self, kind: NotifyKind) -> int:
        return sum(1 for call in self.calls if call.kind == kind)

    def assert_no_duplicate_keys(self) -> None:
        assert len(self.keys) == len(set(self.keys)), f"duplicate notification keys: {self.keys}"

    def clear(self) -> None:
        self.calls.clear()


class FailingSink:
    """A sink whose ``enqueue`` raises (the transaction must roll back)."""

    async def enqueue(self, kind: NotifyKind, alert: Alert, repeat_no: int | None = None) -> None:
        raise RuntimeError("sink down")


# ---------------------------------------------------------------------------
# Database helpers
# ---------------------------------------------------------------------------


async def run_round(
    sm: async_sessionmaker[AsyncSession],
    manager: AlertManager,
    findings: list[Finding],
    now: int,
    *,
    covered: frozenset[str] | set[str] | tuple[str, ...] = (),
) -> EvaluationReport:
    """One worker round: an ``AlertManager.evaluate`` inside its own ``write_tx``."""
    async with write_tx(sm) as session:
        return await manager.evaluate(session, findings, now, covered_rules=covered)


async def all_alerts(sm: async_sessionmaker[AsyncSession]) -> list[Alert]:
    """Every alert row, by id (read in its own read-only session)."""
    async with read_session(sm) as session:
        return list(await session.scalars(select(Alert).order_by(Alert.id)))


async def only_alert(sm: async_sessionmaker[AsyncSession]) -> Alert:
    rows = await all_alerts(sm)
    assert len(rows) == 1, f"expected exactly one alert, found {len(rows)}"
    return rows[0]


def snapshot(rows: list[Alert]) -> list[tuple[Any, ...]]:
    """Comparable image of rows: every column, so 'same rows' means really the same."""
    return [
        (
            r.id,
            r.rule,
            r.subject_key,
            r.severity,
            r.state,
            r.title,
            r.details_json,
            r.first_at,
            r.last_at,
            r.fired_at,
            r.resolved_at,
            r.ok_streak,
            r.transitions,
            r.last_notified_at,
            r.notify_count,
            r.acked_at,
            r.muted_until,
            r.tg_message_id,
        )
        for r in rows
    ]


#: The eight M3 sync rules: they have their own tables and end-to-end tests
#: (test_alerts_sync_rules.py, tests/integration/node_switch), so the enumerations of the older
#: rules leave them out.
SYNC_RULES = frozenset(
    {
        "node_api_auth",
        "sync_paused_mass_change",
        "panel_clock_skew",
        "sync_error",
        "node_drift",
        "node_not_writable",
        "node_unknown_users",
        "node_runtime_lag",
        "secret_unobservable",
    }
)
