"""Probe agents, runs and per-entry-point results (design section 4.5).

Like the statistics tables these carry no foreign keys: results arrive from an external
agent through the ingest directory and are pruned independently of their parents.
"""

from __future__ import annotations

from sqlalchemy import Index
from sqlalchemy.orm import Mapped, mapped_column

from mtpanel.db.base import Base


class ProbeAgent(Base):
    """A probe VPS (``awg_ip`` is its address inside the AmneziaWG subnet)."""

    __tablename__ = "probe_agents"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(unique=True)
    awg_ip: Mapped[str]
    agent_version: Mapped[str | None]
    last_seen_at: Mapped[int | None]
    created_at: Mapped[int]
    disabled_at: Mapped[int | None]


class ProbeRun(Base):
    """One run of a probe agent; ``run_uuid`` makes ingest idempotent."""

    __tablename__ = "probe_runs"

    id: Mapped[int] = mapped_column(primary_key=True)
    agent_id: Mapped[int]
    run_uuid: Mapped[str] = mapped_column(unique=True)
    targets_version: Mapped[int]
    started_at: Mapped[int]
    finished_at: Mapped[int]
    received_at: Mapped[int]
    control_ok: Mapped[bool]
    route_ok: Mapped[bool]
    n_targets: Mapped[int]


class ProbeResult(Base):
    """The outcome of probing one entry point (see ``ProbeOutcome`` for ``outcome``)."""

    __tablename__ = "probe_results"
    __table_args__ = (Index("ix_probe_entry_at", "entry_point_id", "at"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    run_id: Mapped[int]
    entry_point_id: Mapped[int]
    at: Mapped[int]
    outcome: Mapped[str]
    level_reached: Mapped[int]
    tcp_ms: Mapped[int | None]
    tls_ms: Mapped[int | None]
    mtproto_ms: Mapped[int | None]
    detail: Mapped[str | None]
