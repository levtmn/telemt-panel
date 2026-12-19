"""Statistics and device tracking tables (design section 4.4).

None of these tables has foreign keys: they are written by the poller at high frequency and
pruned or rolled up by the daily job, and rows may legitimately outlive a deleted user or node.
"""

from __future__ import annotations

from sqlalchemy import Index, text
from sqlalchemy.orm import Mapped, mapped_column

from mtpanel.db.base import Base


class IpPresence(Base):
    """One (user, node, IP) presence interval, extended each poll tick. Kept 30 days.

    ``ip_key`` is the normalized IP used to union devices across nodes.
    """

    __tablename__ = "ip_presence"
    __table_args__ = (
        Index("ix_ipp_user_last", "user_id", "last_seen"),
        Index("ix_ipp_ipkey_last", "ip_key", "last_seen"),
        Index("ix_ipp_last", "last_seen"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int]
    node_id: Mapped[int]
    ip: Mapped[str]
    ip_key: Mapped[str]
    first_seen: Mapped[int]
    last_seen: Mapped[int]
    ticks: Mapped[int] = mapped_column(server_default=text("1"))


class DeviceRun(Base):
    """A run of a constant simultaneous-device count for a user (charts). Kept 30 days."""

    __tablename__ = "device_runs"
    __table_args__ = ({"sqlite_with_rowid": False},)

    user_id: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
    start_ts: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
    end_ts: Mapped[int]
    count: Mapped[int]
    partial: Mapped[bool] = mapped_column(server_default=text("0"))


class UserLive(Base):
    """Latest live snapshot per user (one row per user, overwritten each tick)."""

    __tablename__ = "user_live"

    user_id: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
    ts: Mapped[int]
    ip_count: Mapped[int]
    sustained: Mapped[int | None]
    ips_json: Mapped[str]
    per_node_json: Mapped[str]
    connections: Mapped[int | None]


class TrafficCursor(Base):
    """Last seen ``total_octets`` per (node, user) for computing traffic deltas."""

    __tablename__ = "traffic_cursor"
    __table_args__ = ({"sqlite_with_rowid": False},)

    node_id: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
    user_id: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
    last_octets: Mapped[int]
    process_started_at: Mapped[int]
    ts: Mapped[int]


class UserNodeDaily(Base):
    """Per-user, per-node daily aggregate (``day`` is a Moscow date). Kept forever."""

    __tablename__ = "user_node_daily"
    __table_args__ = (
        Index("ix_und_node_day", "node_id", "day"),
        {"sqlite_with_rowid": False},
    )

    user_id: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
    node_id: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
    day: Mapped[str] = mapped_column(primary_key=True)
    bytes: Mapped[int] = mapped_column(server_default=text("0"))
    active_minutes: Mapped[int] = mapped_column(server_default=text("0"))
    max_ips: Mapped[int] = mapped_column(server_default=text("0"))
    max_connections: Mapped[int] = mapped_column(server_default=text("0"))


class UserDaily(Base):
    """Per-user daily aggregate with the device-limit evidence. Kept forever.

    ``sustained_ips_json`` is ``{ip_key: ticks_present_in_window}`` at the moment of the
    sustained maximum.
    """

    __tablename__ = "user_daily"
    __table_args__ = (
        Index("ix_ud_day", "day"),
        {"sqlite_with_rowid": False},
    )

    user_id: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
    day: Mapped[str] = mapped_column(primary_key=True)
    bytes: Mapped[int] = mapped_column(server_default=text("0"))
    active_minutes: Mapped[int] = mapped_column(server_default=text("0"))
    max_instant: Mapped[int] = mapped_column(server_default=text("0"))
    max_sustained: Mapped[int] = mapped_column(server_default=text("0"))
    sustained_at: Mapped[int | None]
    sustained_ips_json: Mapped[str | None]
    allowed_devices: Mapped[int | None]
    minutes_over: Mapped[int] = mapped_column(server_default=text("0"))
    distinct_ips: Mapped[int | None]
    partial_minutes: Mapped[int] = mapped_column(server_default=text("0"))


class NodeDaily(Base):
    """Per-node daily aggregate (``day`` is a Moscow date)."""

    __tablename__ = "node_daily"
    __table_args__ = ({"sqlite_with_rowid": False},)

    node_id: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
    day: Mapped[str] = mapped_column(primary_key=True)
    bytes: Mapped[int] = mapped_column(server_default=text("0"))
    max_users_online: Mapped[int | None]
    max_ips_online: Mapped[int | None]
    max_connections: Mapped[int | None]
    polls_ok: Mapped[int] = mapped_column(server_default=text("0"))
    polls_failed: Mapped[int] = mapped_column(server_default=text("0"))
    restarts: Mapped[int] = mapped_column(server_default=text("0"))


class DeviceOverage(Base):
    """A device-limit overage episode. At most one open episode (``ended_at`` NULL) per user."""

    __tablename__ = "device_overages"
    __table_args__ = (
        Index(
            "ux_overage_open",
            "user_id",
            unique=True,
            sqlite_where=text("ended_at IS NULL"),
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int]
    started_at: Mapped[int]
    ended_at: Mapped[int | None]
    allowed: Mapped[int]
    max_sustained: Mapped[int]
    alerted_max: Mapped[int | None]
    below_since: Mapped[int | None]
    acknowledged_at: Mapped[int | None]
    note: Mapped[str | None]
