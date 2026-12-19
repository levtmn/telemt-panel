"""Alerts, notification templates, reminder rules and the notification outbox (design 4.5)."""

from __future__ import annotations

from sqlalchemy import CheckConstraint, ForeignKey, Index, text
from sqlalchemy.orm import Mapped, mapped_column

from mtpanel.db.base import Base
from mtpanel.db.enums import (
    AlertSeverity,
    AlertState,
    NotificationChannel,
    NotificationStatus,
    ReminderAudience,
    TemplateChannel,
    check_in,
    sql_list,
)


class Alert(Base):
    """An alert instance. At most one open (pending/firing) alert per ``(rule, subject_key)``."""

    __tablename__ = "alerts"
    __table_args__ = (
        CheckConstraint(check_in("severity", AlertSeverity), name="severity"),
        CheckConstraint(check_in("state", AlertState), name="state"),
        Index(
            "ux_alert_open",
            "rule",
            "subject_key",
            unique=True,
            sqlite_where=text(f"state IN ({sql_list(AlertState.PENDING, AlertState.FIRING)})"),
        ),
        Index("ix_alerts_subject", "rule", "subject_key", "resolved_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    rule: Mapped[str]
    subject_key: Mapped[str]
    severity: Mapped[str]
    state: Mapped[str]
    title: Mapped[str]
    details_json: Mapped[str | None]
    first_at: Mapped[int]
    last_at: Mapped[int]
    fired_at: Mapped[int | None]
    resolved_at: Mapped[int | None]
    ok_streak: Mapped[int] = mapped_column(server_default=text("0"))
    transitions: Mapped[int] = mapped_column(server_default=text("0"))
    last_notified_at: Mapped[int | None]
    notify_count: Mapped[int] = mapped_column(server_default=text("0"))
    acked_at: Mapped[int | None]
    muted_until: Mapped[int | None]
    tg_message_id: Mapped[str | None]


class NotificationTemplate(Base):
    """An editable message template keyed by ``(key, channel)``."""

    __tablename__ = "notification_templates"
    __table_args__ = (
        CheckConstraint(check_in("channel", TemplateChannel), name="channel"),
        {"sqlite_with_rowid": False},
    )

    key: Mapped[str] = mapped_column(primary_key=True)
    channel: Mapped[str] = mapped_column(primary_key=True)
    subject: Mapped[str | None]
    body: Mapped[str]
    is_default: Mapped[bool] = mapped_column(server_default=text("1"))
    updated_at: Mapped[int]


class ReminderRule(Base):
    """An expiry reminder rule: ``offset_days`` relative to expiry, sent at ``send_at_local``.

    ``plan_kinds`` is a comma-separated list of plan kinds the rule applies to.
    """

    __tablename__ = "reminder_rules"
    __table_args__ = (CheckConstraint(check_in("audience", ReminderAudience), name="audience"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    offset_days: Mapped[int]
    send_at_local: Mapped[str] = mapped_column(server_default="12:00")
    audience: Mapped[str]
    template_key: Mapped[str]
    plan_kinds: Mapped[str] = mapped_column(server_default="paid,trial,free")
    enabled: Mapped[bool] = mapped_column(server_default=text("1"))


class Notification(Base):
    """The notification outbox and delivery journal.

    ``dedup_key`` is globally unique, which makes planners idempotent. ``context_json``
    carries no secrets (links are rendered at send time) and ``body`` is stored masked.
    """

    __tablename__ = "notifications"
    __table_args__ = (
        CheckConstraint(check_in("channel", NotificationChannel), name="channel"),
        CheckConstraint(check_in("status", NotificationStatus), name="status"),
        Index("ix_notif_due", "status", "not_before", "priority"),
        Index("ix_notif_user", "user_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    channel: Mapped[str]
    recipient: Mapped[str]
    user_id: Mapped[int | None]
    alert_id: Mapped[int | None]
    template_key: Mapped[str]
    context_json: Mapped[str]
    include_links: Mapped[bool] = mapped_column(server_default=text("0"))
    ref_expires_at: Mapped[int | None]
    subject: Mapped[str | None]
    body: Mapped[str]
    dedup_key: Mapped[str] = mapped_column(unique=True)
    status: Mapped[str]
    priority: Mapped[int] = mapped_column(server_default=text("5"))
    not_before: Mapped[int]
    attempts: Mapped[int] = mapped_column(server_default=text("0"))
    next_attempt_at: Mapped[int | None]
    claimed_at: Mapped[int | None]
    last_error: Mapped[str | None]
    sent_at: Mapped[int | None]
    provider_msg_id: Mapped[str | None]
    reply_to_msg_id: Mapped[str | None]
    fallback_for: Mapped[int | None] = mapped_column(ForeignKey("notifications.id"))
    created_at: Mapped[int]
