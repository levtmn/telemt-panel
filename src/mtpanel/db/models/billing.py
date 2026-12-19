"""Plans, users, subscription periods, payments and Telegram link codes (design section 4.2)."""

from __future__ import annotations

from sqlalchemy import CheckConstraint, ForeignKey, Index, text
from sqlalchemy.orm import Mapped, mapped_column

from mtpanel.db.base import Base
from mtpanel.db.enums import (
    DisabledReason,
    PaymentMethod,
    PaymentSource,
    PaymentStatus,
    PeriodSource,
    PeriodUnit,
    PlanKind,
    UserStatus,
    check_in,
)


class Plan(Base):
    """A tariff plan. The user's kind (paid/free/trial) is derived from the plan.

    ``devices`` NULL means no limit (the user is never flagged); ``period_unit`` and
    ``period_count`` are NULL for the system plan 'Импорт (не назначен)'.
    """

    __tablename__ = "plans"
    __table_args__ = (
        CheckConstraint(check_in("kind", PlanKind), name="kind"),
        CheckConstraint(check_in("period_unit", PeriodUnit), name="period_unit"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    code: Mapped[str] = mapped_column(unique=True)
    name: Mapped[str]
    kind: Mapped[str]
    devices: Mapped[int | None]
    period_unit: Mapped[str | None]
    period_count: Mapped[int | None]
    price_minor: Mapped[int] = mapped_column(server_default=text("0"))
    currency: Mapped[str] = mapped_column(server_default="RUB")
    is_active: Mapped[bool] = mapped_column(server_default=text("1"))
    bot_visible: Mapped[bool] = mapped_column(server_default=text("0"))
    sort_order: Mapped[int] = mapped_column(server_default=text("0"))
    created_at: Mapped[int]
    updated_at: Mapped[int]


class User(Base):
    """A proxy user. ``secret`` is the 32-hex MTProto secret (plain; backups are encrypted).

    ``rev`` is bumped in the same transaction as every change of the desired node state.
    ``expires_at`` NULL means no expiry. ``username`` matches ``^[A-Za-z0-9_.-]{1,64}$``
    (validated in the domain layer), is immutable and is never reused.
    """

    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint(check_in("status", UserStatus), name="status"),
        CheckConstraint(check_in("disabled_reason", DisabledReason), name="disabled_reason"),
        Index("ix_users_status_expires", "status", "expires_at"),
        Index("ix_users_plan", "plan_id"),
        Index(
            "ux_users_telegram_user_id",
            "telegram_user_id",
            unique=True,
            sqlite_where=text("telegram_user_id IS NOT NULL AND status != 'deleted'"),
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(unique=True)
    display_name: Mapped[str]
    is_system: Mapped[bool] = mapped_column(server_default=text("0"))
    status: Mapped[str]
    disabled_reason: Mapped[str | None]
    category: Mapped[str | None]
    plan_id: Mapped[int | None] = mapped_column(ForeignKey("plans.id"))
    devices_override: Mapped[int | None]
    secret: Mapped[str]
    secret_rotated_at: Mapped[int | None]
    expires_at: Mapped[int | None]
    expiry_nonstandard: Mapped[bool] = mapped_column(server_default=text("0"))
    expiry_applied_at: Mapped[int | None]
    rev: Mapped[int] = mapped_column(server_default=text("1"))
    email: Mapped[str | None]
    notify_email: Mapped[bool] = mapped_column(server_default=text("1"))
    notify_telegram: Mapped[bool] = mapped_column(server_default=text("1"))
    notes: Mapped[str | None]
    legacy_peak_ips: Mapped[int | None]
    legacy_peak_at: Mapped[int | None]
    created_at: Mapped[int]
    updated_at: Mapped[int]
    deleted_at: Mapped[int | None]
    # Telegram link (migration 0004). ``telegram_state``: NULL (no id), 'linked' (the id is known,
    # the user never wrote to the bot), 'started' (the user wrote, so the bot can write back),
    # 'blocked' (Telegram refused a message: 403 / chat not found / bot blocked).
    telegram_user_id: Mapped[int | None]
    telegram_linked_at: Mapped[int | None]
    telegram_seen_at: Mapped[int | None]
    telegram_state: Mapped[str | None]


class Payment(Base):
    """A payment ledger entry (``paid_on`` is a Moscow calendar day ``YYYY-MM-DD``)."""

    __tablename__ = "payments"
    __table_args__ = (
        CheckConstraint(check_in("method", PaymentMethod), name="method"),
        CheckConstraint(check_in("source", PaymentSource), name="source"),
        CheckConstraint(check_in("status", PaymentStatus), name="status"),
        Index("ix_payments_user", "user_id", "created_at"),
        Index("ix_payments_status", "status", "paid_on"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    amount_minor: Mapped[int]
    currency: Mapped[str] = mapped_column(server_default="RUB")
    method: Mapped[str]
    paid_on: Mapped[str]
    source: Mapped[str]
    status: Mapped[str]
    plan_id: Mapped[int | None] = mapped_column(ForeignKey("plans.id"))
    verified_at: Mapped[int | None]
    verified_by: Mapped[str | None]
    rejected_at: Mapped[int | None]
    rejected_by: Mapped[str | None]
    reject_reason: Mapped[str | None]
    payer_note: Mapped[str | None]
    comment: Mapped[str | None]
    created_at: Mapped[int]
    created_by: Mapped[str]


class SubscriptionPeriod(Base):
    """One step of a user's subscription history (renewal, edit, rollback, restore...).

    ``prev_plan_id``/``new_plan_id`` deliberately have no foreign key (history must survive
    plan changes); ``base_date`` is the date the period was counted from.
    """

    __tablename__ = "subscription_periods"
    __table_args__ = (
        CheckConstraint(check_in("source", PeriodSource), name="source"),
        Index("ix_subperiods_user", "user_id", "created_at"),
        Index("ix_subperiods_payment", "payment_id"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    prev_plan_id: Mapped[int | None]
    new_plan_id: Mapped[int | None]
    prev_expires_at: Mapped[int | None]
    new_expires_at: Mapped[int | None]
    base_date: Mapped[str | None]
    source: Mapped[str]
    payment_id: Mapped[int | None] = mapped_column(ForeignKey("payments.id"))
    comment: Mapped[str | None]
    created_at: Mapped[int]
    created_by: Mapped[str]
    rolled_back_at: Mapped[int | None]
    rolled_back_by: Mapped[str | None]
    rollback_reason: Mapped[str | None]


class TelegramLinkCode(Base):
    """A one-time code that links a Telegram account to a user (sent to the user's e-mail).

    ``code_hash`` is an HMAC-SHA256 of the 6-digit code keyed from the master key (see
    ``mtpanel.domain.telegram_users``); the code itself is never stored here. A code is bound to
    the Telegram id that asked for it, lives 15 minutes and allows 5 attempts. Every *request*
    leaves one row (the rate limits count them); a request that got no code (unknown address, a
    user that is already linked, a per-address limit) leaves a spent row with ``user_id`` NULL and
    an empty hash, so the answer and the cost of a request do not depend on whether the address
    exists.
    """

    __tablename__ = "telegram_link_codes"
    __table_args__ = (Index("ix_tg_link_codes_tg", "telegram_user_id", "created_at"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    telegram_user_id: Mapped[int]
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    code_hash: Mapped[str]
    created_at: Mapped[int]
    expires_at: Mapped[int]
    attempts: Mapped[int] = mapped_column(server_default=text("0"))
    used_at: Mapped[int | None]
