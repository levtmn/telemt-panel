"""String enumerations for every CHECK-constrained column (design section 4).

Each ``StrEnum`` member equals the exact string stored in the database, so domain code can
compare ``user.status == UserStatus.ACTIVE`` (or against the plain string) and bind members
directly in statements. The models build their ``CHECK (col IN (...))`` constraints from these
classes through :func:`check_in`; the initial migration freezes the literal values, and a test
compares the migrated schema with the metadata, so a value added here without a migration is
caught.

``JobKind`` and ``ProbeOutcome`` are *not* CHECK-constrained in the schema (the design lists
them only in comments); they are here so code does not scatter string literals.
"""

from __future__ import annotations

from enum import StrEnum


class PlanKind(StrEnum):
    """``plans.kind``; the user's kind is derived from the plan."""

    PAID = "paid"
    FREE = "free"
    TRIAL = "trial"


class PeriodUnit(StrEnum):
    """``plans.period_unit`` (NULL for the 'Импорт (не назначен)' plan)."""

    DAY = "day"
    MONTH = "month"


class UserStatus(StrEnum):
    """``users.status``."""

    ACTIVE = "active"
    DISABLED = "disabled"
    DELETED = "deleted"


class DisabledReason(StrEnum):
    """``users.disabled_reason``."""

    ADMIN = "admin"
    PAYMENT_REJECTED = "payment_rejected"
    ABUSE = "abuse"


class PeriodSource(StrEnum):
    """``subscription_periods.source``."""

    ADMIN = "admin"
    ADMIN_EDIT = "admin_edit"
    BOT = "bot"
    TRIAL = "trial"
    IMPORT = "import"
    ROLLBACK = "rollback"
    RESTORE = "restore"
    NODE_ACCEPT = "node_accept"


class TrialSource(StrEnum):
    """``trials.source`` / ``trial_codes.source``: where the trial request came from."""

    WEB = "web"
    BOT = "bot"
    LEGACY = "legacy"


class PaymentMethod(StrEnum):
    """``payments.method``."""

    CASH = "cash"
    TRANSFER = "transfer"
    SBP = "sbp"
    CARD = "card"
    OTHER = "other"


class PaymentSource(StrEnum):
    """``payments.source``."""

    ADMIN = "admin"
    BOT = "bot"
    IMPORT = "import"


class PaymentStatus(StrEnum):
    """``payments.status``."""

    VERIFIED = "verified"
    UNVERIFIED = "unverified"
    REJECTED = "rejected"
    VOID = "void"


class NodeStatus(StrEnum):
    """``nodes.status``."""

    NEW = "new"
    PROVISIONING = "provisioning"
    ACTIVE = "active"
    PAUSED = "paused"
    ERROR = "error"
    REMOVED = "removed"


class NodeMode(StrEnum):
    """``nodes.mode``: ``observe`` computes everything and writes nothing to the node."""

    OBSERVE = "observe"
    MANAGED = "managed"


class NodeLayout(StrEnum):
    """``nodes.layout``: ``legacy`` means the binary and the unit are not ours."""

    LEGACY = "legacy"
    MANAGED = "managed"


class EntryKind(StrEnum):
    """``entry_points.kind``."""

    DIRECT = "direct"
    MIRROR = "mirror"


class RolloutState(StrEnum):
    """``rollouts.state``; ``running`` and ``halted`` are the *active* states."""

    RUNNING = "running"
    HALTED = "halted"
    SUCCEEDED = "succeeded"
    CANCELLED = "cancelled"
    ROLLED_BACK = "rolled_back"


class JobStatus(StrEnum):
    """``jobs.status``; ``queued`` and ``running`` are the *active* states."""

    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"


class JobKind(StrEnum):
    """``jobs.kind`` (documented in the design, not CHECK-constrained)."""

    NODE_CHECK = "node.check"
    NODE_INSTALL = "node.install"
    NODE_UPGRADE = "node.upgrade"
    NODE_CONFIG = "node.config"
    NODE_FIREWALL = "node.firewall"
    NODE_PAUSE = "node.pause"
    NODE_RESUME = "node.resume"
    NODE_REMOVE = "node.remove"
    NODE_ROTATE_AUTH = "node.rotate_auth"
    RELEASE_FETCH = "release.fetch"


class AlertSeverity(StrEnum):
    """``alerts.severity``."""

    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"


class AlertState(StrEnum):
    """``alerts.state``; ``pending`` and ``firing`` are the *open* states."""

    PENDING = "pending"
    FIRING = "firing"
    RESOLVED = "resolved"


class TemplateChannel(StrEnum):
    """``notification_templates.channel``."""

    EMAIL = "email"
    TELEGRAM = "telegram"


class ReminderAudience(StrEnum):
    """``reminder_rules.audience``."""

    USER = "user"
    ADMIN = "admin"


class NotificationChannel(StrEnum):
    """``notifications.channel``."""

    TG_ADMIN = "tg_admin"
    EMAIL_ADMIN = "email_admin"
    EMAIL_USER = "email_user"
    TG_USER = "tg_user"


class NotificationStatus(StrEnum):
    """``notifications.status``."""

    PENDING = "pending"
    SENDING = "sending"
    SENT = "sent"
    FAILED = "failed"
    CANCELLED = "cancelled"
    SUPPRESSED = "suppressed"
    UNKNOWN = "unknown"


class ProbeOutcome(StrEnum):
    """``probe_results.outcome`` (documented in the design, not CHECK-constrained)."""

    OK = "ok"
    TCP_TIMEOUT = "tcp_timeout"
    TCP_REFUSED = "tcp_refused"
    TCP_RESET = "tcp_reset"
    TLS_TIMEOUT = "tls_timeout"
    TLS_RESET = "tls_reset"
    TLS_BAD_DIGEST = "tls_bad_digest"
    MTPROTO_TIMEOUT = "mtproto_timeout"
    MTPROTO_BAD = "mtproto_bad"
    SKIPPED = "skipped"


class BackupKind(StrEnum):
    """``backups.kind``."""

    HOURLY = "hourly"
    DAILY = "daily"
    PRE_UPGRADE = "pre_upgrade"
    HOSTCONF = "hostconf"


class BackupStatus(StrEnum):
    """``backups.status``."""

    RUNNING = "running"
    OK = "ok"
    FAILED = "failed"


def values(enum_cls: type[StrEnum]) -> tuple[str, ...]:
    """The stored strings of ``enum_cls`` in declaration order."""
    return tuple(member.value for member in enum_cls)


def check_in(column: str, enum_cls: type[StrEnum]) -> str:
    """SQL text of ``column IN ('a', 'b', ...)`` for a ``CheckConstraint``.

    Values come from our own enum classes (never from user input) and are validated to be
    quote-free, so the string is safe to embed in DDL.
    """
    members = values(enum_cls)
    if any("'" in value for value in members):
        raise ValueError(f"enum {enum_cls.__name__} has a value containing a quote")
    listed = ", ".join(f"'{value}'" for value in members)
    return f"{column} IN ({listed})"


def sql_list(*members: StrEnum) -> str:
    """``'a', 'b'`` for use inside the ``WHERE ... IN (...)`` of partial indexes."""
    return ", ".join(f"'{member.value}'" for member in members)
