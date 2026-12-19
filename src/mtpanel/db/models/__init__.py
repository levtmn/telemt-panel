"""ORM models: one class per table of design sections 4.1-4.5.

Importing this package registers every table on ``Base.metadata`` (Alembic and the schema
tests rely on that). The phase-2 tables of design 4.6 are added by their own migration in M8.
"""

from __future__ import annotations

from mtpanel.db.base import Base
from mtpanel.db.models.admin import Admin, AdminSession, AuditLog, LoginAttempt, Setting
from mtpanel.db.models.alerts import Alert, Notification, NotificationTemplate, ReminderRule
from mtpanel.db.models.announcements import Announcement
from mtpanel.db.models.backups import Backup
from mtpanel.db.models.billing import (
    Payment,
    Plan,
    SubscriptionPeriod,
    TelegramLinkCode,
    User,
)
from mtpanel.db.models.nodes import (
    EntryPoint,
    Job,
    Node,
    NodeUserState,
    Rollout,
    SshKey,
    TelemtRelease,
)
from mtpanel.db.models.probe import ProbeAgent, ProbeResult, ProbeRun
from mtpanel.db.models.stats import (
    DeviceOverage,
    DeviceRun,
    IpPresence,
    NodeDaily,
    TrafficCursor,
    UserDaily,
    UserLive,
    UserNodeDaily,
)
from mtpanel.db.models.trials import Trial, TrialCode

__all__ = [
    "Admin",
    "AdminSession",
    "Alert",
    "Announcement",
    "AuditLog",
    "Backup",
    "Base",
    "DeviceOverage",
    "DeviceRun",
    "EntryPoint",
    "IpPresence",
    "Job",
    "LoginAttempt",
    "Node",
    "NodeDaily",
    "NodeUserState",
    "Notification",
    "NotificationTemplate",
    "Payment",
    "Plan",
    "ProbeAgent",
    "ProbeResult",
    "ProbeRun",
    "ReminderRule",
    "Rollout",
    "Setting",
    "SshKey",
    "SubscriptionPeriod",
    "TelegramLinkCode",
    "TelemtRelease",
    "TrafficCursor",
    "Trial",
    "TrialCode",
    "User",
    "UserDaily",
    "UserLive",
    "UserNodeDaily",
]
