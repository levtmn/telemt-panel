"""Administration and audit tables (design section 4.1)."""

from __future__ import annotations

from sqlalchemy import ForeignKey, Index
from sqlalchemy.orm import Mapped, mapped_column

from mtpanel.db.base import Base


class Setting(Base):
    """Key/value settings. ``value_json`` is plain JSON text, ``value_enc`` an AES-GCM blob."""

    __tablename__ = "settings"

    key: Mapped[str] = mapped_column(primary_key=True)
    value_json: Mapped[str | None]
    value_enc: Mapped[bytes | None]
    updated_at: Mapped[int]
    updated_by: Mapped[str | None]


class Admin(Base):
    """The single administrator account (argon2id ``password_hash``)."""

    __tablename__ = "admins"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(unique=True)
    password_hash: Mapped[str]
    password_changed_at: Mapped[int]
    last_login_at: Mapped[int | None]
    last_login_ip: Mapped[str | None]
    locked_until: Mapped[int | None]
    created_at: Mapped[int]


class AdminSession(Base):
    """A login session; only the hash of the session id is stored."""

    __tablename__ = "admin_sessions"
    __table_args__ = (Index("ix_admin_sessions_expires", "expires_at"),)

    id_hash: Mapped[str] = mapped_column(primary_key=True)
    admin_id: Mapped[int] = mapped_column(ForeignKey("admins.id"))
    csrf_token: Mapped[str]
    ip: Mapped[str]
    user_agent: Mapped[str | None]
    created_at: Mapped[int]
    last_seen_at: Mapped[int]
    expires_at: Mapped[int]
    revoked_at: Mapped[int | None]


class LoginAttempt(Base):
    """One login attempt (feeds the per-IP and per-account limiters)."""

    __tablename__ = "login_attempts"
    __table_args__ = (Index("ix_login_attempts_ip_at", "ip", "at"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    at: Mapped[int]
    ip: Mapped[str]
    username: Mapped[str | None]
    success: Mapped[bool]


class AuditLog(Base):
    """Append-only audit trail; written through ``mtpanel.domain.audit.record``.

    ``actor`` is one of ``admin:<id>``, ``worker``, ``cli``, ``adminbot:<tg>``, ``bot:<tg>``,
    ``node:<id>``. ``diff_json`` has secrets masked; secret rotation is logged as a
    fingerprint only.
    """

    __tablename__ = "audit_log"
    __table_args__ = (
        Index("ix_audit_entity", "entity_type", "entity_id", "at"),
        Index("ix_audit_at", "at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    at: Mapped[int]
    actor: Mapped[str]
    ip: Mapped[str | None]
    request_id: Mapped[str | None]
    action: Mapped[str]
    entity_type: Mapped[str | None]
    entity_id: Mapped[int | None]
    summary: Mapped[str | None]
    diff_json: Mapped[str | None]
