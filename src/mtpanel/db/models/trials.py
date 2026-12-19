"""Free trials (T16): one row per e-mail address that got (or is known to have had) a trial, and the
one-time codes of the trial flow (migration 0007)."""

from __future__ import annotations

from sqlalchemy import CheckConstraint, ForeignKey, Index, text
from sqlalchemy.orm import Mapped, mapped_column

from mtpanel.db.base import Base
from mtpanel.db.enums import TrialSource, check_in


class Trial(Base):
    """A trial that was issued (or imported from the old ``telemt-trial`` service).

    ``email_hash`` is HMAC-SHA256 (key derived from the master key, label ``trial-email``) of the
    canonical address (stripped, lower-cased); it stays for good, so nobody gets a second trial.
    ``legacy_hash`` is the old service's hash (its own pepper) of imported rows. ``email`` is kept
    only while the trial is unpaid and not deleted. ``telegram_user_id`` (unique) is the one trial
    per Telegram account.
    """

    __tablename__ = "trials"
    __table_args__ = (
        CheckConstraint(check_in("source", TrialSource), name="source"),
        Index("ix_trials_user", "user_id"),
        Index("ix_trials_legacy_hash", "legacy_hash"),
        Index("ix_trials_created", "created_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    email_hash: Mapped[str | None] = mapped_column(unique=True)
    legacy_hash: Mapped[str | None]
    email: Mapped[str | None]
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    telegram_user_id: Mapped[int | None] = mapped_column(unique=True)
    source: Mapped[str]
    created_at: Mapped[int]
    expires_at: Mapped[int]
    ended_mail_at: Mapped[int | None]
    converted_at: Mapped[int | None]
    deleted_at: Mapped[int | None]


class TrialCode(Base):
    """A one-time code of the trial flow. Every *request* leaves one row (the limits count them);
    a request that got no code (an address that already has a user or a trial) leaves a spent row
    with an empty ``code_hash``, so the answer and the cost do not reveal whether the address is
    known. ``code_hash`` is ``h1$`` + HMAC-SHA256 (derived key) of ``<email_hash>:<code>``."""

    __tablename__ = "trial_codes"
    __table_args__ = (
        CheckConstraint(check_in("source", TrialSource), name="source"),
        Index("ix_trial_codes_email", "email_hash", "created_at"),
        Index("ix_trial_codes_created", "created_at"),
        Index("ix_trial_codes_tg", "telegram_user_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    email_hash: Mapped[str]
    code_hash: Mapped[str]
    source: Mapped[str]
    #: The Telegram account a bot request came from (the code only works for it); NULL for the web.
    telegram_user_id: Mapped[int | None]
    created_at: Mapped[int]
    expires_at: Mapped[int]
    attempts: Mapped[int] = mapped_column(server_default=text("0"))
    used_at: Mapped[int | None]
