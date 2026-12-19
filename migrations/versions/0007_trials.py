"""Free trials in the panel: ``trials`` and ``trial_codes`` (T16).

Revision ID: 0007
Revises: 0006
Create Date: 2026-11-18

The panel takes over trial access from the old ``telemt-trial`` service. ``trials`` has one row
per address that got a trial (``email_hash`` = HMAC-SHA256 of the canonical e-mail under a key
derived from the master key; ``legacy_hash`` = the old service's hash for imported rows; the plain
``email`` is kept only while the trial is unpaid and not deleted; ``telegram_user_id`` is unique,
one trial per Telegram account). ``trial_codes`` holds the one-time codes (HMAC of the code only);
every request leaves a row, so the rate limits count requests, not only codes that were sent;
``telegram_user_id`` binds a code asked for through the bot to that Telegram account.

No rows are written here: the trial plan is created by the application on first use
(``mtpanel.db.seed.ensure_trial_plan``), the history by ``mtpanel trial import-legacy``.

Forward-only: there is no downgrade.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0007"
down_revision: str | None = "0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_SOURCES = "source IN ('web', 'bot', 'legacy')"


def upgrade() -> None:
    op.create_table(
        "trials",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("email_hash", sa.Text(), nullable=True),
        sa.Column("legacy_hash", sa.Text(), nullable=True),
        sa.Column("email", sa.Text(), nullable=True),
        sa.Column("user_id", sa.Integer(), nullable=True),
        sa.Column("telegram_user_id", sa.Integer(), nullable=True),
        sa.Column("source", sa.Text(), nullable=False),
        sa.Column("created_at", sa.Integer(), nullable=False),
        sa.Column("expires_at", sa.Integer(), nullable=False),
        sa.Column("ended_mail_at", sa.Integer(), nullable=True),
        sa.Column("converted_at", sa.Integer(), nullable=True),
        sa.Column("deleted_at", sa.Integer(), nullable=True),
        sa.CheckConstraint(_SOURCES, name=op.f("ck_trials_source")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_trials")),
        sa.UniqueConstraint("email_hash", name=op.f("uq_trials_email_hash")),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], name=op.f("fk_trials_user_id_users")),
        sa.UniqueConstraint("telegram_user_id", name=op.f("uq_trials_telegram_user_id")),
    )
    op.create_index(op.f("ix_trials_user"), "trials", ["user_id"], unique=False)
    op.create_index(op.f("ix_trials_legacy_hash"), "trials", ["legacy_hash"], unique=False)
    op.create_index(op.f("ix_trials_created"), "trials", ["created_at"], unique=False)
    op.create_table(
        "trial_codes",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("email_hash", sa.Text(), nullable=False),
        sa.Column("code_hash", sa.Text(), nullable=False),
        sa.Column("source", sa.Text(), nullable=False),
        sa.Column("telegram_user_id", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.Integer(), nullable=False),
        sa.Column("expires_at", sa.Integer(), nullable=False),
        sa.Column("attempts", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("used_at", sa.Integer(), nullable=True),
        sa.CheckConstraint(_SOURCES, name=op.f("ck_trial_codes_source")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_trial_codes")),
    )
    op.create_index(
        op.f("ix_trial_codes_email"), "trial_codes", ["email_hash", "created_at"], unique=False
    )
    op.create_index(op.f("ix_trial_codes_created"), "trial_codes", ["created_at"], unique=False)
    op.create_index(
        op.f("ix_trial_codes_tg"), "trial_codes", ["telegram_user_id", "created_at"], unique=False
    )


def downgrade() -> None:
    raise NotImplementedError(
        "migrations are forward-only: restore the pre-upgrade snapshot instead of downgrading"
    )
