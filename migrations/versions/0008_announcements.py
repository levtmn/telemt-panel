"""Announcements: the ``announcements`` table (release 2026-11-19).

Revision ID: 0008
Revises: 0007
Create Date: 2026-11-19

One row per broadcast to users (``mtpanel notify announce``, screen «Рассылка»). ``token`` is unique
and makes a repeated submit of the same form a no-op. ``subject`` and ``body`` are the template
text of that one send (no links: they are rendered at send time); ``email_count`` and
``telegram_count`` are the outbox rows queued per channel. The messages themselves are ordinary
``notifications`` rows with ``dedup_key = announce:<id>:<user id>:<channel>``.

No rows are written here. Forward-only: there is no downgrade.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0008"
down_revision: str | None = "0007"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "announcements",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("token", sa.Text(), nullable=False),
        sa.Column("subject", sa.Text(), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("include_expired", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("include_telegram", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("email_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("telegram_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("actor", sa.Text(), nullable=False),
        sa.Column("created_at", sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_announcements")),
        sa.UniqueConstraint("token", name=op.f("uq_announcements_token")),
    )


def downgrade() -> None:
    raise NotImplementedError(
        "migrations are forward-only: restore the pre-upgrade snapshot instead of downgrading"
    )
