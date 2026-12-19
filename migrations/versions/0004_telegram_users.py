"""Telegram link of a user: ``users.telegram_*`` and the ``telegram_link_codes`` table.

Revision ID: 0004
Revises: 0003
Create Date: 2026-11-17

The user side of the one Telegram bot (work item T11). ``users.telegram_user_id`` is the Telegram
account of a user (NULL = none); it is unique among users whose status is not ``deleted`` (a partial
unique index, so the id of a deleted user can be used again). ``telegram_state`` is NULL, ``linked``
(the id is known, the user never wrote to the bot), ``started`` (the user wrote, so the bot may write
back) or ``blocked`` (Telegram refused a message); it is validated in the domain layer, not by a
CHECK (adding one to ``users`` would rebuild the table for no gain). Existing rows get NULL in all
four columns, so no backfill is needed.

``telegram_link_codes`` holds the one-time codes of the e-mail linking flow (HMAC of the code only).

Forward-only: there is no downgrade.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("users", sa.Column("telegram_user_id", sa.Integer(), nullable=True))
    op.add_column("users", sa.Column("telegram_linked_at", sa.Integer(), nullable=True))
    op.add_column("users", sa.Column("telegram_seen_at", sa.Integer(), nullable=True))
    op.add_column("users", sa.Column("telegram_state", sa.Text(), nullable=True))
    op.create_index(
        op.f("ux_users_telegram_user_id"),
        "users",
        ["telegram_user_id"],
        unique=True,
        sqlite_where=sa.text("telegram_user_id IS NOT NULL AND status != 'deleted'"),
    )
    op.create_table(
        "telegram_link_codes",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("telegram_user_id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=True),
        sa.Column("code_hash", sa.Text(), nullable=False),
        sa.Column("created_at", sa.Integer(), nullable=False),
        sa.Column("expires_at", sa.Integer(), nullable=False),
        sa.Column("attempts", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("used_at", sa.Integer(), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_telegram_link_codes")),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name=op.f("fk_telegram_link_codes_user_id_users")
        ),
    )
    op.create_index(
        op.f("ix_tg_link_codes_tg"),
        "telegram_link_codes",
        ["telegram_user_id", "created_at"],
        unique=False,
    )


def downgrade() -> None:
    raise NotImplementedError(
        "migrations are forward-only: restore the pre-upgrade snapshot instead of downgrading"
    )
