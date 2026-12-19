"""Entry point mark "not for Russia": ``entry_points.ru_blocked``.

Revision ID: 0005
Revises: 0004
Create Date: 2026-11-17

Some direct links are blocked inside Russia while the fronts work there, and nothing probes from
inside Russia yet. The admin marks such entry points by hand; users see the marked links last, with a
note. ``0`` (not marked) is the old behaviour, so existing rows need no backfill.

Forward-only: there is no downgrade.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "entry_points",
        sa.Column("ru_blocked", sa.Integer(), server_default=sa.text("0"), nullable=False),
    )


def downgrade() -> None:
    raise NotImplementedError(
        "migrations are forward-only: restore the pre-upgrade snapshot instead of downgrading"
    )
