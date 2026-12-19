"""Per-node panel-side tunnel address: ``nodes.panel_ip``.

Revision ID: 0002
Revises: 0001
Create Date: 2026-11-16

The control host is a client of each node's own AmneziaWG tunnel, so the address the node sees
the panel from differs per node. ``NULL`` means "the hub address ``net.hub_awg_ip``" (the old
single-subnet topology), so existing rows need no backfill.

Forward-only: there is no downgrade.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("nodes", sa.Column("panel_ip", sa.Text(), nullable=True))


def downgrade() -> None:
    raise NotImplementedError(
        "migrations are forward-only: restore the pre-upgrade snapshot instead of downgrading"
    )
