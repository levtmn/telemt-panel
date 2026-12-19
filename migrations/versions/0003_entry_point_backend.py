"""Per-mirror backend address: ``entry_points.backend_host`` and ``backend_port``.

Revision ID: 0003
Revises: 0002
Create Date: 2026-11-16

A mirror forwards to ``node.public_ipv4:node.mirror_listen_port`` by default. In production a front
reaches the node over a tunnel, on the node's tunnel address and another port, and one node has no
public MTProto listener at all. ``NULL`` in both columns means "the old default", so existing rows
need no backfill.

Forward-only: there is no downgrade.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("entry_points", sa.Column("backend_host", sa.Text(), nullable=True))
    op.add_column("entry_points", sa.Column("backend_port", sa.Integer(), nullable=True))


def downgrade() -> None:
    raise NotImplementedError(
        "migrations are forward-only: restore the pre-upgrade snapshot instead of downgrading"
    )
