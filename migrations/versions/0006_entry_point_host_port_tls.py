"""Entry points are unique per ``(host, port, lower(tls_domain))``.

Revision ID: 0006
Revises: 0005
Create Date: 2026-11-18

One front address serves several FakeTLS names (SNI routing), so two live entry points may share
``host:port`` when their ``tls_domain`` differs. The partial unique index ``ux_entry_host_port`` on
``(host, port)`` is replaced by ``ux_entry_host_port_tls`` on ``(host, port, lower(tls_domain))``,
still only for rows that are not retired. The new rule is looser than the old one, so no existing
row can violate it and no data is touched.

Forward-only: there is no downgrade.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.drop_index("ux_entry_host_port", table_name="entry_points")
    op.create_index(
        "ux_entry_host_port_tls",
        "entry_points",
        ["host", "port", sa.text("lower(tls_domain)")],
        unique=True,
        sqlite_where=sa.text("retired_at IS NULL"),
    )


def downgrade() -> None:
    raise NotImplementedError(
        "migrations are forward-only: restore the pre-upgrade snapshot instead of downgrading"
    )
