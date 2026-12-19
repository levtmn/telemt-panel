"""Node name and AWG address are unique among live nodes only (release 2026-12-18, node retire).

Revision ID: 0009
Revises: 0008
Create Date: 2026-12-18

``mtpanel node retire`` moves a node to ``status='removed'`` (panel only). Until now ``nodes.name``
and ``nodes.awg_ip`` were UNIQUE over all rows, so a retired node kept its name and tunnel address
forever. This drops ``uq_nodes_name`` / ``uq_nodes_awg_ip`` (a rebuild of ``nodes`` from its own stored
DDL; every column, default, check constraint and foreign key is kept) and creates the partial
unique indexes ``ux_nodes_name_live`` / ``ux_nodes_awg_ip_live`` ``WHERE status != 'removed'``.

No rows are changed. Forward-only: there is no downgrade.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0009"
down_revision: str | None = "0008"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


_UNIQUE_CLAUSE = re.compile(r",\s*CONSTRAINT\s+uq_nodes_(?:name|awg_ip)\s+UNIQUE\s*\([^)]*\)")


def _rebuild_without_unique_constraints() -> None:
    """Rebuild ``nodes`` from its own stored DDL minus the two UNIQUE constraints.

    Alembic's batch mode would also work, but it re-emits the constraints in an unspecified order,
    so the migrated DDL would differ in text from the one created from the models. Editing the
    stored ``CREATE TABLE`` keeps every column, default, CHECK and FOREIGN KEY byte for byte.
    Foreign keys are off for the migration connection (``env.py``): dropping the table does not
    touch ``entry_points`` & co, whose references to ``nodes`` stay valid.
    """
    bind = op.get_bind()
    sql = bind.exec_driver_sql("SELECT sql FROM sqlite_master WHERE type='table' AND name='nodes'")
    (ddl,) = sql.one()
    new_ddl, removed = _UNIQUE_CLAUSE.subn("", ddl)
    if removed != 2 or "uq_nodes" in new_ddl:
        raise RuntimeError(f"unexpected nodes DDL, expected two uq_nodes_* constraints: {ddl!r}")
    columns = ", ".join(
        f'"{row[1]}"' for row in bind.exec_driver_sql("PRAGMA table_info(nodes)").fetchall()
    )
    # Park the rows, recreate the table under its own name (a RENAME would leave the name quoted
    # in the stored DDL), put the rows back.
    bind.exec_driver_sql("CREATE TABLE _nodes_rows AS SELECT * FROM nodes")
    bind.exec_driver_sql("DROP TABLE nodes")
    bind.exec_driver_sql(new_ddl)
    bind.exec_driver_sql(f"INSERT INTO nodes ({columns}) SELECT {columns} FROM _nodes_rows")
    bind.exec_driver_sql("DROP TABLE _nodes_rows")


def upgrade() -> None:
    _rebuild_without_unique_constraints()
    op.create_index(
        "ux_nodes_name_live",
        "nodes",
        ["name"],
        unique=True,
        sqlite_where=sa.text("status != 'removed'"),
    )
    op.create_index(
        "ux_nodes_awg_ip_live",
        "nodes",
        ["awg_ip"],
        unique=True,
        sqlite_where=sa.text("status != 'removed'"),
    )


def downgrade() -> None:
    raise NotImplementedError(
        "migrations are forward-only: restore the pre-upgrade snapshot instead of downgrading"
    )
