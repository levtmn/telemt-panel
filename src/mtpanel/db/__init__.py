"""Database layer: SQLAlchemy 2.0 models, SQLite engine settings, Alembic helpers.

Modules: ``base`` (declarative base), ``enums`` (CHECK-constrained values), ``models``
(one class per table of design section 4), ``engine`` (engines, ``write_tx``,
``read_session``, ``init_db``), ``migrate`` (Alembic wrappers), ``maintenance`` (snapshots,
integrity checks) and ``seed`` (rows the application requires).
"""

from __future__ import annotations
