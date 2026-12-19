"""Custom SQLAlchemy column types."""

from __future__ import annotations

from typing import Any

from sqlalchemy import Integer
from sqlalchemy.engine import Dialect
from sqlalchemy.types import TypeDecorator


class IntBool(TypeDecorator[bool]):
    """A flag stored as ``INTEGER`` 0/1 (the design uses ``INTEGER`` for every flag).

    SQLite has no boolean type and the schema (design section 4) spells flags as
    ``INTEGER NOT NULL DEFAULT 0``. This decorator keeps the DDL exactly that while giving
    Python code real ``bool`` values. ``NULL`` stays ``None`` so tri-state columns such as
    ``node_user_state.obs_present`` ("unknown") keep working.

    Only ``True``, ``False``, ``0``, ``1`` and ``None`` are accepted on the way in; anything
    else raises ``TypeError``. Coercing with ``bool()`` would silently turn the *string*
    ``"0"`` or ``"false"`` of an unparsed form field into ``1`` (a user flagged
    ``is_system``, a node ``sync_paused``), which is far worse than a loud error. This is the
    same strictness as SQLAlchemy's own ``Boolean``. Values read back are coerced with
    ``bool()`` (the schema has no CHECK on flags, so a stray ``2`` written by hand reads as
    ``True``).
    """

    impl = Integer
    cache_ok = True

    def process_bind_param(self, value: Any, dialect: Dialect) -> int | None:
        if value is None:
            return None
        if isinstance(value, bool):
            return 1 if value else 0
        if isinstance(value, int) and value in (0, 1):
            return value
        raise TypeError(f"a flag must be True, False, 0, 1 or None, got {value!r}")

    def process_result_value(self, value: Any, dialect: Dialect) -> bool | None:
        if value is None:
            return None
        return bool(value)
