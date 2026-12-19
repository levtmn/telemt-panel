"""Declarative base, metadata naming convention and the Python-to-SQL type map.

Conventions (design section 4): ``id INTEGER PRIMARY KEY``; every timestamp is an INTEGER UTC
epoch in seconds (``Mapped[int]``); ``day`` columns are TEXT ``YYYY-MM-DD`` (Moscow calendar
day); money lives in ``*_minor`` INTEGER columns; encrypted fields are ``*_enc`` BLOBs; flags
are INTEGER 0/1 exposed as ``bool`` (see :class:`mtpanel.db.types.IntBool`).

Every constraint and index has a deterministic name (the ``NAMING_CONVENTION`` below plus the
explicit ``ix_``/``ux_`` names from the design). That is what lets Alembic batch mode
(``render_as_batch=True``) rebuild SQLite tables later: batch mode can only drop or alter
constraints it can address by name.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import REAL, Integer, LargeBinary, MetaData, Text
from sqlalchemy.orm import DeclarativeBase

from mtpanel.db.types import IntBool

# ``ck`` embeds ``%(constraint_name)s``: SQLAlchemy then *refuses* an unnamed CheckConstraint,
# so a CHECK can never be added without a stable name.
NAMING_CONVENTION: dict[str, str] = {
    "ix": "ix_%(table_name)s_%(column_0_N_name)s",
    "uq": "uq_%(table_name)s_%(column_0_N_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    """Base class of every ORM model.

    ``str`` maps to ``TEXT`` (not ``VARCHAR``), ``int`` to ``INTEGER``, ``float`` to ``REAL``,
    ``bytes`` to ``BLOB`` and ``bool`` to a 0/1 ``INTEGER``, so the generated DDL matches the
    ``CREATE TABLE`` statements of the design one-to-one.

    Server-side defaults (``DEFAULT 0`` ...) are declared as ``server_default`` only; SQLAlchemy
    fetches them with ``INSERT ... RETURNING`` so a flushed object never needs a lazy load
    (which would fail under asyncio).
    """

    metadata = MetaData(naming_convention=NAMING_CONVENTION)
    type_annotation_map: dict[Any, Any] = {
        str: Text(),
        int: Integer(),
        float: REAL(),
        bytes: LargeBinary(),
        bool: IntBool(),
    }
