"""Domain errors and the small helpers every domain module shares.

Errors
------
Every domain function reports a failure the *user* can act on with a :class:`DomainError`. Its
``message`` is Russian and safe to show in the UI (flash message, form error); it never contains a
secret, a token or an SQL fragment. ``field`` names the form field the message belongs to (the
HTML ``name`` / keyword argument), or ``None`` for a message about the whole object.

* :class:`NotFound`: the object does not exist (UI: 404).
* :class:`Conflict`: the request is valid but clashes with the current state (a name is taken,
  the object is deleted or retired, a plan is still in use). UI: 409 / a form error.
* :class:`ValidationError`: an input value is malformed or out of range. UI: 422 / a form error.
* :class:`Forbidden`: the operation is never allowed for this object (the system user, the
  system plan). UI: 403.

Programming errors (a missing ``SecretBox``, a wrong argument type that no form can produce) are
plain ``ValueError`` / ``TypeError``, not domain errors.

Shared helpers
--------------
``errors.py`` is the leaf module that every domain module already imports, so the input
normalisers and the "insert, mapping a unique violation to :class:`Conflict`" helper live here
instead of being copied four times. They are not part of the public API of the domain layer.
"""

from __future__ import annotations

import unicodedata
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Final

from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.timeutil import Clock, SystemClock

__all__ = [
    "Conflict",
    "DomainError",
    "Forbidden",
    "NotFound",
    "ValidationError",
    "add_or_conflict",
    "check_bool",
    "check_int",
    "clean_text",
    "is_row_id",
    "now_ts",
    "unique_guard",
]

#: Largest value SQLite stores in an INTEGER column (a ``rowid``): binding anything beyond it
#: raises ``OverflowError`` inside the driver instead of finding no row.
_INT64_MAX: Final = 2**63 - 1

#: Bidirectional overrides and isolates: invisible, and they let a name masquerade as another.
_BIDI_CONTROLS: Final = frozenset("‪‫‬‭‮⁦⁧⁨⁩")


class DomainError(Exception):
    """Base class: a failure with a Russian, user-facing :attr:`message`."""

    def __init__(self, message: str, field: str | None = None) -> None:
        super().__init__(message)
        self.message: str = message
        self.field: str | None = field

    def __str__(self) -> str:
        return self.message

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self.message!r}, field={self.field!r})"


class NotFound(DomainError):
    """The requested object does not exist."""


class Conflict(DomainError):
    """The request clashes with the current state (duplicate, deleted, in use...)."""


class ValidationError(DomainError):
    """An input value is malformed or out of range; :attr:`field` names the culprit."""


class Forbidden(DomainError):
    """The operation is not allowed for this object, whatever the input."""


# ---------------------------------------------------------------------------
# Input normalisers
# ---------------------------------------------------------------------------


def clean_text(
    value: object,
    *,
    field: str,
    label: str,
    max_len: int,
    required: bool = False,
    multiline: bool = False,
) -> str | None:
    """Normalise a free-text input: NFC, stripped, ``None`` when empty.

    ``value=None`` or a blank string means "no value": ``None`` is returned unless ``required``
    (then :class:`ValidationError`). Control characters and bidirectional overrides are refused
    (newlines and tabs are allowed only with ``multiline``). ``max_len`` counts characters after
    normalisation. Anything that is not a ``str`` is refused.
    """
    if value is None:
        text = ""
    elif isinstance(value, str):
        text = unicodedata.normalize("NFC", value).strip()
    else:
        raise ValidationError(f"Поле «{label}» должно быть строкой", field)
    if not text:
        if required:
            raise ValidationError(f"Поле «{label}» обязательно", field)
        return None
    if len(text) > max_len:
        raise ValidationError(
            f"Поле «{label}» слишком длинное (не более {max_len} символов)", field
        )
    allowed_controls = "\n\r\t" if multiline else ""
    for char in text:
        if char in _BIDI_CONTROLS or (
            unicodedata.category(char) == "Cc" and char not in allowed_controls
        ):
            raise ValidationError(f"Поле «{label}» содержит недопустимые символы", field)
    return text


def check_int(
    value: object,
    *,
    field: str,
    label: str,
    min_value: int,
    max_value: int,
) -> int:
    """``value`` as an ``int`` within ``[min_value, max_value]`` (``bool`` is refused)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"Поле «{label}» должно быть целым числом", field)
    if not min_value <= value <= max_value:
        raise ValidationError(
            f"Поле «{label}» должно быть от {min_value} до {max_value}",
            field,
        )
    return value


def check_bool(value: object, *, field: str, label: str) -> bool:
    """``value`` if it is a real ``bool`` (``0``/``1``/strings are refused)."""
    if not isinstance(value, bool):
        raise ValidationError(f"Поле «{label}» должно быть «да» или «нет»", field)
    return value


def is_row_id(value: object) -> bool:
    """True for an ``int`` (not a ``bool``) that SQLite can bind as an ``INTEGER``.

    A request such as ``/users/99999999999999999999`` reaches the domain as a perfectly good Python
    ``int``; handed to the driver as is, it crashes with ``OverflowError`` (a 500) instead of
    meaning "no such row". Every lookup by id checks it first and treats a failure as "not found".
    """
    return isinstance(value, int) and not isinstance(value, bool) and abs(value) <= _INT64_MAX


# ---------------------------------------------------------------------------
# Time and persistence helpers
# ---------------------------------------------------------------------------


def now_ts(clock: Clock | None) -> int:
    """Epoch seconds of ``clock``; the wall clock when none is injected (production default)."""
    return (SystemClock() if clock is None else clock).now()


@asynccontextmanager
async def unique_guard(
    session: AsyncSession,
    *,
    message: str,
    field: str | None = None,
) -> AsyncIterator[None]:
    """Run a block that changes the session, flush it, map a unique violation to :class:`Conflict`.

    ::

        async with unique_guard(session, message="Имя занято", field="name"):
            session.add(obj)            # or: obj.name = new_name

    The block runs inside a SAVEPOINT and is flushed before the SAVEPOINT is released. If the
    database refuses it with a UNIQUE violation, the SAVEPOINT is rolled back (the objects the
    block touched are expired, a row it added is gone) and the caller's transaction stays
    usable. The *changes must be made inside the block*: ``begin_nested`` flushes whatever is
    pending before it starts, so a change made earlier would fail outside the SAVEPOINT and
    poison the whole transaction.

    The pre-checks of the domain functions give friendly messages in the common case; this is the
    backstop for a race with another writer (or an index the pre-check did not mirror). Any other
    integrity failure (a foreign key, a CHECK) is a bug in the caller and propagates unchanged.
    """
    try:
        async with session.begin_nested():
            yield
            await session.flush()
    except IntegrityError as exc:
        if "UNIQUE constraint failed" not in str(exc.orig):
            raise
        raise Conflict(message, field) from exc


async def add_or_conflict[T](
    session: AsyncSession,
    obj: T,
    *,
    message: str,
    field: str | None = None,
) -> T:
    """Insert ``obj`` under :func:`unique_guard` and return it."""
    async with unique_guard(session, message=message, field=field):
        session.add(obj)
    return obj
