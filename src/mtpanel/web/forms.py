"""Small helpers for HTML forms: redirect-target validation and typed field parsing.

``safe_next`` is the only way a user-supplied redirect target may reach a ``Location`` header.
The field helpers collect Russian error messages into :class:`FormErrors` so a page can re-render
the form (status 422) with the entered values and per-field messages.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import date
from typing import Final
from urllib.parse import urlsplit

from starlette.requests import Request

__all__ = [
    "FormErrors",
    "field_bool",
    "field_date",
    "field_int",
    "field_str",
    "read_form",
    "safe_next",
]

MAX_NEXT_LEN: Final = 2048
_AUTH_PATHS: Final = ("/login", "/logout")
#: More digits than this is never a sensible form value (and ``int()`` refuses > 4300 digits).
MAX_INT_DIGITS: Final = 18
_ISO_DATE_RE: Final = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")


def safe_next(value: str | None, default: str = "/") -> str:
    """A same-site relative path to redirect to after login, or ``default``.

    Accepted: printable ASCII starting with a single ``/``, no backslash, no scheme, no host, not
    ``//host`` (protocol-relative), not the login/logout pages themselves. Tabs, newlines and other
    control characters are refused: browsers strip them, which would turn ``/\\t/evil.com`` into
    ``//evil.com``.
    """
    if not value or len(value) > MAX_NEXT_LEN:
        return default
    if not value.startswith("/") or value.startswith("//"):
        return default
    if any(not 0x21 <= ord(c) <= 0x7E for c in value) or "\\" in value:
        return default
    parts = urlsplit(value)
    if parts.scheme or parts.netloc:
        return default
    path = parts.path
    if any(path == p or path.startswith(p + "/") for p in _AUTH_PATHS):
        return default
    return value


@dataclass
class FormErrors:
    """Per-field Russian messages plus form-level ones."""

    fields: dict[str, str] = field(default_factory=dict)
    general: list[str] = field(default_factory=list)

    def add(self, name: str, message: str) -> None:
        self.fields.setdefault(name, message)

    def get(self, name: str) -> str | None:
        return self.fields.get(name)

    def __bool__(self) -> bool:
        return bool(self.fields or self.general)


async def read_form(request: Request) -> dict[str, str]:
    """Text fields of a urlencoded/multipart body (first value wins; files and csrf excluded)."""
    form = await request.form()
    result: dict[str, str] = {}
    for key, value in form.multi_items():
        if isinstance(value, str) and key != "csrf_token":
            result.setdefault(key, value)
    return result


def field_str(
    form: Mapping[str, str],
    name: str,
    errors: FormErrors,
    *,
    label: str,
    required: bool = True,
    max_len: int = 255,
) -> str:
    """Stripped text value; records an error when required-but-empty or too long."""
    value = form.get(name, "").strip()
    if required and not value:
        errors.add(name, f"Поле «{label}» обязательно.")
    elif len(value) > max_len:
        errors.add(name, f"Поле «{label}»: не более {max_len} символов.")
    return value


def field_int(
    form: Mapping[str, str],
    name: str,
    errors: FormErrors,
    *,
    label: str,
    required: bool = True,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int | None:
    """Integer value (ASCII digits, optional sign) or ``None`` with an error recorded."""
    raw = form.get(name, "").strip()
    if not raw:
        if required:
            errors.add(name, f"Поле «{label}» обязательно.")
        return None
    digits = raw[1:] if raw[0] in "+-" else raw
    if not (digits.isascii() and digits.isdigit()):
        errors.add(name, f"Поле «{label}»: введите целое число.")
        return None
    magnitude = digits.lstrip("0")  # leading zeros count towards int()'s 4300-digit limit
    if len(magnitude) > MAX_INT_DIGITS:
        errors.add(name, f"Поле «{label}»: слишком большое число.")
        return None
    number = int(magnitude or "0") * (-1 if raw[0] == "-" else 1)
    if minimum is not None and number < minimum:
        errors.add(name, f"Поле «{label}»: не меньше {minimum}.")
        return None
    if maximum is not None and number > maximum:
        errors.add(name, f"Поле «{label}»: не больше {maximum}.")
        return None
    return number


def field_bool(form: Mapping[str, str], name: str) -> bool:
    """Checkbox semantics: present with a truthy value."""
    return form.get(name, "").strip().lower() in {"1", "on", "true", "yes"}


def field_date(
    form: Mapping[str, str], name: str, errors: FormErrors, *, label: str, required: bool = True
) -> date | None:
    """``YYYY-MM-DD`` (what ``<input type="date">`` submits) or ``None`` with an error.

    Only that exact shape: ``date.fromisoformat`` alone would also take ISO week dates such as
    ``2026-W40-3`` (ten characters, Python 3.11+).
    """
    raw = form.get(name, "").strip()
    if not raw:
        if required:
            errors.add(name, f"Поле «{label}» обязательно.")
        return None
    try:
        if _ISO_DATE_RE.fullmatch(raw) is None:
            raise ValueError(raw)
        return date.fromisoformat(raw)
    except ValueError:
        errors.add(name, f"Поле «{label}»: дата в формате ГГГГ-ММ-ДД.")
        return None
