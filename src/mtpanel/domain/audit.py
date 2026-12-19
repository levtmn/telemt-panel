"""Audit trail helper (design 11.4): one row per mutation, with secrets masked.

``record`` adds an :class:`~mtpanel.db.models.admin.AuditLog` row to the *caller's* session,
so the audit entry commits or rolls back together with the change it describes. Callers
therefore invoke it inside ``write_tx`` and never commit on its behalf.

Masking is done here, locally, and applies to every text that reaches the table (``summary``
and ``diff``). It is deliberately over-eager: a leaked secret in an audit row is far worse
than a masked harmless value.

* Keys. A value under a sensitive key is replaced entirely by :data:`MASK` (nested containers
  included). Sensitive keys are listed in :data:`SENSITIVE_KEYS` (``secret``, ``password``,
  ``token``, ``api_auth``, ``api_key``, ``master_key``, ``private_key``, ``authorization``,
  ``cookie``, ``deadman_url`` ...), case-insensitive, matched on word boundaries so
  ``bot_token``, ``new_secret``, ``api_auth_prev_enc``, ``monitoring.deadman_url`` and
  ``Authorization`` all hit, and also as the tail of a compound spelling (``apikey``,
  ``authtoken``, ``clientsecret``). Keys ending in ``_at``, ``_fp``, ``_fingerprint`` or ``_len``
  (timestamps, fingerprints) are not secret by construction and stay readable.
* Labelled values. Settings changes are naturally logged as ``{"key": "smtp.password",
  "from": ..., "to": ...}``: the *name* of the setting is data and the secret sits under
  innocent keys. When a mapping has a label entry (``key``, ``field``, ``setting``,
  ``setting_key`` or ``param``) whose text names a sensitive key, every other value of that
  mapping is masked (``None`` and ``_at``/``_fp``/``_len`` entries excepted).
* Mapping keys are text too: a key that holds a secret (``{secret: login}``) is masked, and
  keys that collide after masking get a ``#n`` suffix instead of overwriting each other.
* Strings. Anywhere inside any string, these are replaced: a run of 32 or more hex digits
  (optionally prefixed ``ee``/``dd``: an MTProto proxy secret or a full ``ee<secret><hex-domain>``
  link), a Telegram bot token, ``Bearer <token>`` and ``Authorization: [<scheme>] <token>``
  headers, the value of any ``key=value``, ``key: value`` or quoted ``"key": "value"`` pair
  (query strings, JSON and ``repr`` of dicts) whose key is sensitive, the password of a
  ``scheme://user:password@host`` URL, PEM private-key blocks and ``AGE-SECRET-KEY-1...``
  identities. Consequence: full SHA-256 digests are masked too; log fingerprints
  (:func:`secret_fingerprint`, 12 hex digits) instead.
  Known limit: a sensitive key whose *value* is another sensitive key name written with a
  separator after it (``token: password = x``) is read as the pair ``token: password`` and
  leaves ``x`` visible. Callers do not build such text; structured data is unaffected.
* Reference cycles are cut (``"[CYCLE]"``) and nesting deeper than 32 levels becomes
  :data:`MASK`: masking runs inside the caller's write transaction and must always terminate.
* Secret rotation is logged as a fingerprint only: use :func:`secret_rotation_diff`.
"""

from __future__ import annotations

import contextvars
import hashlib
import json
import math
import re
import time
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from functools import lru_cache
from typing import Any, Final

from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.models.admin import AuditLog

MASK: Final = "***"
CYCLE: Final = "[CYCLE]"

#: Names (lowercase, ``_``-separated words) whose values are secret. ``deadman_url`` is a
#: healthchecks ping URL: knowing it lets anyone silence the dead man's switch (design 11.5
#: lists it among the encrypted secrets).
SENSITIVE_KEYS: Final = frozenset(
    {
        "secret",
        "password",
        "password_hash",
        "passwd",
        "token",
        "api_auth",
        "api_key",
        "master_key",
        "private_key",
        "authorization",
        "cookie",
        "deadman_url",
    }
)

#: Mapping keys that *name* a field, as in ``{"key": "smtp.password", "from": ..., "to": ...}``.
LABEL_KEYS: Final = frozenset({"key", "field", "setting", "setting_key", "param"})

#: Key suffixes that mark metadata about a secret rather than the secret itself.
_HARMLESS_LAST_WORDS: Final = frozenset({"at", "fp", "fingerprint", "len"})

#: ``diff_json`` larger than this is replaced by a size marker instead of being truncated
#: (a truncated JSON document would be invalid and could cut a mask pattern in half).
MAX_DIFF_BYTES: Final = 64 * 1024
MAX_SUMMARY_CHARS: Final = 2000
_MAX_DEPTH: Final = 32

_ACTOR_RE: Final = re.compile(r"^[a-z][a-z0-9_]*(:[A-Za-z0-9_.-]+)?$")
_CAMEL_RE: Final = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_WORD_SPLIT_RE: Final = re.compile(r"[^a-z0-9]+")

# A value may mix bare and quoted parts (``secret="x y"``, ``token='a'b``); a quote that is never
# closed swallows the rest of the line, because masking too much is cheaper than leaking.
_VALUE: Final = r"""(?:"[^"\n]*"?|'[^'\n]*'?|[^\s,;&"'}\])])+"""
_AUTH_SCHEMES: Final = frozenset({"basic", "digest", "negotiate", "token", "bearer"})
_MASK_FOLLOWS_RE: Final = re.compile(r"[ \t]+\*\*\*")

_PEM_RE: Final = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY[A-Z0-9 ]*-----"
    r"(?:.*?-----END [A-Z0-9 ]*PRIVATE KEY[A-Z0-9 ]*-----|.*\Z)",
    re.DOTALL,
)
_AGE_RE: Final = re.compile(r"(?i)AGE-SECRET-KEY-1[0-9A-Z]+")
_URL_PASSWORD_RE: Final = re.compile(
    r"(?P<head>(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]*://[^/\s:@]*:)"
    r"(?P<pw>[^/\s@]+)(?P<tail>@)"
)
_BEARER_RE: Final = re.compile(r"(?i)\bBearer\s+\S+")
_AUTH_HEADER_RE: Final = re.compile(
    r"(?i)(?P<head>\bauthorization[ \t]*[:=][ \t]*"
    r"(?:(?:basic|digest|negotiate|token|bearer)[ \t]+)?)"
    rf"(?P<tok>{_VALUE})"
)
# ``key=value``, ``key: value``, ``"key": "value"`` and ``'key': 'value'`` (query strings, JSON,
# ``repr`` of dicts). The key part is matched first and loosely; only when the key is sensitive
# is the value matched (and replaced). Anchoring the key at a token start keeps the scan linear.
_KEY_SEP_RE: Final = re.compile(
    r"(?<![A-Za-z0-9_.-])(?P<key>[A-Za-z0-9_.-]{1,80})"
    r"""(?P<sep>["']?[ \t]*[:=][ \t]*)"""
)
_VALUE_RE: Final = re.compile(rf"(?P<val>{_VALUE})")
_BOT_URL_RE: Final = re.compile(r"\bbot\d+:[A-Za-z0-9_-]{30,}")
_BARE_BOT_TOKEN_RE: Final = re.compile(
    r"(?<![A-Za-z0-9])\d{8,10}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])"
)
_HEX_SECRET_RE: Final = re.compile(r"(?i)(?:ee|dd)?[0-9a-f]{32,}")


def _words(key: str) -> list[str]:
    spaced = _CAMEL_RE.sub("_", key).lower()
    return [word for word in _WORD_SPLIT_RE.split(spaced) if word]


def _is_harmless_key(key: str) -> bool:
    words = _words(key)
    return bool(words) and words[-1] in _HARMLESS_LAST_WORDS


@lru_cache(maxsize=4096)  # pure; text scans call it once per ``key=`` candidate
def is_sensitive_key(key: str) -> bool:
    """True if a mapping key names a secret (see the module docstring for the rule)."""
    words = _words(key)
    if not words or words[-1] in _HARMLESS_LAST_WORDS:
        return False
    compact = "".join(words)
    for name in SENSITIVE_KEYS:
        parts = name.split("_")
        width = len(parts)
        if any(words[i : i + width] == parts for i in range(len(words) - width + 1)):
            return True
        # ``apikey``, ``authtoken``, ``clientsecret``: compound spellings without a separator
        if compact.endswith("".join(parts)):
            return True
    return False


def _mask_url_password(match: re.Match[str]) -> str:
    if match["pw"] == MASK:
        return match.group(0)
    return f"{match['head']}{MASK}{match['tail']}"


def _mask_auth_header(match: re.Match[str]) -> str:
    if match["tok"] == MASK:
        return match.group(0)
    return f"{match['head']}{MASK}"


def _mask_key_values(text: str) -> str:
    """Mask the value of every ``key<sep>value`` pair in ``text`` whose key is sensitive."""
    parts: list[str] = []
    copied = scan = 0
    while (pair := _KEY_SEP_RE.search(text, scan)) is not None:
        scan = pair.end()  # a non-sensitive value is rescanned: ``https://h/?secret=x``
        if not is_sensitive_key(pair["key"]):
            continue
        value = _VALUE_RE.match(text, pair.end())
        if value is None:
            continue
        raw = value["val"]
        quote = raw[0] if raw[0] in "\"'" else ""
        closed = len(raw) >= 2 and raw[-1] == quote
        bare = (raw[1:-1] if closed else raw[1:]) if quote else raw
        if bare == MASK:
            continue
        if (
            not quote
            and bare.lower() in _AUTH_SCHEMES
            and _MASK_FOLLOWS_RE.match(text, value.end())
        ):
            continue  # ``Authorization: Basic ***``: the token is already masked
        parts.append(text[copied : pair.end()])
        parts.append(f"{quote}{MASK}{quote}")
        copied = scan = value.end()
    parts.append(text[copied:])
    return "".join(parts)


def _mask_text(text: str) -> str:
    # Shapes that are secrets by themselves go first: removing them can change what the
    # ``key=value`` scan sees (``<hex>secret: x`` becomes ``***secret: x``), and a second
    # pass over already masked text must find nothing new (idempotency).
    text = _PEM_RE.sub(MASK, text)
    text = _AGE_RE.sub(MASK, text)
    text = _HEX_SECRET_RE.sub(MASK, text)
    text = _BOT_URL_RE.sub(MASK, text)
    text = _BARE_BOT_TOKEN_RE.sub(MASK, text)
    text = _URL_PASSWORD_RE.sub(_mask_url_password, text)
    text = _AUTH_HEADER_RE.sub(_mask_auth_header, text)
    text = _mask_key_values(text)
    # Last: ``Bearer\s+\S+`` swallows the next word, which may be the *key* of a pair
    # (``invalid bearer token: s3cr3t``); the pair has to be masked before that happens.
    return _BEARER_RE.sub(f"Bearer {MASK}", text)


def mask_secrets(obj: Any) -> Any:
    """Return a JSON-safe copy of ``obj`` with secrets masked (the input is not modified).

    Mappings keep their (stringified, masked) keys; tuples, sets and lists become lists;
    ``bytes`` are masked entirely; enums collapse to their value; other unknown objects are
    stringified and then masked as text. ``None`` under a sensitive key stays ``None`` (it
    reveals nothing and shows that the value was cleared).
    """
    return _mask(obj, 0, set())


def _unique_key(name: str, taken: Mapping[str, Any]) -> str:
    if name not in taken:
        return name
    n = 2
    while f"{name}#{n}" in taken:
        n += 1
    return f"{name}#{n}"


def _mask_mapping(obj: Mapping[Any, Any], depth: int, path: set[int]) -> dict[str, Any]:
    items = [(str(key), value) for key, value in obj.items()]
    # {"key": "smtp.password", "from": ..., "to": ...}: the label names a secret, so the
    # values next to it are that secret even though their own keys are innocent.
    labelled = any(
        name.lower() in LABEL_KEYS and isinstance(value, str) and is_sensitive_key(value)
        for name, value in items
    )
    masked: dict[str, Any] = {}
    for name, value in items:
        sensitive = is_sensitive_key(name) or (
            labelled and name.lower() not in LABEL_KEYS and not _is_harmless_key(name)
        )
        masked[_unique_key(_mask_text(name), masked)] = (
            MASK if sensitive and value is not None else _mask(value, depth + 1, path)
        )
    return masked


def _mask(obj: Any, depth: int, path: set[int]) -> Any:
    if depth > _MAX_DEPTH:
        return MASK
    if isinstance(obj, Mapping | list | tuple | set | frozenset):
        # ``path`` holds the containers being visited: a reference cycle must not make the
        # recursion fan out until ``_MAX_DEPTH`` (exponential for ``a = [a, a]``) while the
        # caller holds the database write lock.
        if id(obj) in path:
            return CYCLE
        path.add(id(obj))
        try:
            if isinstance(obj, Mapping):
                return _mask_mapping(obj, depth, path)
            items = (_mask(item, depth + 1, path) for item in obj)
            if isinstance(obj, set | frozenset):
                return sorted(items, key=repr)
            return list(items)
        finally:
            path.discard(id(obj))
    if isinstance(obj, str):  # before Enum: StrEnum members are str
        return _mask_text(str(obj))
    if isinstance(obj, bytes | bytearray | memoryview):
        return MASK
    if obj is None or isinstance(obj, bool | int):
        return obj
    if isinstance(obj, float):
        return obj if math.isfinite(obj) else str(obj)
    if isinstance(obj, Enum):
        return _mask(obj.value, depth + 1, path)
    return _mask_text(str(obj))


def secret_fingerprint(secret: str) -> str:
    """Short, non-reversible fingerprint of a secret: the first 12 hex digits of its SHA-256.

    12 hex digits are enough to tell two secrets apart in a log yet never reach the 32-digit
    threshold of the masker.
    """
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()[:12]


def secret_rotation_diff(old: str | None, new: str | None) -> dict[str, Any]:
    """The ``diff`` to log when a secret changes: fingerprints only, never the values."""
    return {
        "secret_fp": {
            "from": None if old is None else secret_fingerprint(old),
            "to": None if new is None else secret_fingerprint(new),
        }
    }


def _dump_diff(diff: Mapping[str, Any]) -> str:
    text = json.dumps(mask_secrets(diff), ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    if len(text.encode("utf-8")) > MAX_DIFF_BYTES:
        size = len(text.encode("utf-8"))
        return json.dumps({"_truncated": True, "size_bytes": size}, separators=(",", ":"))
    return text


# ---------------------------------------------------------------------------------------------
# Request context: who/where an audit row came from
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class AuditContext:
    """Client address and request id of the request being served (design 4.1, 11.4)."""

    ip: str | None = None
    request_id: str | None = None


_audit_context: contextvars.ContextVar[AuditContext | None] = contextvars.ContextVar(
    "mtpanel_audit_context", default=None
)


def set_audit_context(
    *, ip: str | None, request_id: str | None
) -> contextvars.Token[AuditContext | None]:
    """Make ``ip`` / ``request_id`` the defaults of :func:`record` in this context.

    The web layer sets it once per request, so domain mutators (which take only an ``actor``)
    still produce audit rows that carry the client IP and the request id. Hand the returned
    token to :func:`reset_audit_context` in a ``finally``.
    """
    return _audit_context.set(AuditContext(ip=ip, request_id=request_id))


def reset_audit_context(token: contextvars.Token[AuditContext | None]) -> None:
    _audit_context.reset(token)


def current_audit_context() -> AuditContext | None:
    return _audit_context.get()


async def record(
    session: AsyncSession,
    *,
    actor: str,
    action: str,
    entity_type: str | None = None,
    entity_id: int | None = None,
    summary: str | None = None,
    diff: Mapping[str, Any] | None = None,
    ip: str | None = None,
    request_id: str | None = None,
    now: int | None = None,
) -> AuditLog:
    """Add an audit row to ``session`` and flush it; the caller commits.

    ``actor`` is ``admin:<id>``, ``worker``, ``cli``, ``adminbot:<tg>``, ``bot:<tg>`` or
    ``node:<id>`` (any ``name`` or ``name:value`` of that shape is accepted). ``action`` is a
    dotted verb such as ``user.renew``. ``summary`` (Russian, shown in the admin UI) and
    ``diff`` are masked with :func:`mask_secrets`; ``diff`` is stored as compact, key-sorted
    JSON, or as a ``{"_truncated": true, "size_bytes": N}`` marker above 64 KiB. ``now`` is
    the event time (epoch seconds); it defaults to the wall clock, so code that has an
    injected clock must pass it.

    Raises ``ValueError`` for an empty or malformed ``actor``/``action``.
    """
    if not _ACTOR_RE.fullmatch(actor):
        raise ValueError(f"invalid audit actor: {actor!r}")
    if not action or action != action.strip() or "\n" in action:
        raise ValueError(f"invalid audit action: {action!r}")
    if entity_id is not None and entity_type is None:
        raise ValueError("entity_id requires entity_type")
    context = _audit_context.get()
    if context is not None:  # explicit arguments win over the request context
        ip = context.ip if ip is None else ip
        request_id = context.request_id if request_id is None else request_id
    row = AuditLog(
        at=int(time.time()) if now is None else now,
        actor=actor,
        ip=ip,
        request_id=request_id,
        action=action,
        entity_type=entity_type,
        entity_id=entity_id,
        summary=None if summary is None else _mask_text(summary)[:MAX_SUMMARY_CHARS],
        diff_json=None if diff is None else _dump_diff(diff),
    )
    session.add(row)
    await session.flush()
    return row
