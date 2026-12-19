"""``mtpanel cutover export-legacy``: the database as legacy files (design 12.4, rollback).

After the cutover the panel database is the single source of truth. A rollback to the old panel
(design 12.4 "after step 5") needs the old file formats again, built from the database:

``access.toml``
    ``[access.users]`` (username -> secret), ``[access.user_expirations]`` (username ->
    ``"YYYY-MM-DDTHH:MM:SSZ"`` string, the way the v1 panel writes it) and
    ``[access.user_enabled]`` (``false`` for disabled users). The three tables are always
    present, even empty. The other five tables of the managed layout are NOT written: the new
    panel clears per-user limits, so after the merge into the old ``telemt.toml``
    (:func:`mtpanel.cutover.layout.replace_access_tables`) they are simply absent.
``users_meta.json``
    The shape the v1 panel and notifier read: ``{"templates": {...}, "users": {name: {email,
    notify, sent_1day_user, sent_1day_admin, sent_expired_user, sent_expired_admin, ...}}}``,
    plus ``max_active_ips``/``max_active_ips_at`` (the legacy peak), and ``display_name``,
    ``category`` and ``notes`` when set (the importer reads them, v1 ignores unknown keys).

Which users: every non-system user whose status is not ``deleted``; deleted users and the hidden
``_probe`` user do not appear (``_probe`` is left out on purpose: the old panel knows nothing of
it, and a rollback must not carry the panel's own probe user back). The ``enabled`` flag is
:func:`mtpanel.domain.desired.desired` evaluated at the export time, exactly what the panel
pushes to a managed node: a user whose status is not ``active`` (``disabled`` for any
``disabled_reason``) or whose expiry has passed gets ``user_enabled.<name> = false``. An expiry is
exported as stored (a non-standard instant too), also for the users that are disabled.

``sent_*`` flags: the v1 notifier mails a user once per flag. So that a rollback does not send a
mail to every long-expired user, a flag is set (to the Moscow date of the delivery, or of the
export) when the notification journal holds a delivered or suppressed row for the CURRENT expiry
(``rem:...:<user>:<expires_at>`` for the reminder, ``exp:<user>:<expires_at>``), and
``sent_expired_*`` is also set for a user whose expiry has already passed. The admin flags follow
the user flags (the new panel keeps no separate admin flag).

Pure rendering (:func:`render_access_toml`, :func:`render_users_meta`) is separate from loading
(:func:`load_export`, takes an ``AsyncSession`` and never writes).

Secrets: both files hold user secrets. :class:`ExportUser` hides the secret from ``repr``; the
CLI writes the files with mode 0600 and prints only counts.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Final

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.enums import NotificationStatus, UserStatus
from mtpanel.db.models import Notification, User
from mtpanel.domain.desired import Present, Snapshot, desired
from mtpanel.timeutil import msk_day, to_telemt_rfc3339

__all__ = [
    "LEGACY_TEMPLATES",
    "ExportData",
    "ExportError",
    "ExportUser",
    "load_export",
    "render_access_toml",
    "render_users_meta",
]

#: The default notification texts of the v1 panel (``v1-panel/app.py`` ``load_meta``).
LEGACY_TEMPLATES: Final = {
    "1day": "Your access expires tomorrow, {date}. Please contact the administrator.",
    "expired": "Your access expired on {date}. Please contact the administrator.",
    "renewed": "Hello! Your Telegram proxy access has been extended until {date}.",
}

_USERNAME_RE: Final = re.compile(r"[A-Za-z0-9_.-]{1,64}")
_BARE_KEY_RE: Final = re.compile(r"[A-Za-z0-9_-]+")
_SECRET_RE: Final = re.compile(r"[0-9a-fA-F]{32}")
_DELIVERED: Final = frozenset({NotificationStatus.SENT.value, NotificationStatus.SUPPRESSED.value})


class ExportError(ValueError):
    """The database holds something the legacy formats cannot express. No secret in the text."""


@dataclass(frozen=True, slots=True)
class ExportUser:
    """One user as the legacy files see it."""

    username: str
    secret: str = field(repr=False)
    expires_at: int | None
    enabled: bool
    email: str = ""
    notify: bool = False
    display_name: str | None = None
    category: str | None = None
    notes: str | None = None
    peak_ips: int | None = None
    peak_at: int | None = None
    sent_1day: str | None = None
    sent_expired: str | None = None


@dataclass(frozen=True, slots=True)
class ExportData:
    """Everything the two files are rendered from."""

    users: tuple[ExportUser, ...]
    templates: dict[str, str] = field(default_factory=lambda: dict(LEGACY_TEMPLATES))


# ---------------------------------------------------------------------------
# Rendering (pure)
# ---------------------------------------------------------------------------


def _key(name: str) -> str:
    """A TOML key for a username; names with a dot are quoted (a bare dot would nest tables)."""
    if not _USERNAME_RE.fullmatch(name):
        raise ExportError("a user name has characters the legacy files cannot hold")
    return name if _BARE_KEY_RE.fullmatch(name) else f'"{name}"'


def _check_secret(user: ExportUser) -> str:
    if not _SECRET_RE.fullmatch(user.secret):
        raise ExportError("a user secret is not 32 hexadecimal characters")
    return user.secret


def render_access_toml(users: Sequence[ExportUser]) -> str:
    """The three legacy ``[access.*]`` tables for ``users`` (file order = argument order)."""
    seen: set[str] = set()
    for user in users:
        if user.username in seen:
            raise ExportError("duplicate user name")
        seen.add(user.username)
    lines = ["[access.users]"]
    lines += [f'{_key(u.username)} = "{_check_secret(u)}"' for u in users]
    lines += ["", "[access.user_expirations]"]
    lines += [
        f'{_key(u.username)} = "{to_telemt_rfc3339(u.expires_at)}"'
        for u in users
        if u.expires_at is not None
    ]
    lines += ["", "[access.user_enabled]"]
    lines += [f"{_key(u.username)} = false" for u in users if not u.enabled]
    return "\n".join(lines) + "\n"


def _meta_record(user: ExportUser) -> dict[str, object]:
    record: dict[str, object] = {
        "email": user.email,
        "notify": user.notify,
        "sent_1day_user": user.sent_1day,
        "sent_1day_admin": user.sent_1day,
        "sent_expired_user": user.sent_expired,
        "sent_expired_admin": user.sent_expired,
    }
    if user.peak_ips is not None:
        record["max_active_ips"] = user.peak_ips
        if user.peak_at is not None:
            record["max_active_ips_at"] = to_telemt_rfc3339(user.peak_at)
    for name in ("display_name", "category", "notes"):
        value = getattr(user, name)
        if value:
            record[name] = value
    return record


def render_users_meta(data: ExportData) -> str:
    """``users_meta.json`` as the v1 panel writes it (``indent=2``, ``ensure_ascii=False``)."""
    users = {u.username: _meta_record(u) for u in data.users}
    for name in users:
        _key(name)
    doc = {"templates": dict(data.templates), "users": users}
    return json.dumps(doc, ensure_ascii=False, indent=2) + "\n"


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------


def _delivered_expiries(rows: Iterable[tuple[str, str, int | None]]) -> dict[str, set[str]]:
    """``kind:user -> {expires_at text}`` of delivered ``rem:`` and ``exp:`` journal rows."""
    out: dict[str, set[str]] = {}
    for dedup_key, status, sent_at in rows:
        if status not in _DELIVERED:
            continue
        parts = dedup_key.split(":")
        if parts[0] == "rem" and len(parts) >= 4:
            user, expires = parts[-2], parts[-1]
            kind = "rem"
        elif parts[0] == "exp" and len(parts) == 3:
            user, expires = parts[1], parts[2]
            kind = "exp"
        else:
            continue
        stamp = "" if sent_at is None else msk_day(sent_at)
        out.setdefault(f"{kind}:{user}", set()).add(f"{expires}|{stamp}")
    return out


def _flag(
    index: dict[str, set[str]], kind: str, user: str, expires_at: int | None, today: str
) -> str | None:
    """The delivery date of a delivered row for exactly this expiry (``today`` if unknown)."""
    if expires_at is None:
        return None
    prefix = f"{expires_at}|"
    for item in sorted(index.get(f"{kind}:{user}", ())):
        if item.startswith(prefix):
            return item[len(prefix) :] or today
    return None


def _enabled(user: User, now: int) -> bool:
    """What the panel would push to a managed node for ``user`` (``desired``), as a flag."""
    try:
        state = desired(
            Snapshot(
                status=user.status,
                expires_at=user.expires_at,
                secret=user.secret,
                is_system=bool(user.is_system),
                node_status="active",
            ),
            now,
        )
    except ValueError:
        raise ExportError("a user row holds data the legacy files cannot express") from None
    return isinstance(state, Present) and state.enabled


async def load_export(session: AsyncSession, *, now: int) -> ExportData:
    """Read the users and the notification journal; never writes."""
    users = (
        await session.scalars(
            select(User)
            .where(User.is_system.is_(False), User.status != UserStatus.DELETED.value)
            .order_by(User.id)
        )
    ).all()
    rows = (
        await session.execute(
            select(Notification.dedup_key, Notification.status, Notification.sent_at).where(
                Notification.user_id.in_([u.id for u in users]),
                (Notification.dedup_key.like("rem:%") | Notification.dedup_key.like("exp:%")),
            )
        )
    ).all()
    index = _delivered_expiries((r[0], r[1], r[2]) for r in rows)
    today = msk_day(now)
    out: list[ExportUser] = []
    for user in users:
        expired = user.expires_at is not None and user.expires_at <= now
        reminded = _flag(index, "rem", user.username, user.expires_at, today)
        expired_flag = _flag(index, "exp", user.username, user.expires_at, today)
        sent_1day = reminded if reminded is not None else (today if expired else None)
        sent_expired = expired_flag if expired_flag is not None else (today if expired else None)
        out.append(
            ExportUser(
                username=user.username,
                secret=user.secret,
                expires_at=user.expires_at,
                enabled=_enabled(user, now),
                email=user.email or "",
                notify=bool(user.notify_email),
                display_name=user.display_name if user.display_name != user.username else None,
                category=user.category,
                notes=user.notes,
                peak_ips=user.legacy_peak_ips,
                peak_at=user.legacy_peak_at,
                sent_1day=sent_1day,
                sent_expired=sent_expired,
            )
        )
    return ExportData(tuple(out))
