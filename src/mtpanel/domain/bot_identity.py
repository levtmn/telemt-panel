"""The public Telegram username of the panel's bot, and the ``bot_link`` of user messages (T13).

The worker asks Telegram ``getMe`` once whenever it builds the bot transport (the token is
known there) and stores the answer in the plain setting :data:`BOT_USERNAME_KEY`
(``telegram.bot_username``, a JSON string without the ``@``). The username is public, so it is
not a secret. :func:`bot_link_for` turns it into ``https://t.me/<username>``, which every user
message shows ("the bot shows your payment date and your links at any time").

A username that Telegram returns is accepted only when it looks like a bot name
(:func:`valid_bot_username`): 4 to 32 characters, a letter first, then letters, digits and
underscores, and it ends with ``bot`` (case-insensitive). Anything else is refused (never
stored, never shown), so a hostile or broken answer cannot put text into a message.

DB functions take the caller's ``AsyncSession`` first and never commit.
"""

from __future__ import annotations

import json
import re
from typing import Final

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.models import Setting
from mtpanel.worker.hostinfo import write_setting

__all__ = [
    "BOT_LINK_PREFIX",
    "BOT_USERNAME_KEY",
    "bot_link_for",
    "clear_bot_username",
    "load_bot_link",
    "load_bot_username",
    "store_bot_username",
    "valid_bot_username",
]

#: ``settings`` key (JSON string) with the bot's username, without ``@``.
BOT_USERNAME_KEY: Final = "telegram.bot_username"
BOT_LINK_PREFIX: Final = "https://t.me/"

_USERNAME_RE: Final = re.compile(r"[A-Za-z][A-Za-z0-9_]{3,31}")


def valid_bot_username(value: object) -> str | None:
    """The username if it is a well-formed bot username, else ``None``.

    ``^[A-Za-z][A-Za-z0-9_]{3,31}$`` and ending with ``bot`` in any case. A leading ``@`` or
    surrounding spaces are not accepted: Telegram's ``getMe`` returns the bare name.
    """
    if not isinstance(value, str) or not value.isascii():
        return None
    if _USERNAME_RE.fullmatch(value) is None or not value.lower().endswith("bot"):
        return None
    return value


def bot_link_for(username: object) -> str:
    """``https://t.me/<username>`` for a valid username, else ``''``."""
    clean = valid_bot_username(username)
    return "" if clean is None else f"{BOT_LINK_PREFIX}{clean}"


async def load_bot_username(session: AsyncSession) -> str | None:
    """The stored username when it is set and well formed, else ``None``."""
    raw = await session.scalar(select(Setting.value_json).where(Setting.key == BOT_USERNAME_KEY))
    if raw is None:
        return None
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    return valid_bot_username(value)


async def load_bot_link(session: AsyncSession) -> str:
    """The ``bot_link`` template variable: the bot's URL, or ``''`` when unknown."""
    return bot_link_for(await load_bot_username(session))


async def store_bot_username(
    session: AsyncSession, username: object, *, now: int, actor: str = "worker"
) -> bool:
    """Store a validated username; ``False`` (nothing written) for an invalid one.

    An unchanged value is not rewritten. The caller commits.
    """
    clean = valid_bot_username(username)
    if clean is None:
        return False
    if await load_bot_username(session) != clean:
        await write_setting(session, BOT_USERNAME_KEY, clean, now=now, actor=actor)
    return True


async def clear_bot_username(session: AsyncSession) -> bool:
    """Forget the username (the token was removed or is no longer valid). ``True`` if it existed."""
    row = await session.get(Setting, BOT_USERNAME_KEY)
    if row is None:
        return False
    await session.delete(row)
    await session.flush()
    return True
