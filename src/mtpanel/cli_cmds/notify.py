"""``mtpanel notify``: make the admin notifications operable (design 8.1, 9.5, 11.5, 11.6).

Commands
--------
* ``status``: what is configured, without any secret: whether the bot token and the SMTP password
  are set (yes/no only), the bot link (``https://t.me/<username>``, found by the worker with
  ``getMe``), the admin chat id, the SMTP host/port/user/from/security, the admin
  e-mail recipients and the host (never the path or query) of the dead-man URL.
* ``set-telegram-token`` / ``set-smtp-password``: read the secret from a hidden prompt, or with
  ``--stdin`` from one line of stdin. There is deliberately **no** argument that carries the
  secret: argv is visible in ``ps`` and in the shell history. The value is validated, sealed with
  :class:`~mtpanel.crypto.SecretBox` (context ``settings:<key>``, exactly what the worker's
  :class:`~mtpanel.worker.notify.SenderLoop` opens), upserted into ``settings.value_enc`` and
  audited (``notify.secret_set``, no value). Only ``stored`` is printed.
  ``clear-telegram-token`` / ``clear-smtp-password`` delete the setting (``notify.secret_clear``).
* ``set-admins ID [ID...]`` / ``set-admins --reset``: the Telegram ids that may use the admin side
  of the bot, stored in the database (``telegram.admin_user_ids``, audited, same rules as the web
  screen: 1 to 5 positive ids, an empty list is refused); ``--reset`` deletes the setting so the
  ``[telegram] admin_user_ids`` of the configuration file applies again. The worker picks the
  change up within a minute, no restart needed.
* ``set-chat-id ID`` / ``set-admin-email ADDRESS``: validate the value and print the exact lines
  for ``mtpanel.toml``. See "Where the recipients live" below.
* ``test [--channel telegram|email|all]``: send **one** test message straight through the channel
  classes (not through the outbox, so it works while the worker is down) and print ``ok`` or the
  scrubbed error for every channel. Exit status ``0`` all requested channels delivered, ``1`` a
  requested channel failed, ``2`` nothing is configured for the request.
* ``announce --subject TEXT --body-file FILE [--include-expired] [--telegram]
  [--dry-run|--apply]``: a one-text broadcast to the users through the normal outbox (see
  :mod:`mtpanel.domain.announcements`). The default is a dry run: the recipient count per channel
  and one preview with the links masked, nothing is queued. ``--apply`` prints the same summary
  and then queues the messages (one row per user and channel, quiet hours and the e-mail rate
  limit apply when the worker sends them). Exit codes: 0 ok, 1 failed, 2 invalid input or the
  panel does not send user messages (observe mode).
* ``set-deadman-url [URL] [--stdin]`` / ``clear-deadman-url``: the dead-man ping URL (design 9.5),
  validated by :func:`mtpanel.worker.deadman.validate_deadman_url` (https only, public hosts only:
  an SSRF surface). The URL carries the check's token, so it is sealed like the other secrets
  (design 11.5), it is better given by prompt or ``--stdin`` than as an argument (a warning says
  so), and only its host is ever echoed. Audit rows ``notify.deadman_set`` and
  ``notify.deadman_clear``.

Where the recipients live
-------------------------
The Telegram chat id (``[telegram] admin_chat_id``) and the admin e-mail addresses
(``[smtp] admin_to``) are read by the worker from ``mtpanel.toml`` once, when it starts
(``AdminRecipients.from_settings``); no code reads them from the database. This tool therefore
never edits the file and never stores them in the database (a value in the database would be
silently ignored): ``set-chat-id`` and ``set-admin-email`` check the value and print the lines to
add; the admin edits the file and restarts ``mtpanel-worker``. ``status`` says where each value
comes from.

Safety
------
* Nothing secret is printed, logged or put into an exception message; an unexpected exception is
  reduced to its class name (Typer's pretty tracebacks would show local variables, which include
  the secret being stored).
* Messages about rejected input name the rule, never the value.
* The master key comes from ``$CREDENTIALS_DIRECTORY/master.key`` or ``$MTPANEL_MASTER_KEY_FILE``
  (``mtpanel.crypto.load_master_key``), like the worker's.
* Settings come from ``--config`` / ``$MTPANEL_CONFIG`` / ``/etc/mtpanel/mtpanel.toml``; ``--db``
  overrides the database file (and makes the configuration file optional for the commands that
  only touch the database).

Exit codes: 0 ok, 1 failed (message on stderr), 2 invalid input or nothing configured (``test``).
"""

from __future__ import annotations

import asyncio
import functools
import json
import re
import secrets
import sqlite3
import unicodedata
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Final, NoReturn

import httpx
import typer
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.channels import (
    Channel,
    ChannelError,
    OutgoingMessage,
    build_channels,
    scrub_text,
)
from mtpanel.channels.telegram import is_valid_token
from mtpanel.config import Settings, load_settings
from mtpanel.crypto import CryptoError, SecretBox, load_master_key
from mtpanel.db.engine import make_engine, make_sessionmaker, read_session, write_tx
from mtpanel.db.models import Setting
from mtpanel.domain import announcements, audit, telegram_admins
from mtpanel.domain.bot_identity import BOT_USERNAME_KEY, bot_link_for
from mtpanel.domain.errors import DomainError, ValidationError
from mtpanel.domain.outbox import AdminRecipients
from mtpanel.domain.user_notices import user_messages_allowed
from mtpanel.timeutil import SystemClock
from mtpanel.worker.deadman import (
    DEADMAN_URL_KEY,
    MAX_URL_CHARS,
    DeadmanUrlError,
    url_host,
    validate_deadman_url,
)
from mtpanel.worker.notify import BOT_TOKEN_KEY, SMTP_PASSWORD_KEY, secret_context

COMMAND_NAME = "notify"

app = typer.Typer(
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_show_locals=False,
    help="Admin notifications: Telegram bot, e-mail and the dead-man ping",
)

ACTOR: Final = "cli"

#: The text of the test message (user-facing, hence Russian) and its e-mail subject.
TEST_BODY: Final = "Проверка связи: панель MTProto (тестовое сообщение)"
TEST_SUBJECT: Final = "Проверка связи: панель MTProto"

#: Hard cap for one channel's whole test send, seconds. The channels already bound every network
#: operation to 10 s (``telegram.TIMEOUT``, ``email.SMTP_TIMEOUT_S``); an SMTP dialog is several
#: operations, hence the cap. Not ``Final``: tests lower it.
TEST_TIMEOUT_S: float = 30.0

#: The longest secret read from stdin or the prompt (a bot token is ~46 characters).
MAX_SECRET_CHARS: Final = 512
_MAX_PASSWORD_CHARS: Final = 256

_BOT_TOKEN_RE: Final = re.compile(r"[0-9]{6,15}:[A-Za-z0-9_-]{30,50}")
_CHAT_ID_RE: Final = re.compile(r"-?[1-9][0-9]{0,15}")
#: The same shape the e-mail channel accepts (``mtpanel.channels.email``): plain ASCII addresses.
_EMAIL_RE: Final = re.compile(
    r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?"
)
_FORBIDDEN_CATEGORIES: Final = frozenset({"Cc", "Cf", "Zl", "Zp"})

_SECRET_KEYS: Final = (BOT_TOKEN_KEY, SMTP_PASSWORD_KEY, DEADMAN_URL_KEY)
_DB_ERRORS = (OSError, RuntimeError, sqlite3.Error, SQLAlchemyError)

ConfigOption = Annotated[
    Path | None,
    typer.Option(
        "--config", help="Panel config (default: $MTPANEL_CONFIG or /etc/mtpanel/mtpanel.toml)."
    ),
]
DbOption = Annotated[
    Path | None,
    typer.Option("--db", help="Database file (default: paths.db_path from the panel config)."),
]
StdinOption = Annotated[
    bool,
    typer.Option("--stdin", help="Read the value as one line from stdin instead of prompting."),
]


class ChannelChoice(StrEnum):
    telegram = "telegram"
    email = "email"
    all = "all"


class InputError(ValueError):
    """A rejected input value. The message names the rule and never contains the value."""


# ---------------------------------------------------------------------------------------------
# Validation of input values (pure)
# ---------------------------------------------------------------------------------------------


def _has_forbidden_chars(value: str) -> bool:
    return any(unicodedata.category(ch) in _FORBIDDEN_CATEGORIES for ch in value)


def validate_bot_token(value: str) -> str:
    """``value`` if it has the shape of a Telegram bot token, else :class:`InputError`.

    ``<digits>:<30-50 letters, digits, "-" or "_">`` (real tokens have a 35 character secret
    part). The shape is a subset of what the worker accepts
    (:func:`mtpanel.channels.telegram.is_valid_token`), so a stored token is never silently
    ignored by the sender. Whitespace and control characters anywhere are rejected.
    """
    if not isinstance(value, str) or not value:
        raise InputError("the bot token is empty")
    if any(ch.isspace() for ch in value) or _has_forbidden_chars(value):
        raise InputError("the bot token must not contain whitespace or control characters")
    if _BOT_TOKEN_RE.fullmatch(value) is None:
        raise InputError(
            "the bot token must look like <bot id>:<secret> "
            "(digits, a colon, then 30-50 letters, digits, '-' or '_')"
        )
    return value


def validate_smtp_password(value: str) -> str:
    """``value`` if it is a plausible SMTP password, else :class:`InputError`.

    1-256 characters, no control characters, no leading or trailing whitespace (a pasted password
    with a stray space would fail every login). Spaces inside are allowed: app passwords are often
    shown in groups.
    """
    if not isinstance(value, str) or not value:
        raise InputError("the SMTP password is empty")
    if len(value) > _MAX_PASSWORD_CHARS:
        raise InputError(f"the SMTP password is longer than {_MAX_PASSWORD_CHARS} characters")
    if _has_forbidden_chars(value):
        raise InputError("the SMTP password must not contain control characters")
    if value != value.strip():
        raise InputError("the SMTP password must not start or end with whitespace")
    return value


def validate_chat_id(value: str) -> int:
    """The Telegram chat id as an integer (``-100...`` for groups and channels), or an error."""
    text = value.strip() if isinstance(value, str) and not _has_forbidden_chars(value) else ""
    if _CHAT_ID_RE.fullmatch(text) is None:
        raise InputError(
            "the chat id must be a non-zero integer such as 123456789 or -1001234567890"
        )
    return int(text)


def validate_email(value: str) -> str:
    """``value`` if the e-mail channel would accept it as a recipient, else :class:`InputError`."""
    # Control characters are refused *before* stripping, as the e-mail channel does: an address
    # with a trailing line break would otherwise pass here and fail at delivery.
    text = value.strip() if isinstance(value, str) and not _has_forbidden_chars(value) else ""
    if _EMAIL_RE.fullmatch(text) is None or ".." in text:
        raise InputError(
            "the address must be a plain ASCII e-mail address such as admin@example.com"
        )
    return text


def toml_string(value: str) -> str:
    """``value`` as a TOML basic string (validated addresses need no escaping; this is a guard)."""
    return json.dumps(value, ensure_ascii=True)


# ---------------------------------------------------------------------------------------------
# Plumbing
# ---------------------------------------------------------------------------------------------


def _fail(message: str, code: int = 1) -> NoReturn:
    typer.echo(f"error: {message}", err=True)
    raise typer.Exit(code)


def _guarded[**P, R](func: Callable[P, R]) -> Callable[P, R]:
    """Turn an unexpected exception into its class name.

    Typer's pretty traceback prints the local variables of every frame, and the frames here hold
    the secret being stored. Expected exits (``typer.Exit``, ``typer.Abort``, usage errors) pass.
    """

    @functools.wraps(func)
    def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
        try:
            return func(*args, **kwargs)
        except (typer.Exit, typer.Abort, KeyboardInterrupt, SystemExit):
            raise
        except Exception as exc:
            if type(exc).__module__.startswith("click"):
                raise
            _fail(f"unexpected error ({type(exc).__name__})")

    return wrapper


@dataclass(frozen=True, slots=True)
class Env:
    """Where to read from: the database file and the configuration (``None`` when unavailable)."""

    db_path: Path
    settings: Settings | None
    settings_error: str | None


def _resolve(db: Path | None, config: Path | None) -> Env:
    settings: Settings | None = None
    error: str | None = None
    try:
        settings = load_settings(config)
    except (OSError, ValueError) as exc:
        # A validation error may echo the offending value; scrub it like any other text.
        error = scrub_text(str(exc), limit=300)
    if db is not None:
        return Env(db, settings, error)
    if settings is None:
        _fail(f"cannot load the panel settings ({error}); use --db to name the database file")
    return Env(settings.paths.db_path, settings, None)


def _need_settings(env: Env) -> Settings:
    if env.settings is None:
        _fail(f"cannot load the panel settings ({env.settings_error})")
    return env.settings


def _run_write[T](db_path: Path, op: Callable[[AsyncSession], Awaitable[T]]) -> T:
    async def main() -> T:
        engine = make_engine(db_path)
        try:
            async with write_tx(make_sessionmaker(engine)) as session:
                return await op(session)
        finally:
            await engine.dispose()

    try:
        return asyncio.run(main())
    except _DB_ERRORS as exc:
        _fail(f"database error: {scrub_text(str(exc), limit=200)}")


def _run_read[T](db_path: Path, op: Callable[[AsyncSession], Awaitable[T]]) -> T:
    async def main() -> T:
        engine = make_engine(db_path)
        try:
            async with read_session(make_sessionmaker(engine)) as session:
                return await op(session)
        finally:
            await engine.dispose()

    try:
        return asyncio.run(main())
    except _DB_ERRORS as exc:
        _fail(f"database error: {scrub_text(str(exc), limit=200)}")


def _secret_box() -> SecretBox:
    try:
        return SecretBox(load_master_key())
    except CryptoError as exc:  # the text names a file, never key material
        _fail(f"the master key is not available ({exc})")


def _read_value(
    label: str, *, from_stdin: bool, confirm: bool, max_chars: int = MAX_SECRET_CHARS
) -> str:
    """One secret value: one line of stdin, or a hidden prompt. Never from argv."""
    if from_stdin:
        raw = typer.get_text_stream("stdin").readline(max_chars + 1)
        value = raw.removesuffix("\n")  # a text stream has already turned "\r\n" into "\n"
        if not value:
            _fail(f"no {label} on stdin", 2)
        if len(value) > max_chars:
            _fail(f"the {label} on stdin is too long", 2)
        return value
    return str(typer.prompt(label, hide_input=True, confirmation_prompt=confirm))


async def _put_secret(
    session: AsyncSession, key: str, plaintext: str, box: SecretBox, *, now: int
) -> bool:
    """Seal ``plaintext`` into ``settings[key].value_enc``; ``True`` when a secret was replaced."""
    blob = box.seal(plaintext, secret_context(key))
    row = await session.get(Setting, key)
    if row is None:
        session.add(
            Setting(key=key, value_json=None, value_enc=blob, updated_at=now, updated_by=ACTOR)
        )
        await session.flush()
        return False
    replaced = row.value_enc is not None
    row.value_json = None
    row.value_enc = blob
    row.updated_at = now
    row.updated_by = ACTOR
    await session.flush()
    return replaced


async def _drop_setting(session: AsyncSession, key: str) -> bool:
    row = await session.get(Setting, key)
    if row is None:
        return False
    await session.delete(row)
    await session.flush()
    return True


_SECRET_NAMES: Final = {
    BOT_TOKEN_KEY: "токен Telegram-бота",
    SMTP_PASSWORD_KEY: "пароль SMTP",
}


def _store_secret(
    key: str,
    value: str,
    validator: Callable[[str], str],
    env: Env,
) -> None:
    try:
        checked = validator(value)
    except InputError as exc:
        _fail(str(exc), 2)
    box = _secret_box()
    now = SystemClock().now()

    async def op(session: AsyncSession) -> None:
        replaced = await _put_secret(session, key, checked, box, now=now)
        await audit.record(
            session,
            actor=ACTOR,
            action="notify.secret_set",
            entity_type="setting",
            summary=f"Сохранён секрет: {_SECRET_NAMES[key]} (через CLI)",
            diff={"name": key, "op": "set", "replaced": replaced},
            now=now,
        )

    _run_write(env.db_path, op)
    typer.echo("stored")


def _clear_secret(key: str, env: Env) -> None:
    now = SystemClock().now()

    async def op(session: AsyncSession) -> bool:
        removed = await _drop_setting(session, key)
        if removed:
            await audit.record(
                session,
                actor=ACTOR,
                action="notify.secret_clear",
                entity_type="setting",
                summary=f"Удалён секрет: {_SECRET_NAMES[key]} (через CLI)",
                diff={"name": key, "op": "clear"},
                now=now,
            )
        return removed

    typer.echo("cleared" if _run_write(env.db_path, op) else "nothing to clear")


# ---------------------------------------------------------------------------------------------
# set / clear: the two secrets
# ---------------------------------------------------------------------------------------------


@app.command("set-telegram-token")
@_guarded
def set_telegram_token(
    stdin: StdinOption = False, db: DbOption = None, config: ConfigOption = None
) -> None:
    """Store the admin bot token (hidden prompt, or one line on stdin; never an argument)."""
    env = _resolve(db, config)
    value = _read_value("Bot token", from_stdin=stdin, confirm=False)
    _store_secret(BOT_TOKEN_KEY, value, validate_bot_token, env)


@app.command("clear-telegram-token")
@_guarded
def clear_telegram_token(db: DbOption = None, config: ConfigOption = None) -> None:
    """Remove the stored bot token (Telegram delivery stops; e-mail takes over)."""
    _clear_secret(BOT_TOKEN_KEY, _resolve(db, config))


@app.command("set-smtp-password")
@_guarded
def set_smtp_password(
    stdin: StdinOption = False, db: DbOption = None, config: ConfigOption = None
) -> None:
    """Store the SMTP password (hidden prompt twice, or one line on stdin; never an argument)."""
    env = _resolve(db, config)
    value = _read_value("SMTP password", from_stdin=stdin, confirm=True)
    _store_secret(SMTP_PASSWORD_KEY, value, validate_smtp_password, env)


@app.command("clear-smtp-password")
@_guarded
def clear_smtp_password(db: DbOption = None, config: ConfigOption = None) -> None:
    """Remove the stored SMTP password."""
    _clear_secret(SMTP_PASSWORD_KEY, _resolve(db, config))


# ---------------------------------------------------------------------------------------------
# set-chat-id / set-admin-email: the values live in mtpanel.toml
# ---------------------------------------------------------------------------------------------


@app.command("set-admins")
@_guarded
def set_admins(
    ids: Annotated[
        list[str] | None,
        typer.Argument(help="Telegram ids of the bot admins (1 to 5 positive integers)."),
    ] = None,
    reset: Annotated[
        bool,
        typer.Option("--reset", help="Delete the panel's list: the mtpanel.toml value applies."),
    ] = False,
    db: DbOption = None,
    config: ConfigOption = None,
) -> None:
    """Store the Telegram ids of the bot admins in the database (or --reset to the file value)."""
    if reset == bool(ids):
        _fail("give the ids to store, or --reset (not both, not neither)", 2)
    env = _resolve(db, config)
    file_ids = [] if env.settings is None else list(env.settings.telegram.admin_user_ids)
    now = SystemClock().now()
    if reset:
        removed = _run_write(
            env.db_path,
            lambda session: telegram_admins.reset_admin_ids(session, actor=ACTOR, now=now),
        )
        typer.echo("removed the panel's list" if removed else "the panel had no list of its own")
        typer.echo(
            f"in effect now: {', '.join(map(str, file_ids)) if file_ids else 'nobody'} "
            "(from mtpanel.toml)"
        )
        return
    try:
        parsed = telegram_admins.parse_admin_ids_text(" ".join(ids or []))
    except ValidationError:
        _fail(
            f"ids must be 1 to {telegram_admins.MAX_ADMINS} positive integers "
            "(digits only, below 2**63)",
            2,
        )
    stored = _run_write(
        env.db_path,
        lambda session: telegram_admins.set_admin_ids(session, parsed, actor=ACTOR, now=now),
    )
    typer.echo(f"stored {len(stored)} admin id(s): {', '.join(map(str, stored))}")
    typer.echo("The worker picks the list up within a minute; no restart is needed.")


_RESTART_HINT: Final = (
    "The worker reads mtpanel.toml when it starts: restart it afterwards "
    "(systemctl restart mtpanel-worker)."
)


@app.command("set-chat-id")
@_guarded
def set_chat_id(
    chat_id: Annotated[
        str, typer.Argument(help="Telegram chat id of the admin (use '--' before a negative id).")
    ],
    config: ConfigOption = None,
) -> None:
    """Check a chat id and print the mtpanel.toml lines to add (the file is never edited)."""
    try:
        value = validate_chat_id(chat_id)
    except InputError as exc:
        _fail(str(exc), 2)
    typer.echo("The admin chat id is read from mtpanel.toml; it is not stored in the database.")
    typer.echo("Add or change these lines in the configuration file:\n")
    typer.echo(f"[telegram]\nadmin_chat_id = {value}\n")
    typer.echo(_RESTART_HINT)
    current = _current_settings(config)
    if current is not None and current.telegram.admin_chat_id == value:
        typer.echo("(The file already has this value.)")


@app.command("set-admin-email")
@_guarded
def set_admin_email(
    address: Annotated[str, typer.Argument(help="Admin e-mail address to add to the recipients.")],
    config: ConfigOption = None,
) -> None:
    """Check an address and print the mtpanel.toml lines to add (the file is never edited)."""
    try:
        value = validate_email(address)
    except InputError as exc:
        _fail(str(exc), 2)
    current = _current_settings(config)
    existing = [] if current is None else [a.strip() for a in current.smtp.admin_to if a.strip()]
    merged = list(dict.fromkeys([*existing, value]))
    typer.echo(
        "The admin recipients are read from mtpanel.toml; they are not stored in the database."
    )
    typer.echo("Add or change these lines in the configuration file:\n")
    typer.echo(f"[smtp]\nadmin_to = [{', '.join(toml_string(a) for a in merged)}]\n")
    typer.echo(_RESTART_HINT)
    if value in existing:
        typer.echo("(The file already lists this address.)")


def _current_settings(config: Path | None) -> Settings | None:
    try:
        return load_settings(config)
    except (OSError, ValueError):
        return None


# ---------------------------------------------------------------------------------------------
# status
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Row:
    blob: bytes | None
    text: str | None


async def _read_rows(session: AsyncSession) -> dict[str, _Row]:
    result = await session.execute(
        select(Setting.key, Setting.value_enc, Setting.value_json).where(
            Setting.key.in_((*_SECRET_KEYS, telegram_admins.ADMIN_IDS_KEY, BOT_USERNAME_KEY))
        )
    )
    return {key: _Row(blob, text) for key, blob, text in result.all()}


class _Keys:
    """Opens sealed settings; loads the master key lazily (once) and only when a blob needs it."""

    def __init__(self) -> None:
        self._box: SecretBox | None = None
        self._tried = False

    def box(self) -> SecretBox | None:
        if not self._tried:
            self._tried = True
            try:
                self._box = SecretBox(load_master_key())
            except CryptoError:
                self._box = None
        return self._box

    def open(self, key: str, blob: bytes) -> str | None:
        """The plaintext, or ``None`` when the key is unavailable or does not fit the blob."""
        box = self.box()
        if box is None:
            return None
        try:
            return box.open_str(blob, secret_context(key))
        except CryptoError:
            return None


def _secret_status(key: str, row: _Row | None, keys: _Keys) -> str:
    if row is None or row.blob is None:
        return "not set"
    if keys.box() is None:
        return "set (not verified: the master key is not available)"
    if keys.open(key, row.blob) is None:
        return "set, but it cannot be decrypted with the current master key"
    return "set"


def _deadman_status(row: _Row | None, keys: _Keys) -> str:
    raw: str | None = None
    if row is not None and row.blob is not None:
        if keys.box() is None:
            return "set (not verified: the master key is not available)"
        raw = keys.open(DEADMAN_URL_KEY, row.blob)
        if raw is None:
            return "set, but it cannot be decrypted with the current master key"
    elif row is not None and row.text is not None:
        try:
            decoded = json.loads(row.text)
        except (ValueError, RecursionError):
            return "set, but invalid (the ping is disabled)"
        raw = decoded if isinstance(decoded, str) and decoded else None
        if raw is None:
            return "not set" if decoded in (None, "") else "set, but invalid (the ping is disabled)"
    if raw is None:
        return "not set"
    try:
        return f"{url_host(validate_deadman_url(raw))} (path and query hidden)"
    except DeadmanUrlError:
        return "set, but not acceptable (the ping is disabled)"


def _admins_status(settings: Settings | None, row: _Row | None) -> str:
    file_ids = [] if settings is None else list(settings.telegram.admin_user_ids)
    db_ids: list[int] | None = None
    invalid = False
    if row is not None:
        try:
            decoded = json.loads(row.text) if row.text is not None else None
            db_ids = telegram_admins.validate_admin_ids(decoded) if decoded is not None else None
        except (ValueError, RecursionError, ValidationError, TypeError):
            invalid = True
    if db_ids is not None:
        return f"{', '.join(map(str, db_ids))} (from the panel database; see set-admins)"
    suffix = " (the stored list is invalid and ignored)" if invalid else ""
    if file_ids:
        return f"{', '.join(map(str, file_ids))} (from mtpanel.toml){suffix}"
    return f"not set (set-admins, or mtpanel.toml [telegram] admin_user_ids){suffix}"


def _security(port: int, starttls: bool) -> str:
    if port == 465:
        return "implicit TLS (port 465)"
    return "STARTTLS" if starttls else "none (accepted only for a loopback relay)"


def _bot_link_status(row: _Row | None) -> str:
    """The bot's ``https://t.me/<username>`` (found by the worker with getMe), or why not."""
    if row is None or row.text is None:
        return "unknown (the worker asks Telegram getMe after the bot token is set)"
    try:
        username = json.loads(row.text)
    except (ValueError, RecursionError):
        username = None
    link = bot_link_for(username)
    return link if link else "invalid value in the database (ignored)"


def render_status(
    settings: Settings | None,
    settings_error: str | None,
    rows: dict[str, _Row],
    keys: _Keys,
) -> list[str]:
    """The lines ``status`` prints (pure apart from the lazy master-key load in ``keys``)."""
    lines: list[str] = []

    def row(label: str, value: str) -> None:
        lines.append(f"  {label:<17}: {value}")

    lines.append("Telegram")
    row("bot token", _secret_status(BOT_TOKEN_KEY, rows.get(BOT_TOKEN_KEY), keys))
    if settings is None:
        row("admin chat id", f"unknown (the configuration file was not loaded: {settings_error})")
    elif settings.telegram.admin_chat_id is None:
        row("admin chat id", "not set (mtpanel.toml [telegram] admin_chat_id; see set-chat-id)")
    else:
        row("admin chat id", f"{settings.telegram.admin_chat_id} (from mtpanel.toml)")
    row("bot admins", _admins_status(settings, rows.get(telegram_admins.ADMIN_IDS_KEY)))
    row("bot link", _bot_link_status(rows.get(BOT_USERNAME_KEY)))
    lines.append("E-mail")
    if settings is None:
        row("smtp settings", "unknown (the configuration file was not loaded)")
    else:
        smtp = settings.smtp
        row("smtp host", smtp.host or "not set (mtpanel.toml [smtp] host)")
        row("smtp port", str(smtp.port))
        row("smtp security", _security(smtp.port, smtp.starttls))
        row("smtp user", smtp.user or "-")
        row("smtp from", smtp.from_addr or "not set (mtpanel.toml [smtp] from_addr)")
        row("smtp from name", smtp.from_name or "-")
        row("smtp reply-to", smtp.reply_to or "-")
    row("smtp password", _secret_status(SMTP_PASSWORD_KEY, rows.get(SMTP_PASSWORD_KEY), keys))
    if settings is not None:
        recipients = AdminRecipients.from_settings(settings)
        row(
            "admin recipients",
            ", ".join(recipients.emails)
            if recipients.emails
            else "not set (mtpanel.toml [smtp] admin_to; see set-admin-email)",
        )
    lines.append("Dead-man ping")
    row("url host", _deadman_status(rows.get(DEADMAN_URL_KEY), keys))
    lines.append("")
    lines.append(
        "The chat id, the SMTP settings and the recipients come from mtpanel.toml; the secrets "
        "are stored encrypted in the database."
    )
    return lines


@app.command("status")
@_guarded
def status(db: DbOption = None, config: ConfigOption = None) -> None:
    """Show what is configured (secrets only as set / not set)."""
    env = _resolve(db, config)
    rows = _run_read(env.db_path, _read_rows)
    for line in render_status(env.settings, env.settings_error, rows, _Keys()):
        typer.echo(line)


# ---------------------------------------------------------------------------------------------
# test
# ---------------------------------------------------------------------------------------------

_OK: Final = "ok"
_ERROR: Final = "error"
_SKIPPED: Final = "not configured"


@dataclass(frozen=True, slots=True)
class ChannelResult:
    """The outcome of the test send for one channel (``detail`` is scrubbed text)."""

    channel: str
    state: str
    detail: str = ""


def _http_client() -> httpx.AsyncClient | None:
    """The HTTP client the Telegram channel uses (``None``: it makes its own). A test seam."""
    return None


def _scrubbed(exc: BaseException, *secrets: str | None) -> str:
    if isinstance(exc, ChannelError):
        return scrub_text(f"[{exc.kind}] {exc.message}", *secrets)
    return scrub_text(type(exc).__name__, *secrets)


async def _send_one(channel: Channel, message: OutgoingMessage, *secrets: str | None) -> str | None:
    """``None`` on success, otherwise the scrubbed reason."""
    try:
        await asyncio.wait_for(channel.send(message), TEST_TIMEOUT_S)
    except TimeoutError:
        return f"timed out after {TEST_TIMEOUT_S:g} s"
    except Exception as exc:
        return _scrubbed(exc, *secrets)
    return None


async def run_test_send(
    settings: Settings,
    rows: dict[str, _Row],
    keys: _Keys,
    wanted: ChannelChoice,
) -> list[ChannelResult]:
    """Send the test message through the requested channels (see the module docstring)."""
    recipients = AdminRecipients.from_settings(settings)
    results: list[ChannelResult] = []
    client = _http_client()
    try:
        if wanted in (ChannelChoice.telegram, ChannelChoice.all):
            results.append(await _test_telegram(settings, recipients, rows, keys, client))
        if wanted in (ChannelChoice.email, ChannelChoice.all):
            results.append(await _test_email(settings, recipients, rows, keys))
    finally:
        if client is not None:
            await client.aclose()
    return results


def _open_secret(key: str, rows: dict[str, _Row], keys: _Keys) -> tuple[str | None, str | None]:
    """``(plaintext, problem)``: both ``None`` when the secret is not stored."""
    row = rows.get(key)
    if row is None or row.blob is None:
        return None, None
    if keys.box() is None:
        return None, "the master key is not available"
    value = keys.open(key, row.blob)
    if value is None:
        return None, "the stored secret cannot be decrypted with the current master key"
    return value, None


async def _test_telegram(
    settings: Settings,
    recipients: AdminRecipients,
    rows: dict[str, _Row],
    keys: _Keys,
    client: httpx.AsyncClient | None,
) -> ChannelResult:
    token, problem = _open_secret(BOT_TOKEN_KEY, rows, keys)
    if problem is not None:
        return ChannelResult("telegram", _ERROR, problem)
    if token is None:
        return ChannelResult(
            "telegram", _SKIPPED, "no bot token (mtpanel notify set-telegram-token)"
        )
    if recipients.telegram_chat_id is None:
        return ChannelResult(
            "telegram", _SKIPPED, "no admin chat id (mtpanel.toml [telegram] admin_chat_id)"
        )
    if not is_valid_token(token):
        return ChannelResult("telegram", _ERROR, "the stored bot token is malformed")
    channel = build_channels(
        bot_token=token, smtp=None, smtp_password=None, http_client=client
    ).get("tg_admin")
    if channel is None:  # cannot happen after is_valid_token; fail closed
        return ChannelResult("telegram", _ERROR, "the Telegram channel could not be built")
    reason = await _send_one(
        channel, OutgoingMessage(recipient=recipients.telegram_chat_id, body=TEST_BODY), token
    )
    return ChannelResult("telegram", _OK if reason is None else _ERROR, reason or "")


async def _test_email(
    settings: Settings, recipients: AdminRecipients, rows: dict[str, _Row], keys: _Keys
) -> ChannelResult:
    smtp = settings.smtp
    if not smtp.host or not smtp.from_addr:
        return ChannelResult(
            "email", _SKIPPED, "no SMTP host or sender (mtpanel.toml [smtp] host, from_addr)"
        )
    recipient = recipients.email_recipient
    if recipient is None:
        return ChannelResult(
            "email", _SKIPPED, "no admin recipients (mtpanel.toml [smtp] admin_to)"
        )
    password, problem = _open_secret(SMTP_PASSWORD_KEY, rows, keys)
    if problem is not None:
        return ChannelResult("email", _ERROR, problem)
    channel = build_channels(bot_token=None, smtp=smtp, smtp_password=password).get("email_admin")
    if channel is None:  # cannot happen: host and sender are set
        return ChannelResult("email", _ERROR, "the e-mail channel could not be built")
    reason = await _send_one(
        channel,
        OutgoingMessage(recipient=recipient, subject=TEST_SUBJECT, body=TEST_BODY),
        password,
        smtp.user,
    )
    return ChannelResult("email", _OK if reason is None else _ERROR, reason or "")


@app.command("test")
@_guarded
def send_test(
    channel: Annotated[
        ChannelChoice, typer.Option("--channel", help="Which channel to test.")
    ] = ChannelChoice.all,
    db: DbOption = None,
    config: ConfigOption = None,
) -> None:
    """Send one test message straight through the channels (the worker need not run)."""
    env = _resolve(db, config)
    settings = _need_settings(env)
    rows = _run_read(env.db_path, _read_rows)
    results = asyncio.run(run_test_send(settings, rows, _Keys(), channel))
    for result in results:
        suffix = f" - {result.detail}" if result.detail else ""
        typer.echo(f"{result.channel:<9}: {result.state}{suffix}")
    if all(result.state == _SKIPPED for result in results):
        typer.echo("error: nothing is configured for the requested channel(s)", err=True)
        raise typer.Exit(2)
    if any(result.state == _ERROR for result in results):
        raise typer.Exit(1)


# ---------------------------------------------------------------------------------------------
# dead-man URL
# ---------------------------------------------------------------------------------------------


@app.command("set-deadman-url")
@_guarded
def set_deadman_url(
    url: Annotated[
        str | None,
        typer.Argument(help="The https ping URL. Better omitted: it is then prompted or read."),
    ] = None,
    stdin: StdinOption = False,
    db: DbOption = None,
    config: ConfigOption = None,
) -> None:
    """Store the dead-man ping URL (https, public host); only the host is echoed back."""
    env = _resolve(db, config)
    if url is not None and stdin:
        _fail("give the URL either as an argument or with --stdin, not both", 2)
    if url is None:
        value = _read_value(
            "Dead-man URL", from_stdin=stdin, confirm=False, max_chars=MAX_URL_CHARS
        )
    else:
        value = url
        typer.echo(
            "note: the URL is visible in the process list and the shell history; "
            "next time omit it and use the prompt or --stdin.",
            err=True,
        )
    try:
        checked = validate_deadman_url(value)
    except DeadmanUrlError as exc:
        _fail(str(exc), 2)
    host = url_host(checked)
    box = _secret_box()
    now = SystemClock().now()

    async def op(session: AsyncSession) -> None:
        replaced = await _put_secret(session, DEADMAN_URL_KEY, checked, box, now=now)
        await audit.record(
            session,
            actor=ACTOR,
            action="notify.deadman_set",
            entity_type="setting",
            summary=f"Задан адрес dead-man ping (хост {host}) через CLI",
            diff={"name": DEADMAN_URL_KEY, "op": "set", "replaced": replaced, "host": host},
            now=now,
        )

    _run_write(env.db_path, op)
    typer.echo(f"stored (host {host})")


@app.command("clear-deadman-url")
@_guarded
def clear_deadman_url(db: DbOption = None, config: ConfigOption = None) -> None:
    """Remove the dead-man ping URL (the worker stops pinging)."""
    env = _resolve(db, config)
    now = SystemClock().now()

    async def op(session: AsyncSession) -> bool:
        removed = await _drop_setting(session, DEADMAN_URL_KEY)
        if removed:
            await audit.record(
                session,
                actor=ACTOR,
                action="notify.deadman_clear",
                entity_type="setting",
                summary="Удалён адрес dead-man ping (через CLI)",
                diff={"name": DEADMAN_URL_KEY, "op": "clear"},
                now=now,
            )
        return removed

    typer.echo("cleared" if _run_write(env.db_path, op) else "nothing to clear")


# ---------------------------------------------------------------------------------------------
# announce
# ---------------------------------------------------------------------------------------------

_MAX_BODY_FILE_BYTES: Final = 64 * 1024


def _read_body_file(path: Path) -> str:
    try:
        raw = path.read_bytes()
    except OSError:
        _fail("cannot read the body file", 2)
    if len(raw) > _MAX_BODY_FILE_BYTES:
        _fail("the body file is too large", 2)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        _fail("the body file must be UTF-8 text", 2)


@app.command("announce")
@_guarded
def announce(
    subject: Annotated[str, typer.Option("--subject", help="The e-mail subject (one line).")],
    body_file: Annotated[
        Path,
        typer.Option("--body-file", help="File with the message text (a template, UTF-8)."),
    ],
    include_expired: Annotated[
        bool, typer.Option("--include-expired", help="Also users whose term has ended.")
    ] = False,
    telegram: Annotated[
        bool,
        typer.Option("--telegram", help="Also send through the bot to linked Telegram accounts."),
    ] = False,
    apply: Annotated[
        bool,
        typer.Option(
            "--apply/--dry-run", help="Queue the messages (default: dry run, nothing sent)."
        ),
    ] = False,
    db: DbOption = None,
    config: ConfigOption = None,
) -> None:
    """Send one announcement to the users (dry run by default)."""
    text = _read_body_file(body_file)
    problems = announcements.validate_text(subject.strip(), text)
    if problems:
        for problem in problems:
            typer.echo(f"error: {problem}", err=True)
        raise typer.Exit(2)
    env = _resolve(db, config)
    now = SystemClock().now()

    async def look(session: AsyncSession) -> tuple[announcements.Audience, bool]:
        audience = await announcements.select_audience(
            session, now=now, include_expired=include_expired, include_telegram=telegram
        )
        return audience, await user_messages_allowed(session)

    audience, allowed = _run_read(env.db_path, look)
    typer.echo(f"recipients, e-mail: {len(audience.email)}")
    typer.echo(f"recipients, Telegram: {len(audience.telegram)}")
    preview = announcements.build_preview(subject.strip(), text)
    typer.echo("--- preview (sample data, links masked) ---")
    typer.echo(f"Subject: {preview.subject}")
    typer.echo(preview.body or "")
    typer.echo("---")
    if not allowed:
        _fail(announcements.REASON_OBSERVE, 2)
    if not apply:
        typer.echo("dry run: nothing was queued. Repeat with --apply to send.")
        return
    token = secrets.token_hex(16)

    async def send(session: AsyncSession) -> announcements.SendResult:
        return await announcements.send_announcement(
            session,
            subject=subject,
            body=text,
            token=token,
            include_expired=include_expired,
            include_telegram=telegram,
            expected_total=audience.total,
            actor=ACTOR,
            now=now,
        )

    try:
        result = _run_write(env.db_path, send)
    except DomainError as exc:
        _fail(str(exc), 2)
    typer.echo(
        f"queued announcement {result.announcement_id}: "
        f"{result.emails} e-mail, {result.telegrams} Telegram"
    )
    typer.echo("The worker sends them outside the quiet hours (22:00-09:00 MSK), rate-limited.")
