"""Parsers for the legacy (v1) files.

The files are telemt.toml, users_meta.json, notification_log.jsonl and config.toml.

The v1 panel (``v1-panel/app.py``, ``v1-panel/notifier.py``) keeps its state in four files:

``/etc/telemt.toml`` (the primary node's telemt config)
    ``[access.users]`` (username -> 32-hex secret), ``[access.user_expirations]`` (username ->
    RFC 3339 string, written by v1 as ``YYYY-MM-DDT20:59:00Z`` = 23:59 Moscow) and, because it is
    a telemt config, the other per-user tables telemt knows (``user_enabled``, ``user_max_*``,
    ``user_data_quota``, ``user_rate_limits``, ``user_ad_tags``) and the global ``*_global_each``
    limits. v1 itself never writes the limit tables.
``users_meta.json``
    ``{"templates": {...}, "users": {username: {email, notify, sent_*, max_active_ips,
    max_active_ips_at, last_seen}}}``. ``category``/``notes``/``display_name`` do not exist in v1;
    they are accepted when present.
``notification_log.jsonl``
    One JSON object per line (``ts``, ``user``, ``email``, ``type``, ``status``, ``error``).
``config.toml``
    The panel's own config. Only ``[[links]]`` (one proxy link per entry point) and the
    ``[telemt]`` paths matter here; ``[admin]``, ``[app]``, ``[smtp]`` and ``[notify]`` hold
    passwords and are never read into any structure of this package (only their presence and key
    names are noted).

This module only parses; it never touches the database and never prints. Everything it returns
that holds a secret keeps it out of ``repr`` (``field(repr=False)``). Error messages never contain
file *content*, only positions and types, so a malformed file cannot leak a secret through a
traceback or the CLI.

Tolerance
---------
* Expirations may be strings or TOML datetimes (v1 only ever wrote strings). An empty string means
  "no expiry" exactly as in v1 (``if exp_str:``). Anything else that is not an RFC 3339 timestamp
  with an offset (a string of blanks included) is recorded as a *problem* on the user (the planner
  then skips the user: importing it as "no expiry" would silently grant unlimited access).
* A missing ``users_meta.json`` / ``notification_log.jsonl`` is fine (v1 treats it the same).
  Malformed notification-log lines are counted, not fatal (the log is informational only).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, replace
from datetime import date, datetime
from pathlib import Path
from typing import Any, Final, Literal
from urllib.parse import urlsplit

import tomlkit
from tomlkit.exceptions import ParseError, TOMLKitError

from mtpanel.links import SECRET_RE
from mtpanel.timeutil import parse_telemt_time

__all__ = [
    "MAX_FILE_BYTES",
    "MAX_PEAK_IPS",
    "AccessInfo",
    "FileStatus",
    "InlineText",
    "LegacyConfig",
    "LegacyExpiry",
    "LegacyLink",
    "LegacyParseError",
    "LegacyState",
    "LegacyUser",
    "LegacyUserMeta",
    "NotificationLog",
    "UsersMeta",
    "load_legacy",
    "parse_legacy_config",
    "parse_notification_log",
    "parse_telemt_toml",
    "parse_users_meta",
    "safe_name",
]

#: Refuse files above this size: the legacy files are a few hundred KB at most, and a huge one is
#: a wrong path (a log, a database) rather than data to slurp into memory.
MAX_FILE_BYTES: Final = 64 * 1024 * 1024

#: Largest ``max_active_ips`` taken from ``users_meta.json``. JSON integers have no bound and the
#: database column is a 64-bit integer: an absurd value (a typo, a corrupted file) must be a
#: warning in the dry-run, not an ``OverflowError`` half way through a sync.
MAX_PEAK_IPS: Final = 2**31 - 1

#: Per-user telemt tables the panel does not manage. A non-empty entry is reported and will be
#: cleared by the reconciler (design 12.1: ``limits_clear``).
PER_USER_LIMIT_TABLES: Final = (
    "user_max_tcp_conns",
    "user_max_unique_ips",
    "user_data_quota",
    "user_rate_limits",
    "user_ad_tags",
)

#: Global limits. A non-zero value is a blocking error (design 12.1): it silently limits every
#: user, which the panel never does ("never limit connections"), and it is edited by hand.
GLOBAL_LIMIT_KEYS: Final = ("user_max_tcp_conns_global_each", "user_max_unique_ips_global_each")

_CONSUMED_ACCESS_KEYS: Final = frozenset({"users", "user_expirations", "user_enabled"})

#: users_meta.json per-user keys the importer understands (anything else is reported by name).
_KNOWN_META_KEYS: Final = frozenset(
    {
        "email",
        "notify",
        "sent_1day_user",
        "sent_1day_admin",
        "sent_expired_user",
        "sent_expired_admin",
        "max_active_ips",
        "max_active_ips_at",
        "last_seen",
        "display_name",
        "category",
        "notes",
    }
)
_SENT_FLAG_KEYS: Final = (
    "sent_1day_user",
    "sent_1day_admin",
    "sent_expired_user",
    "sent_expired_admin",
)
_KNOWN_META_TOP: Final = frozenset({"templates", "users"})

#: config.toml top-level tables v1 defines. Their values are never imported.
_KNOWN_CONFIG_SECTIONS: Final = frozenset({"admin", "app", "telemt", "smtp", "notify", "links"})
_KNOWN_TELEMT_KEYS: Final = frozenset({"config_path", "service_name", "api_url"})
_LINK_KEYS: Final = frozenset({"label", "server", "domain", "port"})

_MAX_NAME_ECHO: Final = 64
_PLAIN_NAME_RE: Final = re.compile(r"[A-Za-z0-9_.\-]{1,64}")


@dataclass(frozen=True, slots=True)
class InlineText:
    """A legacy file whose content is already in memory (read from standard input).

    Accepted wherever a parser takes a path. The text stays out of ``repr`` and ``str`` (it holds
    user secrets): only the name (``<stdin>``) is ever shown.
    """

    text: str = field(repr=False)
    name: str = "<stdin>"

    def __str__(self) -> str:
        return self.name


#: Where a parser reads from: a file, or content that is already in memory.
Source = Path | InlineText


def _source(value: Path | str | InlineText) -> Source:
    return value if isinstance(value, InlineText) else Path(value)


class LegacyParseError(Exception):
    """A legacy file cannot be used. ``message`` never contains file content."""

    def __init__(self, path: Path | str | InlineText, message: str) -> None:
        super().__init__(f"{path}: {message}")
        self.path = str(path)
        self.message = message


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class LegacyExpiry:
    """One ``[access.user_expirations]`` value.

    ``raw`` is the text as found (``datetime.isoformat()`` for a TOML datetime); ``moment`` the
    parsed epoch second, or ``None`` when ``problem`` is set. ``assumed_utc`` marks a TOML local
    datetime (no offset), which :func:`mtpanel.timeutil.parse_telemt_time` takes as UTC.
    """

    raw: str
    source: Literal["string", "datetime"]
    moment: int | None
    problem: str | None = None
    assumed_utc: bool = False


@dataclass(frozen=True, slots=True)
class LegacyUserMeta:
    """One ``users_meta.json`` user record, reduced to what the importer maps or reports."""

    email: str | None = None
    notify: bool = False
    peak_ips: int | None = None
    peak_at: int | None = None
    has_last_seen: bool = False
    sent_flags: tuple[str, ...] = ()
    display_name: str | None = None
    category: str | None = None
    notes: str | None = None
    unknown_keys: tuple[str, ...] = ()
    problems: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class LegacyUser:
    """A user of ``[access.users]`` joined with its expiry, enabled flag and meta record.

    ``meta`` is ``None`` when the user is absent from ``users_meta.json`` (or the file was not
    given). ``limits`` names the per-user limit tables that hold a non-empty entry for the user.
    """

    username: str
    secret: str | None = field(repr=False)
    secret_problem: str | None = None
    expires: LegacyExpiry | None = None
    enabled: bool = True
    enabled_problem: str | None = None
    meta: LegacyUserMeta | None = None
    limits: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class AccessInfo:
    """What the telemt config says besides the user list (reported, never imported)."""

    #: ``table -> number of non-empty entries`` for :data:`PER_USER_LIMIT_TABLES`.
    limit_counts: dict[str, int]
    #: ``(key, value text)`` of the non-zero ``*_global_each`` limits (blocking).
    global_limits: tuple[tuple[str, str], ...]
    #: Names of ``[access]`` keys the importer does not understand (``cidr_rate_limits``...).
    other_access_keys: tuple[str, ...]
    #: Top-level tables of telemt.toml other than ``access`` (names only; they stay on the node).
    other_sections: tuple[str, ...]
    #: ``table -> usernames`` that appear in a per-user table but not in ``[access.users]``.
    orphans: dict[str, tuple[str, ...]]


@dataclass(frozen=True, slots=True)
class UsersMeta:
    """Parsed ``users_meta.json``."""

    present: bool
    users: dict[str, LegacyUserMeta]
    template_names: tuple[str, ...] = ()
    unknown_top_level: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class NotificationLog:
    """Counts from ``notification_log.jsonl``; no e-mail address or error text is kept."""

    present: bool
    entries: int = 0
    malformed_lines: int = 0
    by_user: dict[str, int] = field(default_factory=dict)
    #: ``"<type>/<status>" -> count``.
    by_kind: dict[str, int] = field(default_factory=dict)
    first_ts: int | None = None
    last_ts: int | None = None


@dataclass(frozen=True, slots=True)
class LegacyLink:
    """One ``[[links]]`` entry, verbatim (no stripping: the legacy formula uses ``%s``)."""

    index: int
    label: str
    server: str
    domain: str
    port: int


@dataclass(frozen=True, slots=True)
class LegacyConfig:
    """The parts of ``config.toml`` that matter to the migration.

    ``reported_only`` lists ``section`` / ``section.key`` *names* that were found but are never
    imported (the whole of ``[admin]``/``[app]``/``[smtp]``/``[notify]``, unknown tables such as
    an ``[ssh]`` or ``[secondary]`` section, unknown ``[telemt]`` keys). Values are not kept.
    """

    links: tuple[LegacyLink, ...]
    links_defaulted: bool
    telemt_config_path: str | None
    telemt_service_name: str | None
    telemt_api_url: str | None
    reported_only: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class FileStatus:
    """What happened to one input file (for the report)."""

    role: str
    path: str | None
    state: Literal["parsed", "missing", "not given"]


@dataclass(frozen=True, slots=True)
class LegacyState:
    """Everything parsed from the legacy files, users already joined with their meta."""

    users: tuple[LegacyUser, ...]
    access: AccessInfo
    meta: UsersMeta
    meta_only: tuple[str, ...]
    log: NotificationLog
    config: LegacyConfig | None
    files: tuple[FileStatus, ...]


# ---------------------------------------------------------------------------
# File helpers
# ---------------------------------------------------------------------------


def _read_text(path: Source) -> str:
    """The UTF-8 text of ``path``; ``FileNotFoundError`` is left to the caller.

    Every other problem becomes a :class:`LegacyParseError` without echoing content.
    """
    if isinstance(path, InlineText):
        if len(path.text.encode("utf-8", errors="replace")) > MAX_FILE_BYTES:
            raise LegacyParseError(path, "input is too large")
        return path.text
    try:
        info = path.stat()
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise LegacyParseError(path, f"cannot read: {exc.strerror or type(exc).__name__}") from exc
    if not path.is_file():
        raise LegacyParseError(path, "not a regular file")
    if info.st_size > MAX_FILE_BYTES:
        raise LegacyParseError(path, f"file is too large ({info.st_size} bytes)")
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise LegacyParseError(path, f"cannot read: {exc.strerror or type(exc).__name__}") from exc
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        # ``from None``: the chained exception would carry the whole file in ``exc.object``
        raise LegacyParseError(path, f"not valid UTF-8 (byte offset {exc.start})") from None


def _parse_toml(path: Source, text: str) -> dict[str, Any]:
    # ``from None`` everywhere: the library's exception (and its traceback frames) hold the text of
    # the file, secrets included, and a pretty traceback would print them.
    try:
        parsed = tomlkit.parse(text).unwrap()
    except ParseError as exc:
        raise LegacyParseError(path, f"invalid TOML at line {exc.line}, column {exc.col}") from None
    except (TOMLKitError, ValueError, RecursionError) as exc:
        raise LegacyParseError(path, f"invalid TOML ({type(exc).__name__})") from None
    except Exception as exc:  # a bug of the TOML library on odd input must not leak the file
        raise LegacyParseError(path, f"invalid TOML ({type(exc).__name__})") from None
    return dict(parsed)


def _table(parent: dict[str, Any], key: str, path: Source, where: str) -> dict[str, Any]:
    """``parent[key]`` as a dict (``{}`` when absent); anything else is a parse error."""
    value = parent.get(key)
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise LegacyParseError(path, f"{where}{key} must be a table")
    return value


def _redact_url(value: str | None) -> str | None:
    """``value`` without credentials: only ``scheme://host[:port]`` is kept.

    The report shows ``[telemt] api_url`` of ``config.toml``; a URL may carry ``user:password@``
    or a token in the path or the query string, so everything but the scheme, host and port stays
    in this module. A value that is not a URL with a host is returned as ``"(not a URL)"`` rather
    than echoed.
    """
    if value is None:
        return None
    try:
        parts = urlsplit(value)
        host = parts.hostname
        port = parts.port
    except ValueError:
        return "(not a URL)"
    if not parts.scheme or not host:
        return "(not a URL)"
    shown = f"[{host}]" if ":" in host else host
    return f"{parts.scheme}://{shown}" + (f":{port}" if port is not None else "")


def safe_name(name: str) -> str:
    """``name`` for display: as is when it is a plain identifier, else escaped and clipped.

    Names come from files an attacker or a typo may have shaped; control characters (terminal
    escape sequences) and non-ASCII text must not reach a terminal or a report verbatim.
    """
    if _PLAIN_NAME_RE.fullmatch(name):
        return name
    return ascii(name[:_MAX_NAME_ECHO]) + ("..." if len(name) > _MAX_NAME_ECHO else "")


# ---------------------------------------------------------------------------
# telemt.toml
# ---------------------------------------------------------------------------


def _parse_expiry(value: object) -> LegacyExpiry | None:
    """The expiry of one ``user_expirations`` entry; ``None`` for "no expiry" (blank string)."""
    if isinstance(value, str):
        if value == "":
            return None  # v1: `if exp_str:` treats an empty string as "no expiry"
        # A string of blanks is truthy in v1 (it is a value, just not a parsable one), so it is a
        # problem below and the user is skipped: importing garbage as "no expiry" would silently
        # grant unlimited access.
        try:
            return LegacyExpiry(value, "string", parse_telemt_time(value))
        except ValueError:
            return LegacyExpiry(
                value,
                "string",
                None,
                f"not an RFC 3339 timestamp with an offset (string of {len(value)} characters)",
            )
    if isinstance(value, datetime):
        naive = value.tzinfo is None or value.utcoffset() is None
        return LegacyExpiry(value.isoformat(), "datetime", parse_telemt_time(value), None, naive)
    if isinstance(value, date):
        return LegacyExpiry(
            value.isoformat(), "datetime", None, "a date without a time of day is ambiguous"
        )
    return LegacyExpiry(
        "", "string", None, f"unsupported value type {type(value).__name__} for an expiry"
    )


def _limit_is_set(table: str, value: object) -> bool:
    """Whether a per-user limit entry actually limits something (0 / empty means "none")."""
    if table == "user_ad_tags":
        return isinstance(value, str) and bool(value.strip())
    if table == "user_rate_limits":
        if isinstance(value, dict):
            # a limit unless every direction is a plain 0; odd values are reported to be safe
            return any(
                isinstance(v, bool) or not isinstance(v, int) or v > 0 for v in value.values()
            )
        return bool(value)
    if isinstance(value, bool):
        return True  # not a number: be cautious and report it
    if isinstance(value, int):
        return value > 0
    return value is not None  # a string or float where a number belongs: report it


def _global_limit_text(value: object) -> str | None:
    """Text of a non-zero global limit, ``None`` when it is 0 / absent."""
    if value is None:
        return None
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value) if value > 0 else None
    return type(value).__name__ + " value"


def parse_telemt_toml(path: Path | str | InlineText) -> tuple[tuple[LegacyUser, ...], AccessInfo]:
    """Users and access info of the primary node's ``telemt.toml``.

    Returns the users in file order (``meta`` not yet joined) and an :class:`AccessInfo`.
    ``[access.users]`` may be absent or empty (an empty tuple); the file itself must exist.
    Raises :class:`LegacyParseError` for a missing file, invalid TOML or a table of the wrong
    shape. A user value that is not a string (an unquoted dotted key such as ``a.b = "..."``
    parses as a nested table) becomes a user with a ``secret_problem`` rather than an error, so
    the report can list it.
    """
    file = _source(path)
    try:
        text = _read_text(file)
    except FileNotFoundError as exc:
        raise LegacyParseError(file, "file not found") from exc
    doc = _parse_toml(file, text)
    access = _table(doc, "access", file, "")
    users_table = _table(access, "users", file, "access.")
    expirations = _table(access, "user_expirations", file, "access.")
    enabled_table = _table(access, "user_enabled", file, "access.")
    limit_tables = {name: _table(access, name, file, "access.") for name in PER_USER_LIMIT_TABLES}

    users: list[LegacyUser] = []
    for username, secret in users_table.items():
        secret_problem: str | None = None
        secret_value: str | None = None
        if not isinstance(secret, str):
            secret_problem = f"secret is not a string (found {type(secret).__name__})"
        elif not SECRET_RE.match(secret):
            # a malformed secret is never carried further (it could be a typo of a real one)
            secret_problem = f"secret is not 32 hexadecimal characters (length {len(secret)})"
        else:
            secret_value = secret
        expires = _parse_expiry(expirations[username]) if username in expirations else None
        enabled, enabled_problem = True, None
        if username in enabled_table:
            flag = enabled_table[username]
            if isinstance(flag, bool):
                enabled = flag
            else:
                enabled_problem = f"user_enabled is not a boolean (found {type(flag).__name__})"
        limits = tuple(
            name
            for name, entries in limit_tables.items()
            if username in entries and _limit_is_set(name, entries[username])
        )
        users.append(
            LegacyUser(
                username=username,
                secret=secret_value,
                secret_problem=secret_problem,
                expires=expires,
                enabled=enabled,
                enabled_problem=enabled_problem,
                limits=limits,
            )
        )

    known = set(users_table)
    orphans: dict[str, tuple[str, ...]] = {}
    per_user = {"user_expirations": expirations, "user_enabled": enabled_table, **limit_tables}
    for table_name, entries in per_user.items():
        stray = tuple(name for name in entries if name not in known)
        if stray:
            orphans[table_name] = stray
    info = AccessInfo(
        limit_counts={
            name: sum(1 for value in entries.values() if _limit_is_set(name, value))
            for name, entries in limit_tables.items()
            if any(_limit_is_set(name, value) for value in entries.values())
        },
        global_limits=tuple(
            (key, limit_text)
            for key in GLOBAL_LIMIT_KEYS
            if (limit_text := _global_limit_text(access.get(key))) is not None
        ),
        other_access_keys=tuple(
            key
            for key in access
            if key not in _CONSUMED_ACCESS_KEYS
            and key not in PER_USER_LIMIT_TABLES
            and key not in GLOBAL_LIMIT_KEYS
        ),
        other_sections=tuple(key for key in doc if key != "access"),
        orphans=orphans,
    )
    return tuple(users), info


# ---------------------------------------------------------------------------
# users_meta.json
# ---------------------------------------------------------------------------


def _meta_text(value: object, problems: list[str], key: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        problems.append(f"{key} is not a string")
        return None
    text = value.strip()
    return text or None


def _parse_meta_record(record: object) -> LegacyUserMeta:
    if not isinstance(record, dict):
        return LegacyUserMeta(problems=("record is not an object",))
    problems: list[str] = []
    email = _meta_text(record.get("email"), problems, "email")
    notify_raw = record.get("notify", False)
    if isinstance(notify_raw, bool):
        notify = notify_raw
    else:
        notify = False
        problems.append("notify is not a boolean")
    peak_ips: int | None = None
    peak_raw = record.get("max_active_ips")
    if peak_raw is not None:
        if not isinstance(peak_raw, int) or isinstance(peak_raw, bool) or peak_raw < 0:
            problems.append("max_active_ips is not a non-negative integer")
        elif peak_raw > MAX_PEAK_IPS:
            problems.append(f"max_active_ips is larger than {MAX_PEAK_IPS}")
        else:
            peak_ips = peak_raw or None
    peak_at: int | None = None
    peak_at_raw = record.get("max_active_ips_at")
    if peak_at_raw is not None:
        try:
            peak_at = parse_telemt_time(peak_at_raw) if isinstance(peak_at_raw, str) else None
        except ValueError:
            peak_at = None
        if peak_at is None:
            problems.append("max_active_ips_at is not an RFC 3339 timestamp")
    sent = tuple(key for key in _SENT_FLAG_KEYS if record.get(key) is not None)
    unknown = tuple(sorted(key for key in record if key not in _KNOWN_META_KEYS))
    return LegacyUserMeta(
        email=email,
        notify=notify,
        peak_ips=peak_ips,
        peak_at=peak_at,
        has_last_seen=record.get("last_seen") is not None,
        sent_flags=sent,
        display_name=_meta_text(record.get("display_name"), problems, "display_name"),
        category=_meta_text(record.get("category"), problems, "category"),
        notes=_meta_text(record.get("notes"), problems, "notes"),
        unknown_keys=unknown,
        problems=tuple(problems),
    )


def parse_users_meta(path: Path | str | InlineText | None) -> UsersMeta:
    """Parse ``users_meta.json``. A missing file (or ``None``) is fine: v1 behaves the same.

    Raises :class:`LegacyParseError` for invalid JSON or a document of the wrong shape (the
    top level must be an object and ``users``, when present, an object).
    """
    if path is None:
        return UsersMeta(present=False, users={})
    file = _source(path)
    try:
        text = _read_text(file)
    except FileNotFoundError:
        return UsersMeta(present=False, users={})
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:  # ``exc.doc`` is the whole file: do not chain it
        raise LegacyParseError(
            file, f"invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}"
        ) from None
    except RecursionError:
        raise LegacyParseError(file, "JSON is nested too deeply") from None
    if not isinstance(doc, dict):
        raise LegacyParseError(file, "top level must be a JSON object")
    users = doc.get("users", {})
    if not isinstance(users, dict):
        raise LegacyParseError(file, "'users' must be a JSON object")
    templates = doc.get("templates", {})
    return UsersMeta(
        present=True,
        users={str(name): _parse_meta_record(record) for name, record in users.items()},
        template_names=tuple(sorted(templates)) if isinstance(templates, dict) else (),
        unknown_top_level=tuple(sorted(key for key in doc if key not in _KNOWN_META_TOP)),
    )


# ---------------------------------------------------------------------------
# notification_log.jsonl
# ---------------------------------------------------------------------------


def parse_notification_log(path: Path | str | None) -> NotificationLog:
    """Count the entries of ``notification_log.jsonl`` per user and per ``type/status``.

    Informational only (the report shows it; nothing is imported). A missing file (or ``None``)
    gives an empty log; blank lines are ignored; lines that are not a JSON object with a string
    ``user`` are counted in ``malformed_lines``.
    """
    if path is None:
        return NotificationLog(present=False)
    file = _source(path)
    try:
        text = _read_text(file)
    except FileNotFoundError:
        return NotificationLog(present=False)
    entries = malformed = 0
    by_user: dict[str, int] = {}
    by_kind: dict[str, int] = {}
    first_ts: int | None = None
    last_ts: int | None = None
    for line in text.split("\n"):  # not splitlines(): U+2028 may sit inside a JSON string
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except (json.JSONDecodeError, RecursionError):
            malformed += 1
            continue
        user = record.get("user") if isinstance(record, dict) else None
        if not isinstance(user, str):
            malformed += 1
            continue
        entries += 1
        by_user[user] = by_user.get(user, 0) + 1
        kind = f"{_label(record.get('type'))}/{_label(record.get('status'))}"
        by_kind[kind] = by_kind.get(kind, 0) + 1
        stamp = record.get("ts")
        if isinstance(stamp, str):
            try:
                moment = parse_telemt_time(stamp)
            except ValueError:
                continue
            first_ts = moment if first_ts is None else min(first_ts, moment)
            last_ts = moment if last_ts is None else max(last_ts, moment)
    return NotificationLog(True, entries, malformed, by_user, by_kind, first_ts, last_ts)


_LABEL_RE: Final = re.compile(r"[A-Za-z0-9_.-]{1,32}")


def _label(value: object) -> str:
    """A log ``type``/``status`` as a safe short label (anything odd becomes ``other``)."""
    return value if isinstance(value, str) and _LABEL_RE.fullmatch(value) else "other"


# ---------------------------------------------------------------------------
# config.toml
# ---------------------------------------------------------------------------


def _parse_link(index: int, raw: object, path: Source) -> LegacyLink:
    where = f"[[links]] entry #{index + 1}"
    if not isinstance(raw, dict):
        raise LegacyParseError(path, f"{where} is not a table")
    for key in ("label", "server", "domain"):
        value = raw.get(key)
        if not isinstance(value, str) or not value:
            raise LegacyParseError(path, f"{where}: '{key}' must be a non-empty string")
    port_raw = raw.get("port", 443)
    try:
        if isinstance(port_raw, bool):
            raise ValueError
        port = int(port_raw)  # v1 does int(l.get("port", 443))
    except (TypeError, ValueError):
        raise LegacyParseError(path, f"{where}: 'port' must be an integer") from None
    if not 1 <= port <= 65535:
        raise LegacyParseError(path, f"{where}: 'port' must be in 1..65535")
    return LegacyLink(index, raw["label"], raw["server"], raw["domain"], port)


def parse_legacy_config(path: Path | str | InlineText) -> LegacyConfig:
    """``[[links]]`` and ``[telemt]`` of the legacy ``config.toml``.

    Nothing else is read into a structure: ``[admin]``, ``[app]``, ``[smtp]`` and ``[notify]``
    hold the admin password hash, the session key and the SMTP password, so only their *names*
    are recorded (in ``reported_only``), together with the names of unknown tables and unknown
    ``[telemt]`` keys (an ``[ssh]``/``[secondary]`` section, for instance). Those are only
    reported, never imported.

    A config without ``[[links]]`` makes v1 serve a built-in placeholder link
    (``links_defaulted``); the importer treats that as "no links". A malformed link (missing
    ``label``/``server``/``domain``, bad ``port``) is an error: v1 itself would crash on it.
    """
    file = _source(path)
    try:
        text = _read_text(file)
    except FileNotFoundError as exc:
        raise LegacyParseError(file, "file not found") from exc
    doc = _parse_toml(file, text)
    raw_links = doc.get("links")
    if raw_links is None:
        raw_links = []
    if not isinstance(raw_links, list):
        raise LegacyParseError(file, "'links' must be an array of tables ([[links]])")
    links = tuple(_parse_link(i, raw, file) for i, raw in enumerate(raw_links))
    telemt = doc.get("telemt", {})
    if not isinstance(telemt, dict):
        raise LegacyParseError(file, "'telemt' must be a table")

    def telemt_text(key: str) -> str | None:
        value = telemt.get(key)
        return value if isinstance(value, str) else None

    reported: list[str] = []
    for section in doc:
        if section in {"admin", "app", "smtp", "notify"}:
            reported.append(f"[{section}] (not imported)")
        elif section not in _KNOWN_CONFIG_SECTIONS:
            keys = doc[section].keys() if isinstance(doc[section], dict) else ()
            names = ", ".join(sorted(safe_name(str(k)) for k in keys)) or "-"
            reported.append(f"[{safe_name(str(section))}] keys: {names} (not imported)")
    for key in telemt:
        if key not in _KNOWN_TELEMT_KEYS:
            reported.append(f"[telemt] {safe_name(str(key))} (not imported)")
    for index, raw in enumerate(raw_links):
        extra = (
            sorted(safe_name(str(k)) for k in raw if k not in _LINK_KEYS)
            if isinstance(raw, dict)
            else []
        )
        if extra:
            reported.append(f"[[links]] #{index + 1} extra keys: {', '.join(extra)}")
    return LegacyConfig(
        links=links,
        links_defaulted=not links,
        telemt_config_path=telemt_text("config_path"),
        telemt_service_name=telemt_text("service_name"),
        telemt_api_url=_redact_url(telemt_text("api_url")),
        reported_only=tuple(reported),
    )


# ---------------------------------------------------------------------------
# Assembly
# ---------------------------------------------------------------------------


def load_legacy(
    telemt_toml: Path | str | InlineText,
    users_meta: Path | str | InlineText | None = None,
    notification_log: Path | str | None = None,
    config: Path | str | InlineText | None = None,
) -> LegacyState:
    """Parse the given legacy files and join users with their meta records.

    ``telemt_toml`` is required and must exist; the other files are optional (``None`` = not
    given; a given but missing ``users_meta``/``notification_log`` is tolerated, a given but
    missing ``config`` is an error). Raises :class:`LegacyParseError`.
    """
    users, access = parse_telemt_toml(telemt_toml)
    meta = parse_users_meta(users_meta)
    log = parse_notification_log(notification_log)
    parsed_config = parse_legacy_config(config) if config is not None else None
    joined = tuple(
        replace(user, meta=meta.users.get(user.username)) if meta.present else user
        for user in users
    )
    known = {user.username for user in users}
    meta_only = tuple(name for name in meta.users if name not in known)

    def status(role: str, path: Path | str | InlineText | None, present: bool) -> FileStatus:
        if path is None:
            return FileStatus(role, None, "not given")
        return FileStatus(role, str(path), "parsed" if present else "missing")

    files = (
        FileStatus("telemt.toml", str(telemt_toml), "parsed"),
        status("users_meta.json", users_meta, meta.present),
        status("notification_log.jsonl", notification_log, log.present),
        status("config.toml", config, parsed_config is not None),
    )
    return LegacyState(joined, access, meta, meta_only, log, parsed_config, files)
