"""In-memory state and behaviour of one fake telemt 3.5.11 node.

This module knows nothing about HTTP: :class:`FakeTelemtState` implements what the management
API does to the node (``src/api/users/*.rs``, ``handler/*.rs``) and raises :class:`FakeApiError`
where the real server answers with an error envelope. ``app.py`` turns calls and errors into HTTP.

What is emulated, with the source it was copied from
-----------------------------------------------------
* **Users** (``users/create.rs``, ``update.rs``, ``lifecycle.rs``, ``view.rs``): order of the checks
  (body types, user name, secret, ad tag, expiration, ``If-Match``, ``user_exists`` / ``not_found``,
  ``last_user_forbidden``), JSON Merge Patch with ``null`` clearing (``patch.rs``: ``enabled: null``
  and ``enabled: true`` both remove the ``user_enabled=false`` override; ``secret: null`` is
  "unchanged"), a ``user_rate_limits`` entry whose directions are both 0 is removed on PATCH and a
  validation error on POST, a direction above ``MAX_RATE_LIMIT_BPS`` a 400 (nothing is applied),
  ``max_tcp_conns`` / ``max_unique_ips`` that fall back to the node's ``*_global_each`` value in
  the *view*.
* **Expiration**: stored as epoch seconds plus nanoseconds, persisted as
  ``YYYY-MM-DDTHH:MM:SS[.fff[fff[fff]]]Z`` (:meth:`persisted_snapshot`), returned by the API as
  ``...+00:00`` (chrono ``to_rfc3339``, fraction as ``AutoSi``). Whitespace around the value is
  invalid, as for chrono. Not reproduced: a leap second and year 0000, which the real server
  accepts.
* **Runtime lag**: a write is persisted at once but the running process applies it
  ``runtime_lag_seconds`` later (the file watcher). Until then ``in_runtime`` is false and POST /
  PATCH / enable / disable answer **202** instead of 201 / 200; DELETE answers 202 while the deleted
  user is still in the runtime. ``active-ips`` lists runtime users only.
* **Late watcher** (``late_watcher=True``, the default, measured on a real 3.5.11): the answer to a
  create or a delete is built right after the file write, before the watcher has applied it, so
  even with no lag a create is **202** / ``in_runtime=false`` and a delete **202** /
  ``in_runtime=true``; the very next read sees the change. PATCH / enable / disable of a user the
  runtime has stay 200. ``late_watcher=False`` is the old "instant" node (201 / 200).
* **File layout** (design 1.4, measured on a real 3.5.11 run as an unprivileged user): the root
  ``telemt.toml`` is read-only for telemt and the ``access.*`` tables live in an included
  ``access.toml``. A mutation only works while every table it writes is declared there
  (``declared_tables``, all eight by default): one that is not lands in the root file and fails
  with **500** ``internal_error`` "failed to write config: Permission denied (os error 13)"; a
  mutation that spans declared and undeclared tables is **409** ``config_patch_not_atomic``. A
  table is "there" when it is declared or holds an entry; a write that leaves an undeclared
  table empty writes nothing and succeeds.
* **Censorship domains** are normalised like ``config/load/effective.rs`` (trimmed, IDNA,
  lower case; extras without empties and without repeats of themselves or of the primary).
* **Revision**: a SHA-256 of the persisted config (here: access tables plus the censorship domains),
  so it changes exactly when the persisted content changes; a PATCH that changes nothing leaves it
  alone and a change that is reverted gives the old revision back (like the real file hash).
  ``mutations`` is the monotonic counter for tests that need one. ``config_reload_count`` grows
  with every persisted change **without resetting anything** (``total_octets``, IP tracking and
  connection counters survive an API mutation, design 6.5 / appendix A). It starts again from 0 on
  a process restart.
* **Sessions**: a changed secret or ``enabled=false`` cancels the user's live sessions (connections
  and active IPs drop to 0); a PATCH with the same secret does not (``stage_user_credential``).
* **Statistics**: ``total_octets`` counts only while ``telemetry_user_enabled`` is true; a user
  entry with no connection and no activity for more than 24 h is evicted and its counter reads 0
  (``USER_STATS_IDLE_TTL_SECS``, evaluated lazily when read); a process restart zeroes counters
  and forgets the IP tracker; a generation reload (``generation_reload``) zeroes the octets but
  keeps the process start time and the IP tracker. ``uptime_seconds`` saturates at 0 like Rust's
  ``saturating_sub``.
* **Links**: built exactly like ``users/links.rs`` from the node's link hosts, port and TLS domains
  (``classic`` / ``secure`` / ``tls`` / ``tls_domains``), the secret in the case it was stored in.

Not emulated: rotate-secret, reset-quota, quota listing, the runtime/diagnostic endpoints, the
whitelist and ``gray_action`` (use the failure plan), the rest of the TOML file mechanics.

Control API (what tests drive)
------------------------------
``set_active_ips``, ``set_connections``, ``add_traffic``, ``restart_process``,
``generation_reload``, ``idle_reset``, ``set_runtime_lag``, ``set_auth_header``, ``set_read_only``,
``set_ready``, ``set_tls_domains``, ``bump_summary`` and the out-of-band config edits
``edit_user`` / ``add_user`` / ``remove_user`` (an admin editing ``access.toml`` behind the
panel's back: drift scenarios).
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import random
import re
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Final

from mtpanel.timeutil import FakeClock, parse_telemt_time, to_telemt_rfc3339

__all__ = [
    "ACCESS_TABLES",
    "IDLE_TTL_SECONDS",
    "RECENT_WINDOW_SECONDS",
    "TELEMT_VERSION",
    "FakeApiError",
    "FakeTelemtState",
    "RequestRecord",
]

TELEMT_VERSION: Final = "3.5.11"
#: ``USER_STATS_IDLE_TTL_SECS``: stats of a user idle for longer than this are evicted.
IDLE_TTL_SECONDS: Final = 24 * 60 * 60
#: ``access.user_max_unique_ips_window_secs`` default: how long an IP stays in the "recent" list.
RECENT_WINDOW_SECONDS: Final = 30
#: The eight ``access.*`` tables the panel renders into ``access.toml`` (design 10.3).
ACCESS_TABLES: Final = (
    "users",
    "user_enabled",
    "user_expirations",
    "user_ad_tags",
    "user_max_tcp_conns",
    "user_data_quota",
    "user_rate_limits",
    "user_max_unique_ips",
)
#: Default size cap of a request body (``request_body_limit_bytes``).
DEFAULT_BODY_LIMIT: Final = 65536

_U64_MAX: Final = 2**64 - 1
#: ``MAX_RATE_LIMIT_BPS`` of ``config/types/access.rs``: a rate-limit direction above it fails the
#: validation of the patched config (HTTP 400).
MAX_RATE_LIMIT_BPS: Final = 100_000_000_000
_USERNAME_RE: Final = re.compile(r"[A-Za-z0-9_.\-]{1,64}", re.ASCII)
_HEX32_RE: Final = re.compile(r"[0-9a-fA-F]{32}", re.ASCII)
_FRACTION_RE: Final = re.compile(r"\.([0-9]+)", re.ASCII)
_ROUTE_USERNAME_ERROR: Final = "username must match [A-Za-z0-9_.-] and be 1..64 chars"


class FakeApiError(Exception):
    """An error envelope the real server would send: HTTP ``status``, ``code`` and ``message``."""

    def __init__(self, status: int, code: str, message: str, *, allow: str | None = None) -> None:
        super().__init__(f"{status} {code}: {message}")
        self.status = status
        self.code = code
        self.message = message
        self.allow = allow


def _invalid_json() -> FakeApiError:
    return FakeApiError(400, "bad_request", "Invalid JSON body")


@dataclass(slots=True)
class RequestRecord:
    """One request the fake application received (after the failure plan let it through)."""

    method: str
    path: str
    authorization: str | None
    if_match: str | None
    json: Any
    status: int = 0


@dataclass(slots=True)
class _User:
    secret: str
    disabled: bool = False
    ad_tag: str | None = None
    max_tcp_conns: int | None = None
    expiration: int | None = None
    #: Sub-second part of the expiry (chrono keeps nanoseconds; the view prints them, AutoSi).
    expiration_ns: int = 0
    data_quota_bytes: int | None = None
    rate_limit: tuple[int, int] | None = None
    max_unique_ips: int | None = None
    # runtime view
    runtime_since: int = 0
    last_activity: int = 0
    connections: int = 0
    total_octets: int = 0
    active_ips: dict[str, str] = field(default_factory=dict)  # canonical text -> text as sent
    recent_ips: dict[str, tuple[str, int]] = field(default_factory=dict)  # canonical -> (text, ts)


# Does a user have an entry in each ``access.*`` table?
_HAS_ENTRY: Final[dict[str, Callable[[_User], bool]]] = {
    "users": lambda _u: True,
    "user_enabled": lambda u: u.disabled,
    "user_expirations": lambda u: u.expiration is not None,
    "user_ad_tags": lambda u: u.ad_tag is not None,
    "user_max_tcp_conns": lambda u: u.max_tcp_conns is not None,
    "user_data_quota": lambda u: u.data_quota_bytes is not None,
    "user_rate_limits": lambda u: u.rate_limit is not None,
    "user_max_unique_ips": lambda u: u.max_unique_ips is not None,
}


def write_denied() -> FakeApiError:
    """What a write into the root-owned ``telemt.toml`` answers (``EACCES``)."""
    return FakeApiError(
        500, "internal_error", "failed to write config: Permission denied (os error 13)"
    )


@dataclass(frozen=True, slots=True)
class _Set:
    value: Any


class _Unchanged:
    """Marker: the JSON body did not mention the field."""


class _Remove:
    """Marker: the JSON body set the field to ``null``."""


_UNCHANGED: Final = _Unchanged()
_REMOVE: Final = _Remove()


# ---------------------------------------------------------------------------
# JSON body helpers (serde semantics)
# ---------------------------------------------------------------------------


def _expect_object(body: object) -> dict[str, Any]:
    if not isinstance(body, dict):
        raise _invalid_json()
    return body


def _opt_str(body: Mapping[str, Any], key: str) -> str | None:
    value = body.get(key)
    if value is None:
        return None
    if not isinstance(value, str):
        raise _invalid_json()
    return value


def _opt_uint(body: Mapping[str, Any], key: str) -> int | None:
    value = body.get(key)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= _U64_MAX:
        raise _invalid_json()
    return value


def _opt_bool(body: Mapping[str, Any], key: str) -> bool | None:
    value = body.get(key)
    if value is None:
        return None
    if not isinstance(value, bool):
        raise _invalid_json()
    return value


def _patch_field(body: Mapping[str, Any], key: str, kind: str) -> _Unchanged | _Remove | _Set:
    if key not in body:
        return _UNCHANGED
    value = body[key]
    if value is None:
        return _REMOVE
    if kind == "str" and isinstance(value, str):
        return _Set(value)
    if kind == "bool" and isinstance(value, bool):
        return _Set(value)
    if (
        kind == "uint"
        and isinstance(value, int)
        and not isinstance(value, bool)
        and 0 <= value <= _U64_MAX
    ):
        return _Set(value)
    raise _invalid_json()


def _valid_hex32(value: str) -> bool:
    return _HEX32_RE.fullmatch(value) is not None


def _parse_expiration(raw: str) -> tuple[int, int]:
    """``(epoch seconds, nanoseconds)`` of an RFC 3339 string, as ``parse_from_rfc3339`` reads it.

    chrono accepts no whitespace around the value, keeps up to nine fraction digits (the rest is
    dropped) and any numeric offset. Not reproduced: it also accepts a leap second (``:60``) and
    year ``0000``, which ``parse_telemt_time`` (Python's ``datetime``) cannot represent.
    """
    try:
        if raw != raw.strip():
            raise ValueError("whitespace around the value")
        seconds = parse_telemt_time(raw)
    except ValueError:
        raise FakeApiError(400, "bad_request", "expiration_rfc3339 must be valid RFC3339") from None
    fraction = _FRACTION_RE.search(raw)
    nanos = int(fraction[1][:9].ljust(9, "0")) if fraction else 0
    return seconds, nanos


def _render_expiration(seconds: int, nanos: int, suffix: str) -> str:
    """chrono's ``SecondsFormat::AutoSi``: no fraction when it is zero, else 3, 6 or 9 digits.

    ``suffix`` is ``+00:00`` for the API view (``to_rfc3339``) and ``Z`` for the persisted file.
    """
    head = to_telemt_rfc3339(seconds)[:-1]
    if nanos == 0:
        fraction = ""
    elif nanos % 1_000_000 == 0:
        fraction = f".{nanos // 1_000_000:03d}"
    elif nanos % 1000 == 0:
        fraction = f".{nanos // 1000:06d}"
    else:
        fraction = f".{nanos:09d}"
    return head + fraction + suffix


def _normalize_domain(domain: str) -> str:
    """``normalize_domain_to_ascii`` (``config/load/normalize.rs``): trimmed, IDNA, lower case.

    A name that is empty or holds whitespace, ``/`` or ``\\`` makes the real config invalid.
    """
    text = domain.strip()
    if not text or any(ch.isspace() or ch in "/\\" for ch in text):
        raise ValueError("not a valid TLS domain name")
    try:
        return text.lower() if text.isascii() else text.encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise ValueError("IDNA conversion failed") from None


def _effective_domains(primary: str, extra: Iterable[str]) -> tuple[str, tuple[str, ...]]:
    """``(tls_domain, tls_domains)`` as ``config/load/effective.rs`` leaves them: every name
    normalised, the extras without empty entries and without duplicates of each other or of the
    primary. (An empty primary is kept as is: the real telemt refuses to start with one.)"""
    head = _normalize_domain(primary) if primary else primary
    seen = [head]
    for domain in extra:
        if not domain:
            continue
        name = _normalize_domain(domain)
        if name not in seen:
            seen.append(name)
    return head, tuple(seen[1:])


def _check_ip(text: str) -> str:
    """Canonical key of an IP given as text (ValueError for garbage)."""
    return str(ipaddress.ip_address(text))


def _check_rate_limit(name: str, up: int, down: int) -> None:
    """``validate_runtime.rs`` on the candidate config; the API reports it as a 400."""
    prefix = f"invalid patched config: Config error: access.user_rate_limits.{name}"
    if up == 0 and down == 0:
        raise FakeApiError(400, "bad_request", f"{prefix} must set at least one non-zero direction")
    for direction, value in (("up_bps", up), ("down_bps", down)):
        if value > MAX_RATE_LIMIT_BPS:
            raise FakeApiError(
                400,
                "bad_request",
                f"{prefix}.{direction} must be within [0, {MAX_RATE_LIMIT_BPS}]",
            )


def _ip_sort_key(text: str) -> tuple[int, int]:
    ip = ipaddress.ip_address(text)
    return (ip.version, int(ip))


# ---------------------------------------------------------------------------
# The node
# ---------------------------------------------------------------------------


class FakeTelemtState:
    """One telemt node. Construct it with the shared :class:`~mtpanel.timeutil.FakeClock`.

    ``auth_header`` is the node's ``server.api.auth_header`` (``None`` or ``""``: auth disabled).
    ``initial_users`` maps names to secrets; unlike a real telemt (which refuses to start with no
    users) the fake starts empty by default so a test creates exactly the users it needs.
    """

    def __init__(
        self,
        name: str,
        clock: FakeClock,
        *,
        auth_header: str | None = None,
        initial_users: Mapping[str, str] | None = None,
        tls_domain: str = "tls.example.com",
        tls_domains: Iterable[str] = (),
        link_hosts: Iterable[str] = ("203.0.113.10",),
        link_port: int = 443,
        modes: tuple[bool, bool, bool] = (False, False, True),
        runtime_lag_seconds: int = 0,
        late_watcher: bool = True,
        declared_tables: Iterable[str] | None = None,
        read_only: bool = False,
        telemetry_user_enabled: bool = True,
        global_max_tcp_conns: int = 0,
        global_max_unique_ips: int = 0,
        body_limit: int = DEFAULT_BODY_LIMIT,
        idle_eviction: bool = True,
    ) -> None:
        self.name = name
        self.clock = clock
        self.auth_header = auth_header or None
        self.tls_domain, self.tls_domains = _effective_domains(tls_domain, tls_domains)
        self.link_hosts: tuple[str, ...] = tuple(link_hosts)
        self.link_port = link_port
        #: (classic, secure, tls) link modes of ``general.modes``.
        self.modes = modes
        self.runtime_lag_seconds = runtime_lag_seconds
        self.late_watcher = late_watcher
        tables = frozenset(ACCESS_TABLES if declared_tables is None else declared_tables)
        if not tables <= set(ACCESS_TABLES):
            raise ValueError(f"unknown access tables: {sorted(tables - set(ACCESS_TABLES))}")
        #: the ``access.*`` tables ``access.toml`` declares (see the module docstring)
        self.declared_tables: frozenset[str] = tables
        self._file_edit = False  # True while an out-of-band edit bypasses the API's file rules
        self.read_only = read_only
        self.telemetry_user_enabled = telemetry_user_enabled
        self.global_max_tcp_conns = global_max_tcp_conns
        self.global_max_unique_ips = global_max_unique_ips
        self.body_limit = body_limit
        self.idle_eviction = idle_eviction
        # readiness (``/v1/health/ready``)
        self.admission_open = True
        self.healthy_upstreams = 1
        self.total_upstreams = 1
        # persisted
        self._users: dict[str, _User] = {}
        # users deleted from disk that the runtime still serves: name -> runtime_until
        self._zombies: dict[str, int] = {}
        self.config_sections: dict[str, Any] = {
            "general": {"log_level": "normal", "use_middle_proxy": False},
            "timeouts": {"client_keepalive": 15, "client_ack": 90},
            "upstreams": [{"type": "direct", "enabled": True, "weight": 10}],
            "dc_overrides": {},
            "web": {"enabled": False},
        }
        # process
        now = clock.now()
        self.process_started_at = now
        self.config_reload_count = 0
        self.last_config_reload: int | None = None
        #: Persisted changes since the node was built. Unlike ``config_reload_count`` a restart
        #: does not reset it, and unlike the revision (a content hash, equal again after a revert)
        #: it only ever grows: a handle for tests that need "something changed" to be monotonic.
        self.mutations = 0
        # counters of /v1/stats/summary
        self.connections_total = 0
        self.connections_bad_total = 0
        self.handshake_timeouts_total = 0
        self.connections_bad_by_class: dict[str, int] = {}
        self.handshake_failures_by_class: dict[str, int] = {}
        # request log and ids
        self.requests: list[RequestRecord] = []
        self.request_id = 0
        # The secret telemt generates for a POST without one. Seeded from the node name: a run of
        # a test always sees the same transcript (no OS entropy anywhere in the fake).
        self._rng = random.Random(f"fake-telemt:{name}")
        for username, secret in (initial_users or {}).items():
            self._users[username] = _User(secret=secret, runtime_since=now, last_activity=now)

    # ------------------------------------------------------------------
    # Persisted config and revision
    # ------------------------------------------------------------------

    def persisted_snapshot(self) -> dict[str, Any]:
        """What telemt would have written to the config files for the ``access`` tables and the
        censorship domains; expirations are in the stored ``...Z`` format."""
        users = sorted(self._users)

        def table(pick: Any) -> dict[str, Any]:
            return {n: pick(self._users[n]) for n in users if pick(self._users[n]) is not None}

        return {
            "access": {
                "users": {n: self._users[n].secret for n in users},
                "user_enabled": {n: False for n in users if self._users[n].disabled},
                "user_ad_tags": table(lambda u: u.ad_tag),
                "user_max_tcp_conns": table(lambda u: u.max_tcp_conns),
                "user_expirations": table(
                    lambda u: (
                        None
                        if u.expiration is None
                        else _render_expiration(u.expiration, u.expiration_ns, "Z")
                    )
                ),
                "user_data_quota": table(lambda u: u.data_quota_bytes),
                "user_rate_limits": table(
                    lambda u: (
                        None
                        if u.rate_limit is None
                        else {"up_bps": u.rate_limit[0], "down_bps": u.rate_limit[1]}
                    )
                ),
                "user_max_unique_ips": table(lambda u: u.max_unique_ips),
            },
            "censorship": {"tls_domain": self.tls_domain, "tls_domains": list(self.tls_domains)},
            "config": self.config_sections,
        }

    @property
    def revision(self) -> str:
        """SHA-256 (hex) of the persisted config: changes iff the persisted content changes."""
        blob = json.dumps(self.persisted_snapshot(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(b"fake-telemt-config-v1\0" + blob.encode()).hexdigest()

    def _after_write(self, revision_before: str) -> None:
        """The file watcher noticed a persisted change: count the reload (no counter resets)."""
        if self.revision != revision_before:
            self.config_reload_count += 1
            self.mutations += 1
            self.last_config_reload = self.clock.now()

    def check_if_match(self, expected: str | None) -> None:
        """``If-Match``: a revision other than the current one is a 409."""
        if expected is not None and expected != self.revision:
            raise FakeApiError(409, "revision_conflict", "Config revision mismatch")

    def _table_present(self, table: str) -> bool:
        """Is the table in ``access.toml``: declared there, or holding at least one entry."""
        return table in self.declared_tables or any(
            _HAS_ENTRY[table](user) for user in self._users.values()
        )

    def _others_have(self, table: str, name: str) -> bool:
        return any(_HAS_ENTRY[table](u) for n, u in self._users.items() if n != name)

    def _resolve_owner(self, touched: Iterable[str], nonempty_after: Callable[[str], bool]) -> str:
        """``resolve_single_source_owner``: which file the write goes to (``"access"`` or
        ``"root"``; ``"none"`` when nothing is written). A table is written when it is not empty
        afterwards or already there; the tables of one mutation must share one file (409)."""
        if self._file_edit:
            return "access"
        owners = {
            "access" if self._table_present(table) else "root"
            for table in touched
            if nonempty_after(table) or self._table_present(table)
        }
        if len(owners) > 1:
            raise FakeApiError(
                409,
                "config_patch_not_atomic",
                "one mutation may update only one config source file",
            )
        return next(iter(owners), "none")

    def check_writable(self) -> None:
        if self.read_only:
            raise FakeApiError(403, "read_only", "API runs in read-only mode")

    # ------------------------------------------------------------------
    # Runtime view
    # ------------------------------------------------------------------

    def _purge_zombies(self) -> None:
        now = self.clock.now()
        for name in [n for n, until in self._zombies.items() if now >= until]:
            del self._zombies[name]

    def _in_runtime(self, name: str) -> bool:
        self._purge_zombies()
        if name in self._zombies:  # the runtime still holds the previous incarnation
            return True
        user = self._users.get(name)
        return user is not None and self.clock.now() >= user.runtime_since

    def runtime_usernames(self) -> list[str]:
        """Names the running process serves (``runtime_cfg.access.users``), sorted."""
        self._purge_zombies()
        now = self.clock.now()
        names = {n for n, u in self._users.items() if now >= u.runtime_since}
        return sorted(names | set(self._zombies))

    def _evict_idle(self) -> None:
        if not self.idle_eviction:
            return
        now = self.clock.now()
        for user in self._users.values():
            if user.connections == 0 and now - user.last_activity > IDLE_TTL_SECONDS:
                user.total_octets = 0

    def _cancel_sessions(self, user: _User, *, forget_recent: bool = False) -> None:
        user.connections = 0
        user.active_ips.clear()
        if forget_recent:
            user.recent_ips.clear()

    def _recent_list(self, user: _User) -> list[str]:
        now = self.clock.now()
        fresh = [text for text, ts in user.recent_ips.values() if now - ts <= RECENT_WINDOW_SECONDS]
        return sorted(fresh, key=_ip_sort_key)

    # ------------------------------------------------------------------
    # Views
    # ------------------------------------------------------------------

    def _tls_domain_list(self) -> list[str]:
        """``resolve_tls_domains``: primary first (if non-empty), then the others, no duplicates."""
        domains: list[str] = []
        for domain in (self.tls_domain, *self.tls_domains):
            if domain and domain not in domains:
                domains.append(domain)
        return domains

    def build_links(self, secret: str) -> dict[str, Any]:
        classic_on, secure_on, tls_on = self.modes
        port = self.link_port
        domains = self._tls_domain_list()
        extra = [d for d in dict.fromkeys(self.tls_domains) if d and d != self.tls_domain]
        classic: list[str] = []
        secure: list[str] = []
        tls: list[str] = []
        tls_domains: list[dict[str, str]] = []
        for host in self.link_hosts:
            base = f"tg://proxy?server={host}&port={port}&secret="
            if classic_on:
                classic.append(f"{base}{secret}")
            if secure_on:
                secure.append(f"{base}dd{secret}")
            if tls_on:
                for domain in domains:
                    tls.append(f"{base}ee{secret}{domain.encode().hex()}")
                for domain in extra:
                    link = f"{base}ee{secret}{domain.encode().hex()}"
                    tls_domains.append({"domain": domain, "link": link})
        return {"classic": classic, "secure": secure, "tls": tls, "tls_domains": tls_domains}

    def _view(self, name: str) -> dict[str, Any]:
        """``UserInfo`` of one user (field order of the Rust struct)."""
        user = self._users[name]
        rate = user.rate_limit
        active = sorted(user.active_ips.values(), key=_ip_sort_key)
        recent = self._recent_list(user)
        return {
            "username": name,
            "enabled": not user.disabled,
            "in_runtime": self._in_runtime(name),
            "user_ad_tag": user.ad_tag,
            "max_tcp_conns": _positive_or(user.max_tcp_conns, self.global_max_tcp_conns),
            "expiration_rfc3339": (
                None
                if user.expiration is None
                else _render_expiration(user.expiration, user.expiration_ns, "+00:00")
            ),
            "data_quota_bytes": user.data_quota_bytes,
            "rate_limit_up_bps": (rate[0] or None) if rate else None,
            "rate_limit_down_bps": (rate[1] or None) if rate else None,
            "max_unique_ips": _positive_or(user.max_unique_ips, self.global_max_unique_ips),
            "current_connections": user.connections,
            "active_unique_ips": len(active),
            "active_unique_ips_list": active,
            "recent_unique_ips": len(recent),
            "recent_unique_ips_list": recent,
            "total_octets": user.total_octets if self.telemetry_user_enabled else 0,
            "links": self.build_links(user.secret),
        }

    def check_route_username(self, name: str) -> str:
        if _USERNAME_RE.fullmatch(name) is None:
            raise FakeApiError(400, "bad_request", _ROUTE_USERNAME_ERROR)
        return name

    # ------------------------------------------------------------------
    # API: users
    # ------------------------------------------------------------------

    def list_users(self) -> list[dict[str, Any]]:
        self._evict_idle()
        return [self._view(n) for n in sorted(self._users)]

    def get_user(self, name: str) -> dict[str, Any]:
        self._evict_idle()
        if name not in self._users:
            raise FakeApiError(404, "not_found", "User not found")
        return self._view(name)

    def create_user(
        self, body: object, *, if_match: str | None = None
    ) -> tuple[int, dict[str, Any]]:
        """``POST /v1/users``: ``(status, data)`` with ``data = {user, secret}``."""
        return self._create(body, if_match=if_match, track=True)

    def _create(
        self, body: object, *, if_match: str | None, track: bool
    ) -> tuple[int, dict[str, Any]]:
        """``create_user``; ``track=False`` skips the revision bookkeeping (``bulk_load``)."""
        self.check_writable()
        request = _expect_object(body)
        username = request.get("username")
        if not isinstance(username, str):
            raise _invalid_json()
        secret_in = _opt_str(request, "secret")
        ad_tag = _opt_str(request, "user_ad_tag")
        max_tcp = _opt_uint(request, "max_tcp_conns")
        expiration_in = _opt_str(request, "expiration_rfc3339")
        quota = _opt_uint(request, "data_quota_bytes")
        up = _opt_uint(request, "rate_limit_up_bps")
        down = _opt_uint(request, "rate_limit_down_bps")
        max_ips = _opt_uint(request, "max_unique_ips")
        enabled = _opt_bool(request, "enabled")

        if _USERNAME_RE.fullmatch(username) is None:
            raise FakeApiError(400, "bad_request", _ROUTE_USERNAME_ERROR)
        if secret_in is not None and not _valid_hex32(secret_in):
            raise FakeApiError(400, "bad_request", "secret must be exactly 32 hex characters")
        secret = secret_in if secret_in is not None else f"{self._rng.getrandbits(128):032x}"
        if ad_tag is not None and not _valid_hex32(ad_tag):
            raise FakeApiError(400, "bad_request", "user_ad_tag must be exactly 32 hex characters")
        expiration, expiration_ns = (
            (None, 0) if expiration_in is None else _parse_expiration(expiration_in)
        )
        self.check_if_match(if_match)
        if username in self._users:
            raise FakeApiError(409, "user_exists", "User already exists")
        rate_limit: tuple[int, int] | None = None
        if up is not None or down is not None:
            rate_limit = (up or 0, down or 0)
        touched = {"users"}
        for table, present in (
            ("user_ad_tags", ad_tag is not None),
            ("user_max_tcp_conns", max_tcp is not None),
            ("user_expirations", expiration is not None),
            ("user_data_quota", quota is not None),
            ("user_rate_limits", rate_limit is not None),
            ("user_max_unique_ips", max_ips is not None),
            ("user_enabled", enabled is False),
        ):
            if present:
                touched.add(table)
        owner = self._resolve_owner(touched, lambda _table: True)  # 409 before the validation
        if rate_limit is not None:
            _check_rate_limit(username, *rate_limit)
        if owner == "root":
            raise write_denied()

        before = self.revision if track else ""
        now = self.clock.now()
        in_runtime_at_write = self._in_runtime(username)  # a deleted name the runtime still holds
        self._users[username] = _User(
            secret=secret,
            disabled=enabled is False,
            ad_tag=ad_tag,
            max_tcp_conns=max_tcp,
            expiration=expiration,
            expiration_ns=expiration_ns,
            data_quota_bytes=quota,
            rate_limit=rate_limit,
            max_unique_ips=max_ips,
            runtime_since=now + self.runtime_lag_seconds,
            last_activity=now,
        )
        if track:
            self._after_write(before)
        view = self._view(username)
        if self.late_watcher:  # the answer is built before the file watcher applies the change
            view["in_runtime"] = in_runtime_at_write
        return (201 if view["in_runtime"] else 202), {"user": view, "secret": secret}

    def bulk_load(self, users: Mapping[str, Mapping[str, Any]]) -> None:
        """Add many users in one step (a big fleet for scale tests): ``users`` maps a name to the
        wire fields of the create request (``secret``, ``expiration_rfc3339``, ``enabled``...). The
        revision is computed once and the whole load counts as one reload."""
        before = self.revision
        with self._direct_file_edit():
            for name, fields in users.items():
                self._create({"username": name, **fields}, if_match=None, track=False)
        self._after_write(before)

    def patch_user(
        self, name: str, body: object, *, if_match: str | None = None
    ) -> tuple[int, dict[str, Any]]:
        """``PATCH /v1/users/{name}`` (JSON Merge Patch): ``(status, UserInfo)``."""
        self.check_writable()
        request = _expect_object(body)
        secret_in = _opt_str(request, "secret")
        ad_tag = _patch_field(request, "user_ad_tag", "str")
        max_tcp = _patch_field(request, "max_tcp_conns", "uint")
        expiration_in = _patch_field(request, "expiration_rfc3339", "str")
        quota = _patch_field(request, "data_quota_bytes", "uint")
        up = _patch_field(request, "rate_limit_up_bps", "uint")
        down = _patch_field(request, "rate_limit_down_bps", "uint")
        max_ips = _patch_field(request, "max_unique_ips", "uint")
        enabled = _patch_field(request, "enabled", "bool")

        if secret_in is not None and not _valid_hex32(secret_in):
            raise FakeApiError(400, "bad_request", "secret must be exactly 32 hex characters")
        if isinstance(ad_tag, _Set) and not _valid_hex32(ad_tag.value):
            raise FakeApiError(400, "bad_request", "user_ad_tag must be exactly 32 hex characters")
        expiration: _Unchanged | _Remove | _Set = _UNCHANGED
        if isinstance(expiration_in, _Set):
            expiration = _Set(_parse_expiration(expiration_in.value))
        elif isinstance(expiration_in, _Remove):
            expiration = _REMOVE
        self.check_if_match(if_match)
        user = self._users.get(name)
        if user is None:
            raise FakeApiError(404, "not_found", "User not found")

        rate_limit = user.rate_limit
        touches_rate = not isinstance(up, _Unchanged) or not isinstance(down, _Unchanged)
        if touches_rate:
            cur_up, cur_down = user.rate_limit or (0, 0)
            if isinstance(up, _Set):
                cur_up = up.value
            elif isinstance(up, _Remove):
                cur_up = 0
            if isinstance(down, _Set):
                cur_down = down.value
            elif isinstance(down, _Remove):
                cur_down = 0
            # a both-zero entry is removed instead of written
            rate_limit = None if (cur_up, cur_down) == (0, 0) else (cur_up, cur_down)
        # the tables this patch writes, and whether each still has an entry afterwards
        written: dict[str, bool] = {}
        if secret_in is not None:
            written["users"] = True
        for table, change, now_set in (
            ("user_ad_tags", ad_tag, isinstance(ad_tag, _Set)),
            ("user_max_tcp_conns", max_tcp, isinstance(max_tcp, _Set)),
            ("user_expirations", expiration, isinstance(expiration, _Set)),
            ("user_data_quota", quota, isinstance(quota, _Set)),
            ("user_max_unique_ips", max_ips, isinstance(max_ips, _Set)),
        ):
            if not isinstance(change, _Unchanged):
                written[table] = now_set
        if touches_rate:
            written["user_rate_limits"] = rate_limit is not None
        if not isinstance(enabled, _Unchanged):
            written["user_enabled"] = isinstance(enabled, _Set) and enabled.value is False
        owner = self._resolve_owner(
            written, lambda table: written[table] or self._others_have(table, name)
        )
        if rate_limit is not None and touches_rate:
            _check_rate_limit(name, *rate_limit)
        if owner == "root":
            raise write_denied()

        before = self.revision
        # ``stage_user_credential`` compares the decoded credential, so a spelling of the same
        # secret in the other case is no change (sessions survive) although the stored text, and
        # with it every link, now shows the new case.
        secret_changed = secret_in is not None and secret_in.lower() != user.secret.lower()
        if secret_in is not None:
            user.secret = secret_in
        if not isinstance(ad_tag, _Unchanged):
            user.ad_tag = ad_tag.value if isinstance(ad_tag, _Set) else None
        if not isinstance(max_tcp, _Unchanged):
            user.max_tcp_conns = max_tcp.value if isinstance(max_tcp, _Set) else None
        if isinstance(expiration, _Set):
            user.expiration, user.expiration_ns = expiration.value
        elif isinstance(expiration, _Remove):
            user.expiration, user.expiration_ns = None, 0
        if not isinstance(quota, _Unchanged):
            user.data_quota_bytes = quota.value if isinstance(quota, _Set) else None
        user.rate_limit = rate_limit
        if not isinstance(max_ips, _Unchanged):
            user.max_unique_ips = max_ips.value if isinstance(max_ips, _Set) else None
        disabled_now = False
        if isinstance(enabled, _Remove) or (isinstance(enabled, _Set) and enabled.value is True):
            user.disabled = False
        elif isinstance(enabled, _Set):  # False
            user.disabled = True
            disabled_now = True
        if secret_changed or disabled_now:
            self._cancel_sessions(user, forget_recent=secret_changed)
        self._after_write(before)
        view = self._view(name)
        return (200 if view["in_runtime"] else 202), view

    def set_enabled(
        self, name: str, enabled: bool, *, if_match: str | None = None
    ) -> tuple[int, dict[str, Any]]:
        """``POST /v1/users/{name}/enable`` and ``/disable``."""
        self.check_writable()
        self.check_if_match(if_match)
        user = self._users.get(name)
        if user is None:
            raise FakeApiError(404, "not_found", "User not found")
        owner = self._resolve_owner(
            ["user_enabled"], lambda _table: not enabled or self._others_have("user_enabled", name)
        )
        if owner == "root":
            raise write_denied()
        before = self.revision
        user.disabled = not enabled
        if not enabled:
            self._cancel_sessions(user)
        self._after_write(before)
        view = self._view(name)
        return (200 if view["in_runtime"] else 202), view

    def delete_user(self, name: str, *, if_match: str | None = None) -> tuple[int, dict[str, Any]]:
        """``DELETE /v1/users/{name}``: 202 while the runtime still serves the user."""
        self.check_writable()
        self.check_if_match(if_match)
        user = self._users.get(name)
        if user is None:
            raise FakeApiError(404, "not_found", "User not found")
        if len(self._users) <= 1:
            raise FakeApiError(409, "last_user_forbidden", "Cannot delete the last configured user")
        before = self.revision
        was_in_runtime = self._in_runtime(name)
        self._cancel_sessions(user, forget_recent=True)
        del self._users[name]
        if was_in_runtime and self.runtime_lag_seconds > 0:
            self._zombies[name] = self.clock.now() + self.runtime_lag_seconds
        self._after_write(before)
        # With a late watcher the answer is built while the runtime still holds the user.
        in_runtime = was_in_runtime if self.late_watcher else self._in_runtime(name)
        return (202 if in_runtime else 200), {"username": name, "in_runtime": in_runtime}

    def active_ips(self) -> list[dict[str, Any]]:
        """``GET /v1/stats/users/active-ips``: runtime users with at least one active IP."""
        out: list[dict[str, Any]] = []
        for name in self.runtime_usernames():
            user = self._users.get(name)
            if user is not None and user.active_ips:
                ips = sorted(user.active_ips.values(), key=_ip_sort_key)
                out.append({"username": name, "active_ips": ips})
        return out

    # ------------------------------------------------------------------
    # API: node status
    # ------------------------------------------------------------------

    def health(self) -> dict[str, Any]:
        return {"status": "ok", "read_only": self.read_only}

    def ready(self) -> tuple[int, dict[str, Any]]:
        """``(HTTP status, data)``: 503 with a normal body when not ready."""
        ready = self.admission_open and self.healthy_upstreams > 0
        data: dict[str, Any] = {"ready": ready, "status": "ready" if ready else "not_ready"}
        if not ready:
            data["reason"] = (
                "admission_closed" if not self.admission_open else "no_healthy_upstreams"
            )
        data["admission_open"] = self.admission_open
        data["healthy_upstreams"] = self.healthy_upstreams
        data["total_upstreams"] = self.total_upstreams
        return (200 if ready else 503), data

    def uptime_seconds(self) -> float:
        return float(max(0, self.clock.now() - self.process_started_at))

    def system_info(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "version": TELEMT_VERSION,
            "target_arch": "x86_64",
            "target_os": "linux",
            "build_profile": "release",
            "process_started_at_epoch_secs": self.process_started_at,
            "uptime_seconds": self.uptime_seconds(),
            "config_path": "/etc/telemt/telemt.toml",
            "config_hash": self.revision,
            "config_reload_count": self.config_reload_count,
        }
        if self.last_config_reload:
            data["last_config_reload_epoch_secs"] = self.last_config_reload
        return data

    def stats_summary(self) -> dict[str, Any]:
        return {
            "uptime_seconds": self.uptime_seconds(),
            "connections_total": self.connections_total,
            "connections_bad_total": self.connections_bad_total,
            "connections_bad_by_class": [
                {"class": c, "total": t} for c, t in sorted(self.connections_bad_by_class.items())
            ],
            "handshake_failures_by_class": [
                {"class": c, "total": t}
                for c, t in sorted(self.handshake_failures_by_class.items())
            ],
            "handshake_timeouts_total": self.handshake_timeouts_total,
            "configured_users": len(self.runtime_usernames()),
        }

    def security_posture(self) -> dict[str, Any]:
        return {
            "api_read_only": self.read_only,
            "api_whitelist_enabled": True,
            "api_whitelist_entries": 1,
            "api_auth_header_enabled": self.auth_header is not None,
            "proxy_protocol_enabled": False,
            "log_level": "normal",
            "telemetry_core_enabled": True,
            "telemetry_user_enabled": self.telemetry_user_enabled,
            "telemetry_me_level": "normal",
        }

    def config_view(self) -> dict[str, Any]:
        """``GET /v1/config``: the editable sections only (never ``access``)."""
        view: dict[str, Any] = json.loads(json.dumps(self.config_sections))
        view["censorship"] = {
            "tls_domain": self.tls_domain,
            "tls_domains": list(self.tls_domains),
            "unknown_sni_action": "drop",
            "mask": True,
            "tls_emulation": False,
        }
        return view

    # ------------------------------------------------------------------
    # Control API
    # ------------------------------------------------------------------

    def _user(self, username: str) -> _User:
        try:
            return self._users[username]
        except KeyError:
            raise KeyError(f"fake telemt {self.name}: no such user {username!r}") from None

    @property
    def usernames(self) -> list[str]:
        return sorted(self._users)

    def secret_of(self, username: str) -> str:
        """The secret stored for a user (assertions only)."""
        return self._user(username).secret

    def set_active_ips(
        self, username: str, ips: Iterable[str], *, connections: int | None = None
    ) -> None:
        """Replace the user's active IP set. New IPs count as admissions (recent list); the number
        of connections defaults to one per IP."""
        user = self._user(username)
        now = self.clock.now()
        wanted: dict[str, str] = {}
        for text in ips:
            wanted[_check_ip(text)] = text
        for key, text in wanted.items():
            if key not in user.active_ips:
                user.recent_ips[key] = (text, now)
        user.active_ips = wanted
        user.connections = len(wanted) if connections is None else connections
        user.last_activity = now

    def set_connections(self, username: str, connections: int) -> None:
        if connections < 0:
            raise ValueError("connections must be >= 0")
        user = self._user(username)
        user.connections = connections
        user.last_activity = self.clock.now()

    def add_traffic(self, username: str, octets: int) -> None:
        """Count ``octets`` for the user (``total_octets``) and mark the user active."""
        if octets < 0:
            raise ValueError("octets must be >= 0")
        user = self._user(username)
        user.total_octets += octets
        user.last_activity = self.clock.now()

    def restart_process(self) -> None:
        """A process restart: new start time (at least one second after the old one), counters,
        IP tracker, connections and reload count start from zero; the config on disk is kept and
        every user is in the runtime at once."""
        now = self.clock.now()
        self.process_started_at = max(now, self.process_started_at + 1)
        self.config_reload_count = 0
        self.last_config_reload = None
        self._zombies.clear()
        for user in self._users.values():
            user.total_octets = 0
            user.connections = 0
            user.active_ips.clear()
            user.recent_ips.clear()
            user.runtime_since = now
            user.last_activity = now
        self.connections_total = 0
        self.connections_bad_total = 0
        self.handshake_timeouts_total = 0
        self.connections_bad_by_class.clear()
        self.handshake_failures_by_class.clear()

    def generation_reload(self) -> None:
        """A Maestro runtime generation reload (``/v1/system/reload``, which the panel never calls):
        per-generation stats (``total_octets``) are rebuilt; the process start time, the IP tracker
        and the connection counters survive."""
        for user in self._users.values():
            user.total_octets = 0
        self.config_reload_count += 1
        self.last_config_reload = self.clock.now()

    def idle_reset(self, username: str | None = None) -> None:
        """Evict the stats of one user (or all users) as the 24 h idle sweep does: ``total_octets``
        reads 0 again. Users with live connections are never evicted: that is an error here."""
        users = [self._user(username)] if username is not None else list(self._users.values())
        for user in users:
            if user.connections > 0:
                raise ValueError("a user with live connections is not evicted by the idle sweep")
            user.total_octets = 0

    def set_runtime_lag(self, seconds: int) -> None:
        if seconds < 0:
            raise ValueError("lag must be >= 0")
        self.runtime_lag_seconds = seconds

    def set_auth_header(self, value: str | None) -> None:
        """Change the header the node expects (a rotation reaching the node)."""
        self.auth_header = value or None

    def set_read_only(self, value: bool) -> None:
        self.read_only = value

    def set_ready(self, *, admission_open: bool = True, healthy_upstreams: int = 1) -> None:
        self.admission_open = admission_open
        self.healthy_upstreams = healthy_upstreams

    def set_tls_domains(self, primary: str, extra: Iterable[str] = ()) -> None:
        """Edit ``censorship.tls_domain`` / ``tls_domains`` (an admin edit: persisted, counted as a
        config reload; every link of every user changes)."""
        before = self.revision
        self.tls_domain, self.tls_domains = _effective_domains(primary, extra)
        self._after_write(before)

    def set_config_section(self, section: str, value: Any) -> None:
        """Replace one of the editable ``GET /v1/config`` sections (an admin edit)."""
        before = self.revision
        self.config_sections[section] = value
        self._after_write(before)

    def bump_summary(
        self,
        *,
        connections: int = 0,
        bad: int = 0,
        handshake_timeouts: int = 0,
        bad_class: str | None = None,
        handshake_failure_class: str | None = None,
    ) -> None:
        self.connections_total += connections
        self.connections_bad_total += bad
        self.handshake_timeouts_total += handshake_timeouts
        if bad_class is not None:
            self.connections_bad_by_class[bad_class] = self.connections_bad_by_class.get(
                bad_class, 0
            ) + max(bad, 1)
        if handshake_failure_class is not None:
            self.handshake_failures_by_class[handshake_failure_class] = (
                self.handshake_failures_by_class.get(handshake_failure_class, 0) + 1
            )

    # -- out-of-band edits (an admin editing access.toml behind the panel's back) --------------

    def add_user(self, username: str, secret: str, **fields: Any) -> None:
        """Add a user directly to the config. ``fields`` are the wire names of the create request
        (``expiration_rfc3339``, ``enabled``, ``max_unique_ips``...)."""
        if _USERNAME_RE.fullmatch(username) is None or not _valid_hex32(secret):
            raise ValueError("invalid user name or secret")
        with self._direct_file_edit():
            self.create_user({"username": username, "secret": secret, **fields})

    def edit_user(self, username: str, **fields: Any) -> None:
        """Apply a merge patch directly to the config, e.g. ``edit_user("a", enabled=True)``."""
        with self._direct_file_edit():
            self.patch_user(username, fields)

    @contextmanager
    def _direct_file_edit(self) -> Iterator[None]:
        """An admin writing ``access.toml`` by hand is not bound by the API's file rules."""
        self._file_edit = True
        try:
            yield
        finally:
            self._file_edit = False

    def remove_user(self, username: str) -> None:
        """Remove a user directly from the config (the last user may be removed here too)."""
        user = self._user(username)
        before = self.revision
        was_in_runtime = self._in_runtime(username)
        self._cancel_sessions(user, forget_recent=True)
        del self._users[username]
        if was_in_runtime and self.runtime_lag_seconds > 0:
            self._zombies[username] = self.clock.now() + self.runtime_lag_seconds
        self._after_write(before)


def _positive_or(value: int | None, fallback: int) -> int | None:
    """The view of ``max_tcp_conns`` / ``max_unique_ips``: the per-user value when > 0, else the
    node-wide ``*_global_each`` when > 0, else null."""
    if value is not None and value > 0:
        return value
    return fallback if fallback > 0 else None
