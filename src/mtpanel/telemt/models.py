"""Models of the telemt 3.5.11 management API and the request payload builders.

Response models
---------------
Frozen pydantic v2 models with ``extra="ignore"``: a newer telemt may add fields, the panel keeps
working. The field names are copied from the Rust structs (``src/api/model.rs``,
``model/users.rs``, ``runtime_zero.rs``); a missing *required* field is a schema mismatch and fails
the whole response (the client reports it as a ``server`` error), never a silently defaulted value:
a counter that quietly became ``0`` would look like a restart.

* IP addresses are kept as the strings telemt sent (validated, **not** normalised: IPv4-mapped IPv6
  conversion and the ``/32`` / ``/64`` keys are the device tracker's job, design 6.2).
* Fields that embed the user secret (``links``) are excluded from ``repr``.
* ``expiration_rfc3339`` is validated on parse and exposed as epoch seconds through
  :attr:`UserInfo.expires_at` (telemt answers ``+00:00``, the panel sends ``Z``; both are the same
  instant, design 5.3).

The secret a node holds
-----------------------
telemt never returns a user's secret on read, only inside the ``links``. :func:`secret_from_links`
extracts it from the fake-TLS links (``tg://proxy?...&secret=ee<secret32><hex(domain)>``) and
:meth:`UserInfo.observed_secret_fp` fingerprints it with :func:`mtpanel.crypto.secret_fingerprint`.
An empty ``links.tls`` (or an ambiguous one) is "unknown" (``None``), never a guess.

Requests
--------
:class:`UserLimits`, :func:`build_create_payload` and :func:`build_patch_payload` validate
everything *before* a request is sent (a bad value raises ``ValueError`` without echoing a secret)
and render expirations as ``YYYY-MM-DDTHH:MM:SSZ``.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Annotated, Final, Literal
from urllib.parse import parse_qs, urlsplit

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, Strict, field_validator

from mtpanel.crypto import secret_fingerprint
from mtpanel.links import is_valid_username
from mtpanel.timeutil import parse_telemt_time, to_telemt_rfc3339

__all__ = [
    "PATCH_FIELDS",
    "ActiveIps",
    "AuthSlot",
    "ClassCount",
    "DeleteResult",
    "Health",
    "Ready",
    "Reply",
    "SecurityPosture",
    "StatsSummary",
    "SystemInfo",
    "TlsDomainLink",
    "TlsDomains",
    "UserActiveIps",
    "UserInfo",
    "UserLimits",
    "UserLinks",
    "build_create_payload",
    "build_patch_payload",
    "check_username",
    "format_expiration",
    "secret_from_links",
]

AuthSlot = Literal["current", "previous"]

_MAX_U64: Final = 2**64 - 1
_HEX32_RE: Final = re.compile(r"[0-9a-fA-F]{32}")
# ``ee`` + 32 hex secret + hex(domain), at least one domain byte.
_EE_SECRET_RE: Final = re.compile(r"ee(?P<secret>[0-9a-fA-F]{32})(?P<tail>(?:[0-9a-fA-F]{2})+)")
_MAX_LINK_QUERY_FIELDS: Final = 32
# ``DateTime<Utc>::to_rfc3339()`` as telemt prints an expiry, for the stamps Python's ``datetime``
# cannot read (see :func:`_node_epoch`). The fraction is dropped; chrono accepts no whitespace.
_NODE_TIME_RE: Final = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})[Tt ]([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.[0-9]+)?"
    r"(?:[Zz]|([+-])([01][0-9]|2[0-3]):([0-5][0-9]))",
    re.ASCII,
)


def _days_from_civil(year: int, month: int, day: int) -> int:
    """Days since 1970-01-01 of a proleptic Gregorian date (any year, H. Hinnant's algorithm)."""
    year -= month <= 2
    era = year // 400
    year_of_era = year - era * 400
    day_of_year = (153 * (month + (-3 if month > 2 else 9)) + 2) // 5 + day - 1
    day_of_era = year_of_era * 365 + year_of_era // 4 - year_of_era // 100 + day_of_year
    return era * 146097 + day_of_era - 719468


def _days_in_month(year: int, month: int) -> int:
    if month == 2:
        return 29 if year % 4 == 0 and (year % 100 != 0 or year % 400 == 0) else 28
    return 30 if month in (4, 6, 9, 11) else 31


def _node_epoch(text: str) -> int:
    """Epoch seconds of an expiry as a telemt node prints it, or ValueError.

    :func:`parse_telemt_time` first. Beyond it, two stamps a real telemt accepts, stores and prints
    back (measured on 3.5.11) although Python's ``datetime`` cannot represent them: year ``0000``
    and a leap second (``:60``, taken as ``:59`` as chrono's ``timestamp()`` does). They can only
    get onto a node by a hand edit, but one such user must not make the whole listing (and with it
    the traffic poll of that node) unreadable. Dates that do not exist still fail.
    """
    try:
        return parse_telemt_time(text)
    except ValueError:
        pass
    match = _NODE_TIME_RE.fullmatch(text)
    if match is None:
        raise ValueError("not an RFC 3339 timestamp")
    year, month, day, hour, minute, second = (int(match[i]) for i in range(1, 7))
    if not (
        1 <= month <= 12
        and 1 <= day <= _days_in_month(year, month)
        and hour < 24
        and minute < 60
        and second <= 60
    ):
        raise ValueError("not an RFC 3339 timestamp")
    offset = 0
    if match[7] is not None:
        offset = (int(match[8]) * 3600 + int(match[9]) * 60) * (1 if match[7] == "+" else -1)
    seconds = _days_from_civil(year, month, day) * 86400 + hour * 3600 + minute * 60
    return seconds + min(second, 59) - offset


def _check_ips(values: tuple[str, ...]) -> tuple[str, ...]:
    for value in values:
        try:
            ipaddress.ip_address(value)
        except ValueError:
            raise ValueError("not an IP address") from None
    return values


IpList = Annotated[tuple[str, ...], AfterValidator(_check_ips)]

# Scalars are strict: pydantic's lax mode would turn "yes" into True, "5" into 5 and True into 1.
# telemt's serde output never needs any of that, so a surprise is a schema mismatch, not a value.
Flag = Annotated[bool, Strict()]
#: A Rust ``u64`` / ``usize`` counter; the bound is the wire type's, so an integer beyond it is a
#: schema mismatch. (A value above 2**63 - 1 still does not fit a SQLite INTEGER: whoever stores
#: ``total_octets`` has to clamp it.)
Count = Annotated[int, Strict(), Field(ge=0, le=_MAX_U64)]
Seconds = Annotated[float, Strict(), Field(ge=0, allow_inf_nan=False)]


class _Model(BaseModel):
    """Common configuration: immutable, unknown fields ignored (forward compatibility)."""

    model_config = ConfigDict(frozen=True, extra="ignore", validate_by_name=True)


# ---------------------------------------------------------------------------
# Envelope result
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Reply[T]:
    """A successful answer: the parsed ``data`` plus what the envelope carried.

    ``revision`` is the envelope's config revision (store it as ``nodes.last_own_revision`` after a
    mutation). ``status`` is the HTTP status; ``200``/``201`` mean the runtime already sees the
    change, ``202`` that it does not yet (:attr:`runtime_pending`): a success, not an error.
    ``auth_slot`` tells which ``Authorization`` value this answer was obtained with.
    """

    data: T
    revision: str
    status: int
    auth_slot: AuthSlot = "current"

    @property
    def runtime_pending(self) -> bool:
        """True for HTTP 202: persisted, but the running process has not applied it yet."""
        return self.status == 202


# ---------------------------------------------------------------------------
# Users
# ---------------------------------------------------------------------------


class TlsDomainLink(_Model):
    domain: str
    link: str = Field(repr=False)


class UserLinks(_Model):
    """The ``links`` object of a user. Every link embeds the secret: kept out of ``repr``."""

    classic: tuple[str, ...] = Field(default=(), repr=False)
    secure: tuple[str, ...] = Field(default=(), repr=False)
    tls: tuple[str, ...] = Field(default=(), repr=False)
    tls_domains: tuple[TlsDomainLink, ...] = Field(default=(), repr=False)


class UserInfo(_Model):
    """One element of ``GET /v1/users`` (and of the single-user and mutation answers).

    Note (verified in ``users/view.rs``): ``max_tcp_conns`` and ``max_unique_ips`` fall back to
    the node's ``*_global_each`` value, so a non-null value here does not prove a per-user limit.
    """

    username: str
    enabled: Flag
    in_runtime: Flag
    user_ad_tag: str | None = None
    max_tcp_conns: Count | None = None
    expiration_rfc3339: str | None = None
    data_quota_bytes: Count | None = None
    rate_limit_up_bps: Count | None = None
    rate_limit_down_bps: Count | None = None
    max_unique_ips: Count | None = None
    current_connections: Count
    active_unique_ips: Count
    active_unique_ips_list: IpList
    recent_unique_ips: Count = 0
    recent_unique_ips_list: IpList = ()
    total_octets: Count
    links: UserLinks = Field(default_factory=UserLinks)

    @field_validator("expiration_rfc3339")
    @classmethod
    def _check_expiration(cls, value: str | None) -> str | None:
        if value is not None:
            try:
                _node_epoch(value)
            except ValueError:
                raise ValueError("not an RFC 3339 timestamp") from None
        return value

    @property
    def expires_at(self) -> int | None:
        """The expiry as UTC epoch seconds (``None`` = no expiry on the node; the fraction is
        dropped; year 0000 and a leap second, which a node can hold, are read too)."""
        if self.expiration_rfc3339 is None:
            return None
        return _node_epoch(self.expiration_rfc3339)

    def observed_secret(self, tls_domain: str | None = None) -> str | None:
        """The node-side secret from ``links`` (see :func:`secret_from_links`)."""
        return secret_from_links(self.links, tls_domain)

    def observed_secret_fp(self, tls_domain: str | None = None) -> str | None:
        """``secret_fingerprint`` of the node-side secret, ``None`` when unobservable."""
        secret = self.observed_secret(tls_domain)
        return None if secret is None else secret_fingerprint(secret)


class DeleteResult(_Model):
    """``data`` of ``DELETE /v1/users/{name}``: ``in_runtime`` is true while the runtime still has
    the user (HTTP 202)."""

    username: str
    in_runtime: Flag


class UserActiveIps(_Model):
    username: str
    active_ips: IpList = ()


class ActiveIps(_Model):
    """``GET /v1/stats/users/active-ips``: users with at least one active source IP."""

    users: tuple[UserActiveIps, ...] = ()

    def by_user(self) -> dict[str, tuple[str, ...]]:
        """``username -> active IPs``. A repeated username (telemt never sends one) is merged,
        keeping order: a union can only add IPs, so it never hides a device."""
        merged: dict[str, tuple[str, ...]] = {}
        for entry in self.users:
            known = merged.get(entry.username, ())
            merged[entry.username] = known + tuple(ip for ip in entry.active_ips if ip not in known)
        return merged


# ---------------------------------------------------------------------------
# Node status
# ---------------------------------------------------------------------------


class Health(_Model):
    status: str
    read_only: Flag = False


class Ready(_Model):
    """``GET /v1/health/ready``. A not-ready node answers HTTP 503 with this same body
    (``ready=False``, ``reason`` is ``admission_closed`` or ``no_healthy_upstreams``)."""

    ready: Flag
    status: str
    reason: str | None = None
    admission_open: Flag
    healthy_upstreams: Count
    total_upstreams: Count


class SystemInfo(_Model):
    version: str
    process_started_at_epoch_secs: Count
    uptime_seconds: Seconds
    config_reload_count: Count
    config_hash: str = ""
    target_arch: str = ""
    target_os: str = ""
    build_profile: str = ""
    git_commit: str | None = None
    build_time_utc: str | None = None
    rustc_version: str | None = None
    config_path: str | None = None
    last_config_reload_epoch_secs: Count | None = None

    @property
    def node_epoch(self) -> float:
        """The node's own idea of "now" when it answered: ``process_started_at + uptime``."""
        return self.process_started_at_epoch_secs + self.uptime_seconds

    def clock_skew(self, panel_now: int) -> float:
        """``process_started_at + uptime - panel_now`` in seconds (design 6.1; the caller adds the
        +-RTT/2 uncertainty). Positive: the node's clock is ahead of the panel's."""
        return self.node_epoch - panel_now


class ClassCount(_Model):
    """``{class, total}`` rows of the summary (``class`` is a Python keyword)."""

    klass: str = Field(validation_alias="class")
    total: Count


class StatsSummary(_Model):
    uptime_seconds: Seconds
    connections_total: Count
    connections_bad_total: Count
    handshake_timeouts_total: Count
    configured_users: Count
    connections_bad_by_class: tuple[ClassCount, ...] = ()
    handshake_failures_by_class: tuple[ClassCount, ...] = ()


class SecurityPosture(_Model):
    api_read_only: Flag
    api_whitelist_enabled: Flag
    api_whitelist_entries: Count
    api_auth_header_enabled: Flag
    proxy_protocol_enabled: Flag
    telemetry_core_enabled: Flag
    telemetry_user_enabled: Flag
    log_level: str = ""
    telemetry_me_level: str = ""


class TlsDomains(_Model):
    """``censorship.tls_domain`` / ``tls_domains`` out of ``GET /v1/config`` (nothing else of that
    answer is kept: ``upstreams`` may carry proxy credentials)."""

    tls_domain: str = ""
    tls_domains: tuple[str, ...] = ()

    @property
    def all_domains(self) -> tuple[str, ...]:
        """Every domain the node serves, primary first, without empties and duplicates (the order
        telemt itself builds links in)."""
        ordered: list[str] = []
        for domain in (self.tls_domain, *self.tls_domains):
            if domain and domain not in ordered:
                ordered.append(domain)
        return tuple(ordered)


# ---------------------------------------------------------------------------
# The secret a node holds, from its links
# ---------------------------------------------------------------------------


def _secret_param(link: str) -> str | None:
    """The single ``secret`` query value of a ``tg://proxy?...`` link, else ``None``."""
    try:
        parts = urlsplit(link)
        values = parse_qs(parts.query, max_num_fields=_MAX_LINK_QUERY_FIELDS).get("secret", [])
    except ValueError:
        return None
    if parts.scheme.lower() != "tg" or (parts.netloc or parts.path).strip("/").lower() != "proxy":
        return None
    if len(values) != 1:  # missing, or the link carries several ``secret`` parameters
        return None
    return values[0]


def secret_from_links(
    links: UserLinks | Iterable[str], tls_domain: str | None = None
) -> str | None:
    """The lowercase 32-hex secret a node holds for a user, or ``None`` when it cannot be told.

    Looks at the fake-TLS links only (``links.tls`` and ``links.tls_domains[*].link``, or the
    given iterable of links): ``ee<secret32><hex(domain)>`` as in design 5.3. Every link of a user
    carries the same secret (telemt builds them from one value), so:

    * with ``tls_domain`` the links of exactly that domain are preferred; when none matches (the
      node serves other domains) the other well-formed links are used, which is still the right
      secret;
    * links that are not ``tg://proxy`` links, have no or several ``secret`` parameters, or whose
      secret is not ``ee`` + 32 hex + a non-empty hex tail are ignored;
    * if the usable links disagree on the secret the answer is ``None`` (never pick one);
    * no usable link (``links.tls`` empty, e.g. fake-TLS mode off) is ``None``: *unknown*.
    """
    if isinstance(links, UserLinks):
        candidates: list[str] = [*links.tls, *(entry.link for entry in links.tls_domains)]
    else:
        candidates = list(links)
    wanted_tail = tls_domain.encode().hex() if tls_domain else None
    exact: set[str] = set()
    other: set[str] = set()
    for link in candidates:
        raw = _secret_param(link)
        match = None if raw is None else _EE_SECRET_RE.fullmatch(raw)
        if match is None:
            continue
        secret = match["secret"].lower()
        if wanted_tail is not None and match["tail"].lower() == wanted_tail:
            exact.add(secret)
        else:
            other.add(secret)
    pool = exact or other
    if len(pool) != 1:
        return None
    return next(iter(pool))


# ---------------------------------------------------------------------------
# Request payloads
# ---------------------------------------------------------------------------


def check_username(name: str) -> str:
    """``name`` if it is safe to use in a URL path and a valid telemt user name, else ValueError.

    telemt accepts ``[A-Za-z0-9_.-]{1,64}``. ``"."`` and ``".."`` match that pattern but are dot
    segments: an HTTP client normalises them away (``/v1/users/..`` is ``/v1/``), so a request
    for such a user would hit another route. They are refused here.
    """
    if not is_valid_username(name) or name in (".", ".."):
        raise ValueError("invalid telemt user name")
    return name


def format_expiration(value: int | datetime | str | None) -> str | None:
    """An expiry as ``YYYY-MM-DDTHH:MM:SSZ`` (what telemt stores), ``None`` stays ``None``.

    Accepts epoch seconds, a datetime (naive = UTC) or an RFC 3339 string with any offset
    (normalised to UTC ``Z``, fractional seconds dropped). Anything else raises ``ValueError``.
    """
    if value is None:
        return None
    if isinstance(value, bool):
        raise ValueError("expiration must be epoch seconds, a datetime, an RFC 3339 string or None")
    if isinstance(value, int):
        return to_telemt_rfc3339(value)
    if isinstance(value, datetime | str):
        return to_telemt_rfc3339(parse_telemt_time(value))
    raise ValueError("expiration must be epoch seconds, a datetime, an RFC 3339 string or None")


def _check_hex32(value: object, field: str) -> str:
    if not isinstance(value, str) or not _HEX32_RE.fullmatch(value):
        raise ValueError(f"{field} must be exactly 32 hex characters")
    return value


def _check_uint(value: object, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= _MAX_U64:
        raise ValueError(f"{field} must be a non-negative integer")
    return value


_INT_FIELDS: Final = (
    "max_tcp_conns",
    "data_quota_bytes",
    "rate_limit_up_bps",
    "rate_limit_down_bps",
    "max_unique_ips",
)
#: Every key ``PATCH /v1/users/{name}`` understands (``PatchUserRequest``).
PATCH_FIELDS: Final = frozenset(
    {"secret", "user_ad_tag", "expiration_rfc3339", "enabled", *_INT_FIELDS}
)


@dataclass(frozen=True, slots=True)
class UserLimits:
    """Optional per-user settings of ``POST /v1/users``; ``None`` fields are not sent.

    The panel never limits connections (design 0); the fields exist for the system user
    (``max_tcp_conns=16``, ``max_unique_ips=2``) and to clear limits found on a node.
    """

    user_ad_tag: str | None = None
    max_tcp_conns: int | None = None
    data_quota_bytes: int | None = None
    rate_limit_up_bps: int | None = None
    rate_limit_down_bps: int | None = None
    max_unique_ips: int | None = None

    def to_payload(self) -> dict[str, object]:
        payload: dict[str, object] = {}
        if self.user_ad_tag is not None:
            payload["user_ad_tag"] = _check_hex32(self.user_ad_tag, "user_ad_tag")
        for name in _INT_FIELDS:
            value = getattr(self, name)
            if value is not None:
                payload[name] = _check_uint(value, name)
        return payload


def build_create_payload(
    username: str,
    secret: str,
    *,
    enabled: bool = True,
    expiration: int | datetime | str | None = None,
    limits: UserLimits | None = None,
) -> dict[str, object]:
    """The JSON body of ``POST /v1/users`` (validated; see the module docstring)."""
    if not isinstance(enabled, bool):
        raise ValueError("enabled must be a bool")
    payload: dict[str, object] = {
        "username": check_username(username),
        "secret": _check_hex32(secret, "secret"),
        "enabled": enabled,
    }
    expiration_text = format_expiration(expiration)
    if expiration_text is not None:
        payload["expiration_rfc3339"] = expiration_text
    if limits is not None:
        payload.update(limits.to_payload())
    return payload


def build_patch_payload(patch: Mapping[str, object]) -> dict[str, object]:
    """The JSON body of ``PATCH /v1/users/{name}`` from a merge-patch mapping.

    Semantics are telemt's (JSON Merge Patch): an omitted key is unchanged, ``None`` removes the
    entry, a value sets it. ``secret: None`` also means "unchanged" and ``enabled: None`` /
    ``True`` both remove the ``user_enabled=false`` override. Unknown keys, wrong types and
    out-of-range numbers raise ``ValueError`` (a programming error, caught before any I/O);
    ``expiration_rfc3339`` accepts anything :func:`format_expiration` does.
    """
    payload: dict[str, object] = {}
    for key, value in patch.items():
        if key not in PATCH_FIELDS:
            raise ValueError(f"unknown patch field: {key!r}")
        if value is None:
            payload[key] = None
        elif key in ("secret", "user_ad_tag"):
            payload[key] = _check_hex32(value, key)
        elif key == "expiration_rfc3339":
            if not isinstance(value, int | datetime | str):
                raise ValueError("expiration_rfc3339 must be epoch seconds, a datetime or a string")
            payload[key] = format_expiration(value)
        elif key == "enabled":
            if not isinstance(value, bool):
                raise ValueError("enabled must be a bool or None")
            payload[key] = value
        else:
            payload[key] = _check_uint(value, key)
    return payload
