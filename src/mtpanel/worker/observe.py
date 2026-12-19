"""Pure helpers of the node pollers (design 5.5, 6.1, 6.2, 9.1, 12.2).

Nothing here touches the network, the database, a clock or a global: the pollers
(:mod:`mtpanel.worker.poller`) gather the answers of the nodes and call these functions to turn
them into the values they store. Everything is table-testable.

What lives here
---------------
* **Device input** (:func:`build_exclusions`, :func:`build_node_presence`,
  :func:`assemble_tick_input`): the active IPs of one node become device keys per user id, the
  excluded addresses (registered mirror source IPs, probe IPs) are removed and the mirror
  addresses that showed up are reported (``proxy_protocol_misconfig``). A node whose poll failed
  contributes ``None`` to the tracker input (an empty set and a partial tick, design 6.3.1).
* **Node health** (:func:`clock_skew_s`, :func:`next_status`, :func:`next_streak`,
  :func:`detect_restart`, :func:`revision_changed`, :func:`classify_error`,
  :func:`next_poll_error`): the rules that turn one poll outcome into ``nodes`` columns. Errors
  are reduced to a fixed vocabulary (``timeout``, ``auth``, ``http_500``...); an exception text
  never reaches the database or a log line.
* **Observation** (:func:`observed_user`, :func:`obs_row_present`, :func:`obs_row_absent`,
  :func:`classify_node`, :func:`build_observation_summary`): a telemt ``UserInfo`` becomes the
  ``node_user_state.obs_*`` columns and the :class:`~mtpanel.domain.diff.Observed` the classifier
  wants. The limits hash is :func:`mtpanel.domain.desired.limits_hash` itself and the secret
  fingerprint comes from :meth:`~mtpanel.telemt.models.UserInfo.observed_secret_fp`: nothing is
  re-implemented.

Choices where the design is silent (all on the safe side)
---------------------------------------------------------
* **Out-of-range expiries.** A node can hold an expiry that is not a representable instant (year
  0000, found on a hand-edited node). It is stored (and classified) as the nearest instant that
  :func:`~mtpanel.timeutil.to_telemt_rfc3339` can print (:func:`clamp_expiry`): the value stays
  different from any desired expiry, so it is reported as ``expiry_mismatch``, and every later
  consumer can build an :class:`~mtpanel.domain.diff.Observed` from the column without an error.
* **Unreadable ad tag.** An ``user_ad_tag`` that is not 32 hex digits cannot be a
  :class:`~mtpanel.domain.desired.Limits`; it is replaced by a fixed non-null placeholder so the
  user still looks "limited" (``limits_clear``) instead of making the whole listing fail.
* **A panel user whose stored data cannot form a snapshot** (a secret that is not 32 hex digits)
  is left out of the classification together with its observed entry: it must not show up as an
  unknown user. The pollers log its id (never the value).
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final, Literal

from mtpanel.domain.classify import Discrepancy, DiscrepancyClass, classify
from mtpanel.domain.desired import (
    NULL_LIMITS_HASH,
    Desired,
    Limits,
    Snapshot,
    desired,
    limits_hash,
)
from mtpanel.domain.diff import Observed
from mtpanel.domain.ipnorm import (
    DEFAULT_IPV4_PREFIX,
    DEFAULT_IPV6_PREFIX,
    classify_ips,
    normalize_ip,
)
from mtpanel.telemt.errors import (
    TelemtAuthError,
    TelemtBadRequest,
    TelemtConflict,
    TelemtError,
    TelemtNotFound,
    TelemtServerError,
    TelemtTransportError,
)
from mtpanel.telemt.models import UserInfo
from mtpanel.worker.clients import NodeCredentialError

__all__ = [
    "ERROR_TOKENS",
    "FAIL_STREAK_ERROR",
    "FULL_ERROR_PREFIX",
    "MAX_EXPIRY",
    "MAX_REVISION_CHARS",
    "MAX_SAMPLE_CHARS",
    "MAX_SKEW_S",
    "MIN_EXPIRY",
    "OBSERVE_KEY_PREFIX",
    "POLLABLE_STATUSES",
    "PROBE_USERNAME",
    "SAMPLE_LIMIT",
    "SQLITE_INT_MAX",
    "ClassifyOutcome",
    "Exclusions",
    "NodePresence",
    "ObsRow",
    "ObservedUser",
    "PanelUser",
    "TickInput",
    "assemble_tick_input",
    "build_exclusions",
    "build_node_presence",
    "build_observation_summary",
    "check_process_start",
    "clamp_count",
    "clamp_expiry",
    "clamp_octets",
    "classify_error",
    "classify_node",
    "clock_skew_s",
    "desired_by_name",
    "detect_restart",
    "dump_summary",
    "next_poll_error",
    "next_status",
    "next_streak",
    "normalize_domains",
    "obs_row_absent",
    "obs_row_present",
    "observe_setting_key",
    "observed_user",
    "revision_changed",
    "sample_name",
    "sanitize_revision",
    "sanitize_version",
]

#: Node statuses the pollers talk to (design 6.3.1: ``active`` and ``error``).
POLLABLE_STATUSES: Final = ("active", "error")
#: Consecutive failed fast polls after which an ``active`` node becomes ``error`` (design 9.4).
FAIL_STREAK_ERROR: Final = 3
#: ``nodes.last_poll_error`` written by the full poller starts with this prefix, so that the fast
#: poller (which clears *its* errors on success) never erases it, and vice versa.
FULL_ERROR_PREFIX: Final = "full:"
#: Users listed per class in the observation summary.
SAMPLE_LIMIT: Final = 20
#: ``settings`` key prefix of the observation summary (``observe.node.<node id>``).
OBSERVE_KEY_PREFIX: Final = "observe.node."
#: The hidden system user of the probe (design 7.2).
PROBE_USERNAME: Final = "_probe"

#: Largest value a SQLite INTEGER holds; ``total_octets`` is a Rust ``u64``.
SQLITE_INT_MAX: Final = 2**63 - 1
#: ``0001-01-01T00:00:00Z`` and ``9999-12-31T23:59:59Z``: what ``to_telemt_rfc3339`` can print.
MIN_EXPIRY: Final = -62135596800
MAX_EXPIRY: Final = 253402300799

#: Longest ``revision`` the panel keeps (telemt's is a 64-digit SHA-256; anything longer is cut).
MAX_REVISION_CHARS: Final = 128
#: Longest user name shown in the observation summary (telemt's limit is 64 characters).
MAX_SAMPLE_CHARS: Final = 64
#: A clock skew beyond ~31 years is a lying node, not a clock; it is stored as this bound.
MAX_SKEW_S: Final = 1e9

_PLACEHOLDER_AD_TAG: Final = "f" * 32
_MAX_VERSION_CHARS: Final = 64
_MAX_DOMAIN_CHARS: Final = 253

#: Every value :func:`classify_error` can return (besides ``http_<status>``).
ERROR_TOKENS: Final = frozenset(
    {"timeout", "transport", "auth", "read_only", "credential", "bad_response", "internal"}
)

PollSource = Literal["fast", "full"]


def observe_setting_key(node_id: int) -> str:
    """``observe.node.<id>``: where the latest classification of a node is stored."""
    return f"{OBSERVE_KEY_PREFIX}{node_id}"


# ---------------------------------------------------------------------------
# Device input (design 6.2, 6.3)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Exclusions:
    """The addresses that are not devices.

    ``excluded`` is everything that is dropped from the device sets (mirror source IPs and probe
    IPs, normalised); ``mirror_ips`` is the mirror part of it (the addresses whose appearance
    means that PROXY protocol does not work); ``invalid`` counts entries that are not IP
    addresses (they are skipped, never fatal: a corrupt row must not stop the polling).
    """

    excluded: frozenset[str] = frozenset()
    mirror_ips: frozenset[str] = frozenset()
    invalid: int = 0


def build_exclusions(mirror_ips: Iterable[str | None], probe_ips: Iterable[str] = ()) -> Exclusions:
    """Normalise the registered mirror source IPs and the probe IPs once per tick.

    ``None`` entries (a direct entry point has no source IP) are ignored; an entry that is not an
    IP address is counted in :attr:`Exclusions.invalid` and skipped. An IPv4-mapped IPv6 spelling
    equals its IPv4 form.
    """
    mirrors: set[str] = set()
    probes: set[str] = set()
    invalid = 0
    for raw in mirror_ips:
        if raw is None:
            continue
        norm = normalize_ip(raw)
        if norm is None:
            invalid += 1
        else:
            mirrors.add(norm)
    for raw in probe_ips:
        norm = normalize_ip(raw)
        if norm is None:
            invalid += 1
        else:
            probes.add(norm)
    return Exclusions(
        excluded=frozenset(mirrors | probes), mirror_ips=frozenset(mirrors), invalid=invalid
    )


@dataclass(frozen=True, slots=True)
class NodePresence:
    """What one node's active IPs mean for the device tracker.

    ``keys`` maps a user id to its device keys on this node (only users with at least one counted
    key); ``ips`` maps the same users to ``{ip: key}`` (the ``ip_presence`` rows);
    ``mirror_ips_seen`` are the registered mirror addresses found among the active IPs of *any*
    user name; ``unknown_users`` counts reported names that are no panel user (ignored here,
    they are the full poller's business); ``invalid_ips`` counts entries that were not IPs.
    """

    keys: Mapping[int, frozenset[str]] = field(default_factory=dict)
    ips: Mapping[int, Mapping[str, str]] = field(default_factory=dict)
    mirror_ips_seen: frozenset[str] = frozenset()
    unknown_users: int = 0
    invalid_ips: int = 0


def build_node_presence(
    active: Mapping[str, Sequence[str]],
    user_ids: Mapping[str, int],
    exclusions: Exclusions,
    *,
    ipv4_prefix: int = DEFAULT_IPV4_PREFIX,
    ipv6_prefix: int = DEFAULT_IPV6_PREFIX,
) -> NodePresence:
    """The device input of one node from ``username -> active IPs``.

    Every address is normalised (IPv4-mapped IPv6 becomes IPv4), excluded addresses are removed,
    the rest is keyed with ``/ipv4_prefix`` / ``/ipv6_prefix``. User names are compared
    case-sensitively (as telemt does). Users who are connected (and counted) on the node although
    the panel disabled or expired them are included: the tracker counts what is connected.
    """
    keys: dict[int, frozenset[str]] = {}
    ips: dict[int, dict[str, str]] = {}
    mirror_seen: set[str] = set()
    unknown = 0
    invalid = 0
    for username, raw_ips in active.items():
        classified = classify_ips(
            raw_ips,
            excluded=exclusions.excluded,
            ipv4_prefix=ipv4_prefix,
            ipv6_prefix=ipv6_prefix,
        )
        invalid += classified.invalid
        mirror_seen.update(classified.excluded_seen & exclusions.mirror_ips)
        user_id = user_ids.get(username)
        if user_id is None:
            unknown += 1
            continue
        if not classified.ip_to_key:
            continue
        ips[user_id] = dict(classified.ip_to_key)
        keys[user_id] = classified.keys
    return NodePresence(
        keys=keys,
        ips=ips,
        mirror_ips_seen=frozenset(mirror_seen),
        unknown_users=unknown,
        invalid_ips=invalid,
    )


@dataclass(frozen=True, slots=True)
class TickInput:
    """Input of :meth:`DeviceTracker.observe_tick` and ``presence`` of ``write_tick``.

    ``node_sets[node]`` is ``None`` for a node whose poll failed; ``presence`` holds only the
    nodes that answered (``{node: {user: {ip: key}}}``).
    """

    node_sets: Mapping[int, Mapping[int, frozenset[str]] | None]
    presence: Mapping[int, Mapping[int, Mapping[str, str]]]


def assemble_tick_input(
    polled: Iterable[int], presences: Mapping[int, NodePresence | None]
) -> TickInput:
    """The tracker input of one tick (design 6.3.1).

    ``polled`` are the nodes taking part (status ``active``/``error``); ``presences[node]`` is
    ``None`` (or missing) when the node's poll failed. A failed node maps to ``None``: an empty
    set and a partial tick, data is never carried forward.
    """
    node_sets: dict[int, Mapping[int, frozenset[str]] | None] = {}
    presence: dict[int, Mapping[int, Mapping[str, str]]] = {}
    for node_id in polled:
        found = presences.get(node_id)
        if found is None:
            node_sets[node_id] = None
            continue
        node_sets[node_id] = found.keys
        presence[node_id] = found.ips
    return TickInput(node_sets=node_sets, presence=presence)


# ---------------------------------------------------------------------------
# Node health (design 6.1, 9.4)
# ---------------------------------------------------------------------------


def clock_skew_s(process_started_at: int, uptime_s: float, sent_at: int, rtt_s: float) -> float:
    """``process_started_at + uptime - panel now``, corrected by half the round trip (design 6.1).

    The node stamped its answer about ``rtt / 2`` after the request left, so the panel instant to
    compare with is ``sent_at + rtt / 2``. Positive: the node's clock is ahead of the panel's. A
    negative or non-finite ``rtt_s`` counts as 0. The result is rounded to milliseconds. The
    inputs are whole seconds (telemt reports ``process_started_at`` in seconds), so the
    precision is about +-1 s: enough for the 10 s / 60 s thresholds of design 9.4. A node controls
    both numbers (an uptime of ``1e308`` is valid for the wire type), so the result is limited to
    +-:data:`MAX_SKEW_S`: still far beyond the 60 s alert threshold, always finite and storable.
    """
    rtt = rtt_s if rtt_s == rtt_s and 0.0 <= rtt_s < float("inf") else 0.0  # NaN, <0, inf -> 0
    skew = process_started_at + uptime_s - (sent_at + rtt / 2.0)
    if skew != skew:  # NaN (inf - inf): only a hostile pair of numbers gets here
        return MAX_SKEW_S
    return round(min(max(skew, -MAX_SKEW_S), MAX_SKEW_S), 3)


def next_streak(previous: int, ok: bool) -> int:
    """The ``fast_fail_streak`` after one fast poll: reset on success, +1 per failure."""
    return 0 if ok else max(previous, 0) + 1


def next_status(current: str, ok: bool, streak: int) -> str:
    """The node status after a fast poll (design 9.4, ``node_api_down`` / 5.4).

    ``streak`` is the failure streak *after* this poll. Only ``active`` and ``error`` take part:
    a success makes the node ``active``, the 3rd consecutive failure makes it ``error`` (and it
    stays there); any other status (``new``, ``provisioning``, ``paused``, ``removed``) is
    returned unchanged: the poller never decides about those.
    """
    if current not in POLLABLE_STATUSES:
        return current
    if ok:
        return "active"
    return "error" if streak >= FAIL_STREAK_ERROR else current


def detect_restart(stored: int | None, observed: int) -> bool:
    """True when ``process_started_at`` differs from the stored value (design 6.5).

    The first observation (nothing stored) is not a restart.
    """
    return stored is not None and stored != observed


def revision_changed(
    seen: str | None, api_revision: str | None, last_own_revision: str | None
) -> bool:
    """Should the fast poll ask for an out-of-schedule full poll? (design 5.5)

    Yes when the envelope revision ``seen`` differs from the revision the last full poll stored
    (``api_revision``) **and** from the one our own last mutation produced
    (``last_own_revision``). Nothing stored yet (the first full poll is pending anyway) or no
    revision seen: no.
    """
    if seen is None or api_revision is None:
        return False
    seen = sanitize_revision(seen)
    return seen != sanitize_revision(api_revision) and seen != (
        None if last_own_revision is None else sanitize_revision(last_own_revision)
    )


def _http_token(status: int | None, default: int) -> str:
    code = status if status is not None and 100 <= status <= 599 else default
    return f"http_{code}"


def classify_error(exc: BaseException) -> str:
    """Reduce a failure to a short, fixed token for ``nodes.last_poll_error`` and logs.

    * ``timeout``: our own deadline or any client timeout (connect, read, total);
      ``transport``: connection refused, reset, protocol error;
    * ``auth``: 401/403 (the node rejected the credential); ``read_only``: telemt's 403
      ``read_only`` (a node problem, **not** a credential problem);
    * ``http_<status>``: any other answer with an error status; ``bad_response``: a 2xx that is
      not telemt's envelope (or a body that is too large / encoded);
    * ``credential``: the stored credential or address cannot be used; ``internal``: anything
      else (a bug).

    The exception *text* is never used: it could carry data. ``CancelledError`` must not be
    passed in (it is not an ``Exception``).
    """
    if isinstance(exc, NodeCredentialError):
        return "credential"
    if isinstance(exc, TimeoutError):
        return "timeout"
    if isinstance(exc, TelemtTransportError):
        # The client words its transport failures ``telemt <endpoint>: timeout`` (its own
        # deadline) or ``: <httpx class>`` (``ConnectTimeout``, ``ReadTimeout``, ``ConnectError``).
        detail = exc.message.rpartition(": ")[2]
        return "timeout" if detail == "timeout" or detail.endswith("Timeout") else "transport"
    if isinstance(exc, TelemtAuthError):
        return "read_only" if exc.code == "read_only" else "auth"
    if isinstance(exc, TelemtServerError):
        if exc.status is None or exc.status < 400:
            return "bad_response"
        return _http_token(exc.status, 500)
    if isinstance(exc, TelemtBadRequest):
        return _http_token(exc.status, 400)
    if isinstance(exc, TelemtConflict):
        return _http_token(exc.status, 409)
    if isinstance(exc, TelemtNotFound):
        return _http_token(exc.status, 404)
    if isinstance(exc, TelemtError):
        return "bad_response"
    return "internal"


def next_poll_error(current: str | None, source: PollSource, error: str | None) -> str | None:
    """The new ``nodes.last_poll_error`` after a poll (``error`` is ``None`` on success).

    The two pollers share the column. A full poll's error carries :data:`FULL_ERROR_PREFIX`:

    * fast failure: always written (a node that does not answer is the more serious fact);
    * fast success: clears a fast error, keeps a full error;
    * full failure: written only over nothing or over a full error (a fast error already says
      the node is failing);
    * full success: clears a full error, keeps a fast error.
    """
    if source not in ("fast", "full"):
        raise ValueError(f"unknown poll source: {source!r}")
    is_full = current is not None and current.startswith(FULL_ERROR_PREFIX)
    if source == "fast":
        if error is not None:
            return error
        return current if is_full else None
    if error is not None:
        return f"{FULL_ERROR_PREFIX}{error}" if current is None or is_full else current
    return None if current is None or is_full else current


# ---------------------------------------------------------------------------
# Small normalisers
# ---------------------------------------------------------------------------


def sanitize_version(version: str) -> str:
    """The node's version string made safe to store: printable ASCII, at most 64 characters."""
    cleaned = "".join(ch if ch.isascii() and ch.isprintable() else "?" for ch in version)
    return cleaned[:_MAX_VERSION_CHARS]


def sanitize_revision(revision: str) -> str:
    """A config revision made safe to store and compare: printable ASCII, at most 128 characters.

    telemt's revision is a SHA-256 hex digest, so a real one passes unchanged. The node controls
    the text (it can be megabytes long): the panel keeps a bounded, printable prefix, and applies
    the same function to everything it compares (:func:`revision_changed`).
    """
    cleaned = "".join(ch if ch.isascii() and ch.isprintable() else "?" for ch in revision)
    return cleaned[:MAX_REVISION_CHARS]


def check_process_start(value: int) -> int:
    """``process_started_at_epoch_secs`` if the database can hold it, else ``ValueError``.

    The wire type is a Rust ``u64``; a SQLite INTEGER stops at 2**63 - 1 and binding anything
    larger raises ``OverflowError`` inside the write transaction (which would roll back the whole
    tick of *every* node). Such an instant is not a process start: the caller treats the answer as
    invalid. The message contains no value.
    """
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= SQLITE_INT_MAX:
        raise ValueError("process_started_at is outside the range the panel can store")
    return value


def normalize_domains(domains: Iterable[str]) -> frozenset[str]:
    """Fake-TLS domains as the rules compare them: stripped, lower case, no trailing dot.

    telemt already normalises them (IDNA, lower case); this keeps a node that does not, and the
    comparison with an entry point's ``tls_domain``, case-insensitive. Empty entries and absurdly
    long ones are dropped.
    """
    out: set[str] = set()
    for raw in domains:
        text = raw.strip().lower().rstrip(".")
        if text and len(text) <= _MAX_DOMAIN_CHARS:
            out.add(text)
    return frozenset(out)


def clamp_expiry(ts: int) -> int:
    """``ts`` limited to the instants :func:`~mtpanel.timeutil.to_telemt_rfc3339` can print."""
    return min(max(ts, MIN_EXPIRY), MAX_EXPIRY)


def clamp_count(value: int) -> int:
    """A node-supplied counter limited to the SQLite integer range (telemt counts in ``u64``)."""
    return min(max(value, 0), SQLITE_INT_MAX)


def clamp_octets(value: int) -> int:
    """``total_octets`` limited to the SQLite integer range (telemt counts in ``u64``)."""
    return clamp_count(value)


# ---------------------------------------------------------------------------
# Observation: UserInfo -> obs_* columns and Observed
# ---------------------------------------------------------------------------


def _limits_of(info: UserInfo) -> Limits:
    values: dict[str, Any] = {
        "max_tcp_conns": info.max_tcp_conns,
        "data_quota_bytes": info.data_quota_bytes,
        "rate_limit_up_bps": info.rate_limit_up_bps,
        "rate_limit_down_bps": info.rate_limit_down_bps,
        "max_unique_ips": info.max_unique_ips,
    }
    try:
        return Limits(user_ad_tag=info.user_ad_tag, **values)
    except ValueError:
        return Limits(user_ad_tag=_PLACEHOLDER_AD_TAG, **values)


@dataclass(frozen=True, slots=True)
class ObservedUser:
    """One user of a node's ``GET /v1/users`` listing in the form the panel stores.

    ``expires_at`` is :func:`clamp_expiry`-limited, ``secret_fp`` is ``None`` when the secret
    cannot be read from the links (unknown, never "different"), ``limits_hash`` is the hash the
    desired side computes too. ``current_connections`` / ``total_octets`` feed the full poll's
    runtime facts and the traffic deltas.
    """

    username: str
    enabled: bool
    in_runtime: bool
    expires_at: int | None
    secret_fp: str | None
    limits: Limits
    limits_hash: str
    current_connections: int
    total_octets: int

    def to_observed(self) -> Observed:
        """The classifier's view (a present user with known limit values)."""
        return Observed.from_limits(
            enabled=self.enabled,
            expiration=self.expires_at,
            secret_fp=self.secret_fp,
            limits=self.limits,
            in_runtime=self.in_runtime,
        )


def observed_user(info: UserInfo, tls_domain: str | None = None) -> ObservedUser:
    """Map a telemt ``UserInfo`` (see the module docstring for the odd-value rules).

    ``tls_domain`` (the node's own domain) makes the secret come from the links of that domain
    when the node serves several.
    """
    expires = info.expires_at
    limits = _limits_of(info)
    return ObservedUser(
        username=info.username,
        enabled=info.enabled,
        in_runtime=info.in_runtime,
        expires_at=None if expires is None else clamp_expiry(expires),
        secret_fp=info.observed_secret_fp(tls_domain),
        limits=limits,
        limits_hash=limits_hash(limits),
        current_connections=clamp_count(info.current_connections),
        total_octets=clamp_octets(info.total_octets),
    )


@dataclass(frozen=True, slots=True)
class ObsRow:
    """The ``node_user_state.obs_*`` values of one user on one node.

    ``present=False`` is the "the panel wants the user, the node lacks it" row: not enabled, no
    expiry, no secret, the null-limits hash, not in the runtime (``Observed.absent()``).
    """

    user_id: int
    present: bool
    enabled: bool
    expires_at: int | None
    secret_fp: str | None
    limits_hash: str
    in_runtime: bool
    not_in_runtime_since: int | None


def obs_row_present(
    user_id: int, obs: ObservedUser, previous_not_in_runtime_since: int | None, now: int
) -> ObsRow:
    """The row of a user that is on the node.

    ``not_in_runtime_since`` starts at ``now`` when the user is not in the runtime yet, keeps its
    value while it stays out (so two consecutive full polls can raise ``node_runtime_lag``) and is
    cleared once the runtime has the user.
    """
    since: int | None = None
    if not obs.in_runtime:
        since = previous_not_in_runtime_since if previous_not_in_runtime_since is not None else now
    return ObsRow(
        user_id=user_id,
        present=True,
        enabled=obs.enabled,
        expires_at=obs.expires_at,
        secret_fp=obs.secret_fp,
        limits_hash=obs.limits_hash,
        in_runtime=obs.in_runtime,
        not_in_runtime_since=since,
    )


def obs_row_absent(user_id: int) -> ObsRow:
    """The row of a panel user that is not in the node's listing."""
    return ObsRow(
        user_id=user_id,
        present=False,
        enabled=False,
        expires_at=None,
        secret_fp=None,
        limits_hash=NULL_LIMITS_HASH,
        in_runtime=False,
        not_in_runtime_since=None,
    )


# ---------------------------------------------------------------------------
# Classification (design 5.5, 12.2)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PanelUser:
    """The columns of a panel user that the desired state needs (the secret stays out of repr)."""

    id: int
    username: str
    status: str
    expires_at: int | None
    secret: str = field(repr=False)
    is_system: bool


def desired_by_name(
    users: Iterable[PanelUser], node_status: str, now: int
) -> tuple[dict[str, Desired], frozenset[str]]:
    """The desired state of every panel user on a node, by name, and the names that were skipped.

    A user whose stored data is invalid (:class:`ValueError` from the snapshot: a secret that is
    not 32 hex digits, an expiry outside years 1..9999) is skipped and reported, never fatal.
    """
    wanted: dict[str, Desired] = {}
    skipped: set[str] = set()
    for user in users:
        try:
            snapshot = Snapshot(
                status=user.status,
                expires_at=user.expires_at,
                secret=user.secret,
                is_system=user.is_system,
                node_status=node_status,
            )
            wanted[user.username] = desired(snapshot, now)
        except ValueError:
            skipped.add(user.username)
    return wanted, frozenset(skipped)


@dataclass(frozen=True, slots=True)
class ClassifyOutcome:
    """The classification of one node: the discrepancies and what could not be judged.

    ``unknown_users`` counts the node's users that are no panel user (``_probe`` excepted);
    ``skipped`` are panel users that were left out because their stored data is invalid.
    """

    discrepancies: tuple[Discrepancy, ...]
    unknown_users: int
    skipped: frozenset[str] = frozenset()


def classify_node(
    panel_users: Iterable[PanelUser],
    listing: Mapping[str, ObservedUser],
    node_status: str,
    now: int,
) -> ClassifyOutcome:
    """Desired-versus-observed classification of one node (``domain.classify.classify``).

    ``panel_users`` are *all* panel users (system user and tombstones included); ``listing`` is
    the node's whole ``GET /v1/users`` by name. Pure and deterministic.
    """
    wanted, skipped = desired_by_name(panel_users, node_status, now)
    observed = {name: obs.to_observed() for name, obs in listing.items() if name not in skipped}
    found = classify(wanted, observed, PROBE_USERNAME, now=now)
    unknown = sum(1 for name in observed if name not in wanted and name != PROBE_USERNAME)
    return ClassifyOutcome(discrepancies=tuple(found), unknown_users=unknown, skipped=skipped)


def build_observation_summary(
    at: int, discrepancies: Iterable[Discrepancy], unknown_users: int
) -> dict[str, Any]:
    """The value stored under ``settings['observe.node.<id>']`` (read by the observe report).

    ``{"at": epoch, "counts": {class: n}, "samples": {class: [usernames]}, "unknown_users": n}``:
    ``counts`` has an entry for every class (zero included), ``samples`` only the classes that
    occurred, with at most :data:`SAMPLE_LIMIT` user names each, in the classifier's order (user
    name, then class). It contains user names and counts only: no secret, fingerprint or link.
    """
    counts = dict.fromkeys((c.value for c in DiscrepancyClass), 0)
    samples: dict[str, list[str]] = {}
    for item in discrepancies:
        kind = item.kind.value
        counts[kind] += 1
        bucket = samples.setdefault(kind, [])
        if len(bucket) < SAMPLE_LIMIT:
            bucket.append(sample_name(item.username))
    return {"at": at, "counts": counts, "samples": samples, "unknown_users": unknown_users}


def sample_name(username: str) -> str:
    """A user name as the summary lists it: printable characters only, at most 64 of them.

    Panel users have valid telemt names (``[A-Za-z0-9_.-]{1,64}``) and pass unchanged. The name of
    an *unknown* user comes from the node and can be anything (10 000 characters, control
    characters, bidi overrides); it is cut (with an ellipsis) so the stored JSON stays small and
    can be shown safely.
    """
    cleaned = "".join(ch if ch.isprintable() else "?" for ch in username)
    if len(cleaned) <= MAX_SAMPLE_CHARS:
        return cleaned
    return cleaned[: MAX_SAMPLE_CHARS - 1] + "\u2026"


def dump_summary(summary: Mapping[str, Any]) -> str:
    """Compact, key-sorted JSON text of a summary."""
    return json.dumps(summary, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
