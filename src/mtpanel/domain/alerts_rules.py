"""Alert rules (design 9.4): pure functions from plain data to :class:`Finding` objects.

Nothing here touches the database, a clock or the network. The worker gathers the facts of one
evaluation round into a :class:`RuleInput` (plain frozen dataclasses, no ORM objects), calls
:func:`run_rules` and hands the result to :mod:`mtpanel.domain.alerts`, which owns the persistent
lifecycle (``pending`` -> ``firing`` -> ``resolved``), the notifications, ack and mute.

What a rule says
----------------
A rule is ``(RuleInput, Thresholds) -> list[Finding]`` and emits **one finding per subject it
judged**, whether the verdict is bad or good, so that the lifecycle can also *clear* alerts. The
verdict has three values:

* **met** (``condition_met=True``): the problem is present now;
* **clear** (``condition_met=False``, ``undecided=False``): the subject was judged and is fine;
* **undecided** (``undecided=True``): the data does not allow a verdict (a poll failed and the
  value is unknown, the value sits in the dead band of a hysteresis, a rollout is running). An
  open alert is neither raised nor cleared by it.

The remaining fields tell the lifecycle *how long* things must hold:

* ``pending_for_s``: the condition must have held this long (first observation to now) before
  the alert fires ("for more than 5 min"); ``0`` fires at once. The comparison is ``>=``.
* ``clear_checks`` / ``clear_after_s``: a firing alert resolves after this many consecutive
  clear checks (2 by default, design 9.4 "ok_streak") **and** once the condition has not been seen
  for this many seconds ("ready for 2 min", "1 h without repeats").
* ``suppress`` is set by :func:`run_rules` (not by the rules) for findings about a node that is
  ``paused`` or inside ``maintenance_until``: the lifecycle freezes such alerts (design 9.4
  "Node pause").

Subject keys
------------
``alerts.subject_key`` is ``node:<id>`` for a node, ``entry:<id>`` for an entry point,
``user:<id>`` for a user and ``host`` for the control VM itself (disk, WAL, backups, outbox).
Together with the rule name it is the identity of an alert (``ux_alert_open``).

Thresholds are the defaults of design 9.4; the ``settings`` table can override them through
:meth:`Thresholds.from_values` (keys ``alerts.*``). Titles and details are Russian, short and free
of secrets: they carry node names, user names, versions and numbers, never a secret, a link, a
token or the text of an error from a node.

``details`` is **display data**: the admin messages print it as ``label: value`` lines in the order
given (``domain/outbox.py``), so the keys are Russian labels and the values are numbers or short
ready-made strings (decimal comma, units, MSK times, ``None`` for "unknown", which the message
leaves out). It is not an API: nothing parses it back.

M2 subset
---------
``node_api_down``, ``node_unreachable``, ``node_not_ready``, ``node_full_poll_failing``,
``node_clock_skew``,
``device_over``, ``proxy_protocol_misconfig``, ``entry_sni_missing``, ``node_conn_capacity``,
``version_drift``, ``backup_failed``, ``backup_stale``, ``disk_low``, ``db_wal_large`` and
``notify_failed``.

M3 sync rules (design 5.5, 5.6, 9.4, 12.3)
------------------------------------------
``sync_paused_mass_change`` (critical), ``panel_clock_skew`` (critical), ``sync_error`` (warning),
``node_drift`` (info), ``node_unknown_users`` (warning), ``node_api_auth`` (critical),
``node_not_writable`` (critical), ``node_runtime_lag`` (warning) and ``secret_unobservable``
(warning). Their facts are the sync
columns of :class:`NodeFacts` (gathered by the alerting loop from ``nodes``, ``node_user_state``,
the observe summary and ``settings['managed.switch.<id>']``) and :class:`SyncState` (global pause,
restore safe mode and the panel clock guard from ``domain.sync_runtime.sync_facts``). A fact that is
``None`` means "unknown" and makes the verdict undecided: an open alert is neither raised nor
cleared by it. Facts that come from a full poll are only trusted while the poll is younger than
``full_poll_stale_after_s``.
"""

from __future__ import annotations

import math
import re
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass, replace
from enum import StrEnum
from types import MappingProxyType
from typing import Any, Final

from mtpanel.db.enums import AlertSeverity, EntryKind, NodeStatus
from mtpanel.i18n.ru import count_ru, format_bytes_ru, format_dt_msk, plural_ru

__all__ = [
    "ALL_RULES",
    "DEFAULT_CLEAR_CHECKS",
    "DEFAULT_THRESHOLDS",
    "EXPIRY_GRACE_S",
    "HOST_RULES",
    "HOST_SUBJECT",
    "NO_NOTIFY_RULES",
    "RULES",
    "SETTING_KEYS",
    "DeviceEpisode",
    "EntryFacts",
    "ExpiredUserFact",
    "Finding",
    "HostFacts",
    "NodeFacts",
    "Rule",
    "RuleInput",
    "RuleName",
    "RuleRun",
    "SuppressReason",
    "SyncState",
    "Thresholds",
    "entry_subject",
    "is_valid_subject_key",
    "node_subject",
    "parse_subject_key",
    "rule_notifies",
    "run_rules",
    "severity_rank",
    "user_subject",
]

#: Consecutive clear checks that resolve an alert unless a rule says otherwise (design 9.4).
DEFAULT_CLEAR_CHECKS: Final = 2

#: ``alerts.subject_key`` of the control VM itself.
HOST_SUBJECT: Final = "host"

_SUBJECT_RE: Final = re.compile(r"(?:host|(?:node|entry|user):[1-9][0-9]{0,17})")
_RULE_RE: Final = re.compile(r"[a-z][a-z0-9_]{0,63}")
_MAX_TITLE_CHARS: Final = 300
_SHORT: Final = 64  # longest free text (version, label, user name) copied into a title

_SEVERITY_RANK: Final = {
    AlertSeverity.INFO.value: 0,
    AlertSeverity.WARNING.value: 1,
    AlertSeverity.CRITICAL.value: 2,
}


def severity_rank(severity: AlertSeverity | str) -> int:
    """``info`` < ``warning`` < ``critical`` as 0, 1, 2 (``ValueError`` for anything else)."""
    key = severity.value if isinstance(severity, AlertSeverity) else severity
    try:
        return _SEVERITY_RANK[key]
    except KeyError:
        raise ValueError(f"unknown alert severity: {severity!r}") from None


# ---------------------------------------------------------------------------
# Names and subjects
# ---------------------------------------------------------------------------


class RuleName(StrEnum):
    """``alerts.rule`` of the M2 rules (the column is free text; later milestones add more)."""

    NODE_API_DOWN = "node_api_down"
    NODE_UNREACHABLE = "node_unreachable"
    NODE_NOT_READY = "node_not_ready"
    NODE_FULL_POLL_FAILING = "node_full_poll_failing"
    NODE_CLOCK_SKEW = "node_clock_skew"
    DEVICE_OVER = "device_over"
    PROXY_PROTOCOL_MISCONFIG = "proxy_protocol_misconfig"
    ENTRY_SNI_MISSING = "entry_sni_missing"
    NODE_CONN_CAPACITY = "node_conn_capacity"
    VERSION_DRIFT = "version_drift"
    BACKUP_FAILED = "backup_failed"
    BACKUP_STALE = "backup_stale"
    DISK_LOW = "disk_low"
    DB_WAL_LARGE = "db_wal_large"
    NOTIFY_FAILED = "notify_failed"
    EXPIRY_NOT_ENFORCED = "expiry_not_enforced"
    SYNC_PAUSED_MASS_CHANGE = "sync_paused_mass_change"
    PANEL_CLOCK_SKEW = "panel_clock_skew"
    SYNC_ERROR = "sync_error"
    NODE_DRIFT = "node_drift"
    NODE_NOT_WRITABLE = "node_not_writable"
    NODE_UNKNOWN_USERS = "node_unknown_users"
    NODE_API_AUTH = "node_api_auth"
    NODE_RUNTIME_LAG = "node_runtime_lag"
    SECRET_UNOBSERVABLE = "secret_unobservable"  # noqa: S105 (a rule name, not a password)


#: Rules that judge facts about the control VM and need :attr:`RuleInput.host`.
HOST_RULES: Final = frozenset(
    {
        RuleName.BACKUP_FAILED.value,
        RuleName.BACKUP_STALE.value,
        RuleName.DISK_LOW.value,
        RuleName.DB_WAL_LARGE.value,
        RuleName.NOTIFY_FAILED.value,
    }
)

#: Rules whose alert row is bookkeeping only: the admin is told by a dedicated message instead
#: (``device_over`` is announced by ``admin.device_over`` with the keys ``devover:{id}`` and
#: ``devover:{id}:max:{n}``, design 8.2), so the alert engine must not send a second one.
NO_NOTIFY_RULES: Final = frozenset({RuleName.DEVICE_OVER.value})


def rule_notifies(rule: str) -> bool:
    """False for rules whose messages are sent by a dedicated path (see :data:`NO_NOTIFY_RULES`)."""
    return rule not in NO_NOTIFY_RULES


def node_subject(node_id: int) -> str:
    """``node:<id>``."""
    return f"node:{node_id}"


def entry_subject(entry_id: int) -> str:
    """``entry:<id>``."""
    return f"entry:{entry_id}"


def user_subject(user_id: int) -> str:
    """``user:<id>``."""
    return f"user:{user_id}"


def is_valid_subject_key(key: object) -> bool:
    """True for ``host`` and ``node:<id>`` / ``entry:<id>`` / ``user:<id>`` with a positive id."""
    return isinstance(key, str) and _SUBJECT_RE.fullmatch(key) is not None


def parse_subject_key(key: str) -> tuple[str, int | None]:
    """``'node:3'`` -> ``('node', 3)``; ``'host'`` -> ``('host', None)``.

    Raises ``ValueError`` for a key that breaks the convention.
    """
    if not is_valid_subject_key(key):
        raise ValueError(f"invalid alert subject key: {key!r}")
    if key == HOST_SUBJECT:
        return HOST_SUBJECT, None
    kind, _, raw = key.partition(":")
    return kind, int(raw)


class SuppressReason(StrEnum):
    """Why the lifecycle must not touch the alerts of a subject (design 9.4, "Node pause")."""

    PAUSED = "paused"
    MAINTENANCE = "maintenance"


# ---------------------------------------------------------------------------
# Finding
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Finding:
    """One rule's verdict about one subject (see the module docstring for the fields).

    ``details`` is a flat, JSON-friendly mapping stored as ``alerts.details_json``;
    ``node_id`` names the node the subject belongs to (used for suppression).
    """

    rule: str
    subject_key: str
    severity: AlertSeverity
    title_ru: str
    details: Mapping[str, Any]
    condition_met: bool
    pending_for_s: int = 0
    clear_checks: int = DEFAULT_CLEAR_CHECKS
    clear_after_s: int = 0
    undecided: bool = False
    node_id: int | None = None
    suppress: SuppressReason | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.rule, str) or _RULE_RE.fullmatch(self.rule) is None:
            raise ValueError(f"invalid alert rule name: {self.rule!r}")
        if not is_valid_subject_key(self.subject_key):
            raise ValueError(f"invalid alert subject key: {self.subject_key!r}")
        if not isinstance(self.severity, AlertSeverity):
            raise ValueError(f"severity must be an AlertSeverity, got {self.severity!r}")
        if not isinstance(self.title_ru, str) or not self.title_ru.strip():
            raise ValueError("the alert title must be a non-empty string")
        if len(self.title_ru) > _MAX_TITLE_CHARS:
            raise ValueError(f"the alert title is longer than {_MAX_TITLE_CHARS} characters")
        if not isinstance(self.details, Mapping) or not all(
            isinstance(key, str) for key in self.details
        ):
            raise ValueError("details must be a mapping with string keys")
        if self.condition_met and self.undecided:
            raise ValueError("a finding cannot be both met and undecided")
        for name, minimum in (("pending_for_s", 0), ("clear_checks", 1), ("clear_after_s", 0)):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
                raise ValueError(f"{name} must be an integer >= {minimum}, got {value!r}")
        if self.node_id is not None and (
            isinstance(self.node_id, bool) or not isinstance(self.node_id, int)
        ):
            raise ValueError("node_id must be an integer or None")


# ---------------------------------------------------------------------------
# Thresholds
# ---------------------------------------------------------------------------

#: The ``settings`` keys of the ``alerts.*`` family and the :class:`Thresholds` field each fills.
SETTING_KEYS: Final = {
    "alerts.api_down_polls": "api_down_polls",
    "alerts.unreachable_polls": "unreachable_polls",
    "alerts.not_ready_after_s": "not_ready_after_s",
    "alerts.not_ready_clear_s": "not_ready_clear_s",
    "alerts.full_poll_stale_after_s": "full_poll_stale_after_s",
    "alerts.clock_skew_warn_s": "clock_skew_warn_s",
    "alerts.clock_skew_crit_s": "clock_skew_crit_s",
    "alerts.clock_skew_clear_s": "clock_skew_clear_s",
    "alerts.conn_capacity_pct": "conn_capacity_pct",
    "alerts.conn_capacity_clear_pct": "conn_capacity_clear_pct",
    "alerts.version_drift_after_s": "version_drift_after_s",
    "alerts.backup_stale_after_s": "backup_stale_after_s",
    "alerts.disk_low_pct": "disk_low_pct",
    "alerts.wal_large_bytes": "wal_large_bytes",
    "alerts.proxy_protocol_clear_s": "proxy_protocol_clear_s",
    "alerts.clear_checks": "clear_checks",
}

_FLOAT_FIELDS: Final = frozenset({"clock_skew_warn_s", "clock_skew_crit_s", "clock_skew_clear_s"})


def _check_number(name: str, value: object, *, minimum: float, integer: bool) -> float | int:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise ValueError(f"{name} must be a number, got {value!r}")
    if integer and not isinstance(value, int):
        raise ValueError(f"{name} must be an integer, got {value!r}")
    if not math.isfinite(value) or value < minimum:
        raise ValueError(f"{name} must be at least {minimum}, got {value!r}")
    return value


@dataclass(frozen=True, slots=True)
class Thresholds:
    """Rule thresholds; the defaults are the numbers of design 9.4. Validated on construction.

    Time values are seconds, ``*_pct`` are whole percents, sizes are bytes. Comparisons are
    strict ("> 80 %", "< 15 %") exactly as the design table states them.
    """

    api_down_polls: int = 3
    unreachable_polls: int = 3
    not_ready_after_s: int = 300
    not_ready_clear_s: int = 120
    full_poll_stale_after_s: int = 900
    clock_skew_warn_s: float = 10
    clock_skew_crit_s: float = 60
    clock_skew_clear_s: float = 5
    conn_capacity_pct: int = 80
    conn_capacity_clear_pct: int = 70
    version_drift_after_s: int = 600
    backup_stale_after_s: int = 3 * 3600
    disk_low_pct: int = 15
    wal_large_bytes: int = 256 * 1024 * 1024
    proxy_protocol_clear_s: int = 3600
    clear_checks: int = DEFAULT_CLEAR_CHECKS

    def __post_init__(self) -> None:
        minimums = {
            "api_down_polls": 1,
            "unreachable_polls": 1,
            "not_ready_after_s": 0,
            "not_ready_clear_s": 0,
            "full_poll_stale_after_s": 1,
            "clock_skew_warn_s": 0,
            "clock_skew_crit_s": 0,
            "clock_skew_clear_s": 0,
            "conn_capacity_pct": 1,
            "conn_capacity_clear_pct": 0,
            "version_drift_after_s": 0,
            "backup_stale_after_s": 0,
            "disk_low_pct": 1,
            "wal_large_bytes": 1,
            "proxy_protocol_clear_s": 0,
            "clear_checks": 1,
        }
        for name, minimum in minimums.items():
            _check_number(
                name, getattr(self, name), minimum=minimum, integer=name not in _FLOAT_FIELDS
            )
        if not self.clock_skew_clear_s < self.clock_skew_warn_s < self.clock_skew_crit_s:
            raise ValueError("clock skew thresholds must satisfy clear < warn < crit")
        if not self.conn_capacity_clear_pct < self.conn_capacity_pct <= 100:
            raise ValueError("conn_capacity_clear_pct must be below conn_capacity_pct (<= 100)")
        if self.disk_low_pct > 100:
            raise ValueError("disk_low_pct must be at most 100")

    @classmethod
    def from_values(cls, values: Mapping[str, object]) -> Thresholds:
        """Build from decoded ``settings`` values keyed by ``alerts.*`` (missing = default).

        Raises ``ValueError`` naming the key for an invalid value or an inconsistent set.
        """
        fields: dict[str, Any] = {}
        for key, name in SETTING_KEYS.items():
            if key in values:
                try:
                    fields[name] = _check_number(
                        name, values[key], minimum=0, integer=name not in _FLOAT_FIELDS
                    )
                except ValueError as exc:
                    raise ValueError(f"invalid setting {key}: {exc}") from None
        try:
            return cls(**fields)
        except ValueError as exc:
            raise ValueError(f"invalid alerts.* settings: {exc}") from None


DEFAULT_THRESHOLDS: Final = Thresholds()


# ---------------------------------------------------------------------------
# Input facts
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class NodeFacts:
    """What the worker knows about one node at this round (all optional values may be unknown).

    ``fast_fail_streak`` is ``nodes.fast_fail_streak`` (consecutive failed fast polls);
    ``ssh_reachable`` is the result of the TCP connect to ``awg_ip:ssh_port`` that is made only
    when the API does not answer (``None``: not tested); ``ready`` is ``/v1/health/ready``
    (``None``: unknown); ``clock_skew_s`` is signed (``process_started_at + uptime - now``);
    ``connections`` is the number of client connections open on the node right now (the sum of
    the users' ``current_connections``); ``censorship_domains`` are the node's configured fake-TLS
    domains (``None``: not fetched yet); ``mirror_ips_seen`` are the ``mirror_source_ip`` values of
    registered mirrors that showed up among this node's active IPs in this round (``None``:
    the active-IP poll failed).
    """

    node_id: int
    name: str
    status: str
    maintenance_until: int | None = None
    fast_fail_streak: int = 0
    ssh_reachable: bool | None = None
    ready: bool | None = None
    version: str | None = None
    clock_skew_s: float | None = None
    connections: int | None = None
    max_connections: int | None = None
    censorship_domains: frozenset[str] | None = None
    mirror_ips_seen: frozenset[str] | None = frozenset()
    full_poll_ok_at: int | None = None
    full_poll_error: str | None = None
    # --- sync facts (M3); ``None`` is "unknown" ---
    #: ``nodes.mode`` (``observe`` / ``managed``).
    mode: str | None = None
    #: ``nodes.last_poll_error`` token (``auth``, ``timeout``..., possibly ``full:``-prefixed).
    poll_error: str | None = None
    #: The node rejected the API credential (a poll or a sync call answered 401/403).
    auth_rejected: bool | None = None
    sync_paused: bool = False
    sync_paused_reason: str | None = None
    #: Pairs whose sync failed for good (400, 409 after retries, not converged); ``None``: n/a.
    sync_error_pairs: int | None = None
    sync_error_class: str | None = None
    #: The last observe -> managed switch was undone because the write check failed.
    switch_failure: str | None = None
    #: Users re-queued by drift detection in the look-back window, counting only the drift found
    #: after the node's last clean drift check (see ``sync_queue.DRIFT_CLEAN_KEY_PREFIX``).
    drift_pairs: int | None = None
    #: The worker sent this node back to ``observe`` because it refuses writes (a rollback to the
    #: old layout, or a read-only API); ``False``: no such marker; ``None``: unknown.
    not_writable: bool | None = None
    #: Users on the node that the panel does not know (``None``: no fresh observation).
    unknown_users: int | None = None
    unknown_names: tuple[str, ...] = ()
    #: Users not in the runtime in two consecutive full polls.
    runtime_lag_users: int | None = None
    #: Present users whose secret cannot be read from the node's links.
    secret_unobservable_users: int | None = None


@dataclass(frozen=True, slots=True)
class SyncState:
    """Process-wide sync facts (global pause, restore safe mode, the panel clock guard).

    ``clock_ahead_s`` is how far the panel clock runs ahead of the median node clock (``None``: no
    node reported a skew).
    """

    global_paused: bool = False
    safe_mode: bool = False
    clock_suspended: bool = False
    clock_ahead_s: float | None = None
    clock_nodes_used: int = 0


@dataclass(frozen=True, slots=True)
class EntryFacts:
    """A live (not retired) entry point of a node."""

    entry_id: int
    node_id: int
    kind: str
    label: str
    host: str
    tls_domain: str
    mirror_source_ip: str | None = None


@dataclass(frozen=True, slots=True)
class DeviceEpisode:
    """A device-overage episode (design 6.3.6): open while ``ended_at`` is ``None``."""

    user_id: int
    username: str
    started_at: int
    allowed: int
    max_sustained: int
    ended_at: int | None = None
    #: ``devices.sustain_minutes``: how long a device count must hold to count as "sustained".
    sustain_minutes: int = 10


@dataclass(frozen=True, slots=True)
class ExpiredUserFact:
    """A user whose expiry has passed and who may still be served by an active managed node.

    One fact per ``(node, user)`` pair that shows ``obs_enabled = 1`` in ``node_user_state`` or has
    a recently seen IP on the node (``active_ips`` counts such presence rows). ``node_enabled`` is
    the observed ``enabled`` flag (``None``: unknown). Built by the worker; never holds a secret.
    """

    node_id: int
    user_id: int
    username: str
    expires_at: int
    node_enabled: bool | None = None
    active_ips: int = 0


@dataclass(frozen=True, slots=True)
class HostFacts:
    """Facts about the control VM (design 9.1 ``hostinfo``).

    ``last_backup_status`` is the status (``ok`` / ``failed``) of the most recent *finished*
    backup. ``last_backup_uploaded_at`` is the last successful off-site upload (read from the
    uploader's ``last.json``); ``backup_baseline_at`` is when uploads started to be expected, used
    only while nothing has ever been uploaded. ``failed_notifications`` counts notifications that
    ended in ``failed`` within the caller's look-back window.
    """

    disk_total_bytes: int | None = None
    disk_free_bytes: int | None = None
    wal_bytes: int | None = None
    backup_upload_enabled: bool = True
    last_backup_uploaded_at: int | None = None
    backup_baseline_at: int | None = None
    last_backup_status: str | None = None
    last_backup_kind: str | None = None
    last_backup_finished_at: int | None = None
    failed_notifications: int | None = None


@dataclass(frozen=True, slots=True)
class RuleInput:
    """Everything the rules of one evaluation round may look at; ``now`` is epoch seconds.

    ``pinned_version`` is ``settings.telemt.pinned_version``; ``rollout_active`` is true while a
    rollout is running or halted (versions differ on purpose then).
    """

    now: int
    nodes: tuple[NodeFacts, ...] = ()
    entry_points: tuple[EntryFacts, ...] = ()
    device_episodes: tuple[DeviceEpisode, ...] = ()
    host: HostFacts | None = None
    pinned_version: str | None = None
    rollout_active: bool = False
    expired_users: tuple[ExpiredUserFact, ...] = ()
    sync: SyncState | None = None


type Rule = Callable[[RuleInput, Thresholds], list[Finding]]

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_MONITORED: Final = frozenset(
    {NodeStatus.ACTIVE.value, NodeStatus.ERROR.value, NodeStatus.PAUSED.value}
)


def _short(text: str, limit: int = _SHORT) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _decimal(value: float, digits: int = 1) -> str:
    """``12.5`` -> ``'12,5'`` (Russian decimal comma)."""
    return f"{value:.{digits}f}".replace(".", ",")


def _percent(value: float) -> str:
    """``85.04`` -> ``'85,0 %'`` (comma, one decimal, a plain space before the sign)."""
    return f"{_decimal(value)} %"


def _word(flag: bool | None, yes: str, no: str) -> str | None:
    """A Russian word for a tri-state fact; ``None`` (unknown) stays ``None`` and is not shown."""
    if flag is None:
        return None
    return yes if flag else no


#: ``backups.kind`` as the admin reads it.
_BACKUP_KINDS_RU: Final = {
    "hourly": "почасовая",
    "daily": "ежедневная",
    "pre_upgrade": "перед обновлением",
    "hostconf": "настройки сервера",
}


def _monitored_nodes(inp: RuleInput) -> list[NodeFacts]:
    """Nodes that take part in monitoring (``new``, ``provisioning`` and ``removed`` do not)."""
    return sorted((n for n in inp.nodes if n.status in _MONITORED), key=lambda n: n.node_id)


def _node_title(node: NodeFacts) -> str:
    return f"Узел «{_short(node.name)}»"


def _finding(
    rule: RuleName,
    subject: str,
    severity: AlertSeverity,
    title: str,
    details: Mapping[str, Any],
    *,
    met: bool,
    undecided: bool = False,
    pending_for_s: int = 0,
    clear_checks: int = DEFAULT_CLEAR_CHECKS,
    clear_after_s: int = 0,
    node_id: int | None = None,
) -> Finding:
    return Finding(
        rule=rule.value,
        subject_key=subject,
        severity=severity,
        title_ru=title,
        details=details,
        condition_met=met,
        pending_for_s=pending_for_s,
        clear_checks=clear_checks,
        clear_after_s=clear_after_s,
        undecided=undecided and not met,
        node_id=node_id,
    )


def _norm_domain(domain: str) -> str:
    return domain.strip().rstrip(".").lower()


def _norm_version(version: str) -> str:
    text = version.strip()
    return text[1:] if text[:1] in {"v", "V"} else text


# ---------------------------------------------------------------------------
# Node rules
# ---------------------------------------------------------------------------


def node_api_down(inp: RuleInput, th: Thresholds) -> list[Finding]:
    """3 consecutive failed fast polls: critical; clears after 2 successful ones.

    ``fast_fail_streak`` 1..2 is undecided: the node is failing but not yet "down", and a failed
    poll must never count as a clearing success.
    """
    out: list[Finding] = []
    for node in _monitored_nodes(inp):
        streak = node.fast_fail_streak
        met = streak >= th.api_down_polls
        title = f"{_node_title(node)}: API telemt не отвечает"
        if met:
            title += f" ({count_ru(streak, 'опрос', 'опроса', 'опросов')} подряд)"
        out.append(
            _finding(
                RuleName.NODE_API_DOWN,
                node_subject(node.node_id),
                AlertSeverity.CRITICAL,
                title,
                {
                    "Узел": _short(node.name),
                    "Опросов подряд без ответа": streak,
                    "SSH": _word(node.ssh_reachable, "доступен", "недоступен"),
                },
                met=met,
                undecided=streak > 0,
                clear_checks=th.clear_checks,
                node_id=node.node_id,
            )
        )
    return out


def node_unreachable(inp: RuleInput, th: Thresholds) -> list[Finding]:
    """The API and ``TCP:22`` over the tunnel both unavailable: critical; clears on any response.

    "Both unavailable" is judged over the same number of consecutive failed polls as
    ``node_api_down``: one lost packet in the tunnel must not raise a critical alert. Any answer
    (the API polled fine, or the SSH port connected) clears at once.
    """
    out: list[Finding] = []
    for node in _monitored_nodes(inp):
        streak = node.fast_fail_streak
        met = streak >= th.unreachable_polls and node.ssh_reachable is False
        answered = streak == 0 or node.ssh_reachable is True
        out.append(
            _finding(
                RuleName.NODE_UNREACHABLE,
                node_subject(node.node_id),
                AlertSeverity.CRITICAL,
                f"{_node_title(node)} недоступен: не отвечают ни API, ни SSH",
                {
                    "Узел": _short(node.name),
                    "Опросов подряд без ответа": streak,
                    "SSH": _word(node.ssh_reachable, "доступен", "недоступен"),
                },
                met=met,
                undecided=not answered,
                clear_checks=1,
                node_id=node.node_id,
            )
        )
    return out


def node_not_ready(inp: RuleInput, th: Thresholds) -> list[Finding]:
    """``ready=false`` for more than 5 min: warning; clears after being ready for 2 min."""
    out: list[Finding] = []
    for node in _monitored_nodes(inp):
        out.append(
            _finding(
                RuleName.NODE_NOT_READY,
                node_subject(node.node_id),
                AlertSeverity.WARNING,
                f"{_node_title(node)}: telemt не готов принимать соединения",
                {
                    "Узел": _short(node.name),
                    "Готовность": _word(node.ready, "готов", "не готов"),
                },
                met=node.ready is False,
                undecided=node.ready is None,
                pending_for_s=th.not_ready_after_s,
                clear_checks=1,
                clear_after_s=th.not_ready_clear_s,
                node_id=node.node_id,
            )
        )
    return out


def node_full_poll_failing(inp: RuleInput, th: Thresholds) -> list[Finding]:
    """The node answers the fast poll but its full poll has not succeeded for 15 minutes.

    A malformed ``access.toml`` makes ``GET /v1/users`` fail with a permanent 500 while health
    and active IPs stay fine, so device counts look healthy and nothing else notices that the
    observed user state, traffic and drift detection have stopped. Judged only while the fast poll
    works (``fast_fail_streak == 0``): a node that does not answer at all is ``node_api_down``'s.

    ``NodeFacts.full_poll_ok_at`` is the instant of the last successful full poll, or, for a node
    that never had one, the moment it was registered (``None``: unknown, not judged). The
    condition must also hold for a third of the threshold before the alert fires, so a node that
    was paused for a long time does not alarm in the minutes before its first round after resuming.
    """
    out: list[Finding] = []
    for node in _monitored_nodes(inp):
        answering = node.fast_fail_streak == 0
        known = node.full_poll_ok_at is not None
        age = None if node.full_poll_ok_at is None else inp.now - node.full_poll_ok_at
        met = answering and age is not None and age > th.full_poll_stale_after_s
        details: dict[str, Any] = {"Узел": _short(node.name)}
        if age is not None:
            details["Без успешного опроса, мин"] = max(age, 0) // 60
        if node.full_poll_error:
            details["Причина"] = _short(node.full_poll_error)
        out.append(
            _finding(
                RuleName.NODE_FULL_POLL_FAILING,
                node_subject(node.node_id),
                AlertSeverity.WARNING,
                f"{_node_title(node)}: полный опрос не проходит, данные о пользователях устарели",
                details,
                met=met,
                undecided=not (answering and known),
                pending_for_s=th.full_poll_stale_after_s // 3,
                clear_checks=th.clear_checks,
                node_id=node.node_id,
            )
        )
    return out


def node_clock_skew(inp: RuleInput, th: Thresholds) -> list[Finding]:
    """``|skew| > 10 s`` warning, ``> 60 s`` critical; clears below 5 s.

    Between 5 s and 10 s (inclusive) the verdict is undecided: an open alert stays, a closed one
    is not opened. A missing or non-finite skew is undecided too.
    """
    out: list[Finding] = []
    for node in _monitored_nodes(inp):
        reported = node.clock_skew_s
        skew = reported if reported is not None and math.isfinite(reported) else None
        magnitude = 0.0 if skew is None else abs(skew)
        severity = AlertSeverity.WARNING
        met = False
        clear = False
        if skew is not None:
            if magnitude > th.clock_skew_crit_s:
                met, severity = True, AlertSeverity.CRITICAL
            elif magnitude > th.clock_skew_warn_s:
                met = True
            elif magnitude < th.clock_skew_clear_s:
                clear = True
        title = f"{_node_title(node)}: часы расходятся с панелью"
        if met:
            title += f" на {_decimal(magnitude)} с"
        out.append(
            _finding(
                RuleName.NODE_CLOCK_SKEW,
                node_subject(node.node_id),
                severity,
                title,
                {
                    "Узел": _short(node.name),
                    "Расхождение часов (узел минус панель)": (
                        None if skew is None else f"{skew:+.1f} с".replace(".", ",")
                    ),
                },
                met=met,
                undecided=not met and not clear,
                clear_checks=th.clear_checks,
                node_id=node.node_id,
            )
        )
    return out


def node_conn_capacity(inp: RuleInput, th: Thresholds) -> list[Finding]:
    """More than 80 % of ``max_connections``: warning; clears below 70 % (dead band undecided)."""
    out: list[Finding] = []
    for node in _monitored_nodes(inp):
        used, limit = node.connections, node.max_connections
        known = used is not None and limit is not None and limit > 0 and used >= 0
        met = clear = False
        percent: float | None = None
        if known and used is not None and limit is not None:
            percent = used * 100 / limit
            met = used * 100 > th.conn_capacity_pct * limit  # exact integer arithmetic
            clear = used * 100 < th.conn_capacity_clear_pct * limit
        title = f"{_node_title(node)}: мало свободных соединений"
        if met and percent is not None:
            title = (
                f"{_node_title(node)}: занято {_decimal(percent)} % соединений ({used} из {limit})"
            )
        out.append(
            _finding(
                RuleName.NODE_CONN_CAPACITY,
                node_subject(node.node_id),
                AlertSeverity.WARNING,
                title,
                {
                    "Узел": _short(node.name),
                    "Соединений сейчас": used,
                    "Лимит соединений": limit,
                    "Занято": None if percent is None else _percent(percent),
                },
                met=met,
                undecided=not met and not clear,
                clear_checks=th.clear_checks,
                node_id=node.node_id,
            )
        )
    return out


def version_drift(inp: RuleInput, th: Thresholds) -> list[Finding]:
    """Version differs from the pinned one for more than 10 min outside a rollout: warning.

    A leading ``v`` is ignored. No pinned version means nothing to drift from (clear); an unknown
    node version or a running rollout is undecided.
    """
    out: list[Finding] = []
    pinned = None if inp.pinned_version is None else _norm_version(inp.pinned_version) or None
    for node in _monitored_nodes(inp):
        version = None if node.version is None else _norm_version(node.version) or None
        undecided = pinned is not None and (inp.rollout_active or version is None)
        met = (
            pinned is not None
            and version is not None
            and not inp.rollout_active
            and version != pinned
        )
        title = f"{_node_title(node)}: версия telemt не совпадает с закреплённой"
        if met and version is not None and pinned is not None:
            title = (
                f"{_node_title(node)}: версия telemt {_short(version)}, закреплена {_short(pinned)}"
            )
        out.append(
            _finding(
                RuleName.VERSION_DRIFT,
                node_subject(node.node_id),
                AlertSeverity.WARNING,
                title,
                {
                    "Узел": _short(node.name),
                    "Версия на узле": None if version is None else _short(version),
                    "Закреплённая версия": None if pinned is None else _short(pinned),
                },
                met=met,
                undecided=undecided,
                pending_for_s=th.version_drift_after_s,
                clear_checks=1,
                node_id=node.node_id,
            )
        )
    return out


# ---------------------------------------------------------------------------
# Entry point rules
# ---------------------------------------------------------------------------


def entry_sni_missing(inp: RuleInput, th: Thresholds) -> list[Finding]:
    """An entry point's ``tls_domain`` is not among its node's censorship domains: critical.

    The comparison ignores case and a trailing dot. The domains come from an hourly
    ``GET /v1/config``; until they are known the verdict is undecided. Clears once fixed.
    """
    out: list[Finding] = []
    nodes = {n.node_id: n for n in _monitored_nodes(inp)}
    for entry in sorted(inp.entry_points, key=lambda e: e.entry_id):
        node = nodes.get(entry.node_id)
        if node is None:
            continue
        domains = node.censorship_domains
        missing = domains is not None and _norm_domain(entry.tls_domain) not in {
            _norm_domain(d) for d in domains
        }
        out.append(
            _finding(
                RuleName.ENTRY_SNI_MISSING,
                entry_subject(entry.entry_id),
                AlertSeverity.CRITICAL,
                f"Точка входа «{_short(entry.label)}»: домен {_short(entry.tls_domain)}"
                f" не разрешён на узле «{_short(node.name)}»",
                {
                    "Точка входа": _short(entry.label),
                    "Узел": _short(node.name),
                    "Домен TLS": _short(entry.tls_domain),
                },
                met=missing,
                undecided=domains is None,
                clear_checks=1,
                node_id=node.node_id,
            )
        )
    return out


def proxy_protocol_misconfig(inp: RuleInput, th: Thresholds) -> list[Finding]:
    """A mirror's source IP is among the node's active IPs: warning; clears after 1 h without it.

    Seeing the mirror's own address means the PROXY protocol header is not honoured on that
    mirror, so every client of the mirror looks like one device (design 6.2).
    """
    out: list[Finding] = []
    nodes = {n.node_id: n for n in _monitored_nodes(inp)}
    for entry in sorted(inp.entry_points, key=lambda e: e.entry_id):
        node = nodes.get(entry.node_id)
        if node is None or entry.kind != EntryKind.MIRROR.value or entry.mirror_source_ip is None:
            continue
        seen = node.mirror_ips_seen
        met = seen is not None and entry.mirror_source_ip in seen
        out.append(
            _finding(
                RuleName.PROXY_PROTOCOL_MISCONFIG,
                entry_subject(entry.entry_id),
                AlertSeverity.WARNING,
                f"Зеркало «{_short(entry.label)}» ({_short(entry.host)}): адрес зеркала среди"
                " активных IP, PROXY protocol не работает",
                {
                    "Точка входа": _short(entry.label),
                    "Узел": _short(node.name),
                    "Адрес зеркала": entry.mirror_source_ip,
                },
                met=met,
                undecided=seen is None,
                clear_checks=1,
                clear_after_s=th.proxy_protocol_clear_s,
                node_id=node.node_id,
            )
        )
    return out


# ---------------------------------------------------------------------------
# Device episodes
# ---------------------------------------------------------------------------


def device_over(inp: RuleInput, th: Thresholds) -> list[Finding]:
    """An open device-overage episode: warning; clears when the episode is closed.

    One finding per user: if a user has an open episode the verdict is *met*, whatever closed
    episodes the input also carries. The alert row only mirrors the episode for the UI and the
    digest: the message itself is ``admin.device_over`` (see :data:`NO_NOTIFY_RULES`).
    """
    open_by_user: dict[int, DeviceEpisode] = {}
    closed_by_user: dict[int, DeviceEpisode] = {}
    for episode in inp.device_episodes:
        if episode.ended_at is None:
            current = open_by_user.get(episode.user_id)
            if current is None or episode.started_at > current.started_at:
                open_by_user[episode.user_id] = episode
        else:
            closed_by_user.setdefault(episode.user_id, episode)
    out: list[Finding] = []
    for user_id in sorted(open_by_user.keys() | closed_by_user.keys()):
        episode = open_by_user.get(user_id) or closed_by_user[user_id]
        met = user_id in open_by_user
        name = _short(episode.username)
        devices = plural_ru(episode.max_sustained, "устройство", "устройства", "устройств")
        title = f"Пользователь «{name}»: превышен лимит устройств"
        if met:
            title = (
                f"Пользователь «{name}»: устойчиво {episode.max_sustained} {devices}"
                f" при лимите {episode.allowed}"
            )
        out.append(
            _finding(
                RuleName.DEVICE_OVER,
                user_subject(user_id),
                AlertSeverity.WARNING,
                title,
                {
                    "Пользователь": name,
                    "Лимит устройств": episode.allowed,
                    f"Устройств не менее {episode.sustain_minutes} мин": episode.max_sustained,
                    "С": format_dt_msk(episode.started_at),
                },
                met=met,
                clear_checks=1,
            )
        )
    return out


#: Seconds after ``expires_at`` before a still-open door counts as "not enforced" (design 7.4).
EXPIRY_GRACE_S: Final = 300
_EXPIRY_EXAMPLES: Final = 5


def expiry_not_enforced(inp: RuleInput, th: Thresholds) -> list[Finding]:
    """Expired users still served by an active node: critical, one alert per node (design 7.4).

    A fact offends when at least :data:`EXPIRY_GRACE_S` (5 minutes, inclusive) have passed since
    the user's ``expires_at`` and the node still shows the user enabled (``node_enabled`` true) or
    has seen an IP of the user recently. Only ``active`` nodes are judged. A node whose fast poll
    is failing cannot be judged clear (``undecided``): the numbers are stale. No offender on a
    healthy node is a *clear* verdict. The alert keeps repeating through the normal
    unacknowledged-alert reminders.
    """
    out: list[Finding] = []
    by_node: dict[int, list[ExpiredUserFact]] = {}
    for fact in inp.expired_users:
        if inp.now - fact.expires_at >= EXPIRY_GRACE_S and (
            fact.node_enabled is True or fact.active_ips > 0
        ):
            by_node.setdefault(fact.node_id, []).append(fact)
    for node in sorted(inp.nodes, key=lambda n: n.node_id):
        if node.status != NodeStatus.ACTIVE.value:
            continue
        offenders = sorted(by_node.get(node.node_id, ()), key=lambda f: (f.expires_at, f.user_id))
        met = bool(offenders)
        total = len(offenders)
        enabled = sum(1 for f in offenders if f.node_enabled is True)
        with_ips = sum(1 for f in offenders if f.active_ips > 0)
        title = f"{_node_title(node)}: срок пользователей истёк, а доступ не закрыт"
        if met:
            noun = plural_ru(total, "пользователь", "пользователя", "пользователей")
            title = f"{_node_title(node)}: срок истёк, а доступ не закрыт у {total} {noun}"
        examples = ", ".join(_short(f.username, 32) for f in offenders[:_EXPIRY_EXAMPLES])
        if total > _EXPIRY_EXAMPLES:
            examples += f" и ещё {total - _EXPIRY_EXAMPLES}"
        out.append(
            _finding(
                RuleName.EXPIRY_NOT_ENFORCED,
                node_subject(node.node_id),
                AlertSeverity.CRITICAL,
                title,
                {
                    "Узел": _short(node.name),
                    "Пользователей": total if met else 0,
                    "Всё ещё включены на узле": enabled if met else 0,
                    "С активными подключениями": with_ips if met else 0,
                    "Пользователи": examples if met else None,
                    "Срок истёк": format_dt_msk(offenders[0].expires_at) if met else None,
                },
                met=met,
                undecided=not met and node.fast_fail_streak > 0,
                clear_checks=th.clear_checks,
                node_id=node.node_id,
            )
        )
    return out


# ---------------------------------------------------------------------------
# Host rules
# ---------------------------------------------------------------------------


def disk_low(inp: RuleInput, th: Thresholds) -> list[Finding]:
    """Less than 15 % of the disk free: warning."""
    host = inp.host
    if host is None:
        return []
    total, free = host.disk_total_bytes, host.disk_free_bytes
    known = total is not None and free is not None and total > 0 and 0 <= free <= total
    met = bool(
        known and total is not None and free is not None and free * 100 < th.disk_low_pct * total
    )
    title = "Мало места на диске панели"
    free_text: str | None = None
    if known and total is not None and free is not None:
        percent = free * 100 / total
        free_text = f"{format_bytes_ru(free)} ({_percent(percent)})"
        if met:
            title = f"Мало места на диске: свободно {_percent(percent)} ({format_bytes_ru(free)})"
    return [
        _finding(
            RuleName.DISK_LOW,
            HOST_SUBJECT,
            AlertSeverity.WARNING,
            title,
            {
                "Свободно": free_text,
                "Всего": None if not known or total is None else format_bytes_ru(total),
            },
            met=met,
            undecided=not known,
            clear_checks=th.clear_checks,
        )
    ]


def db_wal_large(inp: RuleInput, th: Thresholds) -> list[Finding]:
    """The SQLite WAL file is larger than 256 MB: warning."""
    host = inp.host
    if host is None:
        return []
    wal = host.wal_bytes
    met = wal is not None and wal > th.wal_large_bytes
    title = "Файл WAL базы панели слишком большой"
    if met and wal is not None:
        title = f"Файл WAL базы панели вырос до {format_bytes_ru(wal)}"
    return [
        _finding(
            RuleName.DB_WAL_LARGE,
            HOST_SUBJECT,
            AlertSeverity.WARNING,
            title,
            {
                "Размер WAL": None if wal is None else format_bytes_ru(wal),
                "Порог": format_bytes_ru(th.wal_large_bytes),
            },
            met=met,
            undecided=wal is None,
            clear_checks=th.clear_checks,
        )
    ]


def backup_failed(inp: RuleInput, th: Thresholds) -> list[Finding]:
    """The latest finished backup ended with an error: warning; clears when one succeeds.

    The error text is deliberately not copied: it may quote paths or key material.
    """
    host = inp.host
    if host is None:
        return []
    status = host.last_backup_status
    return [
        _finding(
            RuleName.BACKUP_FAILED,
            HOST_SUBJECT,
            AlertSeverity.WARNING,
            "Резервное копирование завершилось ошибкой",
            {
                "Тип копии": (
                    None
                    if host.last_backup_kind is None
                    else _BACKUP_KINDS_RU.get(host.last_backup_kind, _short(host.last_backup_kind))
                ),
                "Завершена": (
                    None
                    if host.last_backup_finished_at is None
                    else format_dt_msk(host.last_backup_finished_at)
                ),
            },
            met=status == "failed",
            undecided=status not in {"ok", "failed"},
            clear_checks=1,
        )
    ]


def backup_stale(inp: RuleInput, th: Thresholds) -> list[Finding]:
    """No uploaded backup for more than 3 h: critical; clears with the next upload.

    The age counts from the last upload; while nothing was ever uploaded it counts from
    ``backup_baseline_at`` (and is undecided if that is unknown too), so a fresh install does not
    start with a critical alert. With uploads switched off the rule does not apply (clear).
    """
    host = inp.host
    if host is None:
        return []
    uploaded = host.last_backup_uploaded_at
    reference = uploaded if uploaded is not None else host.backup_baseline_at
    enabled = host.backup_upload_enabled
    age = None if reference is None else inp.now - reference
    met = enabled and age is not None and age > th.backup_stale_after_s
    title = "Нет свежей загруженной резервной копии"
    if met and age is not None:
        title = (
            f"Резервная копия не загружалась уже {age // 3600} ч"
            if uploaded is not None
            else "Резервные копии ещё ни разу не загружались"
        )
    return [
        _finding(
            RuleName.BACKUP_STALE,
            HOST_SUBJECT,
            AlertSeverity.CRITICAL,
            title,
            {
                "Последняя загрузка": "ни разу" if uploaded is None else format_dt_msk(uploaded),
                "Прошло": None if age is None else f"{age // 3600} ч",
            },
            met=met,
            undecided=enabled and reference is None,
            clear_checks=1,
        )
    ]


def notify_failed(inp: RuleInput, th: Thresholds) -> list[Finding]:
    """Some notifications ended in ``failed`` (6 attempts used up): warning."""
    host = inp.host
    if host is None:
        return []
    count = host.failed_notifications
    met = count is not None and count > 0
    title = "Не удалось доставить уведомления"
    if met and count is not None:
        title = f"Не удалось доставить уведомления: {count}"
    return [
        _finding(
            RuleName.NOTIFY_FAILED,
            HOST_SUBJECT,
            AlertSeverity.WARNING,
            title,
            {"Не доставлено": count},
            met=met,
            undecided=count is None,
            clear_checks=th.clear_checks,
        )
    ]


# ---------------------------------------------------------------------------
# Sync rules (M3, design 5.5, 5.6, 9.4)
# ---------------------------------------------------------------------------

#: The look-back window of ``node_drift`` (the loop counts ``node.drift`` audit rows in it).
DRIFT_LOOKBACK_S: Final = 3600
#: ``panel_clock_skew`` clears once the panel is less than this far ahead (design 9.4: < 30 s).
PANEL_CLOCK_CLEAR_S: Final = 30.0
#: ``nodes.sync_paused_reason`` -> what happened (Russian, short).
_PAUSE_REASONS_RU: Final = {
    "mass_delete": "массовое удаление пользователей",
    "mass_disable": "массовое отключение пользователей",
    "switch_mismatch": "число изменений при переходе в управление не совпало с подтверждённым",
    "switch_failed": "не прошла проверка записи при переходе в управление",
}
#: The fixed vocabulary of ``node_user_state.last_error_class`` that may appear in a message.
_ERROR_CLASSES_RU: Final = {
    "bad_request": "узел отклонил запрос (400)",
    "conflict": "конфликт версий на узле (409)",
    "not_converged": "узел не принял изменение",
}


def _names(names: Iterable[str], limit: int = 5) -> str:
    shown = [_short(name, 32) for name in list(names)[:limit]]
    return ", ".join(shown)


def _full_poll_fresh(node: NodeFacts, inp: RuleInput, th: Thresholds) -> bool:
    """Facts derived from a full poll are only trusted while that poll is recent."""
    return node.full_poll_ok_at is not None and (
        inp.now - node.full_poll_ok_at <= th.full_poll_stale_after_s
    )


def node_api_auth(inp: RuleInput, th: Thresholds) -> list[Finding]:
    """The node rejects the API credential (401/403, also with the previous key): critical.

    Clears when the node answers and no call is rejected any more; a node that does not answer
    at all leaves an open alert as it is.
    """
    out: list[Finding] = []
    for node in _monitored_nodes(inp):
        rejected = node.auth_rejected
        answering = node.fast_fail_streak == 0
        met = rejected is True
        clear = rejected is False and answering
        out.append(
            _finding(
                RuleName.NODE_API_AUTH,
                node_subject(node.node_id),
                AlertSeverity.CRITICAL,
                f"{_node_title(node)}: ключ API отклонён, панель не может управлять узлом",
                {"Узел": _short(node.name)},
                met=met,
                undecided=not met and not clear,
                clear_checks=th.clear_checks,
                node_id=node.node_id,
            )
        )
    return out


def sync_paused_mass_change(inp: RuleInput, th: Thresholds) -> list[Finding]:
    """A node's synchronization is paused (mass change, failed switch): critical.

    Clears the moment the pause is lifted (the «Разрешить» button, or going back to observe).
    The global pause is judged for the control VM (``host``).
    """
    out: list[Finding] = []
    for node in _monitored_nodes(inp):
        reason = node.sync_paused_reason
        what = _PAUSE_REASONS_RU.get(reason or "", "причина не записана")
        title = f"{_node_title(node)}: синхронизация остановлена"
        if node.sync_paused:
            title += f": {what}"
        out.append(
            _finding(
                RuleName.SYNC_PAUSED_MASS_CHANGE,
                node_subject(node.node_id),
                AlertSeverity.CRITICAL,
                title,
                {"Узел": _short(node.name), "Причина": what if node.sync_paused else None},
                met=node.sync_paused,
                clear_checks=1,
                node_id=node.node_id,
            )
        )
    if inp.sync is not None:
        out.append(
            _finding(
                RuleName.SYNC_PAUSED_MASS_CHANGE,
                HOST_SUBJECT,
                AlertSeverity.CRITICAL,
                "Общая пауза синхронизации: панель ничего не отправляет на узлы",
                {"Пауза": "включена" if inp.sync.global_paused else "выключена"},
                met=inp.sync.global_paused,
                clear_checks=1,
            )
        )
    return out


def panel_clock_skew(inp: RuleInput, th: Thresholds) -> list[Finding]:
    """The panel clock runs ahead of the nodes' median clock by more than 60 s: critical.

    The expiry cycle is suspended meanwhile (design 5.6). Clears below 30 s; the dead band in
    between, and a missing skew, are undecided. Without :attr:`RuleInput.sync` nothing is judged.
    """
    sync = inp.sync
    if sync is None:
        return []  # no sync facts in this round: nothing is judged
    ahead = sync.clock_ahead_s
    if ahead is not None and not math.isfinite(ahead):
        ahead = None
    met = sync.clock_suspended
    clear = not met and ahead is not None and ahead < PANEL_CLOCK_CLEAR_S
    title = "Часы панели опережают часы узлов"
    if met and ahead is not None:
        title += f" на {_decimal(ahead)} с: удаление просроченных приостановлено"
    return [
        _finding(
            RuleName.PANEL_CLOCK_SKEW,
            HOST_SUBJECT,
            AlertSeverity.CRITICAL,
            title,
            {
                "Панель опережает узлы, с": None if ahead is None else _decimal(ahead),
                "Узлов в оценке": sync.clock_nodes_used,
                "Отключение по сроку": "приостановлено" if met else "работает",
            },
            met=met,
            undecided=not met and not clear,
            clear_checks=th.clear_checks,
        )
    ]


def sync_error(inp: RuleInput, th: Thresholds) -> list[Finding]:
    """The node refuses changes for good (400, 409 after retries) or the switch was undone: warning.

    Clears after the failing pairs succeed. A node in observe mode has no sync pairs (unknown
    count), only a failed switch can raise the alert there.
    """
    out: list[Finding] = []
    for node in _monitored_nodes(inp):
        pairs = node.sync_error_pairs
        switch = node.switch_failure
        met = (pairs is not None and pairs > 0) or switch is not None
        known = (pairs is not None) or node.mode == "observe"
        if met and switch is not None:
            title = f"{_node_title(node)}: переход в управление отменён, запись на узел не удалась"
        elif met:
            title = f"{_node_title(node)}: узел не принимает изменения, пользователей: {pairs}"
        else:
            title = f"{_node_title(node)}: ошибки синхронизации"
        cls = _ERROR_CLASSES_RU.get(node.sync_error_class or "")
        out.append(
            _finding(
                RuleName.SYNC_ERROR,
                node_subject(node.node_id),
                AlertSeverity.WARNING,
                title,
                {
                    "Узел": _short(node.name),
                    "Пользователей с ошибкой": pairs if pairs else None,
                    "Ошибка": cls,
                    "Переход в управление": "отменён" if switch is not None else None,
                },
                met=met,
                undecided=not met and not known,
                clear_checks=th.clear_checks,
                node_id=node.node_id,
            )
        )
    return out


def node_drift(inp: RuleInput, th: Thresholds) -> list[Finding]:
    """The node changed users behind the panel's back and the panel re-queued them: info.

    Judged from the drift audit rows of the last hour that are newer than the node's last clean
    drift check (a check that found nothing while no pair waited to be re-applied): the alert
    clears after the usual number of clean checks once the node matches the panel again, not after
    an hour. Not judged (undecided) while the node is not writable.
    """
    out: list[Finding] = []
    for node in _monitored_nodes(inp):
        count = node.drift_pairs
        # A node that does not accept writes cannot be "fixed": no drift claims then (the
        # ``node_not_writable`` alert says what is wrong).
        blocked = node.not_writable is True
        met = not blocked and count is not None and count > 0
        title = f"{_node_title(node)}: на узле меняли пользователей в обход панели"
        if met:
            title += f", поставлено на исправление: {count}"
        out.append(
            _finding(
                RuleName.NODE_DRIFT,
                node_subject(node.node_id),
                AlertSeverity.INFO,
                title,
                {"Узел": _short(node.name), "Пользователей": count if met else None},
                met=met,
                undecided=count is None or blocked,
                clear_checks=th.clear_checks,
                node_id=node.node_id,
            )
        )
    return out


def node_not_writable(inp: RuleInput, th: Thresholds) -> list[Finding]:
    """A managed node refused a write as read-only and was sent back to ``observe``: critical.

    One alert per node. The node went back to the old layout (a rollback run while the node was
    still managed) or its API became read-only; the panel changes nothing on it until the admin
    switches it to ``managed`` again, which clears the alert.
    """
    out: list[Finding] = []
    for node in _monitored_nodes(inp):
        flag = node.not_writable
        met = flag is True
        out.append(
            _finding(
                RuleName.NODE_NOT_WRITABLE,
                node_subject(node.node_id),
                AlertSeverity.CRITICAL,
                (
                    "Узел больше не принимает изменения (откат или API только для чтения): "
                    f"«{_short(node.name)}»"
                    if met
                    else f"{_node_title(node)}: узел принимает изменения"
                ),
                {
                    "Узел": _short(node.name),
                    "Режим": "наблюдение (панель вернула узел сама)" if met else None,
                },
                met=met,
                undecided=flag is None,
                clear_checks=th.clear_checks,
                node_id=node.node_id,
            )
        )
    return out


def node_unknown_users(inp: RuleInput, th: Thresholds) -> list[Finding]:
    """The node holds users the panel does not know: warning; clears when none is left.

    Never an automatic deletion: the admin accepts or deletes each one on the reconciliation page.
    """
    out: list[Finding] = []
    for node in _monitored_nodes(inp):
        count = node.unknown_users
        fresh = _full_poll_fresh(node, inp, th)
        met = fresh and count is not None and count > 0
        title = f"{_node_title(node)}: на узле есть пользователи, которых нет в панели"
        if met:
            title += f": {count}"
        out.append(
            _finding(
                RuleName.NODE_UNKNOWN_USERS,
                node_subject(node.node_id),
                AlertSeverity.WARNING,
                title,
                {
                    "Узел": _short(node.name),
                    "Пользователей": count if met else None,
                    "Имена": _names(node.unknown_names) if met and node.unknown_names else None,
                },
                met=met,
                undecided=not fresh or count is None,
                clear_checks=th.clear_checks,
                node_id=node.node_id,
            )
        )
    return out


def node_runtime_lag(inp: RuleInput, th: Thresholds) -> list[Finding]:
    """Users the node accepted but has not put in the runtime in 2 full polls: warning."""
    out: list[Finding] = []
    for node in _monitored_nodes(inp):
        count = node.runtime_lag_users
        fresh = _full_poll_fresh(node, inp, th)
        met = fresh and count is not None and count > 0
        out.append(
            _finding(
                RuleName.NODE_RUNTIME_LAG,
                node_subject(node.node_id),
                AlertSeverity.WARNING,
                f"{_node_title(node)}: пользователи записаны, но не применены на узле"
                + (f": {count}" if met else ""),
                {"Узел": _short(node.name), "Пользователей": count if met else None},
                met=met,
                undecided=not fresh or count is None,
                clear_checks=th.clear_checks,
                node_id=node.node_id,
            )
        )
    return out


def secret_unobservable(inp: RuleInput, th: Thresholds) -> list[Finding]:
    """The node's links carry no readable secret, so a secret change cannot be checked: warning."""
    out: list[Finding] = []
    for node in _monitored_nodes(inp):
        count = node.secret_unobservable_users
        fresh = _full_poll_fresh(node, inp, th)
        met = fresh and count is not None and count > 0
        out.append(
            _finding(
                RuleName.SECRET_UNOBSERVABLE,
                node_subject(node.node_id),
                AlertSeverity.WARNING,
                f"{_node_title(node)}: секреты пользователей нельзя прочитать с узла"
                + (f" ({count})" if met else ""),
                {"Узел": _short(node.name), "Пользователей": count if met else None},
                met=met,
                undecided=not fresh or count is None,
                clear_checks=th.clear_checks,
                node_id=node.node_id,
            )
        )
    return out


# ---------------------------------------------------------------------------
# Registry and runner
# ---------------------------------------------------------------------------

#: Every rule by name, in a fixed order.
RULES: Final[Mapping[str, Rule]] = MappingProxyType(
    {
        RuleName.NODE_API_DOWN.value: node_api_down,
        RuleName.NODE_UNREACHABLE.value: node_unreachable,
        RuleName.NODE_NOT_READY.value: node_not_ready,
        RuleName.NODE_FULL_POLL_FAILING.value: node_full_poll_failing,
        RuleName.NODE_CLOCK_SKEW.value: node_clock_skew,
        RuleName.NODE_CONN_CAPACITY.value: node_conn_capacity,
        RuleName.VERSION_DRIFT.value: version_drift,
        RuleName.ENTRY_SNI_MISSING.value: entry_sni_missing,
        RuleName.PROXY_PROTOCOL_MISCONFIG.value: proxy_protocol_misconfig,
        RuleName.DEVICE_OVER.value: device_over,
        RuleName.EXPIRY_NOT_ENFORCED.value: expiry_not_enforced,
        RuleName.DISK_LOW.value: disk_low,
        RuleName.DB_WAL_LARGE.value: db_wal_large,
        RuleName.BACKUP_FAILED.value: backup_failed,
        RuleName.BACKUP_STALE.value: backup_stale,
        RuleName.NOTIFY_FAILED.value: notify_failed,
        RuleName.NODE_API_AUTH.value: node_api_auth,
        RuleName.SYNC_PAUSED_MASS_CHANGE.value: sync_paused_mass_change,
        RuleName.PANEL_CLOCK_SKEW.value: panel_clock_skew,
        RuleName.SYNC_ERROR.value: sync_error,
        RuleName.NODE_DRIFT.value: node_drift,
        RuleName.NODE_NOT_WRITABLE.value: node_not_writable,
        RuleName.NODE_UNKNOWN_USERS.value: node_unknown_users,
        RuleName.NODE_RUNTIME_LAG.value: node_runtime_lag,
        RuleName.SECRET_UNOBSERVABLE.value: secret_unobservable,
    }
)

ALL_RULES: Final = frozenset(RULES)


@dataclass(frozen=True, slots=True)
class RuleRun:
    """The outcome of :func:`run_rules`.

    ``findings`` are sorted by ``(rule, subject_key)``. ``covered`` lists the rules that really
    ran with data (host rules are not covered when no :class:`HostFacts` were given): hand it to
    ``AlertManager.evaluate`` so that open alerts of a covered rule whose subject no longer
    appears (a deleted entry point, a removed node) are retired.
    """

    findings: tuple[Finding, ...]
    covered: frozenset[str]


def _suppression(node: NodeFacts, now: int) -> SuppressReason | None:
    if node.status == NodeStatus.PAUSED.value:
        return SuppressReason.PAUSED
    if node.maintenance_until is not None and now < node.maintenance_until:
        return SuppressReason.MAINTENANCE
    return None


def _with_suppression(findings: Iterable[Finding], inp: RuleInput) -> list[Finding]:
    nodes = {n.node_id: n for n in inp.nodes}
    out: list[Finding] = []
    for finding in findings:
        node = None if finding.node_id is None else nodes.get(finding.node_id)
        reason = None if node is None else _suppression(node, inp.now)
        out.append(finding if reason is None else replace(finding, suppress=reason))
    return out


def run_rules(
    inp: RuleInput,
    thresholds: Thresholds = DEFAULT_THRESHOLDS,
    *,
    only: Collection[str] | None = None,
) -> RuleRun:
    """Run the rules (all, or the names in ``only``) and mark findings of suspended nodes.

    A finding about a node that is ``paused`` or inside ``maintenance_until`` (``now <
    maintenance_until``) gets ``suppress`` set, so the lifecycle leaves its alerts alone.
    ``ValueError`` for an unknown rule name in ``only``.
    """
    names = ALL_RULES if only is None else frozenset(only)
    unknown = names - ALL_RULES
    if unknown:
        raise ValueError(f"unknown alert rules: {sorted(unknown)}")
    findings: list[Finding] = []
    covered: set[str] = set()
    for name, rule in RULES.items():
        if name not in names:
            continue
        if name in HOST_RULES and inp.host is None:
            continue
        covered.add(name)
        findings.extend(rule(inp, thresholds))
    findings = _with_suppression(findings, inp)
    findings.sort(key=lambda f: (f.rule, f.subject_key))
    return RuleRun(findings=tuple(findings), covered=frozenset(covered))
