"""Desired state of one user on one node (design 5.1) and its canonical hash.

Everything here is a pure function of its arguments: no database, no network, no clock (``now``
is always passed in).

The desired state
-----------------
:func:`desired` maps one consistent snapshot (user columns plus the node status) to either
:class:`Absent` (the user must not exist on the node) or :class:`Present` (it must exist with the
given secret, enabled flag, expiry instant and limits)::

    Absent   when the user is deleted or the node is removed
    enabled  = status == "active" and (expires_at is None or now < expires_at)
    limits   = SYSTEM_LIMITS for the system user (``_probe``), NULL_LIMITS for everybody else

``now < expires_at`` is strict: at the very second of the expiry the user is already disabled
(design 7.4: the cut happens at ``expires_at``, and telemt itself rejects ``now > expiration``).
A user whose status is not ``active`` (``disabled``) is never enabled, whatever the expiry.

Connections are never limited (design 0): ``NULL_LIMITS`` is "every limit null", which on the node
means *no per-user entry at all*. Only the hidden ``_probe`` user carries the caps
``max_tcp_conns=16`` and ``max_unique_ips=2``.

The canonical hash
------------------
``node_user_state.applied_hash`` is :func:`desired_hash` of the state the reconciler has just
applied. The hash is built so that it can be recomputed from *observed* data as well (the drift
check of design 5.5 compares ``hash(obs)`` with ``applied_hash`` using only the ``obs_*`` columns,
see :func:`mtpanel.domain.diff.observed_hash`), so it never contains a raw secret and it uses the
limits *hash* (the only thing stored for an observation)::

    sha256 of   {"enabled": <bool>,
                 "expiration": "YYYY-MM-DDTHH:MM:SSZ" | null,   # the UTC instant, "Z" spelling
                 "limits": "<64 hex: limits_hash(limits)>",
                 "present": true,
                 "secret_fp": "<16 hex: crypto.secret_fingerprint(secret)>" | null,
                 "v": 1}

serialised with sorted keys, separators ``(",", ":")`` and ASCII-only escapes. ``Absent`` hashes
``{"present": false, "v": 1}``. The expiration is normalised to the same ``Z`` string whatever the
spelling the node used (``+00:00``, fractions), because the input is an epoch instant; the secret
enters only as its non-reversible fingerprint, so neither the hash nor any ``repr`` in this module
can leak it. ``limits_hash`` is the sha256 of the canonical JSON of the six limit fields (null
for "no entry").
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Final

from mtpanel.crypto import secret_fingerprint
from mtpanel.db.enums import NodeStatus, UserStatus
from mtpanel.timeutil import to_telemt_rfc3339

__all__ = [
    "HASH_VERSION",
    "LIMIT_FIELDS",
    "NULL_LIMITS",
    "NULL_LIMITS_HASH",
    "SYSTEM_LIMITS",
    "Absent",
    "Desired",
    "Limits",
    "Present",
    "Scalar",
    "Snapshot",
    "absent_hash",
    "canonical_json",
    "desired",
    "desired_hash",
    "limits_hash",
    "state_hash",
]

#: Bumped when the canonical form changes, so old ``applied_hash`` values never compare equal.
HASH_VERSION: Final = 1

#: A JSON scalar: everything a telemt user payload consists of.
type Scalar = str | int | bool | None

#: The per-user limit fields of the telemt API, in the order they are listed everywhere.
LIMIT_FIELDS: Final = (
    "user_ad_tag",
    "max_tcp_conns",
    "data_quota_bytes",
    "rate_limit_up_bps",
    "rate_limit_down_bps",
    "max_unique_ips",
)

_U64_MAX: Final = 2**64 - 1
_HEX32_RE: Final = re.compile(r"[0-9a-fA-F]{32}")
_USER_STATUSES: Final = frozenset(str(s.value) for s in UserStatus)
_NODE_STATUSES: Final = frozenset(str(s.value) for s in NodeStatus)


def _is_int(value: object) -> bool:
    """An ``int`` that is not a ``bool`` (``True`` is an int in Python, never a valid number)."""
    return isinstance(value, int) and not isinstance(value, bool)


def _opt_int(values: Mapping[str, Scalar], name: str) -> int | None:
    value = values.get(name)
    if value is not None and (isinstance(value, bool) or not isinstance(value, int)):
        raise ValueError(f"{name} must be an integer or None")
    return value


def _check_secret(secret: object) -> None:
    # The message never contains the value.
    if not isinstance(secret, str) or _HEX32_RE.fullmatch(secret) is None:
        raise ValueError("a user secret is exactly 32 hex characters")


def _check_instant(name: str, value: object) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an int epoch second or None")
    to_telemt_rfc3339(value)  # raises ValueError for instants outside years 1..9999


def canonical_json(value: object) -> str:
    """Canonical JSON text: sorted keys, no whitespace, ASCII only, no NaN/Infinity."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("ascii")).hexdigest()


# ---------------------------------------------------------------------------
# Limits
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Limits:
    """The six per-user settings of the telemt API; ``None`` means "no entry" (not limited).

    Numbers are unsigned 64-bit integers as in telemt (``bool`` is rejected); ``user_ad_tag`` is
    32 hex characters. The ad tag is not printed by ``repr``.
    """

    user_ad_tag: str | None = None
    max_tcp_conns: int | None = None
    data_quota_bytes: int | None = None
    rate_limit_up_bps: int | None = None
    rate_limit_down_bps: int | None = None
    max_unique_ips: int | None = None

    def __post_init__(self) -> None:
        tag = self.user_ad_tag
        if tag is not None and (not isinstance(tag, str) or _HEX32_RE.fullmatch(tag) is None):
            raise ValueError("user_ad_tag must be 32 hex characters")
        for name in LIMIT_FIELDS[1:]:
            value = getattr(self, name)
            if value is not None and (not _is_int(value) or not 0 <= value <= _U64_MAX):
                raise ValueError(f"{name} must be an unsigned 64-bit integer or None")

    def as_dict(self) -> dict[str, Scalar]:
        """All six fields in :data:`LIMIT_FIELDS` order (``None`` for "no entry")."""
        return {name: getattr(self, name) for name in LIMIT_FIELDS}

    @classmethod
    def from_mapping(cls, values: Mapping[str, Scalar]) -> Limits:
        """Limits from a (possibly partial) mapping of limit fields; missing keys are ``None``.

        A key that is not a limit field, or a value of the wrong type, raises ``ValueError``.
        """
        unknown = set(values) - set(LIMIT_FIELDS)
        if unknown:
            raise ValueError(f"not limit fields: {sorted(unknown)}")
        tag = values.get("user_ad_tag")
        if tag is not None and not isinstance(tag, str):
            raise ValueError("user_ad_tag must be a string or None")
        return cls(
            user_ad_tag=tag,
            max_tcp_conns=_opt_int(values, "max_tcp_conns"),
            data_quota_bytes=_opt_int(values, "data_quota_bytes"),
            rate_limit_up_bps=_opt_int(values, "rate_limit_up_bps"),
            rate_limit_down_bps=_opt_int(values, "rate_limit_down_bps"),
            max_unique_ips=_opt_int(values, "max_unique_ips"),
        )

    def updated(self, values: Mapping[str, Scalar]) -> Limits:
        """These limits with the fields of ``values`` overwritten (``None`` removes a field)."""
        return Limits.from_mapping({**self.as_dict(), **values})

    @property
    def is_empty(self) -> bool:
        """True when no limit is set (``NULL_LIMITS``)."""
        return all(getattr(self, name) is None for name in LIMIT_FIELDS)

    def __repr__(self) -> str:
        parts = []
        for name in LIMIT_FIELDS:
            value = getattr(self, name)
            if value is not None:
                parts.append(f"{name}={'<set>' if name == 'user_ad_tag' else value!r}")
        return f"Limits({', '.join(parts)})"


#: Every limit null: connections are never limited (design 0, 5.1).
NULL_LIMITS: Final = Limits()
#: The hidden ``_probe`` user's caps (design 5.1, 7.2).
SYSTEM_LIMITS: Final = Limits(max_tcp_conns=16, max_unique_ips=2)


def limits_hash(limits: Limits) -> str:
    """sha256 hex of the canonical JSON of the six limit fields (what ``obs_limits_hash`` holds)."""
    return _sha256_hex(canonical_json(limits.as_dict()))


NULL_LIMITS_HASH: Final = limits_hash(NULL_LIMITS)


# ---------------------------------------------------------------------------
# Snapshot and desired state
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Snapshot:
    """One consistent read of the inputs of :func:`desired` (user columns plus the node status).

    ``status`` is ``users.status`` (``active``/``disabled``/``deleted``), ``node_status`` is
    ``nodes.status``; other strings are rejected so a typo can never silently mean "enabled".
    The secret is not printed by ``repr``.
    """

    status: str
    expires_at: int | None
    secret: str = field(repr=False)
    is_system: bool
    node_status: str

    def __post_init__(self) -> None:
        if self.status not in _USER_STATUSES:
            raise ValueError(f"unknown user status: {self.status!r}")
        if self.node_status not in _NODE_STATUSES:
            raise ValueError(f"unknown node status: {self.node_status!r}")
        if self.expires_at is not None:
            _check_instant("expires_at", self.expires_at)
        _check_secret(self.secret)
        if not isinstance(self.is_system, bool):
            raise ValueError("is_system must be a bool")


@dataclass(frozen=True, slots=True)
class Absent:
    """The user must not exist on the node."""


@dataclass(frozen=True, slots=True)
class Present:
    """The user must exist on the node in exactly this state.

    ``expiration`` is the UTC instant (epoch seconds) or ``None`` for "no expiry"; the secret is
    not printed by ``repr``.
    """

    secret: str = field(repr=False)
    enabled: bool
    expiration: int | None
    limits: Limits

    def __post_init__(self) -> None:
        _check_secret(self.secret)
        if not isinstance(self.enabled, bool):
            raise ValueError("enabled must be a bool")
        if self.expiration is not None:
            _check_instant("expiration", self.expiration)
        if not isinstance(self.limits, Limits):
            raise ValueError("limits must be a Limits")


type Desired = Absent | Present


def desired(snap: Snapshot, now: int) -> Desired:
    """The desired state of the user on the node at ``now`` (design 5.1)."""
    if not _is_int(now):
        raise ValueError("now must be an int epoch second")
    if snap.status == UserStatus.DELETED or snap.node_status == NodeStatus.REMOVED:
        return Absent()
    enabled = snap.status == UserStatus.ACTIVE and (
        snap.expires_at is None or now < snap.expires_at
    )
    return Present(
        secret=snap.secret,
        enabled=enabled,
        expiration=snap.expires_at,
        limits=SYSTEM_LIMITS if snap.is_system else NULL_LIMITS,
    )


# ---------------------------------------------------------------------------
# Canonical hash
# ---------------------------------------------------------------------------


def state_hash(
    *,
    enabled: bool,
    expiration: int | None,
    secret_fp: str | None,
    limits_digest: str,
) -> str:
    """The canonical hash of a *present* user state (see the module docstring).

    ``secret_fp`` is :func:`mtpanel.crypto.secret_fingerprint` of the secret (``None`` when
    unknown), ``limits_digest`` a :func:`limits_hash`. :func:`desired_hash` and
    :func:`mtpanel.domain.diff.observed_hash` both go through here, so a converged observation
    hashes exactly like the desired state it converged to.
    """
    payload: dict[str, Scalar] = {
        "enabled": enabled,
        "expiration": None if expiration is None else to_telemt_rfc3339(expiration),
        "limits": limits_digest,
        "present": True,
        "secret_fp": secret_fp,
        "v": HASH_VERSION,
    }
    return _sha256_hex(canonical_json(payload))


_ABSENT_HASH: Final = _sha256_hex(canonical_json({"present": False, "v": HASH_VERSION}))


def absent_hash() -> str:
    """The hash of "the user does not exist" (what :func:`desired_hash` returns for ``Absent``)."""
    return _ABSENT_HASH


def desired_hash(d: Desired) -> str:
    """The hash stored in ``node_user_state.applied_hash`` for the state ``d`` (see module doc)."""
    if isinstance(d, Absent):
        return _ABSENT_HASH
    return state_hash(
        enabled=d.enabled,
        expiration=d.expiration,
        secret_fp=secret_fingerprint(d.secret),
        limits_digest=limits_hash(d.limits),
    )
