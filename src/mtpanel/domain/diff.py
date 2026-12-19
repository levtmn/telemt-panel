"""Mutation planning: observed state x desired state -> one telemt API call (design 5.3).

Pure functions again: the reconciler (a later package) reads the observation (a cached
``node_user_state`` row or a fresh ``GET /v1/users/{name}``), calls :func:`plan_mutation`, turns the
result into an HTTP request with :func:`mutation_to_request` and, on success, stores the new
observation. Tests and the reconciler share these functions, so the table "observed x desired ->
POST / PATCH(fields) / enable / disable / DELETE / nothing" lives in exactly one place.

The planning table
------------------
==============  =====================  =====================================================
desired         observed               planned mutation
==============  =====================  =====================================================
``Absent``      absent / ``None``      :class:`Nothing`
``Absent``      present                :class:`Delete` (``DELETE /v1/users/{u}``)
``Present``     absent / ``None``      :class:`Create` (``POST /v1/users``)
``Present``     present, all equal     :class:`Nothing`
``Present``     present, differs       the differing fields only, as below
==============  =====================  =====================================================

The differing fields (a JSON merge patch; ``None`` removes an entry):

* ``secret``: **only** when the observed fingerprint is known *and* differs from the fingerprint
  of the desired secret. An unknown fingerprint (``secret_fp is None``: telemt returned no
  ``links.tls``) never produces a secret change (design 5.3, alert ``secret_unobservable``);
* ``enabled``: when the observed flag differs;
* ``expiration_rfc3339``: when the observed instant differs; compared as an *instant* (an epoch
  second), never as a string, so ``...Z`` and ``...+00:00`` agree. ``None`` removes the expiry;
* the six limit fields: ``None`` (clear) for a normal user, the system caps for ``_probe``. When
  the observation carries the limit *values* only the differing fields are sent; when only the
  cached ``limits_hash`` is known and it differs, all six fields are sent (null removes an entry
  that is not there, which is harmless and idempotent).

A patch that is exactly ``{enabled: False}`` becomes :class:`Disable`, exactly ``{enabled: True}``
becomes :class:`Enable` (the dedicated endpoints; ``/disable`` is the fast path of the expiry cut).
``Observed.in_runtime`` never changes the plan: a user that telemt has persisted but not yet
admitted (HTTP 202) is a success, watched by the ``node_runtime_lag`` alert.

Known limitation: telemt reports ``max_tcp_conns`` and ``max_unique_ips`` with the global
``*_global_each`` fallback folded in (``src/api/users/view.rs``). A node whose ``telemt.toml``
sets a global value therefore always *looks* limited and can never be cleared per user; design
12.1 makes such a global value a blocking import error, and the reconciler must report a pair that
still differs after its one immediate retry instead of looping.

Secrets never appear in a ``repr`` of anything defined here (the payloads of :class:`Create` and
:class:`Patch` print ``<secret>`` for ``secret`` and ``user_ad_tag``).
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Final, NamedTuple

from mtpanel.crypto import secret_fingerprint
from mtpanel.domain.desired import (
    LIMIT_FIELDS,
    NULL_LIMITS_HASH,
    Absent,
    Desired,
    Limits,
    Present,
    Scalar,
    absent_hash,
    limits_hash,
    state_hash,
)
from mtpanel.links import is_valid_username
from mtpanel.timeutil import parse_telemt_time, to_telemt_rfc3339

__all__ = [
    "PATCH_KEYS",
    "Create",
    "Delete",
    "Disable",
    "Enable",
    "Fields",
    "Mutation",
    "Nothing",
    "Observed",
    "Patch",
    "Request",
    "apply",
    "is_converged",
    "mutation_to_request",
    "observed_hash",
    "plan_mutation",
]

#: A flat JSON object of scalars (a request body or a merge patch).
type Fields = dict[str, Scalar]

#: Every key a merge patch may contain (the telemt ``PatchUserRequest`` fields).
PATCH_KEYS: Final = ("secret", "enabled", "expiration_rfc3339", *LIMIT_FIELDS)

_SENSITIVE_KEYS: Final = frozenset({"secret", "user_ad_tag"})
_SHA256_HEX_LEN: Final = 64
_FP_LEN: Final = len(secret_fingerprint("0" * 32))
_HEX_DIGITS: Final = frozenset("0123456789abcdef")


def _is_lower_hex(text: object, length: int) -> bool:
    return isinstance(text, str) and len(text) == length and _HEX_DIGITS.issuperset(text)


# ---------------------------------------------------------------------------
# Observed state
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Observed:
    """What a node holds for one user, in the form the planner needs.

    ``present`` False means the user is not on the node (the other fields are then ignored).
    ``expiration`` is the UTC instant or ``None`` for "no expiry". ``secret_fp`` is the
    :func:`mtpanel.crypto.secret_fingerprint` of the node-side secret, or ``None`` for *unknown*
    (never "different"). ``limits_hash`` is :func:`~mtpanel.domain.desired.limits_hash` of the
    observed limits (the value of ``node_user_state.obs_limits_hash``); ``limits`` carries the
    values themselves when the observation is a live ``GET`` and ``None`` when only the cached
    hash is known. The two must agree when both are given.

    Mapping of the ``node_user_state`` columns: ``obs_present``, ``obs_enabled``,
    ``obs_expires_at``, ``obs_secret_fp``, ``obs_limits_hash``, ``obs_in_runtime`` become
    ``present``, ``enabled``, ``expiration``, ``secret_fp``, ``limits_hash``, ``in_runtime``.
    A row where ``obs_present``/``obs_enabled``/``obs_limits_hash`` is NULL is an *unknown*
    observation: the reconciler fetches a fresh one instead of building an ``Observed``.
    """

    present: bool
    enabled: bool
    expiration: int | None
    secret_fp: str | None
    limits_hash: str
    in_runtime: bool = True
    limits: Limits | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.present, bool) or not isinstance(self.enabled, bool):
            raise ValueError("present and enabled must be bools")
        if not isinstance(self.in_runtime, bool):
            raise ValueError("in_runtime must be a bool")
        if self.expiration is not None:
            if isinstance(self.expiration, bool) or not isinstance(self.expiration, int):
                raise ValueError("expiration must be an int epoch second or None")
            to_telemt_rfc3339(self.expiration)  # range check
        if self.secret_fp is not None and not _is_lower_hex(self.secret_fp, _FP_LEN):
            raise ValueError("secret_fp must be a secret fingerprint or None")
        if not _is_lower_hex(self.limits_hash, _SHA256_HEX_LEN):
            raise ValueError("limits_hash must be a sha256 hex digest")
        if self.limits is not None and limits_hash(self.limits) != self.limits_hash:
            raise ValueError("limits and limits_hash disagree")

    @classmethod
    def absent(cls) -> Observed:
        """The user is not on the node."""
        return cls(
            present=False,
            enabled=False,
            expiration=None,
            secret_fp=None,
            limits_hash=NULL_LIMITS_HASH,
            in_runtime=False,
        )

    @classmethod
    def from_limits(
        cls,
        *,
        enabled: bool,
        expiration: int | None,
        secret_fp: str | None,
        limits: Limits,
        in_runtime: bool = True,
    ) -> Observed:
        """A present user whose limit values are known (a live observation)."""
        return cls(
            present=True,
            enabled=enabled,
            expiration=expiration,
            secret_fp=secret_fp,
            limits_hash=limits_hash(limits),
            in_runtime=in_runtime,
            limits=limits,
        )

    @classmethod
    def from_api(
        cls,
        *,
        enabled: bool,
        expiration_rfc3339: str | None,
        secret_fp: str | None,
        in_runtime: bool = True,
        user_ad_tag: str | None = None,
        max_tcp_conns: int | None = None,
        data_quota_bytes: int | None = None,
        rate_limit_up_bps: int | None = None,
        rate_limit_down_bps: int | None = None,
        max_unique_ips: int | None = None,
    ) -> Observed:
        """A present user from the fields of a telemt ``UserInfo``.

        ``expiration_rfc3339`` is parsed as an instant (``Z``, ``+00:00`` and fractions are all
        accepted and equal); a malformed value raises ``ValueError``. telemt already reports
        ``0`` as no value for four of the limits; a stored ``data_quota_bytes`` of ``0`` is kept
        as ``0`` (it is an entry that the planner will clear).
        """
        return cls.from_limits(
            enabled=enabled,
            expiration=None
            if expiration_rfc3339 is None
            else parse_telemt_time(expiration_rfc3339),
            secret_fp=secret_fp,
            in_runtime=in_runtime,
            limits=Limits(
                user_ad_tag=user_ad_tag,
                max_tcp_conns=max_tcp_conns,
                data_quota_bytes=data_quota_bytes,
                rate_limit_up_bps=rate_limit_up_bps,
                rate_limit_down_bps=rate_limit_down_bps,
                max_unique_ips=max_unique_ips,
            ),
        )


def observed_hash(obs: Observed | None, *, assume_secret_fp: str | None = None) -> str:
    """The canonical hash of an observation, comparable with ``applied_hash`` (design 5.5, drift).

    Equals :func:`~mtpanel.domain.desired.desired_hash` of the desired state the observation has
    converged to. An unknown secret fingerprint cannot be compared; pass the fingerprint of the
    desired secret as ``assume_secret_fp`` to treat "unknown" as "unchanged" (only valid while
    ``applied_rev == rev``, which is a precondition of the drift check anyway).
    """
    if obs is None or not obs.present:
        return absent_hash()
    secret_fp = obs.secret_fp if obs.secret_fp is not None else assume_secret_fp
    return state_hash(
        enabled=obs.enabled,
        expiration=obs.expiration,
        secret_fp=secret_fp,
        limits_digest=obs.limits_hash,
    )


# ---------------------------------------------------------------------------
# Mutations
# ---------------------------------------------------------------------------


def _masked(fields: Fields) -> str:
    shown = {
        key: ("<secret>" if key in _SENSITIVE_KEYS and value is not None else value)
        for key, value in fields.items()
    }
    return repr(shown)


def _limit_part(fields: Fields) -> Fields:
    return {name: fields[name] for name in LIMIT_FIELDS if name in fields}


def _check_limit_values(fields: Fields) -> None:
    # Reuses the Limits validation (hex tag, unsigned 64-bit numbers, no bools).
    Limits.from_mapping(_limit_part(fields))


def _check_expiration_text(value: Scalar) -> None:
    if value is not None:
        if not isinstance(value, str) or not value.endswith("Z"):
            raise ValueError("expiration_rfc3339 must be a 'Z' RFC 3339 string or None")
        parse_telemt_time(value)


@dataclass(frozen=True, slots=True, repr=False)
class Create:
    """``POST /v1/users``: the user is missing on the node.

    ``payload`` holds ``secret``, ``enabled``, ``expiration_rfc3339`` (only when there is an
    expiry) and the non-null limits; the user name is added by :func:`mutation_to_request`.
    """

    payload: Fields = field(hash=False)

    def __post_init__(self) -> None:
        payload = self.payload
        unknown = set(payload) - {"secret", "enabled", "expiration_rfc3339", *LIMIT_FIELDS}
        if unknown:
            raise ValueError(f"unexpected create fields: {sorted(unknown)}")
        secret = payload.get("secret")
        if not isinstance(secret, str):
            raise ValueError("a create payload needs a secret")
        secret_fingerprint(secret)  # validates; the message never contains the value
        if not isinstance(payload.get("enabled"), bool):
            raise ValueError("a create payload needs a boolean 'enabled'")
        if "expiration_rfc3339" in payload and payload["expiration_rfc3339"] is None:
            raise ValueError("omit expiration_rfc3339 instead of sending null on create")
        _check_expiration_text(payload.get("expiration_rfc3339"))
        _check_limit_values(payload)
        object.__setattr__(self, "payload", dict(payload))  # own copy: the caller's dict may change

    def __repr__(self) -> str:
        return f"Create(payload={_masked(self.payload)})"


@dataclass(frozen=True, slots=True, repr=False)
class Patch:
    """``PATCH /v1/users/{name}``: a JSON merge patch (``None`` removes an entry)."""

    fields: Fields = field(hash=False)

    def __post_init__(self) -> None:
        fields = self.fields
        if not fields:
            raise ValueError("a patch needs at least one field")
        unknown = set(fields) - set(PATCH_KEYS)
        if unknown:
            raise ValueError(f"unexpected patch fields: {sorted(unknown)}")
        secret = fields.get("secret")
        if secret is not None:
            if not isinstance(secret, str):
                raise ValueError("secret must be a string")
            secret_fingerprint(secret)
        if fields.get("enabled") is not None and not isinstance(fields["enabled"], bool):
            raise ValueError("enabled must be a bool or None")
        _check_expiration_text(fields.get("expiration_rfc3339"))
        _check_limit_values(fields)
        object.__setattr__(self, "fields", dict(fields))  # own copy: the caller's dict may change

    def __repr__(self) -> str:
        return f"Patch(fields={_masked(self.fields)})"


@dataclass(frozen=True, slots=True)
class Enable:
    """``POST /v1/users/{name}/enable``."""


@dataclass(frozen=True, slots=True)
class Disable:
    """``POST /v1/users/{name}/disable`` (the fast path of the expiry cut)."""


@dataclass(frozen=True, slots=True)
class Delete:
    """``DELETE /v1/users/{name}``."""


@dataclass(frozen=True, slots=True)
class Nothing:
    """The node already matches; no request."""


type Mutation = Create | Patch | Enable | Disable | Delete | Nothing


class Request(NamedTuple):
    """An HTTP request to a node's management API: ``(method, path, json)``.

    The body of a create or a patch carries the user secret (and possibly an ad tag), so ``repr``
    and ``str`` print the same ``<secret>`` placeholder as :class:`Create` and :class:`Patch`. The
    tuple fields themselves, the only thing the HTTP client reads, are untouched.
    """

    method: str
    path: str
    json: Fields | None

    def __repr__(self) -> str:
        body = "None" if self.json is None else _masked(self.json)
        return f"Request(method={self.method!r}, path={self.path!r}, json={body})"


# ---------------------------------------------------------------------------
# Planning
# ---------------------------------------------------------------------------


def _create_payload(d: Present) -> Fields:
    payload: Fields = {"secret": d.secret, "enabled": d.enabled}
    if d.expiration is not None:
        payload["expiration_rfc3339"] = to_telemt_rfc3339(d.expiration)
    for name, value in d.limits.as_dict().items():
        if value is not None:
            payload[name] = value
    return payload


def _limit_patch(want: Limits, obs: Observed) -> Fields:
    if obs.limits is not None:
        have = obs.limits.as_dict()
        return {name: value for name, value in want.as_dict().items() if value != have[name]}
    if obs.limits_hash == limits_hash(want):
        return {}
    return want.as_dict()


def _patch_fields(d: Present, obs: Observed) -> Fields:
    fields: Fields = {}
    if obs.secret_fp is not None and obs.secret_fp != secret_fingerprint(d.secret):
        fields["secret"] = d.secret
    if obs.enabled != d.enabled:
        fields["enabled"] = d.enabled
    if obs.expiration != d.expiration:
        fields["expiration_rfc3339"] = (
            None if d.expiration is None else to_telemt_rfc3339(d.expiration)
        )
    fields.update(_limit_patch(d.limits, obs))
    return fields


def plan_mutation(d: Desired, obs: Observed | None) -> Mutation:
    """The one call that moves the node from ``obs`` to ``d`` (see the module docstring).

    ``obs`` is ``None`` (or ``present=False``) when the user is not on the node. For ``Absent``
    the observation should be fresh: a stale "absent" yields :class:`Nothing`, whereas the design
    allows an unconditional ``DELETE`` (404 counts as success).
    """
    on_node = obs is not None and obs.present
    if isinstance(d, Absent):
        return Delete() if on_node else Nothing()
    if obs is None or not obs.present:
        return Create(_create_payload(d))
    fields = _patch_fields(d, obs)
    if not fields:
        return Nothing()
    if fields == {"enabled": False}:
        return Disable()
    if fields == {"enabled": True}:
        return Enable()
    return Patch(fields)


def is_converged(d: Desired, obs: Observed | None) -> bool:
    """True when the node already matches ``d`` (``plan_mutation`` would plan nothing)."""
    return isinstance(plan_mutation(d, obs), Nothing)


def _check_username(username: str) -> str:
    if not is_valid_username(username) or username in {".", ".."}:
        raise ValueError(f"not a valid telemt user name: {username!r}")
    return username


def mutation_to_request(username: str, mutation: Mutation) -> Request | None:
    """The HTTP request for ``mutation`` on ``username`` (``None`` for :class:`Nothing`).

    The single source of truth for methods, paths and bodies: ``POST /v1/users`` (with the user
    name added to the payload), ``PATCH``/``DELETE /v1/users/{name}`` and the empty-body
    ``POST /v1/users/{name}/enable|disable``. The returned body is a fresh dict.
    """
    name = _check_username(username)
    match mutation:
        case Nothing():
            return None
        case Create(payload):
            return Request("POST", "/v1/users", {"username": name, **payload})
        case Patch(fields):
            return Request("PATCH", f"/v1/users/{name}", dict(fields))
        case Enable():
            return Request("POST", f"/v1/users/{name}/enable", None)
        case Disable():
            return Request("POST", f"/v1/users/{name}/disable", None)
        case Delete():
            return Request("DELETE", f"/v1/users/{name}", None)


# ---------------------------------------------------------------------------
# Effect of a mutation on an observation (model of telemt, for convergence tests)
# ---------------------------------------------------------------------------


def _created(payload: Fields) -> Observed:
    expiration = payload.get("expiration_rfc3339")
    return Observed.from_limits(
        enabled=bool(payload["enabled"]),
        expiration=None if expiration is None else parse_telemt_time(str(expiration)),
        secret_fp=secret_fingerprint(str(payload["secret"])),
        limits=Limits.from_mapping(_limit_part(payload)),
    )


def _patched(obs: Observed, fields: Fields) -> Observed:
    touched = _limit_part(fields)
    limits = obs.limits
    digest = obs.limits_hash
    if touched:
        if obs.limits is not None:
            limits = obs.limits.updated(touched)
        elif len(touched) == len(LIMIT_FIELDS):
            limits = Limits.from_mapping(touched)
        else:
            raise ValueError("a partial limits patch cannot be applied to a hash-only observation")
        digest = limits_hash(limits)
    secret = fields.get("secret")
    expiration = obs.expiration
    if "expiration_rfc3339" in fields:
        text = fields["expiration_rfc3339"]
        expiration = None if text is None else parse_telemt_time(str(text))
    return Observed(
        present=True,
        enabled=obs.enabled if "enabled" not in fields else fields["enabled"] is not False,
        expiration=expiration,
        secret_fp=obs.secret_fp if secret is None else secret_fingerprint(str(secret)),
        limits_hash=digest,
        in_runtime=obs.in_runtime,
        limits=limits,
    )


def apply(obs: Observed | None, mutation: Mutation) -> Observed:
    """The observation after telemt has executed ``mutation`` (the model used by the tests).

    It follows the semantics of the API: a merge patch sets, ``None`` removes, ``secret: None``
    means unchanged, ``enabled: None`` means enabled; a patched secret makes the fingerprint
    known. Mutating a user that is not there (or creating one that is) is an error, just as
    telemt answers 404 / 409.
    """
    present = obs is not None and obs.present
    if isinstance(mutation, Nothing):
        return obs if obs is not None else Observed.absent()
    if isinstance(mutation, Delete):
        return Observed.absent()
    if isinstance(mutation, Create):
        if present:
            raise ValueError("user_exists: cannot create a user that is on the node")
        return _created(mutation.payload)
    if obs is None or not obs.present:
        raise ValueError("not_found: cannot change a user that is not on the node")
    if isinstance(mutation, Enable):
        return replace(obs, enabled=True)
    if isinstance(mutation, Disable):
        return replace(obs, enabled=False)
    return _patched(obs, mutation.fields)
