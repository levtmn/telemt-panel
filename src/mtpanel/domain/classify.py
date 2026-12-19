"""Observe-mode classification of node discrepancies and the observe -> managed gate (design 5.5).

In ``observe`` mode the worker computes everything and writes nothing to the node. This module
takes the desired state of every panel user (per node, already computed with
:func:`mtpanel.domain.desired.desired`) and what the node actually holds, and sorts every
difference into one of eight classes:

====================  ========  =======================================================
class                 expected  meaning
====================  ========  =======================================================
``expire_disable``    yes       expired per the panel, still ``enabled`` on the node
``probe_create``      yes       the system user ``_probe`` is not on the node yet
``limits_clear``      yes       the node holds limits that differ from the desired ones
``missing_user``      no        a panel user is not on the node
``unknown_user``      no        the node holds a user the panel does not know
``secret_mismatch``   no        the node's secret fingerprint differs (when observable)
``expiry_mismatch``   no        the expiry instants differ
``enabled_mismatch``  no        the enabled flags differ (and it is not ``expire_disable``)
====================  ========  =======================================================

One user can produce several discrepancies, one per class. A node may be switched to ``managed``
only when there is no unexpected discrepancy *and* the admin confirmed every expected one from the
list (:func:`observe_gate`); the confirmed ids then become the mass-change guard's permission.

Choices where the design is silent (all on the safe side):

* A user that is *deleted* in the panel (a tombstone, desired ``Absent``) but still on the node is
  reported as ``unknown_user`` with ``details["reason"] == "deleted_in_panel"``: it is unexpected
  and needs a human, exactly like a name the panel never heard of. Nothing is deleted
  automatically.
* ``limits_clear`` also covers a system user whose caps differ from ``SYSTEM_LIMITS``;
  ``details["action"]`` says whether the planned fix clears (``"clear"``) or sets (``"set"``).
* ``_probe`` observed on the node but absent from the panel's desired map is ignored (design 5.5:
  "not in the DB and not ``_probe``"); user names are compared case-sensitively, as telemt does.
* An unknown secret fingerprint is never a ``secret_mismatch`` (it is the ``secret_unobservable``
  alert's business).

Details never contain secrets, fingerprints or links.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Final, Literal

from mtpanel.crypto import secret_fingerprint
from mtpanel.domain.desired import LIMIT_FIELDS, Absent, Desired, Present, limits_hash
from mtpanel.domain.diff import Observed
from mtpanel.timeutil import to_telemt_rfc3339

__all__ = [
    "EXPECTED_CLASSES",
    "Detail",
    "Discrepancy",
    "DiscrepancyClass",
    "GateBlocker",
    "GateDecision",
    "Summary",
    "classify",
    "observe_gate",
    "summarize",
]


class DiscrepancyClass(StrEnum):
    """The discrepancy classes of design 5.5 (the value is the stable machine name)."""

    EXPIRE_DISABLE = "expire_disable"
    PROBE_CREATE = "probe_create"
    LIMITS_CLEAR = "limits_clear"
    MISSING_USER = "missing_user"
    UNKNOWN_USER = "unknown_user"
    SECRET_MISMATCH = "secret_mismatch"  # noqa: S105 (a class name, not a password)
    EXPIRY_MISMATCH = "expiry_mismatch"
    ENABLED_MISMATCH = "enabled_mismatch"


#: The classes the admin may confirm in bulk; everything else blocks the switch to ``managed``.
EXPECTED_CLASSES: Final = frozenset(
    {
        DiscrepancyClass.EXPIRE_DISABLE,
        DiscrepancyClass.PROBE_CREATE,
        DiscrepancyClass.LIMITS_CLEAR,
    }
)

#: A detail value: plain data only (no secrets, no fingerprints).
type Detail = str | int | bool | tuple[str, ...] | None


@dataclass(frozen=True, slots=True)
class Discrepancy:
    """One difference between the panel and a node for one user name.

    ``kind`` is the class (``class`` is a Python keyword). ``id`` (``"<kind>:<username>"``) is the
    stable identifier the admin confirms and the guard's permission is made of.
    """

    kind: DiscrepancyClass
    username: str
    details: Mapping[str, Detail] = field(default_factory=dict, hash=False)

    @property
    def expected(self) -> bool:
        """True for ``expire_disable``, ``probe_create`` and ``limits_clear``."""
        return self.kind in EXPECTED_CLASSES

    @property
    def id(self) -> str:
        return f"{self.kind.value}:{self.username}"


@dataclass(frozen=True, slots=True)
class Summary:
    """Counts of a classification; ``by_class`` has an entry for every class (zero included)."""

    total: int
    expected: int
    unexpected: int
    by_class: Mapping[DiscrepancyClass, int] = field(hash=False)

    def count(self, kind: DiscrepancyClass) -> int:
        return self.by_class[kind]


def summarize(discrepancies: Iterable[Discrepancy]) -> Summary:
    """Count ``discrepancies`` per class and by expectedness."""
    by_class = dict.fromkeys(DiscrepancyClass, 0)
    for item in discrepancies:
        by_class[item.kind] += 1
    expected = sum(n for kind, n in by_class.items() if kind in EXPECTED_CLASSES)
    total = sum(by_class.values())
    return Summary(total=total, expected=expected, unexpected=total - expected, by_class=by_class)


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------


def _iso(instant: int | None) -> str | None:
    return None if instant is None else to_telemt_rfc3339(instant)


def _limit_details(d: Present, obs: Observed) -> dict[str, Detail]:
    details: dict[str, Detail] = {"action": "clear" if d.limits.is_empty else "set"}
    if obs.limits is not None:
        observed = obs.limits.as_dict()
        wanted = d.limits.as_dict()
        details["fields"] = tuple(name for name in LIMIT_FIELDS if observed[name] != wanted[name])
    return details


def _compare(name: str, d: Present, obs: Observed, now: int) -> list[Discrepancy]:
    found: list[Discrepancy] = []
    if obs.secret_fp is not None and obs.secret_fp != secret_fingerprint(d.secret):
        found.append(Discrepancy(DiscrepancyClass.SECRET_MISMATCH, name))
    if obs.enabled != d.enabled:
        expired = d.expiration is not None and d.expiration <= now
        if obs.enabled and not d.enabled and expired:
            found.append(
                Discrepancy(
                    DiscrepancyClass.EXPIRE_DISABLE, name, {"expired_at": _iso(d.expiration)}
                )
            )
        else:
            found.append(
                Discrepancy(
                    DiscrepancyClass.ENABLED_MISMATCH,
                    name,
                    {"desired": d.enabled, "observed": obs.enabled},
                )
            )
    if obs.expiration != d.expiration:
        found.append(
            Discrepancy(
                DiscrepancyClass.EXPIRY_MISMATCH,
                name,
                {"desired": _iso(d.expiration), "observed": _iso(obs.expiration)},
            )
        )
    if obs.limits_hash != limits_hash(d.limits):
        found.append(Discrepancy(DiscrepancyClass.LIMITS_CLEAR, name, _limit_details(d, obs)))
    return found


def classify(
    user_desired_by_name: Mapping[str, Desired],
    observed_by_name: Mapping[str, Observed],
    probe_username: str,
    *,
    now: int,
) -> list[Discrepancy]:
    """All discrepancies between the panel's desired state and one node (design 5.5).

    ``user_desired_by_name`` maps every panel user (including the system user and tombstones) to
    its desired state on this node; ``observed_by_name`` maps every user name the node reports
    to its observation (an entry with ``present=False`` counts as not there). ``now`` is needed
    to tell an expiry cut (``expire_disable``) from an ordinary ``enabled_mismatch``. The result
    is sorted by user name, then class name, so it is deterministic.
    """
    found: list[Discrepancy] = []
    for name, d in user_desired_by_name.items():
        obs = observed_by_name.get(name)
        on_node = obs is not None and obs.present
        if isinstance(d, Absent):
            if on_node:
                found.append(
                    Discrepancy(DiscrepancyClass.UNKNOWN_USER, name, {"reason": "deleted_in_panel"})
                )
            continue
        if obs is None or not obs.present:
            kind = (
                DiscrepancyClass.PROBE_CREATE
                if name == probe_username
                else DiscrepancyClass.MISSING_USER
            )
            found.append(Discrepancy(kind, name))
            continue
        found.extend(_compare(name, d, obs, now))
    for name, observed in observed_by_name.items():
        if name in user_desired_by_name or not observed.present or name == probe_username:
            continue
        found.append(Discrepancy(DiscrepancyClass.UNKNOWN_USER, name, {"reason": "not_in_panel"}))
    found.sort(key=lambda item: (item.username, item.kind.value))
    return found


# ---------------------------------------------------------------------------
# The observe -> managed gate
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class GateBlocker:
    """Why the node may not be switched yet: an ``unexpected`` or an ``unconfirmed`` item."""

    reason: Literal["unexpected", "unconfirmed"]
    discrepancy: Discrepancy


@dataclass(frozen=True, slots=True)
class GateDecision:
    """The verdict of :func:`observe_gate`.

    ``permitted_ids`` is the guard's permission: the ids of the confirmed expected discrepancies
    (empty unless ``can_switch_to_managed``). ``stale_confirmations`` are confirmed ids that are
    not an expected discrepancy any more; they grant nothing and do not block.
    """

    can_switch_to_managed: bool
    blockers: tuple[GateBlocker, ...]
    permitted_ids: frozenset[str] = frozenset()
    stale_confirmations: frozenset[str] = frozenset()


def observe_gate(
    discrepancies: Iterable[Discrepancy], confirmed_expected_ids: Collection[str]
) -> GateDecision:
    """May the node switch from ``observe`` to ``managed``? (design 5.5)

    Yes only with zero unexpected discrepancies *and* every expected one confirmed (its
    :attr:`Discrepancy.id` is in ``confirmed_expected_ids``). The confirmation must be fresh: an
    expected discrepancy that appeared after the admin looked at the list is a blocker.
    """
    confirmed = frozenset(confirmed_expected_ids)
    items = list(discrepancies)
    blockers: list[GateBlocker] = []
    expected_ids: set[str] = set()
    for item in items:
        if not item.expected:
            blockers.append(GateBlocker("unexpected", item))
        else:
            expected_ids.add(item.id)
            if item.id not in confirmed:
                blockers.append(GateBlocker("unconfirmed", item))
    ok = not blockers
    return GateDecision(
        can_switch_to_managed=ok,
        blockers=tuple(blockers),
        permitted_ids=frozenset(expected_ids) if ok else frozenset(),
        stale_confirmations=confirmed - expected_ids,
    )
