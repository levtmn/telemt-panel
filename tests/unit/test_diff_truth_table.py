"""Truth tables of design 5.1, 5.3 and 5.5, from the stored user all the way to the HTTP request.

Each case starts at a panel user (``Snapshot``: status, expiry relative to ``now``, system flag),
goes through ``desired`` and ``plan_mutation`` and ends at the request telemt would receive; the
node side is built from telemt-style ``UserInfo`` fields (``+00:00`` expiry text, per-field limits).
The expected result of every cell is written down per *variation* (one differing field at a time,
then every pair of independent variations), not derived from the planner, so a wrong comparison,
a swapped boolean or a moved boundary shows up as a concrete cell.
"""

from __future__ import annotations

import itertools
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone

import pytest

from mtpanel.crypto import secret_fingerprint
from mtpanel.domain.classify import DiscrepancyClass, classify
from mtpanel.domain.desired import (
    LIMIT_FIELDS,
    NULL_LIMITS,
    SYSTEM_LIMITS,
    Absent,
    Present,
    Snapshot,
    desired,
)
from mtpanel.domain.diff import Fields, Observed, Request, mutation_to_request, plan_mutation
from tests.unit.test_desired_support import EXP, EXP2, FP_B, NOW, PAST, SECRET_A, SECRET_B

C = DiscrepancyClass
PROBE = "_probe"


def z(ts: int) -> str:
    """The ``Z`` spelling the panel sends."""
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def plus_zero(ts: int | None) -> str | None:
    """The spelling telemt reports (chrono ``to_rfc3339``)."""
    return None if ts is None else datetime.fromtimestamp(ts, UTC).isoformat()


# ---------------------------------------------------------------------------
# Desired side: panel users at NOW
# ---------------------------------------------------------------------------

#: name -> (snapshot, is the user expected to be enabled at NOW)
SCENARIOS: dict[str, tuple[Snapshot, bool]] = {
    "active, no expiry": (Snapshot("active", None, SECRET_A, False, "active"), True),
    "active, expires in 1 s": (Snapshot("active", NOW + 1, SECRET_A, False, "active"), True),
    "active, expires in 4 days": (Snapshot("active", EXP, SECRET_A, False, "active"), True),
    "active, expires exactly now": (Snapshot("active", NOW, SECRET_A, False, "active"), False),
    "active, expired 1 s ago": (Snapshot("active", NOW - 1, SECRET_A, False, "active"), False),
    "active, expired long ago": (Snapshot("active", PAST, SECRET_A, False, "active"), False),
    "disabled, no expiry": (Snapshot("disabled", None, SECRET_A, False, "active"), False),
    "disabled, future expiry": (Snapshot("disabled", EXP, SECRET_A, False, "active"), False),
    "disabled, expired": (Snapshot("disabled", PAST, SECRET_A, False, "active"), False),
    "system, active": (Snapshot("active", None, SECRET_A, True, "active"), True),
    "system, disabled": (Snapshot("disabled", None, SECRET_A, True, "active"), False),
    "active on a node in error": (Snapshot("active", EXP, SECRET_A, False, "error"), True),
}

ABSENT_SCENARIOS: dict[str, Snapshot] = {
    "deleted": Snapshot("deleted", EXP, SECRET_A, False, "active"),
    "deleted and expired": Snapshot("deleted", PAST, SECRET_A, False, "active"),
    "deleted system": Snapshot("deleted", None, SECRET_A, True, "active"),
    "node removed": Snapshot("active", EXP, SECRET_A, False, "removed"),
    "node removed, disabled user": Snapshot("disabled", None, SECRET_A, False, "removed"),
}


def user_name(snap: Snapshot) -> str:
    return PROBE if snap.is_system else "alice"


# ---------------------------------------------------------------------------
# Node side: one differing field at a time
# ---------------------------------------------------------------------------

Kwargs = dict[str, object]


@dataclass(frozen=True)
class Variation:
    """A way the node differs from the desired state, with the expected plan and classes."""

    field: str  # variations on the same field are mutually exclusive
    apply: Callable[[Kwargs, Present], Kwargs]
    patch: Callable[[Present], Fields]
    classes: Callable[[Present, int], set[DiscrepancyClass]]


def _set(**changes: object) -> Callable[[Kwargs, Present], Kwargs]:
    return lambda kw, d: {**kw, **changes}


def _expired(d: Present) -> bool:
    return d.expiration is not None and d.expiration <= NOW


def _flip_enabled(kw: Kwargs, d: Present) -> Kwargs:
    return {**kw, "enabled": not d.enabled}


def _flip_classes(d: Present, now: int) -> set[DiscrepancyClass]:
    # enabled on the node although the panel disabled it: an expiry cut only when it expired
    if not d.enabled and _expired(d):
        return {C.EXPIRE_DISABLE}
    return {C.ENABLED_MISMATCH}


def _other_expiry(kw: Kwargs, d: Present) -> Kwargs:
    other = EXP2 if d.expiration is None else d.expiration + 3600
    return {**kw, "expiration_rfc3339": plus_zero(other)}


def _no_expiry_on_node(kw: Kwargs, d: Present) -> Kwargs:
    return {**kw, "expiration_rfc3339": None}


def _expiry_patch(d: Present) -> Fields:
    return {"expiration_rfc3339": None if d.expiration is None else z(d.expiration)}


def _legacy_tcp(kw: Kwargs, d: Present) -> Kwargs:
    return {**kw, "max_tcp_conns": 5}


def _tcp_patch(d: Present) -> Fields:
    return {"max_tcp_conns": d.limits.max_tcp_conns}  # None for a normal user, 16 for _probe


VARIATIONS: dict[str, Variation] = {
    "enabled flag flipped": Variation(
        "enabled",
        _flip_enabled,
        lambda d: {"enabled": d.enabled},
        lambda d, now: _flip_classes(d, now),
    ),
    "another expiry": Variation(
        "expiration", _other_expiry, _expiry_patch, lambda d, now: {C.EXPIRY_MISMATCH}
    ),
    "expiry missing on the node": Variation(
        "expiration",
        _no_expiry_on_node,
        lambda d: {} if d.expiration is None else _expiry_patch(d),
        lambda d, now: set() if d.expiration is None else {C.EXPIRY_MISMATCH},
    ),
    "another secret": Variation(
        "secret",
        _set(secret_fp=FP_B),
        lambda d: {"secret": d.secret},
        lambda d, now: {C.SECRET_MISMATCH},
    ),
    "secret unobservable": Variation(
        "secret", _set(secret_fp=None), lambda d: {}, lambda d, now: set()
    ),
    "tcp cap differs": Variation("tcp", _legacy_tcp, _tcp_patch, lambda d, now: {C.LIMITS_CLEAR}),
    "stray quota": Variation(
        "quota",
        _set(data_quota_bytes=9),
        lambda d: {"data_quota_bytes": None},
        lambda d, now: {C.LIMITS_CLEAR},
    ),
    "stray ad tag and rate limit": Variation(
        "extras",
        _set(user_ad_tag="abcdefabcdefabcdefabcdefabcdefab", rate_limit_down_bps=7),
        lambda d: {"user_ad_tag": None, "rate_limit_down_bps": None},
        lambda d, now: {C.LIMITS_CLEAR},
    ),
}


def baseline(d: Present) -> Kwargs:
    """The telemt ``UserInfo`` fields of a node that already matches ``d``."""
    return {
        "enabled": d.enabled,
        "expiration_rfc3339": plus_zero(d.expiration),
        "secret_fp": secret_fingerprint(d.secret),
        **d.limits.as_dict(),
    }


def request_for_patch(name: str, patch: Fields) -> Request | None:
    if not patch:
        return None
    if patch == {"enabled": False}:
        return Request("POST", f"/v1/users/{name}/disable", None)
    if patch == {"enabled": True}:
        return Request("POST", f"/v1/users/{name}/enable", None)
    return Request("PATCH", f"/v1/users/{name}", dict(patch))


def create_body(d: Present, name: str) -> Fields:
    body: Fields = {"username": name, "secret": d.secret, "enabled": d.enabled}
    if d.expiration is not None:
        body["expiration_rfc3339"] = z(d.expiration)
    body.update({k: v for k, v in d.limits.as_dict().items() if v is not None})
    return body


def planned_request(name: str, d: Present | Absent, obs: Observed | None) -> Request | None:
    return mutation_to_request(name, plan_mutation(d, obs))


def at_now(snap: Snapshot) -> Present:
    d = desired(snap, NOW)
    assert isinstance(d, Present)
    return d


# ---------------------------------------------------------------------------
# The tables
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("label", list(SCENARIOS))
def test_desired_enabled_column(label: str) -> None:
    snap, enabled = SCENARIOS[label]
    d = at_now(snap)
    assert d.enabled is enabled
    assert d.expiration == snap.expires_at
    assert d.limits == (SYSTEM_LIMITS if snap.is_system else NULL_LIMITS)


@pytest.mark.parametrize("label", list(SCENARIOS))
def test_missing_user_is_created_with_exactly_the_desired_fields(label: str) -> None:
    snap, _ = SCENARIOS[label]
    d = at_now(snap)
    name = user_name(snap)
    expected = Request("POST", "/v1/users", create_body(d, name))
    assert planned_request(name, d, None) == expected
    assert planned_request(name, d, Observed.absent()) == expected
    body = expected.json
    assert body is not None
    assert body["enabled"] is d.enabled
    if not snap.is_system:  # connections are never limited for normal users
        assert not set(body) & set(LIMIT_FIELDS)
    else:
        assert body["max_tcp_conns"] == 16
        assert body["max_unique_ips"] == 2


@pytest.mark.parametrize("label", list(SCENARIOS))
def test_matching_node_means_no_request_in_every_spelling(label: str) -> None:
    snap, _ = SCENARIOS[label]
    d = at_now(snap)
    kw = baseline(d)
    assert planned_request(user_name(snap), d, Observed.from_api(**kw)) is None  # type: ignore[arg-type]
    if d.expiration is not None:
        for text in (
            z(d.expiration),
            z(d.expiration).replace("Z", "+00:00"),
            z(d.expiration).replace("Z", ".000000+00:00"),
            datetime.fromtimestamp(d.expiration, timezone(timedelta(hours=3))).isoformat(),
        ):
            obs = Observed.from_api(**{**kw, "expiration_rfc3339": text})  # type: ignore[arg-type]
            assert planned_request(user_name(snap), d, obs) is None, text


@pytest.mark.parametrize("label", list(SCENARIOS))
@pytest.mark.parametrize("variation", list(VARIATIONS))
def test_one_differing_field(label: str, variation: str) -> None:
    snap, _ = SCENARIOS[label]
    d = at_now(snap)
    name = user_name(snap)
    var = VARIATIONS[variation]
    obs = Observed.from_api(**var.apply(baseline(d), d))  # type: ignore[arg-type]
    assert planned_request(name, d, obs) == request_for_patch(name, var.patch(d))
    found = classify({name: d}, {name: obs}, PROBE, now=NOW)
    assert {item.kind for item in found} == var.classes(d, NOW)


_PAIRS = [
    pair
    for pair in itertools.combinations(VARIATIONS, 2)
    if VARIATIONS[pair[0]].field != VARIATIONS[pair[1]].field
]


@pytest.mark.parametrize("label", list(SCENARIOS))
@pytest.mark.parametrize(("first", "second"), _PAIRS)
def test_two_differing_fields_make_one_request(label: str, first: str, second: str) -> None:
    snap, _ = SCENARIOS[label]
    d = at_now(snap)
    name = user_name(snap)
    a, b = VARIATIONS[first], VARIATIONS[second]
    kw = b.apply(a.apply(baseline(d), d), d)
    obs = Observed.from_api(**kw)  # type: ignore[arg-type]
    patch = {**a.patch(d), **b.patch(d)}
    assert planned_request(name, d, obs) == request_for_patch(name, patch)
    found = classify({name: d}, {name: obs}, PROBE, now=NOW)
    assert {item.kind for item in found} == a.classes(d, NOW) | b.classes(d, NOW)


def test_the_pair_table_is_not_trivially_small() -> None:
    assert len(_PAIRS) >= 20
    assert len(SCENARIOS) * (len(VARIATIONS) + len(_PAIRS)) >= 400


@pytest.mark.parametrize("label", list(ABSENT_SCENARIOS))
def test_absent_desired_state(label: str) -> None:
    snap = ABSENT_SCENARIOS[label]
    d = desired(snap, NOW)
    assert isinstance(d, Absent)
    name = user_name(snap)
    assert planned_request(name, d, None) is None
    assert planned_request(name, d, Observed.absent()) is None
    delete = Request("DELETE", f"/v1/users/{name}", None)
    for scenario in SCENARIOS.values():
        present = at_now(scenario[0])
        for kw in (
            baseline(present),
            {**baseline(present), "secret_fp": None},
            {**baseline(present), "enabled": not present.enabled},
        ):
            obs = Observed.from_api(**kw)  # type: ignore[arg-type]
            assert planned_request(name, d, obs) == delete


# ---------------------------------------------------------------------------
# The expiry boundary, end to end
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("now", "request_expected"),
    [
        (EXP - 2, None),
        (EXP - 1, None),  # one second before the cut: nothing yet
        (EXP, Request("POST", "/v1/users/alice/disable", None)),  # exactly at the instant
        (EXP + 1, Request("POST", "/v1/users/alice/disable", None)),
        (EXP + 86_400, Request("POST", "/v1/users/alice/disable", None)),
    ],
)
def test_expiry_cut_happens_exactly_at_the_expiry_instant(
    now: int, request_expected: Request | None
) -> None:
    snap = Snapshot("active", EXP, SECRET_A, False, "active")
    d = desired(snap, now)
    node = Observed.from_api(
        enabled=True,
        expiration_rfc3339=plus_zero(EXP),
        secret_fp=secret_fingerprint(SECRET_A),
    )
    assert planned_request("alice", d, node) == request_expected
    kinds = {item.kind for item in classify({"alice": d}, {"alice": node}, PROBE, now=now)}
    assert kinds == (set() if request_expected is None else {C.EXPIRE_DISABLE})


@pytest.mark.parametrize(
    ("new_expiry", "status", "expected_patch"),
    [
        (EXP2, "active", {"enabled": True, "expiration_rfc3339": z(EXP2)}),  # renewal after a cut
        (EXP2, "disabled", {"expiration_rfc3339": z(EXP2)}),  # still disabled by the admin
        (EXP, "active", {"enabled": True}),  # the expiry was edited back to the same date
        (NOW, "active", {"expiration_rfc3339": z(NOW)}),  # moved to now: stays cut
    ],
)
def test_renewal_after_a_cut(new_expiry: int, status: str, expected_patch: Fields) -> None:
    cut = Observed.from_api(
        enabled=False,
        expiration_rfc3339=plus_zero(EXP),
        secret_fp=secret_fingerprint(SECRET_A),
    )
    d = desired(Snapshot(status, new_expiry, SECRET_A, False, "active"), NOW)
    assert planned_request("alice", d, cut) == request_for_patch("alice", expected_patch)


def test_a_secret_change_is_never_planned_from_an_unknown_fingerprint() -> None:
    other = Snapshot("active", EXP, SECRET_B, False, "active")
    d = at_now(other)
    unknown = Observed.from_api(enabled=True, expiration_rfc3339=plus_zero(EXP), secret_fp=None)
    assert planned_request("alice", d, unknown) is None
    equal = Observed.from_api(
        enabled=True, expiration_rfc3339=plus_zero(EXP), secret_fp=secret_fingerprint(SECRET_B)
    )
    assert planned_request("alice", d, equal) is None
    differs = Observed.from_api(
        enabled=True, expiration_rfc3339=plus_zero(EXP), secret_fp=secret_fingerprint(SECRET_A)
    )
    assert planned_request("alice", d, differs) == Request(
        "PATCH", "/v1/users/alice", {"secret": SECRET_B}
    )
