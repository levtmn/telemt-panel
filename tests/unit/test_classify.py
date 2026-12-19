"""Unit tests for mtpanel.domain.classify: observe classes and the managed gate (design 5.5)."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import FrozenInstanceError

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from mtpanel.crypto import secret_fingerprint
from mtpanel.domain.classify import (
    EXPECTED_CLASSES,
    Discrepancy,
    DiscrepancyClass,
    GateBlocker,
    GateDecision,
    Summary,
    classify,
    observe_gate,
    summarize,
)
from mtpanel.domain.desired import (
    NULL_LIMITS,
    SYSTEM_LIMITS,
    Absent,
    Desired,
    Limits,
    Snapshot,
    desired,
)
from mtpanel.domain.diff import (
    Create,
    Delete,
    Nothing,
    Observed,
    Patch,
    plan_mutation,
)
from tests.unit.test_desired_support import (
    AD_TAG,
    EXP,
    EXP2,
    FP_A,
    FP_B,
    NOW,
    PAST,
    SECRET_A,
    SECRET_B,
    SECRET_C,
    desired_strategy,
    have,
    observed_strategy,
    want,
)

PROP = settings(max_examples=500, deadline=None, derandomize=True)
PROBE = "_probe"
C = DiscrepancyClass


def run(
    desired_map: Mapping[str, Desired],
    observed_map: Mapping[str, Observed],
    *,
    now: int = NOW,
    probe: str = PROBE,
) -> list[Discrepancy]:
    return classify(desired_map, observed_map, probe, now=now)


def kinds(found: list[Discrepancy]) -> set[DiscrepancyClass]:
    return {item.kind for item in found}


# ---------------------------------------------------------------------------
# The class table of design 5.5
# ---------------------------------------------------------------------------


def test_class_names_are_the_design_names() -> None:
    assert {c.value for c in DiscrepancyClass} == {
        "expire_disable",
        "probe_create",
        "limits_clear",
        "missing_user",
        "unknown_user",
        "secret_mismatch",
        "expiry_mismatch",
        "enabled_mismatch",
    }


@pytest.mark.parametrize(
    ("kind", "expected"),
    [
        (C.EXPIRE_DISABLE, True),
        (C.PROBE_CREATE, True),
        (C.LIMITS_CLEAR, True),
        (C.MISSING_USER, False),
        (C.UNKNOWN_USER, False),
        (C.SECRET_MISMATCH, False),
        (C.EXPIRY_MISMATCH, False),
        (C.ENABLED_MISMATCH, False),
    ],
)
def test_expected_flag_follows_the_table(kind: DiscrepancyClass, expected: bool) -> None:
    assert (kind in EXPECTED_CLASSES) is expected
    assert Discrepancy(kind, "bob").expected is expected


def test_expected_classes_are_exactly_three() -> None:
    assert frozenset({C.EXPIRE_DISABLE, C.PROBE_CREATE, C.LIMITS_CLEAR}) == EXPECTED_CLASSES


def test_discrepancy_id_and_equality() -> None:
    item = Discrepancy(C.LIMITS_CLEAR, "bob", {"action": "clear"})
    assert item.id == "limits_clear:bob"
    assert item == Discrepancy(C.LIMITS_CLEAR, "bob", {"action": "clear"})
    assert item != Discrepancy(C.LIMITS_CLEAR, "bob", {"action": "set"})
    assert Discrepancy(C.MISSING_USER, "x").details == {}
    other = Discrepancy(C.LIMITS_CLEAR, "bob", {"x": "y"})
    assert hash(item) == hash(other)  # the details dict is not part of the hash
    assert len({item, other}) == 2  # but it is part of equality


# ---------------------------------------------------------------------------
# One pair at a time
# ---------------------------------------------------------------------------


def test_matching_state_has_no_discrepancy() -> None:
    assert run({"bob": want()}, {"bob": have()}) == []


def test_missing_user() -> None:
    assert run({"bob": want()}, {}) == [Discrepancy(C.MISSING_USER, "bob")]
    # an observation with present=False is "not there" as well
    assert run({"bob": want()}, {"bob": Observed.absent()}) == [Discrepancy(C.MISSING_USER, "bob")]


def test_probe_create_is_the_expected_form_of_a_missing_probe() -> None:
    desired_map = {PROBE: want(expiration=None, limits=SYSTEM_LIMITS)}
    assert run(desired_map, {}) == [Discrepancy(C.PROBE_CREATE, PROBE)]
    assert run(desired_map, {PROBE: Observed.absent()}) == [Discrepancy(C.PROBE_CREATE, PROBE)]
    # only the configured probe name gets the expected class
    assert run({"_probe2": want()}, {}) == [Discrepancy(C.MISSING_USER, "_probe2")]
    assert run({"bob": want()}, {}, probe="bob") == [Discrepancy(C.PROBE_CREATE, "bob")]


def test_probe_present_and_correct_is_not_a_discrepancy() -> None:
    desired_map = {PROBE: want(expiration=None, limits=SYSTEM_LIMITS)}
    observed = {PROBE: have(expiration=None, limits=SYSTEM_LIMITS)}
    assert run(desired_map, observed) == []


def test_probe_with_a_wrong_secret_is_a_normal_unexpected_mismatch() -> None:
    desired_map = {PROBE: want(secret=SECRET_B, expiration=None, limits=SYSTEM_LIMITS)}
    observed = {PROBE: have(expiration=None, limits=SYSTEM_LIMITS, secret_fp=FP_A)}
    assert run(desired_map, observed) == [Discrepancy(C.SECRET_MISMATCH, PROBE)]


def test_probe_on_the_node_without_a_panel_row_is_ignored() -> None:
    assert run({}, {PROBE: have(expiration=None, limits=SYSTEM_LIMITS)}) == []
    assert run({"bob": want()}, {"bob": have(), PROBE: have()}) == []


def test_probe_limits_that_differ_are_limits_clear_with_action_set() -> None:
    desired_map = {PROBE: want(expiration=None, limits=SYSTEM_LIMITS)}
    observed = {PROBE: have(expiration=None, limits=Limits(max_tcp_conns=16))}
    (item,) = run(desired_map, observed)
    assert item.kind is C.LIMITS_CLEAR
    assert item.details["action"] == "set"
    assert item.details["fields"] == ("max_unique_ips",)


def test_unknown_user() -> None:
    found = run({"bob": want()}, {"bob": have(), "stranger": have()})
    assert found == [Discrepancy(C.UNKNOWN_USER, "stranger", {"reason": "not_in_panel"})]


def test_unknown_user_ignores_entries_that_are_not_present() -> None:
    assert run({"bob": want()}, {"bob": have(), "ghost": Observed.absent()}) == []


def test_user_names_are_case_sensitive() -> None:
    found = run({"Bob": want()}, {"bob": have()})
    assert {(d.kind, d.username) for d in found} == {
        (C.MISSING_USER, "Bob"),
        (C.UNKNOWN_USER, "bob"),
    }


def test_tombstone_still_on_the_node_is_unknown_user_never_an_automatic_delete() -> None:
    found = run({"gone": Absent()}, {"gone": have()})
    assert found == [Discrepancy(C.UNKNOWN_USER, "gone", {"reason": "deleted_in_panel"})]
    assert not found[0].expected
    assert run({"gone": Absent()}, {}) == []
    assert run({"gone": Absent()}, {"gone": Observed.absent()}) == []


def test_secret_mismatch_only_when_the_fingerprint_is_known_and_different() -> None:
    d = {"bob": want(secret=SECRET_B)}
    assert run(d, {"bob": have(secret_fp=FP_A)}) == [Discrepancy(C.SECRET_MISMATCH, "bob")]
    assert run(d, {"bob": have(secret_fp=FP_B)}) == []
    assert run(d, {"bob": have(secret_fp=None)}) == []  # unobservable: another alert's business


def test_secret_mismatch_details_carry_no_secret_material() -> None:
    (item,) = run({"bob": want(secret=SECRET_B)}, {"bob": have(secret_fp=FP_A)})
    assert item.details == {}
    text = repr(item)
    for leaked in (SECRET_A, SECRET_B, FP_A, FP_B):
        assert leaked not in text


def test_expiry_mismatch_details() -> None:
    (item,) = run({"bob": want(expiration=EXP2)}, {"bob": have(expiration=EXP)})
    assert item.kind is C.EXPIRY_MISMATCH
    assert item.details == {"desired": "2026-11-05T20:59:00Z", "observed": "2026-10-05T20:59:00Z"}
    (gone,) = run({"bob": want(expiration=None)}, {"bob": have(expiration=EXP)})
    assert gone.details == {"desired": None, "observed": "2026-10-05T20:59:00Z"}
    (added,) = run({"bob": want(expiration=EXP)}, {"bob": have(expiration=None)})
    assert added.details == {"desired": "2026-10-05T20:59:00Z", "observed": None}
    (shifted,) = run({"bob": want(expiration=EXP + 1)}, {"bob": have(expiration=EXP)})
    assert shifted.kind is C.EXPIRY_MISMATCH  # one second is enough


def test_enabled_mismatch_both_directions() -> None:
    (a,) = run({"bob": want(enabled=True)}, {"bob": have(enabled=False)})
    assert (a.kind, a.details) == (C.ENABLED_MISMATCH, {"desired": True, "observed": False})
    # disabled in the panel by the admin (future expiry), enabled on the node: not an expiry cut
    (b,) = run({"bob": want(enabled=False)}, {"bob": have(enabled=True)})
    assert (b.kind, b.details) == (C.ENABLED_MISMATCH, {"desired": False, "observed": True})


def test_expire_disable_is_expired_in_the_panel_but_enabled_on_the_node() -> None:
    d = {"bob": want(enabled=False, expiration=PAST)}
    (item,) = run(d, {"bob": have(enabled=True, expiration=PAST)})
    assert item.kind is C.EXPIRE_DISABLE
    assert item.details == {"expired_at": "2026-09-20T20:59:00Z"}
    assert item.expected
    # already disabled on the node: nothing to report
    assert run(d, {"bob": have(enabled=False, expiration=PAST)}) == []


def test_expire_disable_boundary_is_the_expiry_instant_itself() -> None:
    """``desired`` disables at ``expires_at == now``; classification must agree."""
    snap = Snapshot("active", NOW, SECRET_A, False, "active")
    at = desired(snap, NOW)
    observed = {"bob": have(enabled=True, expiration=NOW)}
    assert run({"bob": at}, observed, now=NOW)[0].kind is C.EXPIRE_DISABLE
    # one second earlier the panel wants the user enabled: they agree, no discrepancy
    earlier = desired(snap, NOW - 1)
    assert run({"bob": earlier}, observed, now=NOW - 1) == []
    # a hand-built "disabled" state whose expiry is still in the future is an admin decision
    future = want(enabled=False, expiration=NOW + 1)
    (item,) = run({"bob": future}, {"bob": have(enabled=True, expiration=NOW + 1)}, now=NOW)
    assert item.kind is C.ENABLED_MISMATCH


def test_enabled_in_the_panel_but_disabled_on_an_expired_node_entry_is_a_mismatch() -> None:
    # the panel wants it enabled although the expiry is in the past (a hand-built state): the
    # direction guard keeps this from being called expire_disable
    d = {"bob": want(enabled=True, expiration=PAST)}
    (item,) = run(d, {"bob": have(enabled=False, expiration=PAST)})
    assert item.kind is C.ENABLED_MISMATCH


def test_admin_disabled_and_expired_counts_as_expire_disable() -> None:
    """Expired per the DB wins: the user is cut either way and the cut is expected."""
    snap = Snapshot("disabled", PAST, SECRET_A, False, "active")
    (item,) = run({"bob": desired(snap, NOW)}, {"bob": have(enabled=True, expiration=PAST)})
    assert item.kind is C.EXPIRE_DISABLE


def test_limits_clear_values_known() -> None:
    legacy = Limits(max_tcp_conns=100, max_unique_ips=5, user_ad_tag=AD_TAG)
    (item,) = run({"bob": want()}, {"bob": have(limits=legacy)})
    assert item.kind is C.LIMITS_CLEAR
    assert item.details == {
        "action": "clear",
        "fields": ("user_ad_tag", "max_tcp_conns", "max_unique_ips"),
    }
    assert AD_TAG not in repr(item)


def test_limits_clear_hash_only_has_no_field_list() -> None:
    (item,) = run({"bob": want()}, {"bob": have(limits=Limits(data_quota_bytes=0), hash_only=True)})
    assert item.kind is C.LIMITS_CLEAR
    assert item.details == {"action": "clear"}


def test_equal_limits_are_not_a_discrepancy() -> None:
    assert run({"bob": want()}, {"bob": have(hash_only=True)}) == []
    sys_d = {PROBE: want(expiration=None, limits=SYSTEM_LIMITS)}
    assert run(sys_d, {PROBE: have(expiration=None, limits=SYSTEM_LIMITS, hash_only=True)}) == []


def test_one_user_can_have_several_discrepancies_one_per_class() -> None:
    d = {"bob": want(secret=SECRET_B, enabled=False, expiration=PAST)}
    o = {"bob": have(enabled=True, expiration=EXP, secret_fp=FP_A, limits=Limits(max_tcp_conns=1))}
    found = run(d, o)
    assert [item.kind for item in found] == sorted(
        [C.EXPIRE_DISABLE, C.EXPIRY_MISMATCH, C.LIMITS_CLEAR, C.SECRET_MISMATCH],
        key=lambda c: c.value,
    )
    assert all(item.username == "bob" for item in found)
    assert len({item.id for item in found}) == 4


def test_in_runtime_is_irrelevant_to_classification() -> None:
    assert run({"bob": want()}, {"bob": have(in_runtime=False)}) == []


def test_result_is_sorted_by_user_name_then_class_name() -> None:
    d = {
        "zed": want(),
        "amy": want(secret=SECRET_B, enabled=False, expiration=PAST),
        "bob": want(),
    }
    o = {
        "zed": have(enabled=False),
        "amy": have(enabled=True, expiration=PAST, secret_fp=FP_A),
        "mid": have(),
    }
    found = run(d, o)
    assert [(item.username, item.kind.value) for item in found] == [
        ("amy", "expire_disable"),
        ("amy", "secret_mismatch"),
        ("bob", "missing_user"),
        ("mid", "unknown_user"),
        ("zed", "enabled_mismatch"),
    ]
    assert found == run(dict(reversed(d.items())), dict(reversed(o.items())))


def test_classification_does_not_modify_its_inputs() -> None:
    d: dict[str, Desired] = {"bob": want()}
    o = {"bob": have(enabled=False)}
    run(d, o)
    assert d == {"bob": want()}
    assert o == {"bob": have(enabled=False)}


# ---------------------------------------------------------------------------
# classify() agrees with plan_mutation() on every pair
# ---------------------------------------------------------------------------


@given(d=desired_strategy, o=observed_strategy, now=st.sampled_from([NOW, EXP, EXP + 1]))
@PROP
def test_classification_is_consistent_with_the_planned_mutation(
    d: Desired, o: Observed | None, now: int
) -> None:
    observed_map = {} if o is None else {"u": o}
    found = classify({"u": d}, observed_map, PROBE, now=now)
    got = kinds(found)
    planned = plan_mutation(d, o)
    if isinstance(planned, Nothing):
        assert found == []
    elif isinstance(planned, Delete):
        assert got == {C.UNKNOWN_USER}
    elif isinstance(planned, Create):
        assert got == {C.MISSING_USER}
    else:
        assert found, planned
        fields = set(planned.fields) if isinstance(planned, Patch) else {"enabled"}
        assert (C.SECRET_MISMATCH in got) == ("secret" in fields)
        assert (C.EXPIRY_MISMATCH in got) == ("expiration_rfc3339" in fields)
        assert (C.LIMITS_CLEAR in got) == bool(fields - {"secret", "enabled", "expiration_rfc3339"})
        assert bool(got & {C.EXPIRE_DISABLE, C.ENABLED_MISMATCH}) == ("enabled" in fields)
        assert not got & {C.MISSING_USER, C.UNKNOWN_USER, C.PROBE_CREATE}
    # one discrepancy per class and user
    assert len({item.id for item in found}) == len(found)


# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------


def test_summary_of_nothing_has_every_class_at_zero() -> None:
    summary = summarize([])
    assert summary == Summary(total=0, expected=0, unexpected=0, by_class=dict.fromkeys(C, 0))
    assert set(summary.by_class) == set(C)


def test_summary_counts() -> None:
    items = [
        Discrepancy(C.EXPIRE_DISABLE, "a"),
        Discrepancy(C.EXPIRE_DISABLE, "b"),
        Discrepancy(C.PROBE_CREATE, PROBE),
        Discrepancy(C.LIMITS_CLEAR, "c"),
        Discrepancy(C.MISSING_USER, "d"),
        Discrepancy(C.UNKNOWN_USER, "e"),
        Discrepancy(C.UNKNOWN_USER, "f"),
        Discrepancy(C.SECRET_MISMATCH, "g"),
    ]
    summary = summarize(iter(items))
    assert (summary.total, summary.expected, summary.unexpected) == (8, 4, 4)
    assert summary.count(C.EXPIRE_DISABLE) == 2
    assert summary.count(C.PROBE_CREATE) == 1
    assert summary.count(C.LIMITS_CLEAR) == 1
    assert summary.count(C.MISSING_USER) == 1
    assert summary.count(C.UNKNOWN_USER) == 2
    assert summary.count(C.SECRET_MISMATCH) == 1
    assert summary.count(C.EXPIRY_MISMATCH) == 0
    assert summary.count(C.ENABLED_MISMATCH) == 0


# ---------------------------------------------------------------------------
# The observe -> managed gate
# ---------------------------------------------------------------------------


def expired(name: str) -> Discrepancy:
    return Discrepancy(C.EXPIRE_DISABLE, name)


def test_gate_with_no_discrepancy_opens() -> None:
    decision = observe_gate([], [])
    assert decision == GateDecision(True, (), frozenset(), frozenset())
    assert decision.can_switch_to_managed


def test_gate_requires_every_expected_discrepancy_to_be_confirmed() -> None:
    items = [expired("a"), expired("b"), Discrepancy(C.PROBE_CREATE, PROBE)]
    none = observe_gate(items, [])
    assert not none.can_switch_to_managed
    assert [(b.reason, b.discrepancy.id) for b in none.blockers] == [
        ("unconfirmed", "expire_disable:a"),
        ("unconfirmed", "expire_disable:b"),
        ("unconfirmed", "probe_create:_probe"),
    ]
    assert none.permitted_ids == frozenset()
    partial = observe_gate(items, ["expire_disable:a", "probe_create:_probe"])
    assert not partial.can_switch_to_managed
    assert [b.discrepancy.id for b in partial.blockers] == ["expire_disable:b"]
    full = observe_gate(items, ["expire_disable:a", "expire_disable:b", "probe_create:_probe"])
    assert full.can_switch_to_managed
    assert full.blockers == ()
    assert full.permitted_ids == {"expire_disable:a", "expire_disable:b", "probe_create:_probe"}


@pytest.mark.parametrize(
    "kind",
    [C.MISSING_USER, C.UNKNOWN_USER, C.SECRET_MISMATCH, C.EXPIRY_MISMATCH, C.ENABLED_MISMATCH],
)
def test_one_unexpected_discrepancy_blocks_even_with_everything_confirmed(
    kind: DiscrepancyClass,
) -> None:
    bad = Discrepancy(kind, "bob")
    items = [expired("a"), bad]
    decision = observe_gate(items, ["expire_disable:a", bad.id])
    assert not decision.can_switch_to_managed
    assert decision.blockers == (GateBlocker("unexpected", bad),)
    assert decision.permitted_ids == frozenset()  # nothing is permitted while blocked


def test_unexpected_blockers_and_unconfirmed_blockers_are_listed_together() -> None:
    bad = Discrepancy(C.MISSING_USER, "bob")
    decision = observe_gate([bad, expired("a")], [])
    assert [b.reason for b in decision.blockers] == ["unexpected", "unconfirmed"]


def test_confirmation_must_name_the_class_and_the_user() -> None:
    items = [expired("a")]
    for wrong in ("limits_clear:a", "expire_disable:b", "a", "expire_disable:", "EXPIRE_DISABLE:a"):
        assert not observe_gate(items, [wrong]).can_switch_to_managed


def test_stale_confirmations_grant_nothing_and_do_not_block() -> None:
    items = [expired("a")]
    decision = observe_gate(items, ["expire_disable:a", "expire_disable:gone", "missing_user:x"])
    assert decision.can_switch_to_managed
    assert decision.permitted_ids == {"expire_disable:a"}
    assert decision.stale_confirmations == {"expire_disable:gone", "missing_user:x"}


def test_an_expected_discrepancy_that_appeared_after_confirmation_blocks() -> None:
    confirmed = ["expire_disable:a"]
    assert observe_gate([expired("a")], confirmed).can_switch_to_managed
    later = observe_gate([expired("a"), expired("late")], confirmed)
    assert not later.can_switch_to_managed
    assert [b.discrepancy.id for b in later.blockers] == ["expire_disable:late"]


@pytest.mark.parametrize("container", [list, tuple, set, frozenset, iter])
def test_confirmed_ids_can_be_any_collection(container: type) -> None:
    ids = container(["expire_disable:a"]) if container is not iter else ["expire_disable:a"]
    assert observe_gate([expired("a")], ids).can_switch_to_managed


def test_gate_accepts_a_generator_of_discrepancies() -> None:
    decision = observe_gate((d for d in [expired("a")]), {"expire_disable:a"})
    assert decision.can_switch_to_managed


def test_permission_is_the_confirmed_expected_set_only() -> None:
    items = [expired("a"), Discrepancy(C.LIMITS_CLEAR, "b")]
    decision = observe_gate(items, {"expire_disable:a", "limits_clear:b"})
    assert decision.permitted_ids == frozenset({"expire_disable:a", "limits_clear:b"})
    assert isinstance(decision.permitted_ids, frozenset)


# ---------------------------------------------------------------------------
# A realistic 1000-user node
# ---------------------------------------------------------------------------


def _name(i: int) -> str:
    return f"user{i:04d}"


def _secret(i: int) -> str:
    return f"{i:032x}"


def build_node() -> tuple[dict[str, Desired], dict[str, Observed]]:
    """1000 panel users plus ``_probe`` against the node's view of them (all secrets fake)."""
    desired_map: dict[str, Desired] = {}
    observed: dict[str, Observed] = {}

    def snap(i: int, status: str = "active", expires_at: int | None = EXP) -> Desired:
        return desired(Snapshot(status, expires_at, _secret(i), False, "active"), NOW)

    def node(i: int, **kwargs: object) -> Observed:
        params: dict[str, object] = {"secret_fp": secret_fingerprint(_secret(i)), "expiration": EXP}
        params.update(kwargs)
        return have(**params)  # type: ignore[arg-type]

    for i in range(1000):
        name = _name(i)
        if i < 900:  # in sync, some without an expiry
            expiry = None if i % 10 == 0 else EXP
            desired_map[name] = snap(i, expires_at=expiry)
            observed[name] = node(i, expiration=expiry)
        elif i < 920:  # expired per the panel, still enabled on the node (legacy)
            desired_map[name] = snap(i, expires_at=PAST)
            observed[name] = node(i, expiration=PAST, enabled=True)
        elif i < 925:  # expired and already disabled
            desired_map[name] = snap(i, expires_at=PAST)
            observed[name] = node(i, expiration=PAST, enabled=False)
        elif i < 935:  # per-user limits left over from the legacy panel
            desired_map[name] = snap(i)
            limits = [
                Limits(max_tcp_conns=100),
                Limits(max_unique_ips=3),
                Limits(data_quota_bytes=10**12),
                Limits(rate_limit_up_bps=10**6, rate_limit_down_bps=10**6),
                Limits(user_ad_tag=AD_TAG),
            ][i % 5]
            observed[name] = node(i, limits=limits, hash_only=i % 2 == 0)
        elif i < 938:  # not on the node at all
            desired_map[name] = snap(i)
        elif i < 940:  # different secret on the node
            desired_map[name] = snap(i)
            observed[name] = node(i, secret_fp=FP_B)
        elif i < 942:  # different expiry on the node
            desired_map[name] = snap(i)
            observed[name] = node(i, expiration=EXP2)
        elif i < 944:  # active in the panel, disabled on the node
            desired_map[name] = snap(i)
            observed[name] = node(i, enabled=False)
        elif i == 944:  # disabled by the admin in the panel, enabled on the node
            desired_map[name] = snap(i, status="disabled")
            observed[name] = node(i, enabled=True)
        elif i < 950:  # the node returns no links.tls: secret unobservable, otherwise equal
            desired_map[name] = snap(i)
            observed[name] = node(i, secret_fp=None)
        elif i == 950:  # expired and limited
            desired_map[name] = snap(i, expires_at=PAST)
            observed[name] = node(i, expiration=PAST, limits=Limits(max_tcp_conns=7))
        elif i == 951:  # tombstone that is still on the node
            desired_map[name] = snap(i, status="deleted")
            observed[name] = node(i)
        elif i == 952:  # tombstone that is gone from the node
            desired_map[name] = snap(i, status="deleted")
        else:  # equal
            desired_map[name] = snap(i)
            observed[name] = node(i)
    probe = desired(Snapshot("active", None, SECRET_C, True, "active"), NOW)
    desired_map[PROBE] = probe  # not on the node yet
    observed["legacy_guest"] = node(5000)
    observed["Alice_old"] = node(5001)
    return desired_map, observed


def _ids(found: list[Discrepancy], kind: DiscrepancyClass) -> set[str]:
    return {item.username for item in found if item.kind is kind}


def test_realistic_node_classification() -> None:
    desired_map, observed = build_node()
    found = classify(desired_map, observed, PROBE, now=NOW)

    assert _ids(found, C.EXPIRE_DISABLE) == {_name(i) for i in [*range(900, 920), 950]}
    assert _ids(found, C.PROBE_CREATE) == {PROBE}
    assert _ids(found, C.LIMITS_CLEAR) == {_name(i) for i in [*range(925, 935), 950]}
    assert _ids(found, C.MISSING_USER) == {_name(i) for i in range(935, 938)}
    assert _ids(found, C.UNKNOWN_USER) == {_name(951), "legacy_guest", "Alice_old"}
    assert _ids(found, C.SECRET_MISMATCH) == {_name(938), _name(939)}
    assert _ids(found, C.EXPIRY_MISMATCH) == {_name(940), _name(941)}
    assert _ids(found, C.ENABLED_MISMATCH) == {_name(942), _name(943), _name(944)}

    summary = summarize(found)
    assert summary.total == len(found) == 21 + 1 + 11 + 3 + 3 + 2 + 2 + 3
    assert summary.expected == 33
    assert summary.unexpected == 13
    reasons = {
        item.username: item.details["reason"] for item in found if item.details.get("reason")
    }
    assert reasons == {
        _name(951): "deleted_in_panel",
        "legacy_guest": "not_in_panel",
        "Alice_old": "not_in_panel",
    }


def test_realistic_node_gate_walkthrough() -> None:
    desired_map, observed = build_node()
    found = classify(desired_map, observed, PROBE, now=NOW)
    blocked = observe_gate(found, [d.id for d in found if d.expected])
    assert not blocked.can_switch_to_managed
    assert len(blocked.blockers) == 13
    assert {b.reason for b in blocked.blockers} == {"unexpected"}

    # the admin fixes the 13 unexpected ones on the node/panel; only expected ones remain
    remaining = [d for d in found if d.expected]
    assert len(remaining) == 33
    unconfirmed = observe_gate(remaining, [])
    assert not unconfirmed.can_switch_to_managed
    assert len(unconfirmed.blockers) == 33
    confirmed = observe_gate(remaining, [d.id for d in remaining])
    assert confirmed.can_switch_to_managed
    assert len(confirmed.permitted_ids) == 33
    assert confirmed.permitted_ids == {d.id for d in remaining}


def test_realistic_node_planned_mutations_match_the_classification() -> None:
    """Counting what the reconciler would do after the switch equals the confirmed set (+probe)."""
    desired_map, observed = build_node()
    found = classify(desired_map, observed, PROBE, now=NOW)
    expected_names = {d.username for d in found if d.expected}
    mutated = {
        name
        for name, d in desired_map.items()
        if not isinstance(plan_mutation(d, observed.get(name)), Nothing)
    }
    unexpected_names = {d.username for d in found if not d.expected}
    # every user that would be touched is either confirmed-expected or unexpected (blocking)
    assert mutated == expected_names | (unexpected_names & set(desired_map))
    assert (
        len(expected_names) == 21 + 1 + 11 - 1
    )  # user 950 is both expire_disable and limits_clear
    assert secret_fingerprint(SECRET_A) == FP_A  # sanity of the shared helpers
    assert SECRET_B != SECRET_C


def test_all_in_sync_node_is_clean() -> None:
    desired_map: dict[str, Desired] = {}
    observed: dict[str, Observed] = {}
    for i in range(1000):
        secret = _secret(i)
        desired_map[_name(i)] = want(secret=secret)
        observed[_name(i)] = have(secret_fp=secret_fingerprint(secret))
    desired_map[PROBE] = want(secret=SECRET_C, expiration=None, limits=SYSTEM_LIMITS)
    observed[PROBE] = have(
        secret_fp=secret_fingerprint(SECRET_C), expiration=None, limits=SYSTEM_LIMITS
    )
    found = classify(desired_map, observed, PROBE, now=NOW)
    assert found == []
    assert observe_gate(found, []).can_switch_to_managed
    assert NULL_LIMITS.is_empty


# ---------------------------------------------------------------------------
# Value semantics
# ---------------------------------------------------------------------------


def test_summary_is_hashable_and_frozen() -> None:
    summary = summarize([Discrepancy(C.MISSING_USER, "a")])
    assert hash(summary) == hash(summarize([Discrepancy(C.MISSING_USER, "a")]))
    assert summary == summarize([Discrepancy(C.MISSING_USER, "a")])
    assert summary != summarize([Discrepancy(C.UNKNOWN_USER, "a")])


@pytest.mark.parametrize(
    ("value", "attribute"),
    [
        (Discrepancy(C.MISSING_USER, "a"), "username"),
        (summarize([]), "total"),
        (GateBlocker("unexpected", Discrepancy(C.MISSING_USER, "a")), "reason"),
        (GateDecision(True, ()), "can_switch_to_managed"),
    ],
)
def test_classify_values_are_frozen_and_slotted(value: object, attribute: str) -> None:
    with pytest.raises(FrozenInstanceError):
        setattr(value, attribute, None)
    assert not hasattr(value, "__dict__")


def test_gate_decision_defaults() -> None:
    decision = GateDecision(False, ())
    assert decision.permitted_ids == frozenset()
    assert decision.stale_confirmations == frozenset()
