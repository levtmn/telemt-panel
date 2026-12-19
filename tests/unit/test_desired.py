"""Unit tests for mtpanel.domain.desired: the desired state (design 5.1) and its canonical hash."""

from __future__ import annotations

import hashlib
import itertools
import json
import re
from dataclasses import FrozenInstanceError, replace

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from mtpanel.crypto import secret_fingerprint
from mtpanel.domain.desired import (
    HASH_VERSION,
    LIMIT_FIELDS,
    NULL_LIMITS,
    NULL_LIMITS_HASH,
    SYSTEM_LIMITS,
    Absent,
    Limits,
    Present,
    Snapshot,
    absent_hash,
    canonical_json,
    desired,
    desired_hash,
    limits_hash,
    state_hash,
)
from tests.unit.test_desired_support import (
    AD_TAG,
    EXP,
    EXP2,
    EXP_TEXT,
    FP_A,
    NOW,
    PAST,
    SECRET_A,
    SECRET_B,
    present_strategy,
    want,
)

PROP = settings(max_examples=300, deadline=None, derandomize=True)


def snap(
    status: str = "active",
    expires_at: int | None = None,
    *,
    secret: str = SECRET_A,
    is_system: bool = False,
    node_status: str = "active",
) -> Snapshot:
    return Snapshot(
        status=status,
        expires_at=expires_at,
        secret=secret,
        is_system=is_system,
        node_status=node_status,
    )


# ---------------------------------------------------------------------------
# desired(): the truth table of design 5.1
# ---------------------------------------------------------------------------

ABSENT = Absent()


@pytest.mark.parametrize(
    ("status", "expires_at", "node_status", "expected_enabled"),
    [
        # active, no expiry
        ("active", None, "active", True),
        # active, expiry in the future (also one second ahead: the strict boundary)
        ("active", NOW + 1, "active", True),
        ("active", EXP, "active", True),
        # active, expiry exactly now: the cut happens AT expires_at (now < expires_at is strict)
        ("active", NOW, "active", False),
        ("active", NOW - 1, "active", False),
        ("active", PAST, "active", False),
        # disabled is never enabled, whatever the expiry
        ("disabled", None, "active", False),
        ("disabled", EXP, "active", False),
        ("disabled", PAST, "active", False),
        # every node status except "removed" keeps the user present
        ("active", None, "new", True),
        ("active", None, "provisioning", True),
        ("active", None, "paused", True),
        ("active", None, "error", True),
        ("disabled", None, "error", False),
    ],
)
def test_present_enabled_table(
    status: str, expires_at: int | None, node_status: str, expected_enabled: bool
) -> None:
    result = desired(snap(status, expires_at, node_status=node_status), NOW)
    assert isinstance(result, Present)
    assert result.enabled is expected_enabled
    assert result.expiration == expires_at  # always passed through, enabled or not
    assert result.secret == SECRET_A


@pytest.mark.parametrize("expires_at", [None, PAST, NOW, EXP])
@pytest.mark.parametrize("is_system", [False, True])
@pytest.mark.parametrize("node_status", ["new", "provisioning", "active", "paused", "error"])
def test_deleted_user_is_absent_on_any_live_node(
    expires_at: int | None, is_system: bool, node_status: str
) -> None:
    assert (
        desired(snap("deleted", expires_at, is_system=is_system, node_status=node_status), NOW)
        == ABSENT
    )


@pytest.mark.parametrize("status", ["active", "disabled", "deleted"])
@pytest.mark.parametrize("expires_at", [None, PAST, NOW, EXP])
@pytest.mark.parametrize("is_system", [False, True])
def test_removed_node_means_absent_for_every_user(
    status: str, expires_at: int | None, is_system: bool
) -> None:
    result = desired(snap(status, expires_at, is_system=is_system, node_status="removed"), NOW)
    assert result == ABSENT


def test_generated_truth_table_matches_the_design_rule() -> None:
    """The full product of every input class against the rule of 5.1, written out longhand."""
    statuses = ["active", "disabled", "deleted"]
    node_statuses = ["new", "provisioning", "active", "paused", "error", "removed"]
    expiries = [None, NOW - 1, NOW, NOW + 1]
    checked = 0
    for status, node_status, expires_at, is_system in itertools.product(
        statuses, node_statuses, expiries, [False, True]
    ):
        got = desired(snap(status, expires_at, is_system=is_system, node_status=node_status), NOW)
        if status == "deleted" or node_status == "removed":
            assert got == ABSENT
        else:
            if status != "active":
                enabled = False
            elif expires_at is None:
                enabled = True
            else:
                enabled = expires_at > NOW
            assert got == Present(
                secret=SECRET_A,
                enabled=enabled,
                expiration=expires_at,
                limits=SYSTEM_LIMITS if is_system else NULL_LIMITS,
            )
        checked += 1
    assert checked == 3 * 6 * 4 * 2


def test_now_moves_the_enabled_flag_but_nothing_else() -> None:
    s = snap("active", EXP)
    before = desired(s, EXP - 1)
    at = desired(s, EXP)
    assert isinstance(before, Present)
    assert isinstance(at, Present)
    assert before.enabled is True
    assert at.enabled is False
    assert replace(before, enabled=False) == at


def test_secret_is_passed_through_unchanged() -> None:
    result = desired(snap(secret=SECRET_B), NOW)
    assert isinstance(result, Present)
    assert result.secret == SECRET_B


def test_uppercase_secret_is_kept_as_given() -> None:
    result = desired(snap(secret=SECRET_A.upper()), NOW)
    assert isinstance(result, Present)
    assert result.secret == SECRET_A.upper()


def test_system_user_gets_the_probe_caps_and_normal_users_no_limits() -> None:
    system = desired(snap(is_system=True), NOW)
    normal = desired(snap(is_system=False), NOW)
    assert isinstance(system, Present)
    assert isinstance(normal, Present)
    assert system.limits == SYSTEM_LIMITS
    assert normal.limits == NULL_LIMITS


def test_limit_constants_are_exact() -> None:
    assert SYSTEM_LIMITS.max_tcp_conns == 16
    assert SYSTEM_LIMITS.max_unique_ips == 2
    assert SYSTEM_LIMITS.user_ad_tag is None
    assert SYSTEM_LIMITS.data_quota_bytes is None
    assert SYSTEM_LIMITS.rate_limit_up_bps is None
    assert SYSTEM_LIMITS.rate_limit_down_bps is None
    assert all(getattr(NULL_LIMITS, name) is None for name in LIMIT_FIELDS)
    assert NULL_LIMITS.is_empty
    assert not SYSTEM_LIMITS.is_empty
    assert Limits() == NULL_LIMITS


def test_system_user_can_still_be_disabled_or_deleted() -> None:
    disabled = desired(snap("disabled", is_system=True), NOW)
    assert isinstance(disabled, Present)
    assert disabled.enabled is False
    assert disabled.limits == SYSTEM_LIMITS
    assert desired(snap("deleted", is_system=True), NOW) == ABSENT


@given(
    status=st.sampled_from(["active", "disabled", "deleted"]),
    node_status=st.sampled_from(["new", "provisioning", "active", "paused", "error", "removed"]),
    expires_at=st.one_of(st.none(), st.integers(min_value=NOW - 5, max_value=NOW + 5)),
    is_system=st.booleans(),
)
@PROP
def test_desired_property(
    status: str, node_status: str, expires_at: int | None, is_system: bool
) -> None:
    got = desired(snap(status, expires_at, is_system=is_system, node_status=node_status), NOW)
    if status == "deleted" or node_status == "removed":
        assert isinstance(got, Absent)
        return
    assert isinstance(got, Present)
    cut = expires_at is not None and expires_at <= NOW
    assert got.enabled == (status == "active" and not cut)
    assert got.expiration == expires_at


# ---------------------------------------------------------------------------
# Snapshot / Present validation and privacy
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("status", ["ACTIVE", "", "paused", "removed", "enabled"])
def test_snapshot_rejects_unknown_user_status(status: str) -> None:
    with pytest.raises(ValueError, match="unknown user status"):
        snap(status)


@pytest.mark.parametrize("node_status", ["REMOVED", "", "deleted", "enabled"])
def test_snapshot_rejects_unknown_node_status(node_status: str) -> None:
    with pytest.raises(ValueError, match="unknown node status"):
        snap(node_status=node_status)


@pytest.mark.parametrize(
    "secret",
    ["", "abc", SECRET_A[:-1], SECRET_A + "0", "zz" * 16, SECRET_A.replace("0", " ", 1), "é" * 32],
)
def test_bad_secrets_are_rejected_without_echoing_them(secret: str) -> None:
    with pytest.raises(ValueError, match="32 hex") as snap_err:
        snap(secret=secret)
    with pytest.raises(ValueError, match="32 hex") as present_err:
        want(secret=secret)
    for err in (snap_err, present_err):
        assert secret not in str(err.value) or secret == ""


@pytest.mark.parametrize("bad", [True, 1.5, "1"])
def test_instants_of_the_wrong_type_are_rejected_naming_the_field(bad: object) -> None:
    with pytest.raises(ValueError, match=r"^expires_at must be an int epoch second or None$"):
        snap(expires_at=bad)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match=r"^expiration must be an int epoch second or None$"):
        want(expiration=bad)  # type: ignore[arg-type]


@pytest.mark.parametrize("bad", [-(2**70), 2**70])
def test_instants_outside_the_calendar_are_rejected(bad: object) -> None:
    with pytest.raises(ValueError, match=r"out of range"):
        snap(expires_at=bad)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match=r"out of range"):
        want(expiration=bad)  # type: ignore[arg-type]


def test_snapshot_and_present_reject_wrong_types() -> None:
    with pytest.raises(ValueError, match="is_system"):
        Snapshot("active", None, SECRET_A, 1, "active")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="enabled"):
        Present(SECRET_A, 1, None, NULL_LIMITS)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="limits"):
        Present(SECRET_A, True, None, {})  # type: ignore[arg-type]


@pytest.mark.parametrize("now", [True, 1.0, "1", None])
def test_now_must_be_an_int(now: object) -> None:
    with pytest.raises(ValueError, match="now"):
        desired(snap(), now)  # type: ignore[arg-type]


def test_secret_never_appears_in_repr() -> None:
    for obj in (snap(secret=SECRET_A), want(secret=SECRET_A), desired(snap(), NOW)):
        assert SECRET_A not in repr(obj)
        assert SECRET_A not in str(obj)


@pytest.mark.parametrize(
    ("value", "attribute"),
    [
        (want(), "enabled"),
        (snap(), "status"),
        (Limits(), "max_tcp_conns"),
        (NULL_LIMITS, "max_unique_ips"),
        (SYSTEM_LIMITS, "max_tcp_conns"),
    ],
)
def test_values_are_frozen_and_slotted(value: object, attribute: str) -> None:
    with pytest.raises(FrozenInstanceError):
        setattr(value, attribute, 99)
    assert not hasattr(value, "__dict__")  # slots: no per-instance dict


def test_absent_is_a_frozen_slotted_singleton_like_value() -> None:
    assert Absent() == Absent()
    assert hash(Absent()) == hash(Absent())
    assert not hasattr(Absent(), "__dict__")


# ---------------------------------------------------------------------------
# Limits
# ---------------------------------------------------------------------------


def test_limits_accept_the_u64_range_and_reject_the_rest() -> None:
    assert Limits(max_tcp_conns=0).max_tcp_conns == 0
    assert Limits(data_quota_bytes=2**64 - 1).data_quota_bytes == 2**64 - 1
    for name in LIMIT_FIELDS[1:]:
        for bad in (-1, 2**64, True, 1.5, "1"):
            with pytest.raises(ValueError, match=name):
                Limits(**{name: bad})  # type: ignore[arg-type]


@pytest.mark.parametrize("tag", ["", "abc", AD_TAG + "0", "zz" * 16, 12])
def test_limits_reject_a_bad_ad_tag(tag: object) -> None:
    with pytest.raises(ValueError, match="user_ad_tag"):
        Limits(user_ad_tag=tag)  # type: ignore[arg-type]


def test_limits_as_dict_lists_every_field_in_order() -> None:
    limits = Limits(max_unique_ips=2, user_ad_tag=AD_TAG)
    assert list(limits.as_dict()) == list(LIMIT_FIELDS)
    assert limits.as_dict() == {
        "user_ad_tag": AD_TAG,
        "max_tcp_conns": None,
        "data_quota_bytes": None,
        "rate_limit_up_bps": None,
        "rate_limit_down_bps": None,
        "max_unique_ips": 2,
    }


def test_limits_from_mapping_and_updated() -> None:
    assert Limits.from_mapping({}) == NULL_LIMITS
    assert Limits.from_mapping({"max_tcp_conns": 16, "max_unique_ips": 2}) == SYSTEM_LIMITS
    assert SYSTEM_LIMITS.updated({"max_tcp_conns": None}) == Limits(max_unique_ips=2)
    assert NULL_LIMITS.updated({"max_unique_ips": 3}) == Limits(max_unique_ips=3)
    with pytest.raises(ValueError, match="not limit fields"):
        Limits.from_mapping({"enabled": True})
    with pytest.raises(ValueError, match="max_tcp_conns must be an integer or None"):
        Limits.from_mapping({"max_tcp_conns": True})
    with pytest.raises(ValueError, match="max_tcp_conns must be an integer or None"):
        Limits.from_mapping({"max_tcp_conns": "16"})
    with pytest.raises(ValueError, match="user_ad_tag must be a string or None"):
        Limits.from_mapping({"user_ad_tag": 5})
    with pytest.raises(ValueError, match="user_ad_tag must be a string or None"):
        Limits.from_mapping({"user_ad_tag": True})


def test_limits_repr_hides_the_ad_tag() -> None:
    text = repr(Limits(user_ad_tag=AD_TAG, max_tcp_conns=3))
    assert AD_TAG not in text
    assert "max_tcp_conns=3" in text
    assert repr(NULL_LIMITS) == "Limits()"


def test_limits_hash_is_the_sha256_of_the_canonical_fields() -> None:
    expected = hashlib.sha256(
        b'{"data_quota_bytes":null,"max_tcp_conns":null,"max_unique_ips":null,'
        b'"rate_limit_down_bps":null,"rate_limit_up_bps":null,"user_ad_tag":null}'
    ).hexdigest()
    assert limits_hash(NULL_LIMITS) == expected == NULL_LIMITS_HASH
    assert limits_hash(SYSTEM_LIMITS) != NULL_LIMITS_HASH
    assert re.fullmatch(r"[0-9a-f]{64}", limits_hash(SYSTEM_LIMITS))


@pytest.mark.parametrize("name", LIMIT_FIELDS)
def test_every_limit_field_changes_the_limits_hash(name: str) -> None:
    value: object = AD_TAG if name == "user_ad_tag" else 7
    changed = Limits(**{name: value})  # type: ignore[arg-type]
    assert limits_hash(changed) != NULL_LIMITS_HASH
    other: object = "00" * 16 if name == "user_ad_tag" else 8
    assert limits_hash(Limits(**{name: other})) != limits_hash(changed)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Canonical JSON and the desired hash
# ---------------------------------------------------------------------------


def test_canonical_json_is_sorted_compact_ascii() -> None:
    assert canonical_json({"b": 1, "a": [True, None]}) == '{"a":[true,null],"b":1}'
    assert canonical_json({"a": 2, "b": 1}) == canonical_json({"b": 1, "a": 2})
    assert canonical_json({"k": "é"}) == '{"k":"\\u00e9"}'
    with pytest.raises(ValueError, match="Out of range"):
        canonical_json({"x": float("nan")})


def test_desired_hash_golden_value() -> None:
    """The exact bytes hashed are part of the contract: ``applied_hash`` is stored in the DB."""
    fp = hashlib.sha256(SECRET_A.encode()).hexdigest()[:16]
    assert fp == FP_A == secret_fingerprint(SECRET_A)
    text = (
        '{"enabled":true,"expiration":"' + EXP_TEXT + '","limits":"' + NULL_LIMITS_HASH + '",'
        '"present":true,"secret_fp":"' + fp + '","v":1}'
    )
    assert HASH_VERSION == 1
    assert desired_hash(want()) == hashlib.sha256(text.encode()).hexdigest()
    no_expiry = (
        '{"enabled":false,"expiration":null,"limits":"' + limits_hash(SYSTEM_LIMITS) + '",'
        '"present":true,"secret_fp":"' + fp + '","v":1}'
    )
    got = desired_hash(want(enabled=False, expiration=None, limits=SYSTEM_LIMITS))
    assert got == hashlib.sha256(no_expiry.encode()).hexdigest()


def test_absent_hash_golden_value() -> None:
    expected = hashlib.sha256(b'{"present":false,"v":1}').hexdigest()
    assert desired_hash(Absent()) == absent_hash() == expected
    assert desired_hash(want()) != absent_hash()


def test_hash_does_not_contain_the_secret_only_its_fingerprint() -> None:
    # Same fingerprint input, same hash: the raw secret enters only through secret_fingerprint.
    direct = state_hash(
        enabled=True,
        expiration=EXP,
        secret_fp=secret_fingerprint(SECRET_A),
        limits_digest=NULL_LIMITS_HASH,
    )
    assert desired_hash(want()) == direct
    # secrets are compared case-insensitively through the fingerprint
    assert desired_hash(want(secret=SECRET_A.upper())) == desired_hash(want())


def test_hash_is_a_sha256_hex_digest_and_deterministic() -> None:
    first = desired_hash(want())
    assert re.fullmatch(r"[0-9a-f]{64}", first)
    assert desired_hash(want()) == first
    assert desired_hash(want(secret=SECRET_A)) == first


def test_state_hash_normalises_the_expiration_to_a_utc_z_string() -> None:
    payload = json.dumps(
        {
            "enabled": True,
            "expiration": "2026-10-05T20:59:00Z",
            "limits": NULL_LIMITS_HASH,
            "present": True,
            "secret_fp": FP_A,
            "v": 1,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    got = state_hash(enabled=True, expiration=EXP, secret_fp=FP_A, limits_digest=NULL_LIMITS_HASH)
    assert got == hashlib.sha256(payload.encode()).hexdigest()


@pytest.mark.parametrize(
    ("label", "changed"),
    [
        ("secret", want(secret=SECRET_B)),
        ("enabled", want(enabled=False)),
        ("expiration value", want(expiration=EXP + 1)),
        ("expiration removed", want(expiration=None)),
        ("system limits", want(limits=SYSTEM_LIMITS)),
        ("ad tag", want(limits=Limits(user_ad_tag=AD_TAG))),
        ("tcp", want(limits=Limits(max_tcp_conns=1))),
        ("quota", want(limits=Limits(data_quota_bytes=1))),
        ("rate up", want(limits=Limits(rate_limit_up_bps=1))),
        ("rate down", want(limits=Limits(rate_limit_down_bps=1))),
        ("ips", want(limits=Limits(max_unique_ips=1))),
    ],
)
def test_any_real_change_changes_the_hash(label: str, changed: Present) -> None:
    assert desired_hash(changed) != desired_hash(want()), label


def test_one_second_of_expiry_changes_the_hash_but_not_the_enabled_computation() -> None:
    assert desired_hash(want(expiration=EXP)) != desired_hash(want(expiration=EXP2))


@given(a=present_strategy(), b=present_strategy())
@PROP
def test_hash_equality_iff_state_equality(a: Present, b: Present) -> None:
    same = (
        secret_fingerprint(a.secret) == secret_fingerprint(b.secret)
        and a.enabled == b.enabled
        and a.expiration == b.expiration
        and a.limits == b.limits
    )
    assert (desired_hash(a) == desired_hash(b)) is same


def test_hash_of_snapshot_inputs_that_differ_only_in_computed_enabled() -> None:
    """Two instants on either side of the expiry hash differently: ``enabled`` is in the hash."""
    s = snap("active", EXP)
    assert desired_hash(desired(s, EXP - 1)) != desired_hash(desired(s, EXP))
    assert desired_hash(desired(s, EXP)) == desired_hash(desired(s, EXP + 10_000))


def test_past_expiry_hashes_like_any_instant() -> None:
    assert desired_hash(want(expiration=PAST)) != desired_hash(want(expiration=EXP))
