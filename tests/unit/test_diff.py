"""Unit tests for mtpanel.domain.diff: mutation planning (design 5.3)."""

from __future__ import annotations

import json
from dataclasses import FrozenInstanceError
from datetime import UTC, datetime

import pytest
from hypothesis import given, settings

from mtpanel.crypto import secret_fingerprint
from mtpanel.domain.desired import (
    LIMIT_FIELDS,
    NULL_LIMITS,
    NULL_LIMITS_HASH,
    SYSTEM_LIMITS,
    Absent,
    Desired,
    Limits,
    Present,
    Snapshot,
    absent_hash,
    desired,
    desired_hash,
    limits_hash,
)
from mtpanel.domain.diff import (
    PATCH_KEYS,
    Create,
    Delete,
    Disable,
    Enable,
    Mutation,
    Nothing,
    Observed,
    Patch,
    Request,
    apply,
    is_converged,
    mutation_to_request,
    observed_hash,
    plan_mutation,
)
from tests.unit.test_desired_support import (
    AD_TAG,
    EXP,
    EXP2,
    EXP_TEXT,
    FP_A,
    FP_B,
    NOW,
    PAST,
    SECRET_A,
    SECRET_B,
    desired_strategy,
    have,
    observed_strategy,
    want,
)

PROP = settings(max_examples=400, deadline=None, derandomize=True)


def iso(ts: int) -> str:
    """The ``Z`` RFC 3339 spelling, written independently of the code under test."""
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


EXP2_TEXT = iso(EXP2)
PAST_TEXT = iso(PAST)
ALL_NULL = dict.fromkeys(LIMIT_FIELDS)
SYSTEM_ALL = {**ALL_NULL, "max_tcp_conns": 16, "max_unique_ips": 2}

# ---------------------------------------------------------------------------
# The planning table: desired x observed -> mutation
# ---------------------------------------------------------------------------

PLAN_TABLE: list[tuple[str, Desired, Observed | None, Mutation]] = [
    # --- desired Absent
    ("absent: no observation", Absent(), None, Nothing()),
    ("absent: observed absent", Absent(), Observed.absent(), Nothing()),
    ("absent: present", Absent(), have(), Delete()),
    ("absent: present disabled", Absent(), have(enabled=False), Delete()),
    ("absent: present with unknown fp", Absent(), have(secret_fp=None), Delete()),
    ("absent: present hash-only limits", Absent(), have(hash_only=True), Delete()),
    # --- desired Present, user missing -> POST
    (
        "create: no observation",
        want(),
        None,
        Create({"secret": SECRET_A, "enabled": True, "expiration_rfc3339": EXP_TEXT}),
    ),
    (
        "create: observed absent",
        want(),
        Observed.absent(),
        Create({"secret": SECRET_A, "enabled": True, "expiration_rfc3339": EXP_TEXT}),
    ),
    (
        "create: expired and disabled",
        want(enabled=False, expiration=PAST),
        None,
        Create({"secret": SECRET_A, "enabled": False, "expiration_rfc3339": PAST_TEXT}),
    ),
    (
        "create: admin-disabled, no expiry",
        want(enabled=False, expiration=None),
        None,
        Create({"secret": SECRET_A, "enabled": False}),
    ),
    (
        "create: no expiry",
        want(expiration=None),
        None,
        Create({"secret": SECRET_A, "enabled": True}),
    ),
    (
        "create: system user carries only its two caps",
        want(expiration=None, limits=SYSTEM_LIMITS),
        None,
        Create({"secret": SECRET_A, "enabled": True, "max_tcp_conns": 16, "max_unique_ips": 2}),
    ),
    (
        "create: another secret",
        want(secret=SECRET_B),
        None,
        Create({"secret": SECRET_B, "enabled": True, "expiration_rfc3339": EXP_TEXT}),
    ),
    # --- already equal -> nothing
    ("equal", want(), have(), Nothing()),
    ("equal: no expiry", want(expiration=None), have(expiration=None), Nothing()),
    ("equal: disabled", want(enabled=False), have(enabled=False), Nothing()),
    (
        "equal: system limits",
        want(limits=SYSTEM_LIMITS),
        have(limits=SYSTEM_LIMITS),
        Nothing(),
    ),
    ("equal: hash-only limits", want(), have(hash_only=True), Nothing()),
    (
        "equal: hash-only system limits",
        want(limits=SYSTEM_LIMITS),
        have(limits=SYSTEM_LIMITS, hash_only=True),
        Nothing(),
    ),
    ("equal: secret unobservable", want(), have(secret_fp=None), Nothing()),
    ("equal: not in runtime yet (202)", want(), have(in_runtime=False), Nothing()),
    ("equal: secret spelled in upper case", want(secret=SECRET_A.upper()), have(), Nothing()),
    # --- enabled only -> the dedicated endpoints
    ("disable", want(enabled=False), have(enabled=True), Disable()),
    ("enable", want(enabled=True), have(enabled=False), Enable()),
    (
        "disable at the expiry cut",
        want(enabled=False, expiration=PAST),
        have(enabled=True, expiration=PAST),
        Disable(),
    ),
    (
        "disable although the secret is unobservable",
        want(enabled=False),
        have(secret_fp=None),
        Disable(),
    ),
    (
        "disable although not in runtime",
        want(enabled=False),
        have(in_runtime=False),
        Disable(),
    ),
    ("enable with hash-only limits", want(), have(enabled=False, hash_only=True), Enable()),
    # --- expiry
    ("expiry moved later", want(expiration=EXP2), have(), Patch({"expiration_rfc3339": EXP2_TEXT})),
    (
        "expiry moved earlier",
        want(expiration=PAST),
        have(),
        Patch({"expiration_rfc3339": PAST_TEXT}),
    ),
    (
        "expiry one second off",
        want(expiration=EXP + 1),
        have(),
        Patch({"expiration_rfc3339": iso(EXP + 1)}),
    ),
    ("expiry removed", want(expiration=None), have(), Patch({"expiration_rfc3339": None})),
    ("expiry added", want(), have(expiration=None), Patch({"expiration_rfc3339": EXP_TEXT})),
    # --- secret: only when the observed fingerprint is known and different
    ("secret differs", want(secret=SECRET_B), have(), Patch({"secret": SECRET_B})),
    (
        "secret unobservable is never patched",
        want(secret=SECRET_B),
        have(secret_fp=None),
        Nothing(),
    ),
    ("secret equal is never patched", want(secret=SECRET_B), have(secret_fp=FP_B), Nothing()),
    (
        "secret and enabled together",
        want(secret=SECRET_B, enabled=False),
        have(),
        Patch({"secret": SECRET_B, "enabled": False}),
    ),
    (
        "unobservable secret plus enabled leaves the plain disable",
        want(secret=SECRET_B, enabled=False),
        have(secret_fp=None),
        Disable(),
    ),
    (
        "secret and expiry together",
        want(secret=SECRET_B, expiration=EXP2),
        have(),
        Patch({"secret": SECRET_B, "expiration_rfc3339": EXP2_TEXT}),
    ),
    # --- several fields -> one PATCH, never Disable/Enable
    (
        "enabled and expiry",
        want(enabled=False, expiration=EXP2),
        have(),
        Patch({"enabled": False, "expiration_rfc3339": EXP2_TEXT}),
    ),
    (
        "enable and expiry",
        want(enabled=True, expiration=EXP2),
        have(enabled=False),
        Patch({"enabled": True, "expiration_rfc3339": EXP2_TEXT}),
    ),
    # --- limits cleared on a normal user (values known: only the differing fields)
    ("limit: tcp", want(), have(limits=Limits(max_tcp_conns=5)), Patch({"max_tcp_conns": None})),
    (
        "limit: quota",
        want(),
        have(limits=Limits(data_quota_bytes=9)),
        Patch({"data_quota_bytes": None}),
    ),
    (
        "limit: quota zero",
        want(),
        have(limits=Limits(data_quota_bytes=0)),
        Patch({"data_quota_bytes": None}),
    ),
    (
        "limit: rate up",
        want(),
        have(limits=Limits(rate_limit_up_bps=9)),
        Patch({"rate_limit_up_bps": None}),
    ),
    (
        "limit: rate down",
        want(),
        have(limits=Limits(rate_limit_down_bps=9)),
        Patch({"rate_limit_down_bps": None}),
    ),
    (
        "limit: unique ips",
        want(),
        have(limits=Limits(max_unique_ips=3)),
        Patch({"max_unique_ips": None}),
    ),
    (
        "limit: ad tag",
        want(),
        have(limits=Limits(user_ad_tag=AD_TAG)),
        Patch({"user_ad_tag": None}),
    ),
    (
        "limit: several at once",
        want(),
        have(limits=Limits(max_tcp_conns=5, max_unique_ips=3, user_ad_tag=AD_TAG)),
        Patch({"max_tcp_conns": None, "max_unique_ips": None, "user_ad_tag": None}),
    ),
    (
        "limit: normal user wearing the system caps",
        want(),
        have(limits=SYSTEM_LIMITS),
        Patch({"max_tcp_conns": None, "max_unique_ips": None}),
    ),
    (
        "limits and disable together are one patch",
        want(enabled=False),
        have(limits=Limits(max_tcp_conns=5)),
        Patch({"enabled": False, "max_tcp_conns": None}),
    ),
    # --- limits known only by their hash: every field is sent
    (
        "limit: hash-only differs",
        want(),
        have(limits=Limits(max_tcp_conns=5), hash_only=True),
        Patch(ALL_NULL),
    ),
    # --- the system user keeps its caps
    (
        "system: caps missing",
        want(limits=SYSTEM_LIMITS),
        have(),
        Patch({"max_tcp_conns": 16, "max_unique_ips": 2}),
    ),
    (
        "system: tcp cap wrong",
        want(limits=SYSTEM_LIMITS),
        have(limits=Limits(max_tcp_conns=17, max_unique_ips=2)),
        Patch({"max_tcp_conns": 16}),
    ),
    (
        "system: unique ips cap wrong",
        want(limits=SYSTEM_LIMITS),
        have(limits=Limits(max_tcp_conns=16, max_unique_ips=3)),
        Patch({"max_unique_ips": 2}),
    ),
    (
        "system: stray quota is cleared",
        want(limits=SYSTEM_LIMITS),
        have(limits=Limits(max_tcp_conns=16, max_unique_ips=2, data_quota_bytes=9)),
        Patch({"data_quota_bytes": None}),
    ),
    (
        "system: hash-only caps missing",
        want(limits=SYSTEM_LIMITS),
        have(hash_only=True),
        Patch(SYSTEM_ALL),
    ),
]


@pytest.mark.parametrize(
    ("desired_state", "observed", "expected"),
    [pytest.param(d, o, m, id=label) for label, d, o, m in PLAN_TABLE],
)
def test_plan_table(desired_state: Desired, observed: Observed | None, expected: Mutation) -> None:
    planned = plan_mutation(desired_state, observed)
    assert planned == expected
    assert type(planned) is type(expected)


def test_plan_table_is_not_trivially_small() -> None:
    kinds = {type(m) for _, _, _, m in PLAN_TABLE}
    assert kinds == {Create, Patch, Enable, Disable, Delete, Nothing}
    assert len(PLAN_TABLE) >= 55


# ---------------------------------------------------------------------------
# The full grid against an independent statement of the rule
# ---------------------------------------------------------------------------

_SECRETS = [SECRET_A, SECRET_B]
_ENABLED = [True, False]
_INSTANTS = [None, EXP, EXP2]
_LIMIT_SETS = [
    NULL_LIMITS,
    SYSTEM_LIMITS,
    Limits(max_tcp_conns=16),
    Limits(max_unique_ips=2, data_quota_bytes=1),
]


def _grid_desired() -> list[Desired]:
    out: list[Desired] = [Absent()]
    for secret in _SECRETS:
        for enabled in _ENABLED:
            for expiration in _INSTANTS:
                for limits in (NULL_LIMITS, SYSTEM_LIMITS):
                    out.append(
                        want(secret=secret, enabled=enabled, expiration=expiration, limits=limits)
                    )
    return out


def _grid_observed() -> list[Observed | None]:
    out: list[Observed | None] = [None, Observed.absent()]
    for enabled in _ENABLED:
        for expiration in _INSTANTS:
            for fp in (None, FP_A, FP_B):
                for limits in _LIMIT_SETS:
                    for hash_only in (False, True):
                        out.append(
                            have(
                                enabled=enabled,
                                expiration=expiration,
                                secret_fp=fp,
                                limits=limits,
                                hash_only=hash_only,
                                in_runtime=hash_only,
                            )
                        )
    return out


def _oracle(d: Desired, o: Observed | None) -> tuple[str, dict[str, object]]:
    """The rule of 5.3, written longhand: (kind, patch fields)."""
    on_node = o is not None and o.present
    if isinstance(d, Absent):
        return ("delete", {}) if on_node else ("nothing", {})
    if o is None or not o.present:
        return "create", {}
    fields: dict[str, object] = {}
    if o.secret_fp is not None and o.secret_fp != secret_fingerprint(d.secret):
        fields["secret"] = d.secret
    if o.enabled != d.enabled:
        fields["enabled"] = d.enabled
    if o.expiration != d.expiration:
        fields["expiration_rfc3339"] = None if d.expiration is None else iso(d.expiration)
    wanted = d.limits.as_dict()
    if o.limits is not None:
        seen = o.limits.as_dict()
        fields.update({n: wanted[n] for n in LIMIT_FIELDS if wanted[n] != seen[n]})
    elif o.limits_hash != limits_hash(d.limits):
        fields.update(wanted)
    if not fields:
        return "nothing", {}
    if fields == {"enabled": False}:
        return "disable", {}
    if fields == {"enabled": True}:
        return "enable", {}
    return "patch", fields


def _kind(m: Mutation) -> str:
    return {
        Create: "create",
        Patch: "patch",
        Enable: "enable",
        Disable: "disable",
        Delete: "delete",
        Nothing: "nothing",
    }[type(m)]


def test_grid_matches_the_oracle() -> None:
    desired_states = _grid_desired()
    observations = _grid_observed()
    count = 0
    for d in desired_states:
        for o in observations:
            kind, fields = _oracle(d, o)
            planned = plan_mutation(d, o)
            assert _kind(planned) == kind, (d, o)
            if isinstance(planned, Patch):
                assert planned.fields == fields, (d, o)
            count += 1
    assert count == len(desired_states) * len(observations) > 3000


def test_grid_converges_and_is_idempotent() -> None:
    for d in _grid_desired():
        for o in _grid_observed():
            _assert_converges(d, o)


def _assert_converges(d: Desired, o: Observed | None) -> None:
    planned = plan_mutation(d, o)
    after = apply(o, planned)
    assert plan_mutation(d, after) == Nothing(), (d, o, planned)
    assert is_converged(d, after)
    assert apply(after, plan_mutation(d, after)) == after
    if isinstance(d, Absent):
        assert not after.present
        return
    assert after.present
    assert after.enabled is d.enabled
    assert after.expiration == d.expiration
    assert after.limits_hash == limits_hash(d.limits)
    expected_fp = secret_fingerprint(d.secret)
    if o is None or not o.present:
        assert after.secret_fp == expected_fp  # created: the secret is known afterwards
    elif o.secret_fp is None:
        assert after.secret_fp is None  # unobservable stays unobservable, never "fixed" blindly
    else:
        assert after.secret_fp == expected_fp
    assert observed_hash(after, assume_secret_fp=expected_fp) == desired_hash(d)


@given(d=desired_strategy, o=observed_strategy)
@PROP
def test_convergence_and_idempotence_property(d: Desired, o: Observed | None) -> None:
    _assert_converges(d, o)


@given(d=desired_strategy, o=observed_strategy)
@PROP
def test_plan_properties(d: Desired, o: Observed | None) -> None:
    planned = plan_mutation(d, o)
    on_node = o is not None and o.present
    # Delete only for an Absent desired state of a user that is on the node; never the reverse.
    assert isinstance(planned, Delete) == (isinstance(d, Absent) and on_node)
    assert isinstance(planned, Create) == (isinstance(d, Present) and not on_node)
    if isinstance(d, Absent):
        assert isinstance(planned, Delete | Nothing)
        return
    if isinstance(planned, Create):
        # connections are never limited: a normal user is created without a single limit key
        assert not (set(planned.payload) & set(LIMIT_FIELDS)) or d.limits != NULL_LIMITS
        assert planned.payload["secret"] == d.secret
    if isinstance(planned, Patch):
        assert o is not None
        for name, value in planned.fields.items():
            if name == "secret":
                assert o.secret_fp is not None
                assert o.secret_fp != secret_fingerprint(d.secret)
            if name in LIMIT_FIELDS and d.limits == NULL_LIMITS:
                assert value is None  # normal users only ever get limits cleared
            if name == "enabled":
                assert value is d.enabled
                assert o.enabled is not d.enabled
            if name == "expiration_rfc3339":
                assert o.expiration != d.expiration
        assert set(planned.fields) <= set(PATCH_KEYS)
        assert planned.fields not in ({"enabled": True}, {"enabled": False})
    if isinstance(planned, Disable):
        assert d.enabled is False
        assert o is not None
        assert o.enabled is True
    if isinstance(planned, Enable):
        assert d.enabled is True
        assert o is not None
        assert o.enabled is False


@given(d=desired_strategy, o=observed_strategy)
@PROP
def test_unknown_secret_fingerprint_never_produces_a_secret_change(
    d: Desired, o: Observed | None
) -> None:
    planned = plan_mutation(d, o)
    if o is not None and o.present and o.secret_fp is None and isinstance(planned, Patch):
        assert "secret" not in planned.fields


# ---------------------------------------------------------------------------
# Expiration is compared as an instant
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "2026-10-05T20:59:00Z",
        "2026-10-05T20:59:00+00:00",
        "2026-10-05T20:59:00.000000+00:00",
        "2026-10-05T20:59:00.987654Z",
        "2026-10-05T23:59:00+03:00",
        "2026-10-05t20:59:00z",
    ],
)
def test_expiration_spellings_of_one_instant_plan_nothing(text: str) -> None:
    observed = Observed.from_api(enabled=True, expiration_rfc3339=text, secret_fp=FP_A)
    assert observed.expiration == EXP
    assert plan_mutation(want(), observed) == Nothing()
    assert observed_hash(observed) == desired_hash(want())


@pytest.mark.parametrize(
    "text", ["2026-10-05T20:59:01Z", "2026-10-05T20:58:59+00:00", "2026-10-06T20:59:00Z"]
)
def test_a_different_instant_is_patched(text: str) -> None:
    observed = Observed.from_api(enabled=True, expiration_rfc3339=text, secret_fp=FP_A)
    assert plan_mutation(want(), observed) == Patch({"expiration_rfc3339": EXP_TEXT})
    assert observed_hash(observed) != desired_hash(want())


def test_the_patch_always_uses_the_z_spelling() -> None:
    observed = Observed.from_api(
        enabled=True, expiration_rfc3339="2026-10-05T20:59:00+00:00", secret_fp=FP_A
    )
    planned = plan_mutation(want(expiration=EXP2), observed)
    assert isinstance(planned, Patch)
    text = planned.fields["expiration_rfc3339"]
    assert isinstance(text, str)
    assert text.endswith("Z")
    assert "+" not in text


# ---------------------------------------------------------------------------
# Observed: validation, constructors, hash
# ---------------------------------------------------------------------------


def test_absent_observation() -> None:
    absent = Observed.absent()
    assert absent.present is False
    assert absent.enabled is False
    assert absent.expiration is None
    assert absent.secret_fp is None
    assert absent.limits_hash == NULL_LIMITS_HASH
    assert absent.in_runtime is False
    assert absent.limits is None


def test_from_api_builds_the_observation_from_userinfo_fields() -> None:
    observed = Observed.from_api(
        enabled=False,
        expiration_rfc3339="2026-10-05T20:59:00+00:00",
        secret_fp=FP_B,
        in_runtime=False,
        user_ad_tag=AD_TAG,
        max_tcp_conns=3,
        data_quota_bytes=4,
        rate_limit_up_bps=5,
        rate_limit_down_bps=6,
        max_unique_ips=7,
    )
    limits = Limits(AD_TAG, 3, 4, 5, 6, 7)
    assert observed == Observed(
        present=True,
        enabled=False,
        expiration=EXP,
        secret_fp=FP_B,
        limits_hash=limits_hash(limits),
        in_runtime=False,
        limits=limits,
    )


def test_from_api_without_expiry_or_limits() -> None:
    observed = Observed.from_api(enabled=True, expiration_rfc3339=None, secret_fp=None)
    assert observed.expiration is None
    assert observed.secret_fp is None
    assert observed.limits == NULL_LIMITS
    assert observed.limits_hash == NULL_LIMITS_HASH
    assert observed.in_runtime is True


@pytest.mark.parametrize("text", ["", "tomorrow", "2026-10-05T20:59:00", "2026-10-05", "x"])
def test_from_api_rejects_a_malformed_expiration(text: str) -> None:
    with pytest.raises(ValueError, match="RFC 3339"):
        Observed.from_api(enabled=True, expiration_rfc3339=text, secret_fp=None)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"secret_fp": FP_A.upper()},
        {"secret_fp": FP_A[:-1]},
        {"secret_fp": "zz" * 8},
        {"secret_fp": "X" * 16},
        {"secret_fp": "g" * 16},
        {"secret_fp": SECRET_A},
        {"limits_hash": "abc"},
        {"limits_hash": "X" * 64},
        {"limits_hash": "g" * 64},
        {"limits_hash": NULL_LIMITS_HASH.upper()},
        {"limits_hash": NULL_LIMITS_HASH + "0"},
        {"present": 1},
        {"enabled": None},
        {"in_runtime": "yes"},
        {"expiration": True},
        {"expiration": 1.5},
        {"expiration": 2**70},
        {"limits": SYSTEM_LIMITS},  # does not match the default (null) limits_hash
    ],
)
def test_observed_rejects_malformed_fields(kwargs: dict[str, object]) -> None:
    base: dict[str, object] = {
        "present": True,
        "enabled": True,
        "expiration": EXP,
        "secret_fp": FP_A,
        "limits_hash": NULL_LIMITS_HASH,
    }
    with pytest.raises(ValueError, match=r"must be|disagree|out of range"):
        Observed(**{**base, **kwargs})  # type: ignore[arg-type]


def test_observed_accepts_every_lowercase_hex_digit() -> None:
    digits = "0123456789abcdef"
    observed = Observed(
        present=True,
        enabled=True,
        expiration=None,
        secret_fp=digits,
        limits_hash=digits * 4,
    )
    assert observed.secret_fp == digits
    assert observed.limits_hash == digits * 4


def test_observed_hash_of_absent_and_none() -> None:
    assert observed_hash(None) == absent_hash()
    assert observed_hash(Observed.absent()) == absent_hash()
    assert observed_hash(have()) != absent_hash()


def test_observed_hash_equals_desired_hash_for_the_same_state() -> None:
    d = want(enabled=False, expiration=None, limits=SYSTEM_LIMITS)
    o = have(enabled=False, expiration=None, limits=SYSTEM_LIMITS, hash_only=True)
    assert observed_hash(o) == desired_hash(d)
    assert observed_hash(have(limits=SYSTEM_LIMITS)) == observed_hash(
        have(limits=SYSTEM_LIMITS, hash_only=True)
    )


def test_unknown_fingerprint_hashes_differently_unless_assumed() -> None:
    unknown = have(secret_fp=None)
    assert observed_hash(unknown) != desired_hash(want())
    assert observed_hash(unknown, assume_secret_fp=FP_A) == desired_hash(want())
    assert observed_hash(unknown, assume_secret_fp=FP_B) != desired_hash(want())
    # a known fingerprint always wins over the assumption
    assert observed_hash(have(secret_fp=FP_A), assume_secret_fp=FP_B) == desired_hash(want())


@pytest.mark.parametrize(
    "changed",
    [
        have(enabled=False),
        have(expiration=EXP + 1),
        have(expiration=None),
        have(secret_fp=FP_B),
        have(limits=SYSTEM_LIMITS),
        have(limits=Limits(data_quota_bytes=0)),
    ],
)
def test_observed_hash_changes_with_every_field(changed: Observed) -> None:
    assert observed_hash(changed) != observed_hash(have())


def test_in_runtime_is_not_part_of_the_hash() -> None:
    assert observed_hash(have(in_runtime=False)) == observed_hash(have(in_runtime=True))


# ---------------------------------------------------------------------------
# Create / Patch validation, privacy, copies
# ---------------------------------------------------------------------------


_OK_CREATE: dict[str, object] = {"secret": SECRET_A, "enabled": True}
_BAD_TIME = "2026-13-45T10:00:00Z"


def test_create_accepts_a_valid_payload() -> None:
    assert Create(_OK_CREATE).payload == _OK_CREATE  # type: ignore[arg-type]
    full = {
        **_OK_CREATE,
        "expiration_rfc3339": EXP_TEXT,
        "user_ad_tag": AD_TAG,
        "max_tcp_conns": 16,
        "max_unique_ips": 2,
    }
    assert Create(full).payload == full  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        ({"enabled": True}, "needs a secret"),
        ({"secret": SECRET_A}, "boolean 'enabled'"),
        ({"secret": SECRET_A, "enabled": 1}, "boolean 'enabled'"),
        ({"secret": "short", "enabled": True}, "32 hex"),
        ({"secret": 5, "enabled": True}, "needs a secret"),
        ({**_OK_CREATE, "username": "alice"}, "unexpected create fields"),
        ({**_OK_CREATE, "other": 1}, "unexpected create fields"),
        ({**_OK_CREATE, "expiration_rfc3339": None}, "omit expiration_rfc3339"),
        ({**_OK_CREATE, "expiration_rfc3339": "2026-10-05T20:59:00+00:00"}, "'Z' RFC 3339"),
        ({**_OK_CREATE, "expiration_rfc3339": "nonsense"}, "'Z' RFC 3339"),
        ({**_OK_CREATE, "expiration_rfc3339": 5}, "'Z' RFC 3339"),
        ({**_OK_CREATE, "expiration_rfc3339": _BAD_TIME}, "not an RFC 3339 timestamp"),
        ({**_OK_CREATE, "max_tcp_conns": -1}, "max_tcp_conns must be an unsigned 64-bit"),
        ({**_OK_CREATE, "max_tcp_conns": True}, "max_tcp_conns must be an integer"),
        ({**_OK_CREATE, "user_ad_tag": "xx"}, "user_ad_tag must be 32 hex"),
    ],
)
def test_create_rejects_a_bad_payload(payload: dict[str, object], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        Create(payload)  # type: ignore[arg-type]


def test_patch_accepts_valid_fields() -> None:
    assert Patch({"secret": None}).fields == {"secret": None}
    assert Patch({"enabled": None}).fields == {"enabled": None}
    assert Patch({"enabled": True, "secret": SECRET_A}).fields == {
        "enabled": True,
        "secret": SECRET_A,
    }
    assert Patch({"expiration_rfc3339": None}).fields == {"expiration_rfc3339": None}
    assert Patch({"expiration_rfc3339": EXP_TEXT}).fields == {"expiration_rfc3339": EXP_TEXT}
    assert Patch({"max_unique_ips": 2**64 - 1, "user_ad_tag": None}).fields == {
        "max_unique_ips": 2**64 - 1,
        "user_ad_tag": None,
    }


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        ({}, "at least one field"),
        ({"username": "x"}, "unexpected patch fields"),
        ({"nope": 1}, "unexpected patch fields"),
        ({"secret": "short"}, "32 hex"),
        ({"secret": 5}, "secret must be a string"),
        ({"enabled": "yes"}, "enabled must be a bool or None"),
        ({"enabled": 1}, "enabled must be a bool or None"),
        ({"expiration_rfc3339": "2026-10-05T20:59:00+00:00"}, "'Z' RFC 3339"),
        ({"expiration_rfc3339": 12}, "'Z' RFC 3339"),
        ({"expiration_rfc3339": _BAD_TIME}, "not an RFC 3339 timestamp"),
        ({"max_tcp_conns": -5}, "max_tcp_conns must be an unsigned 64-bit"),
        ({"max_unique_ips": 2**64}, "max_unique_ips must be an unsigned 64-bit"),
        ({"user_ad_tag": "xyz"}, "user_ad_tag must be 32 hex"),
        ({"data_quota_bytes": 1.5}, "data_quota_bytes must be an integer or None"),
    ],
)
def test_patch_rejects_bad_fields(fields: dict[str, object], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        Patch(fields)  # type: ignore[arg-type]


def test_error_messages_do_not_echo_the_secret() -> None:
    leaky = "00112233445566778899aabbccddeefg"  # 32 chars, one non-hex
    for build in (
        lambda: Create({"secret": leaky, "enabled": True}),
        lambda: Patch({"secret": leaky}),
    ):
        with pytest.raises(ValueError, match="32 hex") as err:
            build()
        assert leaky not in str(err.value)


def test_reprs_never_contain_secrets_or_ad_tags() -> None:
    create = Create({"secret": SECRET_A, "enabled": True, "user_ad_tag": AD_TAG})
    patch = Patch({"secret": SECRET_B, "user_ad_tag": AD_TAG, "enabled": False})
    for obj in (create, patch):
        text = repr(obj)
        assert SECRET_A not in text
        assert SECRET_B not in text
        assert AD_TAG not in text
        assert "<secret>" in text
    assert "enabled" in repr(patch)
    assert repr(Patch({"secret": None})) == "Patch(fields={'secret': None})"
    assert repr(Patch({"enabled": False})) == "Patch(fields={'enabled': False})"


def test_payloads_are_copied_and_the_mutations_are_hashable() -> None:
    source: dict[str, str | int | bool | None] = {"secret": SECRET_A, "enabled": True}
    create = Create(source)
    source["enabled"] = False
    assert create.payload["enabled"] is True
    fields: dict[str, str | int | bool | None] = {"max_tcp_conns": None}
    patch = Patch(fields)
    fields["max_tcp_conns"] = 5
    assert patch.fields == {"max_tcp_conns": None}
    assert len({create, patch, Enable(), Disable(), Delete(), Nothing()}) == 6
    assert Enable() == Enable()
    other: object = Disable()
    assert Enable() != other


# ---------------------------------------------------------------------------
# mutation_to_request: methods, paths, bodies
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("mutation", "expected"),
    [
        (Nothing(), None),
        (
            Create({"secret": SECRET_A, "enabled": True, "expiration_rfc3339": EXP_TEXT}),
            Request(
                "POST",
                "/v1/users",
                {
                    "username": "alice",
                    "secret": SECRET_A,
                    "enabled": True,
                    "expiration_rfc3339": EXP_TEXT,
                },
            ),
        ),
        (
            Create({"secret": SECRET_A, "enabled": False, "max_tcp_conns": 16}),
            Request(
                "POST",
                "/v1/users",
                {"username": "alice", "secret": SECRET_A, "enabled": False, "max_tcp_conns": 16},
            ),
        ),
        (
            Patch({"enabled": False, "max_tcp_conns": None}),
            Request("PATCH", "/v1/users/alice", {"enabled": False, "max_tcp_conns": None}),
        ),
        (Enable(), Request("POST", "/v1/users/alice/enable", None)),
        (Disable(), Request("POST", "/v1/users/alice/disable", None)),
        (Delete(), Request("DELETE", "/v1/users/alice", None)),
    ],
)
def test_mutation_to_request(mutation: Mutation, expected: Request | None) -> None:
    got = mutation_to_request("alice", mutation)
    assert got == expected
    if got is not None:
        method, path, body = got
        assert (method, path, body) == tuple(expected)  # type: ignore[arg-type]


def test_request_bodies_are_fresh_copies() -> None:
    patch = Patch({"enabled": False, "max_tcp_conns": None})
    request = mutation_to_request("alice", patch)
    assert request is not None
    assert request.json is not None
    request.json["enabled"] = True
    assert patch.fields["enabled"] is False
    create = Create({"secret": SECRET_A, "enabled": True})
    first = mutation_to_request("alice", create)
    assert first is not None
    assert first.json is not None
    first.json["secret"] = "changed"
    again = mutation_to_request("alice", create)
    assert again is not None
    assert again.json is not None
    assert again.json["secret"] == SECRET_A


@pytest.mark.parametrize("name", ["alice", "A_b-c.d", "_probe", "x" * 64, "a.b", "..a", "0"])
def test_valid_usernames_are_accepted(name: str) -> None:
    request = mutation_to_request(name, Delete())
    assert request == Request("DELETE", f"/v1/users/{name}", None)


@pytest.mark.parametrize(
    "name", ["", ".", "..", "a/b", "a b", "x" * 65, "ä", "a?b", "a#b", "a%2fb", "a\n", "../x"]
)
def test_invalid_usernames_never_reach_a_path(name: str) -> None:
    for mutation in (Delete(), Enable(), Disable(), Patch({"enabled": None}), Nothing()):
        with pytest.raises(ValueError, match="not a valid telemt user name"):
            mutation_to_request(name, mutation)


def test_every_planned_request_is_json_serialisable_and_only_uses_api_fields() -> None:
    api_fields = {"username", *PATCH_KEYS}
    for _, d, o, _ in PLAN_TABLE:
        request = mutation_to_request("alice", plan_mutation(d, o))
        if request is None or request.json is None:
            continue
        json.dumps(request.json)
        assert set(request.json) <= api_fields


def test_create_request_is_what_the_design_says() -> None:
    """POST /v1/users {username, secret, enabled, expiration_rfc3339?, limits...} (design 5.3)."""
    request = mutation_to_request(
        "alice", plan_mutation(desired(_snapshot(is_system=False), NOW), None)
    )
    assert request == Request(
        "POST",
        "/v1/users",
        {"username": "alice", "secret": SECRET_A, "enabled": True, "expiration_rfc3339": EXP_TEXT},
    )


def _snapshot(*, is_system: bool, status: str = "active") -> Snapshot:
    return Snapshot(
        status=status, expires_at=EXP, secret=SECRET_A, is_system=is_system, node_status="active"
    )


# ---------------------------------------------------------------------------
# apply(): the model of telemt
# ---------------------------------------------------------------------------


def test_apply_create_builds_the_observation_from_the_payload() -> None:
    created = apply(
        None,
        Create(
            {
                "secret": SECRET_B,
                "enabled": False,
                "expiration_rfc3339": EXP_TEXT,
                "max_tcp_conns": 16,
                "max_unique_ips": 2,
            }
        ),
    )
    assert created == Observed.from_limits(
        enabled=False, expiration=EXP, secret_fp=FP_B, limits=SYSTEM_LIMITS
    )
    bare = apply(Observed.absent(), Create({"secret": SECRET_A, "enabled": True}))
    assert bare == Observed.from_limits(
        enabled=True, expiration=None, secret_fp=FP_A, limits=NULL_LIMITS
    )


def test_apply_patch_follows_merge_patch_semantics() -> None:
    base = have(limits=Limits(max_tcp_conns=5, data_quota_bytes=1))
    assert apply(base, Patch({"secret": SECRET_B})).secret_fp == FP_B
    assert apply(base, Patch({"secret": None})).secret_fp == FP_A  # null: unchanged
    assert apply(have(secret_fp=None), Patch({"secret": SECRET_A})).secret_fp == FP_A
    assert apply(base, Patch({"enabled": False})).enabled is False
    assert apply(have(enabled=False), Patch({"enabled": True})).enabled is True
    assert (
        apply(have(enabled=False), Patch({"enabled": None})).enabled is True
    )  # null: remove override
    assert apply(base, Patch({"expiration_rfc3339": EXP2_TEXT})).expiration == EXP2
    assert apply(base, Patch({"expiration_rfc3339": None})).expiration is None
    cleared = apply(base, Patch({"max_tcp_conns": None}))
    assert cleared.limits == Limits(data_quota_bytes=1)
    assert cleared.limits_hash == limits_hash(Limits(data_quota_bytes=1))
    untouched = apply(base, Patch({"enabled": False}))
    assert untouched.limits == base.limits
    assert untouched.limits_hash == base.limits_hash
    assert apply(base, Patch({"enabled": False})).in_runtime is True
    assert apply(have(in_runtime=False), Patch({"enabled": False})).in_runtime is False


def test_apply_patch_of_limits_on_a_hash_only_observation() -> None:
    cached = have(limits=Limits(max_tcp_conns=5), hash_only=True)
    full = apply(cached, Patch(dict.fromkeys(LIMIT_FIELDS)))
    assert full.limits == NULL_LIMITS
    assert full.limits_hash == NULL_LIMITS_HASH
    with pytest.raises(ValueError, match="partial limits patch"):
        apply(cached, Patch({"max_tcp_conns": None}))
    # no limit field at all: the cached hash is simply kept
    kept = apply(cached, Patch({"enabled": False}))
    assert kept.limits is None
    assert kept.limits_hash == cached.limits_hash


def test_apply_enable_disable_delete_nothing() -> None:
    assert apply(have(), Disable()).enabled is False
    assert apply(have(enabled=False), Enable()).enabled is True
    assert apply(have(secret_fp=None), Disable()).secret_fp is None
    assert apply(have(), Delete()) == Observed.absent()
    assert apply(None, Delete()) == Observed.absent()
    assert apply(have(), Nothing()) == have()
    assert apply(None, Nothing()) == Observed.absent()


@pytest.mark.parametrize("mutation", [Enable(), Disable(), Patch({"enabled": False})])
@pytest.mark.parametrize("obs", [None, Observed.absent()])
def test_apply_rejects_changing_a_user_that_is_not_there(
    mutation: Mutation, obs: Observed | None
) -> None:
    with pytest.raises(ValueError, match="not_found"):
        apply(obs, mutation)


def test_apply_rejects_creating_a_user_that_is_there() -> None:
    with pytest.raises(ValueError, match="user_exists"):
        apply(have(), Create({"secret": SECRET_A, "enabled": True}))


def test_is_converged() -> None:
    assert is_converged(want(), have())
    assert not is_converged(want(), have(enabled=False))
    assert is_converged(Absent(), None)
    assert not is_converged(Absent(), have())
    assert not is_converged(want(), None)


# ---------------------------------------------------------------------------
# Realistic scenarios from the design
# ---------------------------------------------------------------------------


def test_expiry_cut_scenario_uses_the_disable_endpoint() -> None:
    snap = _snapshot(is_system=False)
    before = plan_mutation(desired(snap, EXP - 1), have())
    at = plan_mutation(desired(snap, EXP), have())
    assert before == Nothing()
    assert at == Disable()
    assert mutation_to_request("alice", at) == Request("POST", "/v1/users/alice/disable", None)


def test_renewal_after_cut_reenables_and_moves_the_expiry_in_one_patch() -> None:
    cut_node = have(enabled=False, expiration=EXP)
    renewed = want(enabled=True, expiration=EXP2)
    planned = plan_mutation(renewed, cut_node)
    assert planned == Patch({"enabled": True, "expiration_rfc3339": EXP2_TEXT})


def test_renewal_while_still_enabled_only_moves_the_expiry() -> None:
    assert plan_mutation(want(expiration=EXP2), have()) == Patch({"expiration_rfc3339": EXP2_TEXT})


def test_rotation_with_unobservable_secret_is_never_pushed_blindly() -> None:
    assert plan_mutation(want(secret=SECRET_B), have(secret_fp=None)) == Nothing()
    assert plan_mutation(want(secret=SECRET_B), have(secret_fp=FP_A)) == Patch({"secret": SECRET_B})


def test_legacy_limits_become_a_clear_patch_for_normal_users() -> None:
    legacy = have(limits=Limits(max_tcp_conns=100, max_unique_ips=5, data_quota_bytes=10**12))
    planned = plan_mutation(want(), legacy)
    assert planned == Patch(
        {"max_tcp_conns": None, "max_unique_ips": None, "data_quota_bytes": None}
    )


# ---------------------------------------------------------------------------
# Value semantics: frozen, slotted, defaults
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "attribute"),
    [
        (have(), "enabled"),
        (Observed.absent(), "present"),
        (Create({"secret": SECRET_A, "enabled": True}), "payload"),
        (Patch({"enabled": None}), "fields"),
    ],
)
def test_diff_values_are_frozen_and_slotted(value: object, attribute: str) -> None:
    with pytest.raises(FrozenInstanceError):
        setattr(value, attribute, None)
    assert not hasattr(value, "__dict__")


@pytest.mark.parametrize("kind", [Enable, Disable, Delete, Nothing])
def test_field_less_mutations_are_values(
    kind: type[Enable] | type[Disable] | type[Delete] | type[Nothing],
) -> None:
    mutation = kind()
    assert mutation == kind()
    assert hash(mutation) == hash(kind())
    assert not hasattr(mutation, "__dict__")


def test_observed_defaults() -> None:
    plain = Observed(
        present=True, enabled=True, expiration=None, secret_fp=None, limits_hash=NULL_LIMITS_HASH
    )
    assert plain.in_runtime is True
    assert plain.limits is None
    built = Observed.from_limits(enabled=True, expiration=None, secret_fp=None, limits=NULL_LIMITS)
    assert built.in_runtime is True
    assert built.present is True
    assert built.limits == NULL_LIMITS


def test_request_is_a_named_tuple() -> None:
    request = Request("POST", "/v1/users/a/enable", None)
    assert (request.method, request.path, request.json) == tuple(request)
