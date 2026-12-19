"""Unit tests for mtpanel.telemt.errors: the error classes and the retry rules of design 5.4."""

from __future__ import annotations

import copy
import random

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from mtpanel.telemt.errors import (
    BACKOFF_BASE_SECONDS,
    BACKOFF_CAP_SECONDS,
    BACKOFF_JITTER,
    CONFLICT_IMMEDIATE_RETRIES,
    ERROR_KINDS,
    PERIODIC_RETRY_SECONDS,
    TelemtAuthError,
    TelemtBadRequest,
    TelemtConflict,
    TelemtError,
    TelemtNotFound,
    TelemtServerError,
    TelemtTransportError,
    backoff_seconds,
    is_retryable,
    retry_delay,
    safe_error_code,
)

PROP = settings(max_examples=300, deadline=None, derandomize=True)

MID = lambda: 0.5  # noqa: E731  (a fixed random source: no jitter)
LOW = lambda: 0.0  # noqa: E731
HIGH = lambda: 1.0  # noqa: E731

KIND_CLASSES = [
    (TelemtTransportError, "transport"),
    (TelemtServerError, "server"),
    (TelemtAuthError, "auth"),
    (TelemtBadRequest, "bad_request"),
    (TelemtConflict, "conflict"),
    (TelemtNotFound, "not_found"),
]


# ---------------------------------------------------------------------------
# classes
# ---------------------------------------------------------------------------


def test_the_six_kinds_of_design_5_4() -> None:
    assert set(ERROR_KINDS) == {
        "transport",
        "server",
        "auth",
        "bad_request",
        "conflict",
        "not_found",
    }
    assert len(ERROR_KINDS) == 6


@pytest.mark.parametrize(("cls", "kind"), KIND_CLASSES)
def test_every_class_has_its_stable_kind(cls: type[TelemtError], kind: str) -> None:
    assert cls.kind == kind
    error = cls("boom", status=500, code="internal_error", endpoint="GET /v1/users")
    assert error.kind == kind
    assert isinstance(error, TelemtError)
    assert isinstance(error, Exception)


def test_the_kinds_are_covered_by_the_classes_one_to_one() -> None:
    assert {kind for _cls, kind in KIND_CLASSES} == set(ERROR_KINDS)


def test_base_class_is_treated_as_server() -> None:
    assert TelemtError.kind == "server"
    assert is_retryable(TelemtError("x"))
    assert retry_delay(TelemtError("x"), 1, MID) == BACKOFF_BASE_SECONDS


def test_error_carries_status_code_endpoint_and_message() -> None:
    error = TelemtConflict(
        "telemt POST /v1/users: HTTP 409 user_exists",
        status=409,
        code="user_exists",
        endpoint="POST /v1/users",
    )
    assert error.status == 409
    assert error.code == "user_exists"
    assert error.endpoint == "POST /v1/users"
    assert error.message == str(error) == "telemt POST /v1/users: HTTP 409 user_exists"
    assert error.args == ("telemt POST /v1/users: HTTP 409 user_exists",)


def test_defaults_are_none() -> None:
    error = TelemtTransportError("timeout")
    assert error.status is None
    assert error.code is None
    assert error.endpoint is None


def test_repr_shows_kind_status_code_endpoint_but_not_the_message() -> None:
    error = TelemtServerError(
        "free text that must not be in the repr", status=502, code="x", endpoint="GET /v1/health"
    )
    assert repr(error) == (
        "TelemtServerError(kind='server', status=502, code='x', endpoint='GET /v1/health')"
    )


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("user_exists", "user_exists"),
        ("a", "a"),
        ("x" * 64, "x" * 64),
        ("revision_conflict", "revision_conflict"),
        ("a1_b2", "a1_b2"),
        ("x" * 65, None),
        ("", None),
        ("User_exists", None),
        ("1abc", None),
        ("_abc", None),
        ("has space", None),
        ("a-b", None),
        ("code\n", None),
        ("é", None),
        (None, None),
        (404, None),
        (["a"], None),
    ],
)
def test_safe_error_code(value: object, expected: str | None) -> None:
    assert safe_error_code(value) == expected


def test_a_code_that_is_not_a_telemt_token_is_dropped() -> None:
    error = TelemtServerError("x", code="Not A Token with data")
    assert error.code is None
    assert "Not A Token" not in repr(error)


def test_conflict_helpers() -> None:
    assert TelemtConflict("x", code="user_exists").user_exists
    assert not TelemtConflict("x", code="user_exists").last_user_forbidden
    assert TelemtConflict("x", code="last_user_forbidden").last_user_forbidden
    assert not TelemtConflict("x", code="last_user_forbidden").user_exists
    assert not TelemtConflict("x", code="revision_conflict").user_exists
    assert not TelemtConflict("x").user_exists


@pytest.mark.parametrize(
    ("code", "route", "missing_user"),
    [
        ("not_found", False, True),
        ("not_found", True, False),
        (None, False, False),
        (None, True, False),
        ("reload_not_found", False, False),
    ],
)
def test_not_found_is_a_missing_user_only_for_the_user_answer(
    code: str | None, route: bool, missing_user: bool
) -> None:
    error = TelemtNotFound("x", status=404, code=code, route=route)
    assert error.route is route
    assert error.is_missing_user is missing_user


def test_not_found_defaults_to_an_unknown_user_not_an_unknown_route() -> None:
    error = TelemtNotFound("x", code="not_found")
    assert error.route is False
    assert error.is_missing_user is True


def test_auth_error_remembers_whether_the_previous_header_was_tried() -> None:
    assert TelemtAuthError("x").tried_previous is False
    assert TelemtAuthError("x", tried_previous=True).tried_previous is True


def test_errors_survive_copy() -> None:
    error = TelemtAuthError("x", status=401, code="unauthorized", tried_previous=True)
    clone = copy.copy(error)
    assert isinstance(clone, TelemtAuthError)
    assert (clone.status, clone.code, clone.tried_previous) == (401, "unauthorized", True)


# ---------------------------------------------------------------------------
# backoff
# ---------------------------------------------------------------------------


def test_constants_of_the_design() -> None:
    assert BACKOFF_BASE_SECONDS == 5.0
    assert BACKOFF_CAP_SECONDS == 600.0
    assert BACKOFF_JITTER == 0.2
    assert PERIODIC_RETRY_SECONDS == 600.0
    assert CONFLICT_IMMEDIATE_RETRIES == 3


@pytest.mark.parametrize(
    ("attempt", "base"),
    [(1, 5), (2, 10), (3, 20), (4, 40), (5, 80), (6, 160), (7, 320), (8, 600), (9, 600), (50, 600)],
)
def test_backoff_table_without_jitter(attempt: int, base: float) -> None:
    assert backoff_seconds(attempt, MID) == base


@pytest.mark.parametrize(("attempt", "base"), [(1, 5), (4, 40), (8, 600), (20, 600)])
def test_backoff_jitter_is_plus_minus_twenty_percent(attempt: int, base: float) -> None:
    assert backoff_seconds(attempt, LOW) == pytest.approx(base * 0.8)
    assert backoff_seconds(attempt, HIGH) == pytest.approx(base * 1.2)
    assert backoff_seconds(attempt, lambda: 0.25) == pytest.approx(base * 0.9)
    assert backoff_seconds(attempt, lambda: 0.75) == pytest.approx(base * 1.1)


def test_the_cap_applies_before_the_jitter() -> None:
    assert backoff_seconds(10, HIGH) == pytest.approx(720.0)
    assert backoff_seconds(10, LOW) == pytest.approx(480.0)


def test_a_random_source_outside_zero_one_is_clamped() -> None:
    assert backoff_seconds(3, lambda: -5.0) == pytest.approx(16.0)
    assert backoff_seconds(3, lambda: 7.0) == pytest.approx(24.0)


def test_huge_attempt_numbers_do_not_overflow() -> None:
    assert backoff_seconds(10**9, MID) == 600.0
    assert backoff_seconds(2**70, MID) == 600.0


@pytest.mark.parametrize("attempt", [0, -1, -100, True, False, 1.0, 2.5, "3", None])
def test_backoff_rejects_a_bad_attempt_number(attempt: object) -> None:
    with pytest.raises(ValueError, match=r"^attempt must be an integer >= 1$"):
        backoff_seconds(attempt, MID)  # type: ignore[arg-type]


def test_backoff_accepts_a_seeded_random_source() -> None:
    rng = random.Random(7)
    first = [backoff_seconds(n, rng.random) for n in range(1, 6)]
    rng = random.Random(7)
    assert first == [backoff_seconds(n, rng.random) for n in range(1, 6)]


@PROP
@given(attempt=st.integers(min_value=1, max_value=10**6), r=st.floats(min_value=0.0, max_value=1.0))
def test_backoff_stays_inside_the_jitter_band(attempt: int, r: float) -> None:
    base = min(600.0, 5.0 * 2.0 ** min(attempt - 1, 40))
    value = backoff_seconds(attempt, lambda: r)
    assert base * 0.8 - 1e-9 <= value <= base * 1.2 + 1e-9
    assert 4.0 - 1e-9 <= value <= 720.0 + 1e-9


@PROP
@given(attempt=st.integers(min_value=1, max_value=200), r=st.floats(min_value=0.0, max_value=1.0))
def test_backoff_never_decreases_with_the_attempt_number(attempt: int, r: float) -> None:
    assert backoff_seconds(attempt + 1, lambda: r) >= backoff_seconds(attempt, lambda: r) - 1e-9


@PROP
@given(
    attempt=st.integers(min_value=1, max_value=200),
    a=st.floats(min_value=0.0, max_value=1.0),
    b=st.floats(min_value=0.0, max_value=1.0),
)
def test_backoff_grows_with_the_random_draw(attempt: int, a: float, b: float) -> None:
    low, high = sorted((a, b))
    assert backoff_seconds(attempt, lambda: low) <= backoff_seconds(attempt, lambda: high) + 1e-9


# ---------------------------------------------------------------------------
# is_retryable / retry_delay
# ---------------------------------------------------------------------------


def make(cls: type[TelemtError], code: str | None = None) -> TelemtError:
    return cls("x", code=code)


@pytest.mark.parametrize(
    ("cls", "code", "retryable"),
    [
        (TelemtTransportError, None, True),
        (TelemtServerError, None, True),
        (TelemtServerError, "internal_error", True),
        (TelemtConflict, "revision_conflict", True),
        (TelemtConflict, "config_patch_not_atomic", True),
        (TelemtConflict, None, True),
        (TelemtConflict, "something_new", True),
        (TelemtConflict, "user_exists", False),
        (TelemtConflict, "last_user_forbidden", False),
        (TelemtAuthError, "unauthorized", False),
        (TelemtBadRequest, "bad_request", False),
        (TelemtNotFound, "not_found", False),
    ],
)
def test_is_retryable_table(cls: type[TelemtError], code: str | None, retryable: bool) -> None:
    assert is_retryable(make(cls, code)) is retryable


@pytest.mark.parametrize("cls", [TelemtTransportError, TelemtServerError])
@pytest.mark.parametrize(("attempt", "base"), [(1, 5), (2, 10), (3, 20), (4, 40), (9, 600)])
def test_transport_and_server_use_the_backoff(
    cls: type[TelemtError], attempt: int, base: float
) -> None:
    assert retry_delay(make(cls), attempt, MID) == base
    assert retry_delay(make(cls), attempt, HIGH) == pytest.approx(base * 1.2)


@pytest.mark.parametrize(
    ("attempt", "expected"),
    [(1, 0.0), (2, 0.0), (3, 0.0), (4, 5.0), (5, 10.0), (6, 20.0), (12, 600.0)],
)
def test_conflict_retries_three_times_at_once_then_backs_off(attempt: int, expected: float) -> None:
    assert retry_delay(make(TelemtConflict, "revision_conflict"), attempt, MID) == expected


def test_conflict_immediate_retries_are_exactly_three() -> None:
    delays = [
        retry_delay(make(TelemtConflict, "config_patch_not_atomic"), n, MID) for n in (1, 2, 3, 4)
    ]
    assert delays[:3] == [0.0, 0.0, 0.0]
    assert delays[3] == 5.0
    assert CONFLICT_IMMEDIATE_RETRIES == 3


def test_conflict_without_a_code_is_treated_as_non_deterministic() -> None:
    assert retry_delay(make(TelemtConflict), 1, MID) == 0.0


@pytest.mark.parametrize("code", ["user_exists", "last_user_forbidden"])
def test_deterministic_conflicts_are_not_retried(code: str) -> None:
    assert retry_delay(make(TelemtConflict, code), 1, MID) is None
    assert retry_delay(make(TelemtConflict, code), 50, MID) is None


@pytest.mark.parametrize("cls", [TelemtAuthError, TelemtBadRequest])
@pytest.mark.parametrize("attempt", [1, 2, 10, 1000])
def test_auth_and_bad_request_are_probed_every_ten_minutes(
    cls: type[TelemtError], attempt: int
) -> None:
    assert retry_delay(make(cls), attempt, MID) == 600.0
    assert retry_delay(make(cls), attempt, HIGH) == 600.0  # no jitter on the periodic probe


def test_not_found_is_never_retried() -> None:
    assert retry_delay(make(TelemtNotFound, "not_found"), 1, MID) is None


@pytest.mark.parametrize("attempt", [0, -3, True, 1.5])
@pytest.mark.parametrize("cls", [TelemtTransportError, TelemtConflict, TelemtAuthError])
def test_retry_delay_rejects_a_bad_attempt_number(cls: type[TelemtError], attempt: object) -> None:
    with pytest.raises(ValueError, match=r"^attempt must be an integer >= 1$"):
        retry_delay(make(cls), attempt, MID)  # type: ignore[arg-type]


@PROP
@given(attempt=st.integers(min_value=1, max_value=500), r=st.floats(min_value=0.0, max_value=1.0))
def test_retry_delay_is_never_negative_and_bounded(attempt: int, r: float) -> None:
    for cls in (TelemtTransportError, TelemtServerError, TelemtAuthError, TelemtBadRequest):
        delay = retry_delay(make(cls), attempt, lambda: r)
        assert delay is not None
        assert 0.0 < delay <= 720.0 + 1e-9
    conflict = retry_delay(make(TelemtConflict, "revision_conflict"), attempt, lambda: r)
    assert conflict is not None
    assert 0.0 <= conflict <= 720.0 + 1e-9
