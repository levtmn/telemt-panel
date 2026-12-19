"""The pure helpers of the reconciler: failure plans, guard kinds, maintenance, dispatch."""

from __future__ import annotations

from typing import Any

import pytest

from mtpanel.domain.desired import NULL_LIMITS, SYSTEM_LIMITS, Absent, Limits, Present
from mtpanel.domain.diff import (
    Create,
    Delete,
    Disable,
    Enable,
    Mutation,
    Nothing,
    Observed,
    Patch,
    mutation_to_request,
)
from mtpanel.telemt.errors import (
    PERIODIC_RETRY_SECONDS,
    TelemtAuthError,
    TelemtBadRequest,
    TelemtConflict,
    TelemtError,
    TelemtNotFound,
    TelemtServerError,
    TelemtTransportError,
)
from mtpanel.worker.reconciler import (
    FailurePlan,
    classify_failure,
    guard_kind,
    maintenance_allows,
    send_mutation,
)

SECRET = "00112233445566778899aabbccddeeff"
SECRET_2 = "ffeeddccbbaa99887766554433221100"
EXP = 1_800_000_000


# ---------------------------------------------------------------------------
# classify_failure: the table of design 5.4
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("error", "plan"),
    [
        (TelemtTransportError("t", endpoint="e"), FailurePlan("transport", True)),
        (TelemtServerError("s", status=500, endpoint="e"), FailurePlan("server", True)),
        (
            TelemtServerError("s", status=503, code="reload_in_progress"),
            FailurePlan("server", True),
        ),
        (TelemtError("base"), FailurePlan("server", True)),
        (
            TelemtAuthError("a", status=401),
            FailurePlan("auth", True, PERIODIC_RETRY_SECONDS, mark_node_error=True),
        ),
        (
            TelemtAuthError("a", status=403, code="forbidden", tried_previous=True),
            FailurePlan("auth", True, PERIODIC_RETRY_SECONDS, mark_node_error=True),
        ),
        (
            TelemtAuthError("a", status=403, code="read_only"),
            FailurePlan("read_only", True, PERIODIC_RETRY_SECONDS),
        ),
        (
            TelemtBadRequest("b", status=400, code="bad_request"),
            FailurePlan("bad_request", False, PERIODIC_RETRY_SECONDS),
        ),
        (
            TelemtConflict("c", status=409, code="revision_conflict"),
            FailurePlan("conflict", False),
        ),
        (
            TelemtConflict("c", status=409, code="config_patch_not_atomic"),
            FailurePlan("conflict", False),
        ),
        (
            TelemtConflict("c", status=409, code="last_user_forbidden"),
            FailurePlan("conflict", False),
        ),
        (
            TelemtNotFound("n", status=404, code="not_found", route=True),
            FailurePlan("not_found", False, PERIODIC_RETRY_SECONDS),
        ),
    ],
)
def test_failure_plans(error: TelemtError, plan: FailurePlan) -> None:
    assert classify_failure(error) == plan


def test_only_authorization_and_transport_class_failures_end_the_nodes_pass() -> None:
    node_level = {
        "transport": TelemtTransportError("t"),
        "server": TelemtServerError("s", status=500),
        "auth": TelemtAuthError("a", status=401),
        "read_only": TelemtAuthError("a", status=403, code="read_only"),
    }
    pair_level = {
        "bad_request": TelemtBadRequest("b", status=400),
        "conflict": TelemtConflict("c", status=409, code="revision_conflict"),
        "not_found": TelemtNotFound("n", status=404, route=True),
    }
    for kind, error in node_level.items():
        assert classify_failure(error).node_level is True, kind
    for kind, error in pair_level.items():
        assert classify_failure(error).node_level is False, kind


def test_only_an_authorization_failure_marks_the_node_as_error() -> None:
    assert classify_failure(TelemtAuthError("a", status=401)).mark_node_error is True
    assert classify_failure(TelemtAuthError("a", status=403)).mark_node_error is True
    assert (
        classify_failure(TelemtAuthError("a", status=403, code="read_only")).mark_node_error
        is False
    )
    assert classify_failure(TelemtTransportError("t")).mark_node_error is False


# ---------------------------------------------------------------------------
# guard_kind: which mutations count in the mass-change windows
# ---------------------------------------------------------------------------

ENABLED = Observed.from_limits(enabled=True, expiration=None, secret_fp=None, limits=NULL_LIMITS)
DISABLED = Observed.from_limits(enabled=False, expiration=None, secret_fp=None, limits=NULL_LIMITS)


@pytest.mark.parametrize(
    ("mutation", "obs", "kind"),
    [
        (Delete(), ENABLED, "delete"),
        (Delete(), DISABLED, "delete"),
        (Delete(), None, "delete"),  # unknown state: a delete is a delete
        (Delete(), Observed.absent(), "delete"),
        (Disable(), ENABLED, "disable"),
        (Disable(), DISABLED, None),  # already disabled: no transition
        (Disable(), None, None),  # unknown: not known to be a transition
        (Disable(), Observed.absent(), None),
        (Patch({"enabled": False}), ENABLED, "disable"),
        (Patch({"enabled": False, "secret": SECRET}), ENABLED, "disable"),
        (Patch({"enabled": False}), DISABLED, None),
        (Patch({"enabled": True}), ENABLED, None),
        (Patch({"secret": SECRET}), ENABLED, None),
        (Patch({"expiration_rfc3339": None}), ENABLED, None),
        (Enable(), DISABLED, None),
        (Create({"secret": SECRET, "enabled": False}), None, None),  # created disabled
        (Create({"secret": SECRET, "enabled": True}), Observed.absent(), None),
        (Nothing(), ENABLED, None),
    ],
)
def test_guard_kind(mutation: Mutation, obs: Observed | None, kind: str | None) -> None:
    assert guard_kind(mutation, obs) == kind


# ---------------------------------------------------------------------------
# maintenance_allows: during maintenance only enabled=false goes through
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("wanted", "allowed"),
    [
        (Present(SECRET, False, None, NULL_LIMITS), True),
        (Present(SECRET, False, EXP, NULL_LIMITS), True),
        (Present(SECRET, True, None, NULL_LIMITS), False),
        (Present(SECRET, True, EXP, SYSTEM_LIMITS), False),
        (Absent(), False),
    ],
)
def test_maintenance_lets_only_enabled_false_through(wanted: Any, allowed: bool) -> None:
    assert maintenance_allows(wanted) is allowed


# ---------------------------------------------------------------------------
# send_mutation: the client call is fed from mutation_to_request
# ---------------------------------------------------------------------------


class RecordingClient:
    """Records the typed call that ``send_mutation`` makes (and returns a marker)."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, tuple[Any, ...], dict[str, Any]]] = []

    def _record(self, name: str, *args: Any, **kwargs: Any) -> str:
        self.calls.append((name, args, kwargs))
        return name

    async def create_user(self, *args: Any, **kwargs: Any) -> str:
        return self._record("create_user", *args, **kwargs)

    async def patch_user(self, *args: Any, **kwargs: Any) -> str:
        return self._record("patch_user", *args, **kwargs)

    async def enable_user(self, *args: Any, **kwargs: Any) -> str:
        return self._record("enable_user", *args, **kwargs)

    async def disable_user(self, *args: Any, **kwargs: Any) -> str:
        return self._record("disable_user", *args, **kwargs)

    async def delete_user(self, *args: Any, **kwargs: Any) -> str:
        return self._record("delete_user", *args, **kwargs)


async def test_create_is_sent_with_the_requests_body() -> None:
    client = RecordingClient()
    mutation = Create(
        {
            "secret": SECRET,
            "enabled": True,
            "expiration_rfc3339": "2026-06-30T20:59:00Z",
            "max_tcp_conns": 16,
            "max_unique_ips": 2,
        }
    )
    await send_mutation(client, "alice", mutation)  # type: ignore[arg-type]
    ((name, args, kwargs),) = client.calls
    request = mutation_to_request("alice", mutation)
    assert request is not None
    assert name == "create_user"
    assert args == ("alice", SECRET)
    assert kwargs["enabled"] is True
    assert kwargs["expiration"] == "2026-06-30T20:59:00Z"
    limits = kwargs["limits"]
    assert limits.to_payload() == {"max_tcp_conns": 16, "max_unique_ips": 2}
    assert request.json == {"username": "alice", **mutation.payload}


async def test_create_without_expiry_or_limits() -> None:
    client = RecordingClient()
    await send_mutation(client, "bob", Create({"secret": SECRET, "enabled": False}))  # type: ignore[arg-type]
    ((_name, args, kwargs),) = client.calls
    assert args == ("bob", SECRET)
    assert kwargs["enabled"] is False
    assert kwargs["expiration"] is None
    assert kwargs["limits"].to_payload() == {}


async def test_patch_sends_the_merge_patch_itself() -> None:
    client = RecordingClient()
    fields = {"secret": SECRET_2, "expiration_rfc3339": None, "max_tcp_conns": None}
    await send_mutation(client, "alice", Patch(fields))  # type: ignore[arg-type]
    ((name, args, _kwargs),) = client.calls
    assert name == "patch_user"
    assert args == ("alice", fields)


@pytest.mark.parametrize(
    ("mutation", "method"),
    [(Enable(), "enable_user"), (Disable(), "disable_user"), (Delete(), "delete_user")],
)
async def test_the_dedicated_endpoints(mutation: Mutation, method: str) -> None:
    client = RecordingClient()
    result = await send_mutation(client, "alice", mutation)  # type: ignore[arg-type]
    assert result == method
    assert client.calls == [(method, ("alice",), {})]


async def test_nothing_is_never_sent() -> None:
    with pytest.raises(ValueError, match="nothing to send"):
        await send_mutation(RecordingClient(), "alice", Nothing())  # type: ignore[arg-type]


@pytest.mark.parametrize("name", ["", "..", ".", "a b", "a/b", "x" * 65])
async def test_an_invalid_name_is_refused_before_any_call(name: str) -> None:
    client = RecordingClient()
    with pytest.raises(ValueError, match="valid telemt user name"):
        await send_mutation(client, name, Delete())  # type: ignore[arg-type]
    assert client.calls == []


def test_limits_helper_round_trips_every_field() -> None:
    from mtpanel.worker.reconciler import _limits_of

    body = {
        "user_ad_tag": SECRET,
        "max_tcp_conns": 1,
        "data_quota_bytes": 2,
        "rate_limit_up_bps": 3,
        "rate_limit_down_bps": 4,
        "max_unique_ips": 5,
    }
    assert _limits_of(body).to_payload() == body
    assert _limits_of({}).to_payload() == {}
    assert Limits.from_mapping({}).is_empty
