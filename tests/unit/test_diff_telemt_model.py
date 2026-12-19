"""End-to-end convergence of the planner against an independent model of the telemt user API.

``test_diff.py`` checks ``plan_mutation`` against ``apply()``, a model written next to the planner.
This file checks it against a second model that is written from the telemt 3.5.11 source
(``src/api/users/{create,update,lifecycle,view}.rs`` and ``src/api/model/users.rs``) and that speaks
HTTP-shaped requests: whatever :func:`mtpanel.domain.diff.mutation_to_request` produces is fed to
the model, the model's ``UserInfo`` view is parsed back with ``Observed.from_api`` and planned
again. What this catches that the planner-side model cannot: a wrong body key, a wrong endpoint, a
wrong null semantics, a ``+00:00`` vs ``Z`` slip, a limit that telemt reports differently than it
stores (``0`` means "no value", the ``*_global_each`` fallback).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from mtpanel.crypto import secret_fingerprint
from mtpanel.domain.desired import (
    LIMIT_FIELDS,
    NULL_LIMITS,
    SYSTEM_LIMITS,
    Absent,
    Desired,
    Limits,
    Present,
)
from mtpanel.domain.diff import (
    Create,
    Delete,
    Disable,
    Enable,
    Nothing,
    Observed,
    Patch,
    Request,
    is_converged,
    mutation_to_request,
    plan_mutation,
)
from tests.unit.test_desired_support import (
    AD_TAG,
    EXP,
    EXP2,
    FP_A,
    NOW,
    PAST,
    SECRET_A,
    SECRET_B,
    SECRET_C,
)

PROP = settings(max_examples=600, deadline=None, derandomize=True)

_NAME_RE = re.compile(r"[A-Za-z0-9_.-]{1,64}")
_HEX32_RE = re.compile(r"[0-9a-fA-F]{32}")
_U64 = 2**64 - 1
_CREATE_KEYS = {
    "username",
    "secret",
    "user_ad_tag",
    "max_tcp_conns",
    "expiration_rfc3339",
    "data_quota_bytes",
    "rate_limit_up_bps",
    "rate_limit_down_bps",
    "max_unique_ips",
    "enabled",
}
_PATCH_KEYS = _CREATE_KEYS - {"username"}


class ApiError(Exception):
    """A telemt error response."""

    def __init__(self, status: int, code: str) -> None:
        super().__init__(f"{status} {code}")
        self.status = status
        self.code = code


@dataclass
class Entry:
    """One user in the model's ``[access.*]`` tables (``None`` / ``False`` means "no entry")."""

    secret: str
    ad_tag: str | None = None
    max_tcp: int | None = None
    expiration: int | None = None
    quota: int | None = None
    rate: tuple[int, int] | None = None  # (up, down), never (0, 0): telemt rejects that file
    max_ips: int | None = None
    disabled: bool = False


def _is_u64(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= _U64


def _expiration(raw: object) -> int:
    assert isinstance(raw, str), raw
    return int(datetime.fromisoformat(raw).timestamp())  # accepts Z, +00:00 and fractions


class TelemtModel:
    """The user routes of telemt, enough to answer what the planner asks."""

    def __init__(
        self, *, tcp_global_each: int = 0, ips_global_each: int = 0, links_tls: bool = True
    ) -> None:
        self.users: dict[str, Entry] = {}
        self.tcp_global_each = tcp_global_each
        self.ips_global_each = ips_global_each
        self.links_tls = links_tls
        self.sent: list[Request] = []

    # -- the read side (view.rs: users_from_config) -------------------------------------------

    def info(self, name: str) -> dict[str, object] | None:
        entry = self.users.get(name)
        if entry is None:
            return None
        up_down = entry.rate or (0, 0)
        return {
            "username": name,
            "enabled": not entry.disabled,
            "in_runtime": True,
            "user_ad_tag": entry.ad_tag,
            "max_tcp_conns": (entry.max_tcp or None) or (self.tcp_global_each or None),
            "expiration_rfc3339": None
            if entry.expiration is None
            else datetime.fromtimestamp(entry.expiration, UTC).isoformat(),
            "data_quota_bytes": entry.quota,
            "rate_limit_up_bps": up_down[0] or None,
            "rate_limit_down_bps": up_down[1] or None,
            "max_unique_ips": (entry.max_ips or None) or (self.ips_global_each or None),
            "tls_fp": secret_fingerprint(entry.secret) if self.links_tls else None,
        }

    def observe(self, name: str) -> Observed | None:
        """``GET /v1/users/{name}`` parsed the way the poller will parse it (404 -> ``None``)."""
        info = self.info(name)
        if info is None:
            return None
        return Observed.from_api(
            enabled=bool(info["enabled"]),
            expiration_rfc3339=info["expiration_rfc3339"],  # type: ignore[arg-type]
            secret_fp=info["tls_fp"],  # type: ignore[arg-type]
            in_runtime=bool(info["in_runtime"]),
            user_ad_tag=info["user_ad_tag"],  # type: ignore[arg-type]
            max_tcp_conns=info["max_tcp_conns"],  # type: ignore[arg-type]
            data_quota_bytes=info["data_quota_bytes"],  # type: ignore[arg-type]
            rate_limit_up_bps=info["rate_limit_up_bps"],  # type: ignore[arg-type]
            rate_limit_down_bps=info["rate_limit_down_bps"],  # type: ignore[arg-type]
            max_unique_ips=info["max_unique_ips"],  # type: ignore[arg-type]
        )

    # -- the write side (create.rs, update.rs, lifecycle.rs) ----------------------------------

    def handle(self, request: Request) -> None:
        self.sent.append(request)
        method, path, body = request
        if (method, path) == ("POST", "/v1/users"):
            assert isinstance(body, dict)
            self._create(body)
            return
        match = re.fullmatch(r"/v1/users/([^/]+)(/enable|/disable)?", path)
        assert match is not None, path
        name, suffix = match.group(1), match.group(2)
        assert _NAME_RE.fullmatch(name), name
        assert name not in {".", ".."}, name
        if suffix:
            assert method == "POST", request
            assert body is None, request
            self._require(name).disabled = suffix == "/disable"
        elif method == "PATCH":
            assert isinstance(body, dict)
            self._patch(name, body)
        elif method == "DELETE":
            assert body is None
            self._require(name)
            if len(self.users) <= 1:
                raise ApiError(409, "last_user_forbidden")
            del self.users[name]
        else:
            raise AssertionError(f"no such route: {method} {path}")

    def _require(self, name: str) -> Entry:
        if name not in self.users:
            raise ApiError(404, "not_found")
        return self.users[name]

    def _create(self, body: Mapping[str, object]) -> None:
        assert set(body) <= _CREATE_KEYS, set(body) - _CREATE_KEYS
        name = body["username"]
        assert isinstance(name, str), name
        assert _NAME_RE.fullmatch(name), name
        secret = body.get("secret")
        assert isinstance(secret, str), "a create needs a secret"
        assert _HEX32_RE.fullmatch(secret), "bad secret"
        tag = body.get("user_ad_tag")
        assert tag is None or (isinstance(tag, str) and _HEX32_RE.fullmatch(tag))
        for key in ("max_tcp_conns", "data_quota_bytes", "max_unique_ips"):
            assert body.get(key) is None or _is_u64(body[key]), key
        for key in ("rate_limit_up_bps", "rate_limit_down_bps"):
            assert body.get(key) is None or _is_u64(body[key]), key
        expiration = body.get("expiration_rfc3339")
        enabled = body.get("enabled")
        assert enabled is None or isinstance(enabled, bool)
        if name in self.users:
            raise ApiError(409, "user_exists")
        entry = Entry(
            secret=secret,
            ad_tag=tag,
            max_tcp=body.get("max_tcp_conns"),  # type: ignore[arg-type]
            expiration=None if expiration is None else _expiration(expiration),
            quota=body.get("data_quota_bytes"),  # type: ignore[arg-type]
            max_ips=body.get("max_unique_ips"),  # type: ignore[arg-type]
            disabled=enabled is False,
        )
        if "rate_limit_up_bps" in body or "rate_limit_down_bps" in body:
            up = body.get("rate_limit_up_bps") or 0
            down = body.get("rate_limit_down_bps") or 0
            assert up or down, "telemt rejects a rate-limit entry with both directions 0"
            entry.rate = (up, down)  # type: ignore[assignment]
        self.users[name] = entry

    def _patch(self, name: str, body: Mapping[str, object]) -> None:
        assert set(body) <= _PATCH_KEYS, set(body) - _PATCH_KEYS
        entry = self._require(name)
        secret = body.get("secret")
        assert secret is None or (isinstance(secret, str) and _HEX32_RE.fullmatch(secret))
        tag = body.get("user_ad_tag")
        assert tag is None or (isinstance(tag, str) and _HEX32_RE.fullmatch(tag))
        for key in LIMIT_FIELDS[1:]:
            assert body.get(key) is None or _is_u64(body[key]), key
        enabled = body.get("enabled")
        assert enabled is None or isinstance(enabled, bool)
        if secret is not None:  # `null` and "absent" both mean unchanged for the secret
            entry.secret = secret
        if "user_ad_tag" in body:
            entry.ad_tag = tag
        if "max_tcp_conns" in body:
            entry.max_tcp = body["max_tcp_conns"]  # type: ignore[assignment]
        if "expiration_rfc3339" in body:
            raw = body["expiration_rfc3339"]
            entry.expiration = None if raw is None else _expiration(raw)
        if "data_quota_bytes" in body:
            entry.quota = body["data_quota_bytes"]  # type: ignore[assignment]
        if "rate_limit_up_bps" in body or "rate_limit_down_bps" in body:
            up, down = entry.rate or (0, 0)
            if "rate_limit_up_bps" in body:
                up = body["rate_limit_up_bps"] or 0  # type: ignore[assignment]
            if "rate_limit_down_bps" in body:
                down = body["rate_limit_down_bps"] or 0  # type: ignore[assignment]
            entry.rate = (up, down) if (up or down) else None
        if "max_unique_ips" in body:
            entry.max_ips = body["max_unique_ips"]  # type: ignore[assignment]
        if "enabled" in body:
            entry.disabled = enabled is False  # null and true remove the override


def reconcile(model: TelemtModel, name: str, d: Desired) -> list[Request]:
    """The reconciler's inner step: observe, plan, send; at most one request when it converges."""
    sent: list[Request] = []
    for _ in range(3):
        obs = model.observe(name)
        request = mutation_to_request(name, plan_mutation(d, obs))
        if request is None:
            return sent
        try:
            model.handle(request)
        except ApiError as exc:
            sent.append(request)
            raise AssertionError(f"unexpected {exc} for {request}") from exc
        sent.append(request)
    raise AssertionError(f"no convergence: {sent}")


# ---------------------------------------------------------------------------
# The model itself, pinned against the Rust sources
# ---------------------------------------------------------------------------


def test_model_view_reports_zero_as_no_value_and_falls_back_to_global_each() -> None:
    model = TelemtModel(tcp_global_each=7)
    model.users["u"] = Entry(SECRET_A, max_tcp=0, max_ips=0, rate=(0, 5), quota=0)
    info = model.info("u")
    assert info is not None
    assert info["max_tcp_conns"] == 7  # per-user 0 falls through to the global value
    assert info["max_unique_ips"] is None
    assert (info["rate_limit_up_bps"], info["rate_limit_down_bps"]) == (None, 5)
    assert info["data_quota_bytes"] == 0  # the quota is reported raw, 0 included
    assert info["expiration_rfc3339"] is None


def test_model_renders_expiration_with_a_plus_zero_suffix() -> None:
    model = TelemtModel()
    model.users["u"] = Entry(SECRET_A, expiration=EXP)
    info = model.info("u")
    assert info is not None
    assert info["expiration_rfc3339"] == "2026-10-05T20:59:00+00:00"


def test_model_patch_semantics() -> None:
    model = TelemtModel()
    model.users["u"] = Entry(SECRET_A, max_tcp=3, rate=(5, 6), expiration=EXP)
    model.handle(Request("PATCH", "/v1/users/u", {"rate_limit_up_bps": None}))
    assert model.users["u"].rate == (0, 6)
    model.handle(Request("PATCH", "/v1/users/u", {"rate_limit_down_bps": None}))
    assert model.users["u"].rate is None  # both directions 0: the entry is removed
    model.handle(Request("PATCH", "/v1/users/u", {"enabled": False}))
    assert model.users["u"].disabled
    model.handle(Request("PATCH", "/v1/users/u", {"enabled": None}))
    assert not model.users["u"].disabled
    model.handle(Request("PATCH", "/v1/users/u", {"secret": None, "expiration_rfc3339": None}))
    assert model.users["u"].secret == SECRET_A
    assert model.users["u"].expiration is None
    model.handle(Request("POST", "/v1/users/u/disable", None))
    assert model.users["u"].disabled
    model.handle(Request("POST", "/v1/users/u/enable", None))
    assert not model.users["u"].disabled


def test_model_errors() -> None:
    model = TelemtModel()
    create = Request("POST", "/v1/users", {"username": "u", "secret": SECRET_A, "enabled": True})
    model.handle(create)
    with pytest.raises(ApiError, match="user_exists"):
        model.handle(create)
    with pytest.raises(ApiError, match="not_found"):
        model.handle(Request("PATCH", "/v1/users/nobody", {"enabled": False}))
    with pytest.raises(ApiError, match="last_user_forbidden"):
        model.handle(Request("DELETE", "/v1/users/u", None))
    with pytest.raises(AssertionError):
        model.handle(Request("PATCH", "/v1/users/u", {"nonsense": 1}))


# ---------------------------------------------------------------------------
# Concrete walks (what the reconciler sends for the design's scenarios)
# ---------------------------------------------------------------------------


def want(
    *,
    secret: str = SECRET_A,
    enabled: bool = True,
    expiration: int | None = EXP,
    limits: Limits = NULL_LIMITS,
) -> Present:
    return Present(secret=secret, enabled=enabled, expiration=expiration, limits=limits)


def test_create_then_nothing() -> None:
    model = TelemtModel()
    model.users["anchor"] = Entry(SECRET_C)
    sent = reconcile(model, "u", want())
    assert sent == [
        Request(
            "POST",
            "/v1/users",
            {
                "username": "u",
                "secret": SECRET_A,
                "enabled": True,
                "expiration_rfc3339": "2026-10-05T20:59:00Z",
            },
        )
    ]
    assert model.users["u"] == Entry(SECRET_A, expiration=EXP)
    assert reconcile(model, "u", want()) == []


def test_expired_user_is_created_disabled_and_stays_untouched() -> None:
    model = TelemtModel()
    model.users["anchor"] = Entry(SECRET_C)
    d = want(enabled=False, expiration=PAST)
    reconcile(model, "u", d)
    assert model.users["u"].disabled
    assert model.users["u"].expiration == PAST
    assert reconcile(model, "u", d) == []


def test_expiry_cut_then_renewal() -> None:
    model = TelemtModel()
    model.users["u"] = Entry(SECRET_A, expiration=EXP)
    assert reconcile(model, "u", want(enabled=False)) == [
        Request("POST", "/v1/users/u/disable", None)
    ]
    assert model.users["u"].disabled
    # renewal: enabled again and a later expiry, in a single PATCH
    assert reconcile(model, "u", want(expiration=EXP2)) == [
        Request(
            "PATCH",
            "/v1/users/u",
            {"enabled": True, "expiration_rfc3339": "2026-11-05T20:59:00Z"},
        )
    ]
    assert not model.users["u"].disabled
    assert model.users["u"].expiration == EXP2


def test_legacy_limits_are_cleared_in_one_patch() -> None:
    model = TelemtModel()
    model.users["u"] = Entry(
        SECRET_A,
        ad_tag=AD_TAG,
        max_tcp=100,
        expiration=EXP,
        quota=10**12,
        rate=(10, 20),
        max_ips=5,
    )
    sent = reconcile(model, "u", want())
    assert len(sent) == 1
    assert sent[0].method == "PATCH"
    assert sent[0].json == dict.fromkeys(LIMIT_FIELDS)
    assert model.users["u"] == Entry(SECRET_A, expiration=EXP)


def test_zero_quota_entry_is_removed() -> None:
    model = TelemtModel()
    model.users["u"] = Entry(SECRET_A, expiration=EXP, quota=0)
    assert reconcile(model, "u", want()) == [
        Request("PATCH", "/v1/users/u", {"data_quota_bytes": None})
    ]
    assert model.users["u"].quota is None


def test_probe_caps_are_set_and_a_stray_rate_limit_is_cleared() -> None:
    model = TelemtModel()
    model.users["_probe"] = Entry(SECRET_A, max_tcp=16, max_ips=3, rate=(0, 9))
    sent = reconcile(model, "_probe", want(expiration=None, limits=SYSTEM_LIMITS))
    assert sent == [
        Request("PATCH", "/v1/users/_probe", {"max_unique_ips": 2, "rate_limit_down_bps": None})
    ]
    assert model.users["_probe"] == Entry(SECRET_A, max_tcp=16, max_ips=2)


def test_secret_rotation_is_pushed_only_when_the_node_shows_its_fingerprint() -> None:
    model = TelemtModel()
    model.users["u"] = Entry(SECRET_A, expiration=EXP)
    sent = reconcile(model, "u", want(secret=SECRET_B))
    assert sent == [Request("PATCH", "/v1/users/u", {"secret": SECRET_B})]
    assert model.users["u"].secret == SECRET_B
    # no links.tls: the fingerprint is unknown and nothing is sent, the node keeps its secret
    blind = TelemtModel(links_tls=False)
    blind.users["u"] = Entry(SECRET_A, expiration=EXP)
    assert reconcile(blind, "u", want(secret=SECRET_B)) == []
    assert blind.users["u"].secret == SECRET_A


def test_delete_and_the_last_user_refusal() -> None:
    model = TelemtModel()
    model.users["u"] = Entry(SECRET_A)
    model.users["v"] = Entry(SECRET_B)
    assert reconcile(model, "u", Absent()) == [Request("DELETE", "/v1/users/u", None)]
    assert "u" not in model.users
    assert reconcile(model, "u", Absent()) == []
    # telemt refuses to delete its last user: the planner still asks, the reconciler must cope
    plan = plan_mutation(Absent(), model.observe("v"))
    assert plan == Delete()
    request = mutation_to_request("v", plan)
    assert request is not None
    with pytest.raises(ApiError, match="last_user_forbidden"):
        model.handle(request)


def test_a_global_each_fallback_can_never_be_cleared_per_user() -> None:
    """Known limitation (diff.py docstring): the plan stays non-empty, the reconciler must stop."""
    model = TelemtModel(tcp_global_each=50)
    model.users["u"] = Entry(SECRET_A, expiration=EXP)
    for _ in range(3):
        request = mutation_to_request("u", plan_mutation(want(), model.observe("u")))
        assert request == Request("PATCH", "/v1/users/u", {"max_tcp_conns": None})
        model.handle(request)
    assert not is_converged(want(), model.observe("u"))
    # the system user's own cap is fine: the per-user 16 wins over a global 50
    model.users["_probe"] = Entry(SECRET_A, max_tcp=16, max_ips=2)
    assert is_converged(want(expiration=None, limits=SYSTEM_LIMITS), model.observe("_probe"))


# ---------------------------------------------------------------------------
# The property: any node state, any desired state -> one request, then nothing
# ---------------------------------------------------------------------------

_secrets = st.sampled_from([SECRET_A, SECRET_B, SECRET_C, SECRET_A.upper()])
_instants = st.sampled_from([None, PAST, NOW, NOW + 1, EXP, EXP2])
_small = st.one_of(st.none(), st.sampled_from([0, 1, 2, 16, 100]))
_positive = st.one_of(st.none(), st.sampled_from([1, 2, 16, 100]))
_tags = st.sampled_from([None, AD_TAG])


@st.composite
def entries(draw: st.DrawFn) -> Entry:
    up = draw(_small)
    down = draw(_small)
    rate = (up or 0, down or 0) if (up or down) else None
    return Entry(
        secret=draw(_secrets),
        ad_tag=draw(_tags),
        max_tcp=draw(_small),
        expiration=draw(_instants),
        quota=draw(_small),
        rate=rate,
        max_ips=draw(_small),
        disabled=draw(st.booleans()),
    )


@st.composite
def desired_states(draw: st.DrawFn) -> Desired:
    if draw(st.integers(0, 5)) == 0:
        return Absent()
    pick = draw(st.integers(0, 3))
    if pick == 0:
        limits = NULL_LIMITS
    elif pick == 1:
        limits = SYSTEM_LIMITS
    else:  # a zero is "no value" in telemt: the design never asks for one, so neither do we
        limits = Limits(
            user_ad_tag=draw(_tags),
            max_tcp_conns=draw(_positive),
            data_quota_bytes=draw(_small),
            rate_limit_up_bps=draw(_positive),
            rate_limit_down_bps=draw(_positive),
            max_unique_ips=draw(_positive),
        )
    return Present(
        secret=draw(_secrets),
        enabled=draw(st.booleans()),
        expiration=draw(_instants),
        limits=limits,
    )


@given(
    prior=st.one_of(st.none(), entries()),
    d=desired_states(),
    links_tls=st.booleans(),
)
@PROP
def test_one_request_converges_against_the_telemt_model(
    prior: Entry | None, d: Desired, links_tls: bool
) -> None:
    model = TelemtModel(links_tls=links_tls)
    model.users["anchor"] = Entry(SECRET_C)  # telemt never deletes its last user
    if prior is not None:
        model.users["u"] = prior
    sent = reconcile(model, "u", d)
    assert len(sent) <= 1, sent
    assert reconcile(model, "u", d) == []  # idempotent: the second plan is empty
    after = model.users.get("u")
    if isinstance(d, Absent):
        assert after is None
        return
    assert after is not None
    assert after.disabled is (not d.enabled)
    assert after.expiration == d.expiration
    if prior is None:
        assert after.secret == d.secret
    elif not links_tls:
        assert after.secret == prior.secret  # unobservable: never pushed blindly
    else:
        assert after.secret.lower() == d.secret.lower()
    observed = model.observe("u")
    assert observed is not None
    assert observed.limits == d.limits
    assert is_converged(d, observed)


@given(
    prior=entries(),
    d=desired_states(),
)
@PROP
def test_requests_use_only_the_documented_endpoints_and_bodies(prior: Entry, d: Desired) -> None:
    model = TelemtModel()
    model.users["anchor"] = Entry(SECRET_C)
    model.users["u"] = prior
    plan = plan_mutation(d, model.observe("u"))
    request = mutation_to_request("u", plan)
    if request is None:
        assert isinstance(plan, Nothing)
        return
    method, _path, body = request
    assert not isinstance(plan, Create), "the user exists in this scenario"
    if isinstance(plan, Enable):
        assert request == Request("POST", "/v1/users/u/enable", None)
    elif isinstance(plan, Disable):
        assert request == Request("POST", "/v1/users/u/disable", None)
    elif isinstance(plan, Delete):
        assert request == Request("DELETE", "/v1/users/u", None)
    else:
        assert isinstance(plan, Patch)
        assert method == "PATCH"
        assert isinstance(body, dict)
        assert set(body) <= _PATCH_KEYS
    model.handle(request)  # the model asserts the body is valid for the route


def test_fingerprint_helper_matches_the_shared_fixture() -> None:
    assert secret_fingerprint(SECRET_A) == FP_A
