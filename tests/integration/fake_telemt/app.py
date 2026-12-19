"""The fake telemt as an ASGI application and as an ``httpx`` transport.

``build_app(state, plan)`` is a Starlette application that speaks the telemt 3.5.11 management
API (``/v1/...``) on top of a ``FakeTelemtState`` (``state.py``), wrapped in a ``FailureInjector``
(``failures.py``). :class:`FakeTelemtTransport` plugs it into ``httpx`` without a socket
(``httpx.AsyncClient(transport=...)``) and turns ``ConnectionAborted`` into the ``httpx`` errors a
real network would raise. ``serve.py`` can also serve the same application over a real socket.

Gate order and envelopes copy ``src/api/handler.rs`` / ``http_utils.rs``:

1. ``Authorization`` is compared with the node's ``auth_header`` (401 ``unauthorized``; compared in
   constant time; disabled when the node has none);
2. route matching (404 ``not_found`` "Route not found", 405 ``method_not_allowed`` with ``Allow``);
   a malformed user name in a ``/v1/users/{name}...`` path is a 400 *before* anything else;
3. ``read_only`` (403) for mutations, then the body: more than ``body_limit`` bytes is a 413, a body
   that is not the expected JSON is a 400 "Invalid JSON body";
4. the operation (``state.py``).

Success: ``{"ok": true, "data": ..., "revision": "<sha256>"}``; error:
``{"ok": false, "error": {"code", "message"}, "request_id": n}``. Also emulated outside the panel's
use, so tests can prove the panel never calls them: ``PATCH /v1/config`` (fails like a root-owned
``telemt.toml``, 500) and ``POST /v1/system/reload`` (202, rebuilds the stats generation).
"""

from __future__ import annotations

import hmac
import json
from collections.abc import AsyncIterator
from typing import Any, Final

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from tests.integration.fake_telemt.failures import (
    ASGIApp,
    ConnectionAborted,
    FailureInjector,
    FailurePlan,
)
from tests.integration.fake_telemt.state import (
    FakeApiError,
    FakeTelemtState,
    RequestRecord,
    write_denied,
)

__all__ = ["FakeTelemtTransport", "build_app", "build_starlette"]

_JSON_TYPE: Final = "application/json; charset=utf-8"
_METHODS: Final = ["GET", "POST", "PATCH", "PUT", "DELETE", "HEAD", "OPTIONS"]

# Allow header per implemented path pattern, as in ``allowed_methods_for_path``.
_FIXED_ALLOW: Final = {
    "/v1/health": "GET",
    "/v1/health/ready": "GET",
    "/v1/system/info": "GET",
    "/v1/security/posture": "GET",
    "/v1/stats/summary": "GET",
    "/v1/stats/users/active-ips": "GET",
    "/v1/stats/users": "GET",
    "/v1/users": "GET, POST",
    "/v1/config": "GET, PATCH",
    "/v1/system/reload": "POST",
}
_USER_ACTIONS: Final = ("enable", "disable", "reset-quota", "rotate-secret")

# Fields of ``CreateUserRequest`` / ``PatchUserRequest``: serde rejects a repeated one.
_PATCH_FIELDS: Final = frozenset(
    {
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
)
_CREATE_FIELDS: Final = _PATCH_FIELDS | {"username"}
# ``EDITABLE_SECTIONS`` plus ``server`` of ``config_store.rs``.
_EDITABLE_SECTIONS: Final = frozenset(
    {"general", "timeouts", "censorship", "upstreams", "dc_overrides", "web", "server"}
)


def _json_response(status: int, payload: object, *, allow: str | None = None) -> Response:
    body = json.dumps(payload, separators=(",", ":")).encode()
    headers = {"content-type": _JSON_TYPE}
    if allow is not None:
        headers["allow"] = allow
    return Response(body, status_code=status, headers=headers)


def _error_response(request_id: int, error: FakeApiError) -> Response:
    payload = {
        "ok": False,
        "error": {"code": error.code, "message": error.message},
        "request_id": request_id,
    }
    return _json_response(error.status, payload, allow=error.allow)


def _parse_if_match(request: Request) -> str | None:
    value = request.headers.get("if-match", "").strip().strip('"')
    return value or None


def _raw_path(request: Request) -> str:
    raw = request.scope.get("raw_path")
    path = raw.decode("latin-1").split("?", 1)[0] if raw else request.url.path
    return path.rstrip("/") if len(path) > 1 else path


class _Object(dict[str, Any]):
    """A parsed JSON object that remembers which keys appeared more than once."""

    duplicates: set[str]


def _object(pairs: list[tuple[str, Any]]) -> _Object:
    obj = _Object()
    obj.duplicates = set()
    for key, value in pairs:
        if key in obj:
            obj.duplicates.add(key)
        obj[key] = value
    return obj


def _reject_constant(name: str) -> Any:
    raise ValueError(name)  # NaN / Infinity: Python reads them, serde_json does not


async def _json_body(request: Request, state: FakeTelemtState, known: frozenset[str]) -> Any:
    """``read_json``: the body as ``serde_json::from_slice`` reads it.

    Stricter than ``json.loads(bytes)``: UTF-8 only (a BOM, UTF-16 and invalid bytes are errors),
    no ``NaN`` / ``Infinity``, and a field of the request struct (``known``) given twice is an
    error ("duplicate field"); a repeated unknown key is ignored, as serde ignores it.
    """
    raw = await request.body()
    if len(raw) > state.body_limit:
        raise FakeApiError(413, "payload_too_large", f"Body exceeds {state.body_limit} bytes")
    try:
        value = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_object, parse_constant=_reject_constant
        )
    except ValueError:
        raise FakeApiError(400, "bad_request", "Invalid JSON body") from None
    if isinstance(value, _Object):
        if value.duplicates & known:
            raise FakeApiError(400, "bad_request", "Invalid JSON body")
        return dict(value)
    return value


def _check_config_patch(patch: object) -> None:
    """The 400s ``prepare_patch_to_path`` (``config_edit.rs``) raises before it writes anything."""
    if patch is None:
        raise FakeApiError(400, "bad_request", "invalid patch: null is not representable in TOML")
    if not isinstance(patch, dict):
        raise FakeApiError(400, "bad_request", "patch must be a JSON object")
    if "access" in patch:
        raise FakeApiError(
            400, "access_not_editable", "access.* is managed via the users API, not editable here"
        )
    for key in patch:
        if key not in _EDITABLE_SECTIONS:
            raise FakeApiError(400, "section_not_editable", f"section not editable: {key}")
    if not patch:
        raise FakeApiError(400, "bad_request", "empty patch: no editable sections")


def _auth_ok(state: FakeTelemtState, request: Request) -> bool:
    if state.auth_header is None:
        return True
    given = request.headers.get("authorization")
    return given is not None and hmac.compare_digest(
        given.encode("utf-8"), state.auth_header.encode("utf-8")
    )


def build_starlette(state: FakeTelemtState) -> Starlette:
    """The telemt API of ``state`` without failure injection."""

    def ok(data: object, status: int = 200) -> Response:
        return _json_response(status, {"ok": True, "data": data, "revision": state.revision})

    async def dispatch(request: Request, record: RequestRecord) -> Response:
        method = request.method
        path = record.path
        if not _auth_ok(state, request):
            raise FakeApiError(401, "unauthorized", "Missing or invalid Authorization header")
        if_match = _parse_if_match(request)

        # -- fixed routes ------------------------------------------------
        if method == "GET":
            if path == "/v1/health":
                return ok(state.health())
            if path == "/v1/health/ready":
                status, data = state.ready()
                return ok(data, status)
            if path == "/v1/system/info":
                return ok(state.system_info())
            if path == "/v1/security/posture":
                return ok(state.security_posture())
            if path == "/v1/stats/summary":
                return ok(state.stats_summary())
            if path == "/v1/stats/users/active-ips":
                return ok(state.active_ips())
            if path in ("/v1/users", "/v1/stats/users"):
                return ok(state.list_users())
            if path == "/v1/config":
                return ok(state.config_view())
        if path == "/v1/users" and method == "POST":
            state.check_writable()
            body = await _json_body(request, state, _CREATE_FIELDS)
            record.json = body
            status, data = state.create_user(body, if_match=if_match)
            return ok(data, status)
        if path == "/v1/config" and method == "PATCH":
            state.check_writable()
            patch = await _json_body(request, state, frozenset())
            record.json = patch
            state.check_if_match(if_match)
            _check_config_patch(patch)
            raise write_denied()
        if path == "/v1/system/reload" and method == "POST":
            state.check_writable()
            state.generation_reload()
            return ok(
                {"reload_id": 1, "target_generation": 2, "state": "accepted", "mode": "instant"},
                202,
            )

        # -- /v1/users/{name}[/action] ------------------------------------
        prefix = "/v1/users/"
        if path.startswith(prefix):
            rest = path[len(prefix) :]
            if rest and "/" not in rest:
                name = state.check_route_username(rest)
                if method == "GET":
                    return ok(state.get_user(name))
                if method == "PATCH":
                    state.check_writable()
                    body = await _json_body(request, state, _PATCH_FIELDS)
                    record.json = body
                    status, data = state.patch_user(name, body, if_match=if_match)
                    return ok(data, status)
                if method == "DELETE":
                    status, data = state.delete_user(name, if_match=if_match)
                    return ok(data, status)
                raise FakeApiError(
                    405,
                    "method_not_allowed",
                    "Unsupported HTTP method for this route",
                    allow="GET, PATCH, DELETE",
                )
            base, _, action = rest.rpartition("/")
            if base and "/" not in base and action in _USER_ACTIONS:
                if method != "POST":
                    raise FakeApiError(
                        405,
                        "method_not_allowed",
                        "Unsupported HTTP method for this route",
                        allow="POST",
                    )
                name = state.check_route_username(base)
                if action in ("enable", "disable"):
                    status, data = state.set_enabled(name, action == "enable", if_match=if_match)
                    return ok(data, status)
                raise FakeApiError(404, "not_found", "Route not found")  # not emulated

        if path in _FIXED_ALLOW:
            raise FakeApiError(
                405,
                "method_not_allowed",
                "Unsupported HTTP method for this route",
                allow=_FIXED_ALLOW[path],
            )
        raise FakeApiError(404, "not_found", "Route not found")

    async def endpoint(request: Request) -> Response:
        state.request_id += 1
        request_id = state.request_id
        record = RequestRecord(
            method=request.method,
            path=_raw_path(request),
            authorization=request.headers.get("authorization"),
            if_match=request.headers.get("if-match"),
            json=None,
        )
        state.requests.append(record)
        try:
            response = await dispatch(request, record)
        except FakeApiError as error:
            response = _error_response(request_id, error)
        record.status = response.status_code
        return response

    # One catch-all route: routing, 404 and 405 are decided by ``dispatch`` like the Rust handler.
    return Starlette(routes=[Route("/{path:path}", endpoint, methods=_METHODS)])


def build_app(state: FakeTelemtState, plan: FailurePlan | None = None) -> ASGIApp:
    """The telemt API of ``state`` wrapped in the failure injector of ``plan``."""
    return FailureInjector(build_starlette(state), plan or FailurePlan())


class _BrokenBody(httpx.AsyncByteStream):
    """A response body that delivers ``partial`` and then fails like a reset connection."""

    def __init__(self, partial: bytes, request: httpx.Request) -> None:
        self._partial = partial
        self._request = request

    async def __aiter__(self) -> AsyncIterator[bytes]:
        yield self._partial
        raise httpx.RemoteProtocolError(
            "peer closed connection without sending complete message body", request=self._request
        )


class FakeTelemtTransport(httpx.AsyncBaseTransport):
    """``httpx`` transport that calls the ASGI application in-process.

    Like a network, it fails with ``httpx`` errors: ``ConnectError`` (refused), ``ConnectTimeout``,
    ``RemoteProtocolError`` (closed without a response, or reset in the middle of a body).
    """

    def __init__(self, app: ASGIApp) -> None:
        self._asgi = httpx.ASGITransport(app=app, client=("10.99.0.1", 40000))

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        try:
            return await self._asgi.handle_async_request(request)
        except ConnectionAborted as aborted:
            mode = aborted.mode
            status, headers, partial = aborted.status, aborted.headers, aborted.partial
        if mode == "refused":
            raise httpx.ConnectError("[Errno 111] Connection refused", request=request)
        if mode == "connect_timeout":
            raise httpx.ConnectTimeout("timed out", request=request)
        if mode == "closed":
            raise httpx.RemoteProtocolError(
                "Server disconnected without sending a response.", request=request
            )
        return httpx.Response(status, headers=headers, stream=_BrokenBody(partial, request))

    async def aclose(self) -> None:
        await self._asgi.aclose()
