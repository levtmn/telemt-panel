"""Async client of the telemt 3.5.11 management API (design sections 5.3, 5.4, 6.1).

One :class:`TelemtClient` talks to one node. It performs single HTTP exchanges and maps every
failure to a :class:`~mtpanel.telemt.errors.TelemtError` subclass; **it never retries** (the
reconciler and the pollers own backoff, design 5.4), with exactly one exception: an
``Authorization`` rejection is retried once with ``auth_header_prev`` (key rotation, design 5.3).

Properties worth knowing
------------------------
* **No keep-alive.** telemt closes every API connection 15 s after it was opened
  (``API_HTTP_CONNECTION_TIMEOUT``, ``src/api/mod.rs``), whether or not it is busy, so a pooled
  connection can die between two requests. The client sends ``Connection: close`` and keeps no idle
  connections: one TCP handshake per call (a poll is a handful of calls a minute) instead of
  spurious transport errors.
* **HTTP/1.1, no redirects, no environment.** ``follow_redirects=False`` (the ``Authorization``
  header must never travel to another host), ``trust_env=False`` (a proxy variable of the panel's
  environment must not capture the node API), HTTP/2 off.
* **Timeouts.** ``connect=5 s``, ``read=15 s`` (design 5.4) plus a *total* deadline per HTTP
  exchange (default 30 s; the second exchange of an ``Authorization`` fallback gets its own):
  httpx's read timeout restarts with every received chunk, so a node dripping one byte at a time
  would otherwise hold a poller forever.
* **Bounded memory.** Response bodies are read in chunks and refused above ``max_response_bytes``
  (default 32 MiB; 1000 users are about 1 MiB). The request says ``Accept-Encoding: identity`` and
  an answer that is compressed anyway is refused unread (a "decompression bomb" would inflate
  inside httpx, before any size check).
* **No secrets in errors or logs.** Errors carry kind, status, telemt error code and an endpoint
  *template* only; bodies, payloads, headers and URL queries are never put into an exception or a
  log line, and exceptions of httpx / pydantic are not chained (their messages can echo a header
  value or an input). The repr of the client hides the credentials.
* **202 is a success.** A write that is persisted but not yet applied by the running process is
  answered with HTTP 202 (``in_runtime=false``); it is returned like any success and exposed as
  :attr:`~mtpanel.telemt.models.Reply.runtime_pending`.
* **404 is data for two calls.** :meth:`TelemtClient.user` and :meth:`TelemtClient.delete_user`
  return ``None`` for an unknown *user*; an unknown *route* (a telemt too old for the call) stays
  an error.

Gate order of the real server (``src/api/handler.rs``): whitelist (``gray_action=drop`` closes the
connection: a ``transport`` error here), then ``Authorization`` (401), then routing and
``read_only`` (403 ``read_only``: reported as ``auth``, with the code).
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from datetime import datetime
from types import TracebackType
from typing import Any, Final, Literal, NamedTuple, Self
from urllib.parse import urlsplit

import httpx
from pydantic import TypeAdapter, ValidationError

from mtpanel.telemt.errors import (
    TelemtAuthError,
    TelemtBadRequest,
    TelemtConflict,
    TelemtError,
    TelemtNotFound,
    TelemtServerError,
    TelemtTransportError,
    safe_error_code,
)
from mtpanel.telemt.models import (
    ActiveIps,
    AuthSlot,
    DeleteResult,
    Health,
    Ready,
    Reply,
    SecurityPosture,
    StatsSummary,
    SystemInfo,
    TlsDomains,
    UserInfo,
    UserLimits,
    build_create_payload,
    build_patch_payload,
    check_username,
)

__all__ = [
    "DEFAULT_MAX_RESPONSE_BYTES",
    "ClientTimeouts",
    "TelemtClient",
]

_log = logging.getLogger(__name__)

DEFAULT_MAX_RESPONSE_BYTES: Final = 32 * 1024 * 1024
_USER_AGENT: Final = "mtpanel-telemt-client"
_OK_STATUSES: Final = frozenset({200, 201, 202})
#: Statuses that mean "try again later" rather than "your request is wrong".
_TRANSIENT_4XX: Final = frozenset({408, 425, 429})
_ROUTE_NOT_FOUND_MESSAGE: Final = "Route not found"
_MAX_ERROR_BODY_PARSE: Final = 64 * 1024
#: Error codes telemt answers *before* it checks ``Authorization`` (``handler.rs``: the ``enabled``
#: gate is first). They do not show that the header was accepted.
_BEFORE_AUTH_CODES: Final = frozenset({"api_disabled"})

_USERS_ADAPTER: Final = TypeAdapter(tuple[UserInfo, ...])


@dataclass(frozen=True, slots=True)
class ClientTimeouts:
    """Time limits in seconds (design 5.4: connect 5 s, read 15 s)."""

    connect: float = 5.0
    read: float = 15.0
    write: float = 15.0
    pool: float = 5.0
    #: Deadline for one HTTP exchange, headers and body included.
    total: float = 30.0

    def __post_init__(self) -> None:
        for name in ("connect", "read", "write", "pool", "total"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int | float) or value <= 0:
                raise ValueError(f"timeout {name} must be a positive number")


# ---------------------------------------------------------------------------
# Internal value types
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Exchange:
    status: int
    body: bytes


@dataclass(frozen=True, slots=True)
class _Failure:
    kind: Literal["transport", "server"]
    detail: str


@dataclass(frozen=True, slots=True)
class _Raw:
    """A successful envelope: ``data`` is still untyped JSON."""

    status: int
    data: Any
    revision: str
    slot: AuthSlot
    endpoint: str
    #: Where ``data`` sits inside the answer (``"censorship."``): prefix of validation messages.
    path: str = ""


@dataclass(frozen=True, slots=True)
class _Answer:
    """One exchange, classified: ``error`` is what telemt's error envelope (if any) says."""

    status: int
    body: bytes
    slot: AuthSlot
    error: _ErrorInfo
    auth_rejected: bool


class _BodyTooLarge(Exception):
    pass


_FAILURE_ERRORS: Final = {"transport": TelemtTransportError, "server": TelemtServerError}


def _check_header_value(value: str, name: str) -> str:
    # Visible ASCII and spaces only: a CR/LF/NUL would split the header, and the message of the
    # error h11 raises for it would echo the value. A leading or trailing space is refused too:
    # HTTP/1.1 cannot carry it (h11 rejects the header on every request), so it would otherwise
    # surface as an endless "transport" failure of a node that is only misconfigured.
    if (
        not value
        or value != value.strip(" ")
        or not all(ch.isascii() and ch.isprintable() for ch in value)
    ):
        raise ValueError(f"{name} must be non-empty printable ASCII without edge spaces")
    return value


def _normalize_base_url(base_url: str) -> str:
    try:
        parts = urlsplit(base_url)
        port = parts.port  # validates the port
    except ValueError:
        raise ValueError("base_url is not a valid URL") from None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("base_url must be an http:// or https:// URL with a host")
    if parts.username is not None or parts.password is not None:
        raise ValueError("base_url must not contain credentials")
    if parts.query or parts.fragment or parts.path not in ("", "/"):
        raise ValueError("base_url must be scheme://host[:port] without a path or query")
    host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    return f"{parts.scheme}://{host}" + (f":{port}" if port is not None else "")


def _is_encoded(response: httpx.Response) -> bool:
    """True when the answer claims a ``Content-Encoding`` other than ``identity``.

    telemt never compresses and the request says ``Accept-Encoding: identity``. Decoding such an
    answer would let a few kilobytes inflate a thousandfold *inside* httpx, before the size limit
    can look at them (``aiter_bytes`` decodes a whole network chunk at a time), so it is refused
    without reading the body.
    """
    return any(
        token.strip().lower() not in ("", "identity")
        for value in response.headers.get_list("content-encoding")
        for token in value.split(",")
    )


def _json_or_none(body: bytes) -> tuple[bool, Any]:
    try:
        return True, json.loads(body)
    except (ValueError, RecursionError):
        return False, None


class _ErrorInfo(NamedTuple):
    """What telemt's error envelope says. ``envelope`` is true when the body is one at all (only
    telemt's own code produces it, so it proves that the request got past the ``Authorization``
    gate); ``code`` / ``route`` come from it."""

    envelope: bool = False
    code: str | None = None
    route: bool = False


def _parse_error_body(body: bytes) -> _ErrorInfo:
    """The ``{ok:false, error:{code, message}}`` of an error answer.

    The message is only compared with the one known string, never kept.
    """
    if len(body) > _MAX_ERROR_BODY_PARSE:
        return _ErrorInfo()
    parsed, data = _json_or_none(body)
    if not parsed or not isinstance(data, dict) or data.get("ok") is not False:
        return _ErrorInfo()
    error = data.get("error")
    if not isinstance(error, dict):
        return _ErrorInfo()
    return _ErrorInfo(
        True, safe_error_code(error.get("code")), error.get("message") == _ROUTE_NOT_FOUND_MESSAGE
    )


def _is_auth_rejection(status: int, code: str | None) -> bool:
    """401, or 403 that is not ``read_only`` (``read_only`` is answered *after* authentication)."""
    return status == 401 or (status == 403 and code != "read_only")


def _summarize(exc: ValidationError, prefix: str = "") -> str:
    """Field paths and error types of a validation failure, never the offending values."""
    errors = exc.errors(include_input=False, include_url=False, include_context=False)
    shown = [f"{prefix}{'.'.join(str(part) for part in e['loc'])}: {e['type']}" for e in errors[:5]]
    if len(errors) > 5:
        shown.append(f"+{len(errors) - 5} more")
    return "; ".join(shown)


def _status_error(
    status: int, code: str | None, route: bool, endpoint: str, *, tried_previous: bool
) -> TelemtError:
    detail = f"HTTP {status}" + (f" {code}" if code else "")
    message = f"telemt {endpoint}: {detail}"
    if status in (401, 403):
        return TelemtAuthError(
            message, status=status, code=code, endpoint=endpoint, tried_previous=tried_previous
        )
    if status == 404:
        return TelemtNotFound(message, status=status, code=code, endpoint=endpoint, route=route)
    if status == 409 and code != "reload_in_progress":
        return TelemtConflict(message, status=status, code=code, endpoint=endpoint)
    if 400 <= status < 500 and status != 409 and status not in _TRANSIENT_4XX:
        return TelemtBadRequest(message, status=status, code=code, endpoint=endpoint)
    # 5xx, 408/425/429, 409 reload_in_progress, and anything unexpected (1xx, 3xx, odd 2xx).
    return TelemtServerError(message, status=status, code=code, endpoint=endpoint)


def _parse[T](validate: Callable[[Any], T], raw: _Raw) -> T:
    try:
        return validate(raw.data)
    except ValidationError as exc:
        summary = _summarize(exc, raw.path)
    # Raised outside the except block on purpose: no ``__context__`` (pydantic's message would
    # echo values such as a link containing a secret).
    raise TelemtServerError(
        f"telemt {raw.endpoint}: invalid response ({summary})",
        status=raw.status,
        endpoint=raw.endpoint,
    )


def _member(raw: _Raw, key: str) -> _Raw:
    """``raw`` with ``data`` replaced by ``data[key]`` (a server error when it is not there)."""
    if isinstance(raw.data, dict) and key in raw.data:
        return replace(raw, data=raw.data[key], path=f"{raw.path}{key}.")
    raise TelemtServerError(
        f"telemt {raw.endpoint}: invalid response (missing {key!r})",
        status=raw.status,
        endpoint=raw.endpoint,
    )


class TelemtClient:
    """Client of one telemt node's management API.

    ``base_url`` is ``scheme://host[:port]`` (no path, query or credentials). ``auth_header`` is the
    exact ``Authorization`` value (``server.api.auth_header`` of the node), ``None`` or empty when
    the node has none. ``auth_header_prev`` is the previous value during a rotation: when the
    node rejects the first value (401, or 403 other than ``read_only``) the call is repeated once
    with the other one, and whichever the node accepted is remembered (:attr:`auth_slot`) and tried
    first from then on. ``transport`` replaces the network (tests pass an ASGI or mock transport).

    Use as ``async with TelemtClient(...) as client`` (or call :meth:`aclose`). Calls on one client
    may run concurrently; serialising mutations per node is the caller's job (design 5.3).
    """

    def __init__(
        self,
        base_url: str,
        auth_header: str | None,
        *,
        auth_header_prev: str | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        timeouts: ClientTimeouts | None = None,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    ) -> None:
        self._base_url = _normalize_base_url(base_url)
        current = _check_header_value(auth_header, "auth_header") if auth_header else None
        previous = (
            _check_header_value(auth_header_prev, "auth_header_prev") if auth_header_prev else None
        )
        if previous is not None and current is None:
            raise ValueError("auth_header_prev requires auth_header")
        if previous == current:
            previous = None
        if isinstance(max_response_bytes, bool) or max_response_bytes < 1:
            raise ValueError("max_response_bytes must be positive")
        self._auth_header = current
        self._auth_header_prev = previous
        self._preferred: AuthSlot = "current"
        self._confirmed: AuthSlot | None = None
        self._max_response_bytes = max_response_bytes
        self._timeouts = timeouts or ClientTimeouts()
        t = self._timeouts
        self._http = httpx.AsyncClient(
            transport=transport,
            timeout=httpx.Timeout(connect=t.connect, read=t.read, write=t.write, pool=t.pool),
            limits=httpx.Limits(max_connections=8, max_keepalive_connections=0),
            follow_redirects=False,
            trust_env=False,
            http2=False,
            headers={"User-Agent": _USER_AGENT},
        )

    # -- lifecycle ---------------------------------------------------------

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._http.aclose()

    def __repr__(self) -> str:
        return f"TelemtClient(base_url={self._base_url!r})"

    # -- state -------------------------------------------------------------

    @property
    def base_url(self) -> str:
        return self._base_url

    @property
    def auth_slot(self) -> AuthSlot | None:
        """Which ``Authorization`` value the node accepted last (``None``: no answer yet).

        ``"previous"`` means the node still expects the old value: the rotation has not reached it
        (or the caller should stop treating the new value as current). ``"current"`` after a
        ``"previous"`` means the node switched, so the caller may drop ``api_auth_prev``.
        """
        return self._confirmed

    # -- users -------------------------------------------------------------

    async def users(self) -> Reply[tuple[UserInfo, ...]]:
        """``GET /v1/users``: every user of the node's on-disk config, sorted by name."""
        raw = await self._request("GET", "/v1/users", endpoint="GET /v1/users")
        users = _parse(_USERS_ADAPTER.validate_python, raw)
        if len({u.username for u in users}) != len(users):
            raise TelemtServerError(
                "telemt GET /v1/users: invalid response (duplicate user names)",
                status=raw.status,
                endpoint=raw.endpoint,
            )
        return Reply(users, raw.revision, raw.status, raw.slot)

    async def user(self, name: str) -> Reply[UserInfo] | None:
        """``GET /v1/users/{name}``; ``None`` when the node does not know the user."""
        endpoint = "GET /v1/users/{name}"
        try:
            raw = await self._request("GET", f"/v1/users/{check_username(name)}", endpoint=endpoint)
        except TelemtNotFound as exc:
            if exc.is_missing_user:
                return None
            raise
        return Reply(_parse(UserInfo.model_validate, raw), raw.revision, raw.status, raw.slot)

    async def create_user(
        self,
        username: str,
        secret: str,
        *,
        enabled: bool = True,
        expiration: int | datetime | str | None = None,
        limits: UserLimits | None = None,
    ) -> Reply[UserInfo]:
        """``POST /v1/users``. 201 and 202 both succeed (:attr:`Reply.runtime_pending`).

        A duplicate raises :class:`TelemtConflict` with ``user_exists``. ``expiration`` is epoch
        seconds, a datetime or an RFC 3339 string and is sent as ``...Z``. The secret is sent, never
        returned: the answer's ``secret`` is only compared with the one sent.
        """
        payload = build_create_payload(
            username, secret, enabled=enabled, expiration=expiration, limits=limits
        )
        raw = await self._request("POST", "/v1/users", endpoint="POST /v1/users", body=payload)
        echoed = raw.data.get("secret") if isinstance(raw.data, dict) else None
        if isinstance(echoed, str) and echoed.lower() != secret.lower():
            raise TelemtServerError(
                "telemt POST /v1/users: the node stored a different secret",
                status=raw.status,
                endpoint=raw.endpoint,
            )
        user = _parse(UserInfo.model_validate, _member(raw, "user"))
        return Reply(user, raw.revision, raw.status, raw.slot)

    async def patch_user(self, name: str, patch: Mapping[str, object]) -> Reply[UserInfo]:
        """``PATCH /v1/users/{name}`` with JSON Merge Patch semantics (omitted = unchanged,
        ``None`` = remove, value = set); see :func:`~mtpanel.telemt.models.build_patch_payload`."""
        payload = build_patch_payload(patch)
        raw = await self._request(
            "PATCH",
            f"/v1/users/{check_username(name)}",
            endpoint="PATCH /v1/users/{name}",
            body=payload,
        )
        return Reply(_parse(UserInfo.model_validate, raw), raw.revision, raw.status, raw.slot)

    async def enable_user(self, name: str) -> Reply[UserInfo]:
        """``POST /v1/users/{name}/enable``."""
        return await self._set_enabled(name, "enable")

    async def disable_user(self, name: str) -> Reply[UserInfo]:
        """``POST /v1/users/{name}/disable``: also drops the user's live sessions on the node."""
        return await self._set_enabled(name, "disable")

    async def _set_enabled(self, name: str, action: str) -> Reply[UserInfo]:
        raw = await self._request(
            "POST",
            f"/v1/users/{check_username(name)}/{action}",
            endpoint=f"POST /v1/users/{{name}}/{action}",
        )
        return Reply(_parse(UserInfo.model_validate, raw), raw.revision, raw.status, raw.slot)

    async def delete_user(self, name: str) -> Reply[DeleteResult] | None:
        """``DELETE /v1/users/{name}``: 200 and 202 succeed; ``None`` when the user was already
        absent (idempotent, design 5.3). ``last_user_forbidden`` is a :class:`TelemtConflict`."""
        endpoint = "DELETE /v1/users/{name}"
        try:
            raw = await self._request(
                "DELETE", f"/v1/users/{check_username(name)}", endpoint=endpoint
            )
        except TelemtNotFound as exc:
            if exc.is_missing_user:
                return None
            raise
        return Reply(_parse(DeleteResult.model_validate, raw), raw.revision, raw.status, raw.slot)

    # -- statistics and status ---------------------------------------------

    async def active_ips(self) -> Reply[ActiveIps]:
        """``GET /v1/stats/users/active-ips``: the lightweight fast-poll endpoint (design 6.1)."""
        raw = await self._request(
            "GET", "/v1/stats/users/active-ips", endpoint="GET /v1/stats/users/active-ips"
        )
        data = _parse(ActiveIps.model_validate, replace(raw, data={"users": raw.data}))
        return Reply(data, raw.revision, raw.status, raw.slot)

    async def health(self) -> Reply[Health]:
        """``GET /v1/health``."""
        raw = await self._request("GET", "/v1/health", endpoint="GET /v1/health")
        return Reply(_parse(Health.model_validate, raw), raw.revision, raw.status, raw.slot)

    async def ready(self) -> Reply[Ready]:
        """``GET /v1/health/ready``. A node that is not ready answers 503 with a normal body; that
        is returned (``data.ready`` is false, ``status`` 503), not raised."""
        raw = await self._request(
            "GET",
            "/v1/health/ready",
            endpoint="GET /v1/health/ready",
            ok_statuses=_OK_STATUSES | {503},
        )
        return Reply(_parse(Ready.model_validate, raw), raw.revision, raw.status, raw.slot)

    async def system_info(self) -> Reply[SystemInfo]:
        """``GET /v1/system/info``."""
        raw = await self._request("GET", "/v1/system/info", endpoint="GET /v1/system/info")
        return Reply(_parse(SystemInfo.model_validate, raw), raw.revision, raw.status, raw.slot)

    async def stats_summary(self) -> Reply[StatsSummary]:
        """``GET /v1/stats/summary``."""
        raw = await self._request("GET", "/v1/stats/summary", endpoint="GET /v1/stats/summary")
        return Reply(_parse(StatsSummary.model_validate, raw), raw.revision, raw.status, raw.slot)

    async def config_domains(self) -> Reply[TlsDomains]:
        """``GET /v1/config``, reduced to ``censorship.tls_domain`` / ``tls_domains``.

        The rest of the answer (``upstreams`` can hold proxy credentials) is dropped unread.
        """
        raw = await self._request("GET", "/v1/config", endpoint="GET /v1/config")
        censorship = _member(raw, "censorship")
        if not isinstance(censorship.data, dict):
            raise TelemtServerError(
                "telemt GET /v1/config: invalid response (censorship is not an object)",
                status=raw.status,
                endpoint=raw.endpoint,
            )
        return Reply(
            _parse(TlsDomains.model_validate, censorship), raw.revision, raw.status, raw.slot
        )

    async def security_posture(self) -> Reply[SecurityPosture]:
        """``GET /v1/security/posture``."""
        raw = await self._request(
            "GET", "/v1/security/posture", endpoint="GET /v1/security/posture"
        )
        return Reply(
            _parse(SecurityPosture.model_validate, raw), raw.revision, raw.status, raw.slot
        )

    # -- transport ---------------------------------------------------------

    def _auth_order(self) -> list[tuple[AuthSlot, str | None]]:
        current: tuple[AuthSlot, str | None] = ("current", self._auth_header)
        if self._auth_header_prev is None:
            return [current]
        previous: tuple[AuthSlot, str | None] = ("previous", self._auth_header_prev)
        return [previous, current] if self._preferred == "previous" else [current, previous]

    async def _request(
        self,
        method: str,
        path: str,
        *,
        endpoint: str,
        body: Mapping[str, object] | None = None,
        ok_statuses: frozenset[int] = _OK_STATUSES,
    ) -> _Raw:
        """One logical call: at most one exchange per ``Authorization`` value, no other retries."""
        url = self._base_url + path
        attempts = self._auth_order()
        tried_all = len(attempts) > 1
        for slot, header in attempts[:-1]:
            answer = await self._attempt(method, url, body, endpoint, ok_statuses, slot, header)
            if not answer.auth_rejected:
                return self._finish(answer, endpoint, ok_statuses, tried_all)
        slot, header = attempts[-1]
        answer = await self._attempt(method, url, body, endpoint, ok_statuses, slot, header)
        return self._finish(answer, endpoint, ok_statuses, tried_all)

    async def _attempt(
        self,
        method: str,
        url: str,
        body: Mapping[str, object] | None,
        endpoint: str,
        ok_statuses: frozenset[int],
        slot: AuthSlot,
        header: str | None,
    ) -> _Answer:
        outcome = await self._exchange(method, url, header, body)
        if isinstance(outcome, _Failure):
            raise _FAILURE_ERRORS[outcome.kind](
                f"telemt {endpoint}: {outcome.detail}", endpoint=endpoint
            )
        # A success envelope (or anything that is not an error envelope) yields an empty
        # ``_ErrorInfo``; a 503 from ``/health/ready`` with ``ok: false`` is an error envelope
        # like any other.
        error = _parse_error_body(outcome.body)
        return _Answer(
            outcome.status,
            outcome.body,
            slot,
            error,
            auth_rejected=_is_auth_rejection(outcome.status, error.code),
        )

    def _finish(
        self, answer: _Answer, endpoint: str, ok_statuses: frozenset[int], tried_all: bool
    ) -> _Raw:
        """Unwrap the envelope or raise; remember the ``Authorization`` value it proves right."""
        if answer.status in ok_statuses:
            ok, data = _json_or_none(answer.body)
            if not ok:
                raise TelemtServerError(
                    f"telemt {endpoint}: invalid response (not JSON)",
                    status=answer.status,
                    endpoint=endpoint,
                )
            if (
                isinstance(data, dict)
                and data.get("ok") is True
                and "data" in data
                and isinstance(data.get("revision"), str)
            ):
                self._note_accepted(answer.slot)
                return _Raw(answer.status, data["data"], data["revision"], answer.slot, endpoint)
            if not (isinstance(data, dict) and data.get("ok") is False):
                raise TelemtServerError(
                    f"telemt {endpoint}: invalid response (not an envelope)",
                    status=answer.status,
                    endpoint=endpoint,
                )
            # ``ok: false`` under an accepted status (a 503 from /health/ready that is an error
            # envelope): mapped below with the code of that envelope.
        # Only a body that is telemt's own envelope proves that the request got past the
        # ``Authorization`` gate. An empty ``gray_action=200`` answer, a proxy's 502 page or a
        # disabled API (``api_disabled``, answered before the gate) say nothing about the header:
        # confirming it would let the caller "complete" a key rotation that the node has not seen.
        if (
            answer.error.envelope
            and answer.error.code not in _BEFORE_AUTH_CODES
            and not answer.auth_rejected
        ):
            self._note_accepted(answer.slot)
        raise _status_error(
            answer.status,
            answer.error.code,
            answer.error.route,
            endpoint,
            tried_previous=answer.auth_rejected and tried_all,
        )

    def _note_accepted(self, slot: AuthSlot) -> None:
        if slot == "previous" and self._confirmed != "previous":
            _log.warning(
                "telemt node %s accepted only the previous Authorization value", self._base_url
            )
        self._preferred = slot
        self._confirmed = slot

    async def _exchange(
        self,
        method: str,
        url: str,
        header: str | None,
        body: Mapping[str, object] | None,
    ) -> _Exchange | _Failure:
        """One HTTP exchange; failures are returned (not raised) so that the caller can raise them
        outside an ``except`` block, leaving no chained exception that could echo a secret."""
        headers = {
            "Accept": "application/json",
            "Connection": "close",
            "Accept-Encoding": "identity",
        }
        if header is not None:
            headers["Authorization"] = header
        failure: str  # set by the handlers below; every other path returns or propagates
        try:
            async with asyncio.timeout(self._timeouts.total):
                request = self._http.build_request(method, url, headers=headers, json=body)
                response = await self._http.send(request, stream=True)
                try:
                    if _is_encoded(response):
                        return _Failure("server", "unsupported content encoding")
                    declared = response.headers.get("content-length")
                    if (
                        declared is not None
                        and declared.isdigit()
                        and int(declared) > self._max_response_bytes
                    ):
                        raise _BodyTooLarge
                    chunks: list[bytes] = []
                    size = 0
                    async for chunk in response.aiter_bytes():
                        size += len(chunk)
                        if size > self._max_response_bytes:
                            raise _BodyTooLarge
                        chunks.append(chunk)
                    return _Exchange(response.status_code, b"".join(chunks))
                finally:
                    await response.aclose()
        except _BodyTooLarge:
            return _Failure("server", "response too large")
        except TimeoutError:
            failure = "timeout"
        except (httpx.HTTPError, OSError) as exc:
            failure = type(exc).__name__
        return _Failure("transport", failure)
