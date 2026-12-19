"""Failure injection for the fake telemt: what can go wrong between the panel and a node.

A node has one :class:`FailurePlan` (``node.failures``). Rules are added with the convenience
methods below, each returns a :class:`FailureHandle`::

    node.failures.down()                                   # connection refused, every endpoint
    node.failures.http_error(503, "maestro_unavailable",   # a 5xx envelope, only the next 2 calls
                             endpoint="GET /v1/users", times=2)
    node.failures.hang(endpoint="POST /v1/users/*", when="after")   # applied, then silence
    node.failures.truncated_json(endpoint="GET /v1/users")          # 200 with a cut body
    node.failures.unauthorized(skip=1)                      # the 2nd and later calls get a 401
    node.failures.clear()

Selecting calls
---------------
``endpoint`` is an :func:`fnmatch.fnmatchcase` pattern over ``"<METHOD> <path>"`` (the path without
query, trailing slash trimmed): ``"*"`` (default) is everything, ``"GET /v1/users"`` one endpoint,
``"* /v1/users/*"`` any method on the user routes. ``skip=n`` lets the first ``n`` matching calls
through untouched, ``times=n`` fires the rule ``n`` times and then removes it (``None``: forever).
Rules are tried in the order they were added; the first one that fires wins. Everything is
deterministic: no randomness, no probabilities.

``when``
--------
Rules that can hit either side of the real work take ``when="before"`` (the default: the request
never reaches the application) or ``when="after"``: the application **processes the request, its
state changes**, and then the response is lost or replaced. That is the dangerous real-life case
("the PATCH was applied, the connection reset before the answer"): the panel must be idempotent.

Rules
-----
=================== ======================================================== ===================
rule                what the client sees                                     client error kind
=================== ======================================================== ===================
``down``            ``httpx.ConnectError`` (connection refused)              transport
``connect_timeout`` ``httpx.ConnectTimeout``                                 transport
``drop``            ``httpx.RemoteProtocolError`` (closed, no response;      transport
                    what ``gray_action=drop`` or a killed process does)
``hang``            no answer, ever (the call ends by the client's own       transport
                    deadline)
``slow(delay)``     the normal answer after ``delay`` real seconds           none, or transport
                                                                             past the deadline
``http_error``      an error envelope with the given status and code         per status
``raw_response``    a non-telemt body (an nginx 502 page, an empty           server
                    ``gray_action=200`` answer)
``unauthorized``    401 ``unauthorized`` whatever the header                 auth
``forbidden``       403 ``forbidden`` (or ``read_only``)                     auth
``conflict``        409 with a code (``revision_conflict``...)               conflict
``truncated_json``  200, valid HTTP framing, JSON cut in the middle          server
``reset_mid_body``  headers and half of the body, then the connection is     transport
                    reset (``RemoteProtocolError`` while reading)
``wrong_shape``     200 without ``data`` / ``revision``, or ``ok: false``    server
``redirect``        302 to another host (must not be followed)               server
=================== ======================================================== ===================

``down``, ``connect_timeout``, ``drop``, ``reset_mid_body`` are raised by the application wrapper as
:class:`ConnectionAborted` and turned into the matching ``httpx`` errors by
``app.FakeTelemtTransport``; served over a real socket (``serve``) they surface as an HTTP 500 and
only the HTTP-level rules are faithful.

Every fired rule is appended to ``plan.log`` as ``(method, path, rule name)``.
"""

from __future__ import annotations

import asyncio
import fnmatch
import json
from collections.abc import Awaitable, Callable, MutableMapping
from dataclasses import dataclass, field
from typing import Any, Literal

Phase = Literal["before", "after"]
Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

__all__ = [
    "ConnectTimeout",
    "ConnectionAborted",
    "Down",
    "Drop",
    "ErrorEnvelope",
    "FailureHandle",
    "FailureInjector",
    "FailurePlan",
    "Hang",
    "Phase",
    "RawResponse",
    "Redirect",
    "ResetMidBody",
    "Slow",
    "TruncatedJson",
    "WrongShape",
]


class ConnectionAborted(Exception):
    """The connection died.

    ``mode`` is ``refused``, ``connect_timeout``, ``closed`` (no response at all) or
    ``reset_mid_body`` (``status`` / ``headers`` / ``partial`` hold what was already sent).
    """

    def __init__(
        self,
        mode: Literal["refused", "connect_timeout", "closed", "reset_mid_body"],
        *,
        status: int = 0,
        headers: list[tuple[bytes, bytes]] | None = None,
        partial: bytes = b"",
    ) -> None:
        super().__init__(mode)
        self.mode = mode
        self.status = status
        self.headers = headers or []
        self.partial = partial


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Down:
    """Connection refused (the host or the AWG tunnel is down)."""


@dataclass(frozen=True, slots=True)
class ConnectTimeout:
    """The TCP connect never completes."""


@dataclass(frozen=True, slots=True)
class Drop:
    """The connection is closed without a response."""

    when: Phase = "before"


@dataclass(frozen=True, slots=True)
class Hang:
    """No response, ever."""

    when: Phase = "before"


@dataclass(frozen=True, slots=True)
class Slow:
    """The normal response after ``delay`` seconds of real time."""

    delay: float
    when: Phase = "before"


@dataclass(frozen=True, slots=True)
class ErrorEnvelope:
    """``{"ok": false, "error": {code, message}, "request_id": n}`` with ``status``."""

    status: int
    code: str
    message: str = "injected failure"
    when: Phase = "before"


@dataclass(frozen=True, slots=True)
class RawResponse:
    """A response that is not telemt's: ``status`` with ``body`` as is."""

    status: int = 200
    body: bytes = b""
    content_type: str = "text/html; charset=utf-8"
    when: Phase = "before"


@dataclass(frozen=True, slots=True)
class TruncatedJson:
    """The real response with its body cut to ``keep`` bytes (default: half). Framing stays valid
    (the content-length is the cut length), so the client sees a normal 200 with broken JSON."""

    keep: int | None = None


@dataclass(frozen=True, slots=True)
class ResetMidBody:
    """The real response headers (full content-length) and half of the body, then a reset."""


@dataclass(frozen=True, slots=True)
class WrongShape:
    """The real response with ``remove`` taken out of the envelope (``data`` or ``revision``), or
    with ``ok`` set to false (``remove="ok"``)."""

    remove: Literal["data", "revision", "ok"] = "data"


DEFAULT_REDIRECT_LOCATION = "http://198.51.100.7/v1/users"


@dataclass(frozen=True, slots=True)
class Redirect:
    location: str = DEFAULT_REDIRECT_LOCATION
    status: int = 302


Rule = (
    Down
    | ConnectTimeout
    | Drop
    | Hang
    | Slow
    | ErrorEnvelope
    | RawResponse
    | TruncatedJson
    | ResetMidBody
    | WrongShape
    | Redirect
)


# ---------------------------------------------------------------------------
# Plan
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class _Entry:
    rule: Rule
    pattern: str
    remaining: int | None
    skip_left: int
    fired: int = 0
    active: bool = True


@dataclass(frozen=True, slots=True)
class FailureHandle:
    """Handle of one added rule: ``hits`` (times it fired), ``active``, ``remove()``."""

    _entry: _Entry

    @property
    def hits(self) -> int:
        return self._entry.fired

    @property
    def active(self) -> bool:
        return self._entry.active

    def remove(self) -> None:
        self._entry.active = False


class FailurePlan:
    """The rules of one node, in the order they were added."""

    def __init__(self) -> None:
        self._entries: list[_Entry] = []
        #: ``(method, path, rule class name)`` of every fired rule.
        self.log: list[tuple[str, str, str]] = []

    # -- adding rules --------------------------------------------------

    def add(
        self, rule: Rule, *, endpoint: str = "*", times: int | None = None, skip: int = 0
    ) -> FailureHandle:
        if times is not None and times < 1:
            raise ValueError("times must be >= 1 or None")
        if skip < 0:
            raise ValueError("skip must be >= 0")
        entry = _Entry(rule=rule, pattern=endpoint, remaining=times, skip_left=skip)
        self._entries.append(entry)
        return FailureHandle(entry)

    def down(self, **kw: Any) -> FailureHandle:
        return self.add(Down(), **kw)

    def connect_timeout(self, **kw: Any) -> FailureHandle:
        return self.add(ConnectTimeout(), **kw)

    def drop(self, *, when: Phase = "before", **kw: Any) -> FailureHandle:
        return self.add(Drop(when), **kw)

    def hang(self, *, when: Phase = "before", **kw: Any) -> FailureHandle:
        return self.add(Hang(when), **kw)

    def slow(self, delay: float, *, when: Phase = "before", **kw: Any) -> FailureHandle:
        return self.add(Slow(delay, when), **kw)

    def http_error(
        self,
        status: int,
        code: str = "internal_error",
        message: str = "injected failure",
        *,
        when: Phase = "before",
        **kw: Any,
    ) -> FailureHandle:
        return self.add(ErrorEnvelope(status, code, message, when), **kw)

    def raw_response(
        self,
        status: int = 200,
        body: bytes = b"",
        content_type: str = "text/html; charset=utf-8",
        *,
        when: Phase = "before",
        **kw: Any,
    ) -> FailureHandle:
        return self.add(RawResponse(status, body, content_type, when), **kw)

    def unauthorized(self, **kw: Any) -> FailureHandle:
        return self.add(
            ErrorEnvelope(401, "unauthorized", "Missing or invalid Authorization header"), **kw
        )

    def forbidden(self, code: str = "forbidden", **kw: Any) -> FailureHandle:
        return self.add(ErrorEnvelope(403, code, "Source IP is not allowed"), **kw)

    def conflict(self, code: str = "revision_conflict", **kw: Any) -> FailureHandle:
        return self.add(ErrorEnvelope(409, code, "Config revision mismatch"), **kw)

    def truncated_json(self, keep: int | None = None, **kw: Any) -> FailureHandle:
        return self.add(TruncatedJson(keep), **kw)

    def reset_mid_body(self, **kw: Any) -> FailureHandle:
        return self.add(ResetMidBody(), **kw)

    def wrong_shape(
        self, remove: Literal["data", "revision", "ok"] = "data", **kw: Any
    ) -> FailureHandle:
        return self.add(WrongShape(remove), **kw)

    def redirect(self, location: str = DEFAULT_REDIRECT_LOCATION, **kw: Any) -> FailureHandle:
        return self.add(Redirect(location), **kw)

    def clear(self) -> None:
        """Remove every rule (the log is kept)."""
        for entry in self._entries:
            entry.active = False
        self._entries.clear()

    # -- firing --------------------------------------------------------

    def take(self, method: str, path: str) -> Rule | None:
        """The rule that fires for this call, consuming its ``skip`` / ``times`` budget."""
        subject = f"{method.upper()} {path}"
        for entry in list(self._entries):
            if not entry.active or not fnmatch.fnmatchcase(subject, entry.pattern):
                continue
            if entry.skip_left > 0:
                entry.skip_left -= 1
                continue
            entry.fired += 1
            if entry.remaining is not None:
                entry.remaining -= 1
                if entry.remaining == 0:
                    entry.active = False
                    self._entries.remove(entry)
            self.log.append((method.upper(), path, type(entry.rule).__name__))
            return entry.rule
        return None

    @property
    def armed(self) -> bool:
        return bool(self._entries)


# ---------------------------------------------------------------------------
# ASGI wrapper
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class _Captured:
    status: int = 0
    headers: list[tuple[bytes, bytes]] = field(default_factory=list)
    body: bytes = b""


def _with_length(headers: list[tuple[bytes, bytes]], length: int) -> list[tuple[bytes, bytes]]:
    kept = [(k, v) for k, v in headers if k.lower() != b"content-length"]
    kept.append((b"content-length", str(length).encode()))
    return kept


class FailureInjector:
    """ASGI wrapper that applies the plan's rules around the real application."""

    def __init__(self, app: ASGIApp, plan: FailurePlan) -> None:
        self.app = app
        self.plan = plan

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not self.plan.armed:
            await self.app(scope, receive, send)
            return
        method = str(scope["method"])
        path = _normalized_path(scope)
        rule = self.plan.take(method, path)
        if rule is None:
            await self.app(scope, receive, send)
            return
        await self._apply(rule, scope, receive, send)

    async def _capture(self, scope: Scope, receive: Receive) -> _Captured:
        captured = _Captured()
        parts: list[bytes] = []

        async def collect(message: Message) -> None:
            if message["type"] == "http.response.start":
                captured.status = int(message["status"])
                captured.headers = list(message.get("headers", []))
            elif message["type"] == "http.response.body":
                parts.append(bytes(message.get("body", b"")))

        await self.app(scope, receive, collect)
        captured.body = b"".join(parts)
        return captured

    async def _apply(self, rule: Rule, scope: Scope, receive: Receive, send: Send) -> None:
        match rule:
            case Down():
                raise ConnectionAborted("refused")
            case ConnectTimeout():
                raise ConnectionAborted("connect_timeout")
            case Redirect(location=location, status=status):
                await _send(send, status, [(b"location", location.encode())], b"")
            case TruncatedJson(keep=keep):
                cap = await self._capture(scope, receive)
                cut = len(cap.body) // 2 if keep is None else keep
                await _send(send, cap.status, _with_length(cap.headers, cut), cap.body[:cut])
            case ResetMidBody():
                cap = await self._capture(scope, receive)
                raise ConnectionAborted(
                    "reset_mid_body",
                    status=cap.status,
                    headers=cap.headers,
                    partial=cap.body[: max(1, len(cap.body) // 2)],
                )
            case WrongShape(remove=remove):
                cap = await self._capture(scope, receive)
                envelope = json.loads(cap.body)
                if remove == "ok":
                    envelope["ok"] = False
                else:
                    envelope.pop(remove, None)
                body = json.dumps(envelope, separators=(",", ":")).encode()
                await _send(send, cap.status, _with_length(cap.headers, len(body)), body)
            case (
                Drop(when=when)
                | Hang(when=when)
                | Slow(when=when)
                | ErrorEnvelope(when=when)
                | RawResponse(when=when)
            ):
                replacement: _Captured | None = None
                if when == "after":
                    replacement = await self._capture(scope, receive)
                await self._finish(rule, scope, receive, send, replacement)

    async def _finish(
        self,
        rule: Rule,
        scope: Scope,
        receive: Receive,
        send: Send,
        captured: _Captured | None,
    ) -> None:
        """Apply a rule that can run before or after the application; ``captured`` is the real
        response when the application already ran (``when="after"``)."""
        match rule:
            case Drop():
                raise ConnectionAborted("closed")
            case Hang():
                await asyncio.Event().wait()  # until the client gives up and cancels us
            case Slow(delay=delay):
                await asyncio.sleep(delay)
                if captured is None:
                    await self.app(scope, receive, send)
                else:
                    await _send(send, captured.status, captured.headers, captured.body)
            case ErrorEnvelope(status=status, code=code, message=message):
                body = json.dumps(
                    {"ok": False, "error": {"code": code, "message": message}, "request_id": 0},
                    separators=(",", ":"),
                ).encode()
                await _send(
                    send, status, [(b"content-type", b"application/json; charset=utf-8")], body
                )
            case RawResponse(status=status, body=body, content_type=content_type):
                await _send(send, status, [(b"content-type", content_type.encode())], body)
            case _:  # pragma: no cover - guarded by _apply
                raise AssertionError(f"not a before/after rule: {rule!r}")


async def _send(send: Send, status: int, headers: list[tuple[bytes, bytes]], body: bytes) -> None:
    head = _with_length(headers, len(body))
    await send({"type": "http.response.start", "status": status, "headers": head})
    await send({"type": "http.response.body", "body": body})


def _normalized_path(scope: Scope) -> str:
    raw = scope.get("raw_path")
    path = raw.decode("latin-1").split("?", 1)[0] if raw else str(scope["path"])
    return path.rstrip("/") if len(path) > 1 else path
