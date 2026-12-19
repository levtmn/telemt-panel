"""Serve the panel under a path prefix (``base_url = "https://host/<prefix>"``).

The owner's host carries several sites behind one name, so the panel may live at
``https://manage.example/<random path>/`` instead of a host of its own. The application itself
keeps thinking it is mounted at ``/``: routes, templates, redirects and the ``next`` allowlists
all use root-relative paths. :class:`PathPrefixMiddleware` is the single place that knows the
prefix; it is the outermost middleware and does exactly three things:

* **in**: a request whose path is the prefix or lies under it has the prefix removed before any
  other code sees it; every other path gets the canonical 404 (the same answer a foreign address
  gets, so the prefix cannot be probed);
* **out, headers**: a root-relative ``Location`` / ``HX-Redirect`` / ``HX-Location`` /
  ``HX-Push-Url`` / ``Content-Location`` value gets the prefix;
* **out, HTML**: in ``text/html`` bodies the root-relative values of the URL attributes the
  templates use (:data:`URL_ATTRIBUTES`) get the prefix. Jinja autoescaping guarantees that a
  double quote inside an attribute value is ``&#34;``, so ``attr="/`` can only be the start of an
  attribute the template wrote; user data cannot forge one.

Scheme-relative values (``//host``) and absolute URLs are never touched. The reverse proxy must
pass the path through unchanged (no ``handle_path`` / ``uri strip_prefix``).

Cookies: with a prefix the session cookies are scoped to it (``Path=<prefix>``, see
``mtpanel.web.session``), so another site on the same host never receives them.
"""

from __future__ import annotations

import re
from typing import Final

from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from mtpanel.config import _PATH_PREFIX_RE
from mtpanel.web.security import _send_response, canonical_not_found

__all__ = ["PREFIX_RE", "URL_ATTRIBUTES", "PathPrefixMiddleware", "add_prefix", "rewrite_html"]

#: A prefix is one to four ``/segment`` parts of unreserved characters (no dot-only segment).
PREFIX_RE: Final = _PATH_PREFIX_RE

#: Attributes whose root-relative values are links of the panel (templates and static JS).
URL_ATTRIBUTES: Final = (
    "href",
    "src",
    "action",
    "formaction",
    "hx-get",
    "hx-post",
    "hx-put",
    "hx-delete",
    "hx-push-url",
    "data-url",
    "data-chart-url",
)
_URL_HEADERS: Final = ("location", "hx-redirect", "hx-location", "hx-push-url", "content-location")
_ATTR_RE: Final = re.compile(
    rb"(?<![\w-])(" + "|".join(URL_ATTRIBUTES).encode() + rb')=(["\'])/(?!/)', re.IGNORECASE
)


def add_prefix(prefix: str, value: str) -> str:
    """``value`` with ``prefix`` when it is a root-relative path, otherwise unchanged."""
    if value.startswith("/") and not value.startswith("//"):
        return prefix + value
    return value


def rewrite_html(prefix: str, body: bytes) -> bytes:
    """Prefix the root-relative URL attributes of an HTML document."""
    return _ATTR_RE.sub(lambda m: m.group(1) + b"=" + m.group(2) + prefix.encode() + b"/", body)


class PathPrefixMiddleware:
    """Strip ``prefix`` from incoming paths and add it to outgoing links (module docstring)."""

    def __init__(self, app: ASGIApp, *, prefix: str) -> None:
        if not PREFIX_RE.fullmatch(prefix):
            raise ValueError("invalid path prefix")
        self.app = app
        self.prefix = prefix

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        path: str = scope.get("path", "")
        prefix = self.prefix
        if path != prefix and not path.startswith(prefix + "/"):
            if scope["type"] == "http":
                await _send_response(canonical_not_found(), scope, receive, send)
            return
        inner = dict(scope)
        inner["path"] = path[len(prefix) :] or "/"
        raw = scope.get("raw_path")
        if isinstance(raw, bytes):
            encoded = prefix.encode()
            inner["raw_path"] = raw[len(encoded) :] if raw.startswith(encoded) else None
            if not inner["raw_path"]:
                inner["raw_path"] = b"/"
        if scope["type"] != "http":
            await self.app(inner, receive, send)
            return

        start: Message | None = None
        chunks: list[bytes] = []
        is_html = False

        async def wrapped(message: Message) -> None:
            nonlocal start, is_html
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name in _URL_HEADERS:
                    value = headers.get(name)
                    if value is not None:
                        headers[name] = add_prefix(prefix, value)
                is_html = headers.get("content-type", "").lower().startswith("text/html")
                if not is_html:
                    await send(message)
                    return
                start = message  # held back: the body length may change
                return
            if message["type"] == "http.response.body" and is_html:
                chunks.append(message.get("body", b""))
                if message.get("more_body", False):
                    return
                if start is None:  # a body without a start: not from this application
                    return
                body = rewrite_html(prefix, b"".join(chunks))
                headers = MutableHeaders(scope=start)
                if "content-length" in headers:
                    headers["content-length"] = str(len(body))
                await send(start)
                await send({"type": "http.response.body", "body": body, "more_body": False})
                return
            await send(message)

        await self.app(inner, receive, wrapped)
