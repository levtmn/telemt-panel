"""Telegram Bot API channel: ``sendMessage``, plain text, no ``parse_mode`` (design 8.1, 11.5).

The bot token is part of the request URL (``https://api.telegram.org/bot<token>/sendMessage``), so
it travels with every ``httpx`` exception (``exc.request.url``), ``HTTPStatusError`` text and debug
log line. The rules that keep it out of everything we store or log:

* the token is validated against a strict shape before it is put in a URL (no path or query
  injection through a corrupted setting);
* every ``httpx`` exception is converted to a :class:`~mtpanel.channels.ChannelError` whose message
  is built from the *kind* of failure and Telegram's own ``description``, never from the library
  text, and is scrubbed with the token (:func:`~mtpanel.channels.scrub_text`);
* the ``ChannelError`` is raised outside the ``except`` block, so the library exception is not
  chained to it (neither ``__cause__`` nor ``__context__``) and no traceback can show it;
* the channel object hides the token from ``repr``.

``httpx`` itself logs every request URL at INFO (``HTTP Request: POST https://.../bot<token>/...``).
``mtpanel.logging_setup`` pins the ``httpx`` and ``httpcore`` loggers to WARNING and puts the
redacting filter on the root handler (design 11.5); as a second line of defence, the first
:func:`send` attaches :class:`_RedactHttpxRecords` to the ``httpx`` logger, so the token stays out
of the record even in a process that never called ``setup_logging`` (a script, a test). It is the
only global state this module touches, and it is idempotent.

Status mapping (Bot API errors are JSON ``{"ok": false, "error_code": N, "description": ...,
"parameters": {...}}``):

====================  ==============  =====================================================
HTTP status           kind            examples
====================  ==============  =====================================================
200, ``ok`` true      success         the message id is returned
429                   rate_limited    ``parameters.retry_after`` (or ``Retry-After``)
408, 425, 5xx         transient       gateway errors, a proxy answering instead of Telegram
3xx, other non-200    transient       redirects and unexpected 2xx are never a delivery
other 4xx             permanent       401 bad token, 403 bot blocked, 400 chat not found
timeouts, connection  transient       any ``httpx.TransportError``
200 without a message transient       an HTML page from a captive portal answers 200 too
id / not JSON
====================  ==============  =====================================================
"""

from __future__ import annotations

import asyncio
import logging
import re
from typing import Any, Final

import httpx

from mtpanel.channels import (
    MAX_RETRY_AFTER_S,
    ChannelError,
    OutgoingMessage,
    RateLimiter,
    scrub_text,
)
from mtpanel.redact import redact_text

__all__ = [
    "MAX_TEXT_CHARS",
    "TELEGRAM_API",
    "TIMEOUT",
    "TelegramChannel",
    "is_valid_token",
    "send",
]

TELEGRAM_API: Final = "https://api.telegram.org"

#: connect / read / write / pool timeouts, 10 s each (design 8.4 and the task brief).
TIMEOUT: Final = httpx.Timeout(10.0)

#: The Bot API limit for the text of one message.
MAX_TEXT_CHARS: Final = 4096

#: Responses larger than this are not parsed (a real answer is a few hundred bytes).
_MAX_RESPONSE_BYTES: Final = 64 * 1024

#: ``<bot id>:<secret>``. Real tokens are ``\d{8,10}:[\w-]{35}``; the shape is kept a little wider
#: so a future change at Telegram does not lock the admin out, but narrow enough that nothing
#: that could alter the URL (``/``, ``?``, ``#``, ``.``, whitespace) passes.
_TOKEN_RE: Final = re.compile(r"[0-9]{3,15}:[A-Za-z0-9_-]{16,128}")

_TRANSIENT_STATUSES: Final = frozenset({408, 425})


_BOT_PATH_RE: Final = re.compile(r"/bot[^/\s\"'?#]+")


class _RedactHttpxRecords(logging.Filter):
    """Removes the bot token (the ``/bot<token>`` URL segment) from ``httpx`` log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:
            record.msg, record.args = "[log record could not be rendered]", None
            return True
        record.msg = redact_text(_BOT_PATH_RE.sub("/bot[REDACTED]", message))
        record.args = None
        return True


def _protect_httpx_logs() -> None:
    """Attach :class:`_RedactHttpxRecords` to the ``httpx`` logger once."""
    logger = logging.getLogger("httpx")
    if not any(isinstance(f, _RedactHttpxRecords) for f in logger.filters):
        logger.addFilter(_RedactHttpxRecords())


def is_valid_token(token: object) -> bool:
    """True when ``token`` has the shape of a Telegram bot token."""
    return isinstance(token, str) and _TOKEN_RE.fullmatch(token) is not None


def _normalise_chat_id(chat_id: int | str) -> int | str:
    if isinstance(chat_id, bool):
        raise ChannelError("permanent", "chat id must be an integer or a string")
    if isinstance(chat_id, int):
        return chat_id
    text = chat_id.strip()
    if not text:
        raise ChannelError("permanent", "chat id is empty")
    if re.fullmatch(r"-?[0-9]{1,20}", text):
        return int(text)
    if re.fullmatch(r"@[A-Za-z0-9_]{4,64}", text):
        return text
    raise ChannelError("permanent", "chat id has an unsupported format")


def _reply_message_id(reply_to: int | str | None) -> int | None:
    """The numeric message id to reply to, or ``None`` (then the message is sent standalone).

    An unusable reply target must never block the message itself: a resolved-alert notice that
    cannot be threaded is still worth sending.
    """
    if reply_to is None or isinstance(reply_to, bool):
        return None
    if isinstance(reply_to, int):
        return reply_to if reply_to > 0 else None
    text = reply_to.strip()
    if re.fullmatch(r"[0-9]{1,18}", text):
        value = int(text)
        return value if value > 0 else None
    return None


def _truncate(text: str) -> str:
    if len(text) <= MAX_TEXT_CHARS:
        return text
    return text[: MAX_TEXT_CHARS - 1] + "…"


def _json_body(response: httpx.Response) -> dict[str, Any] | None:
    if len(response.content) > _MAX_RESPONSE_BYTES:
        return None
    try:
        data = response.json()
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def _parse_retry_after(response: httpx.Response, body: dict[str, Any] | None) -> int | None:
    params = body.get("parameters") if body else None
    candidates: list[object] = []
    if isinstance(params, dict):
        candidates.append(params.get("retry_after"))
    candidates.append(response.headers.get("retry-after"))
    for candidate in candidates:
        if isinstance(candidate, bool):
            continue
        if isinstance(candidate, int | str):
            try:
                seconds = int(candidate)
            except ValueError:
                continue
            return max(1, min(seconds, MAX_RETRY_AFTER_S))
    return None


def _description(body: dict[str, Any] | None, token: str) -> str:
    raw = body.get("description") if body else None
    if not isinstance(raw, str):
        return ""
    return scrub_text(raw, token, limit=160)


def _interpret(response: httpx.Response, token: str) -> str | ChannelError:
    """The message id on success, otherwise the mapped :class:`ChannelError` (not raised here)."""
    status = response.status_code
    body = _json_body(response)
    if status == 200:
        result = body.get("result") if body else None
        message_id = result.get("message_id") if isinstance(result, dict) else None
        if (
            body is not None
            and body.get("ok") is True
            and isinstance(message_id, int)
            and not isinstance(message_id, bool)
        ):
            return str(message_id)
        return ChannelError("transient", "telegram answered 200 without a message id")
    detail = _description(body, token)
    suffix = f": {detail}" if detail else ""
    if status == 429:
        return ChannelError(
            "rate_limited",
            f"telegram HTTP 429 (flood control){suffix}",
            retry_after=_parse_retry_after(response, body),
        )
    if 400 <= status < 500 and status not in _TRANSIENT_STATUSES:
        return ChannelError("permanent", f"telegram HTTP {status}{suffix}")
    # 5xx, 408/425 and everything that is not a client error (a redirect or an unexpected 2xx
    # from a proxy in front of Telegram): retrying is safe and the e-mail fallback is the net.
    return ChannelError("transient", f"telegram HTTP {status}{suffix}")


def _transport_error(exc: BaseException) -> ChannelError:
    """Map a failed request to a :class:`ChannelError` without using the library's text."""
    if isinstance(exc, httpx.TimeoutException):
        return ChannelError("transient", f"telegram request timed out ({type(exc).__name__})")
    if isinstance(exc, httpx.TransportError):
        return ChannelError("transient", f"telegram transport error ({type(exc).__name__})")
    if isinstance(exc, httpx.InvalidURL):
        return ChannelError("permanent", "telegram URL is invalid")
    # Anything else (a decoding error, a bug in a transport, an OSError from the socket layer):
    # only the class name is kept, the text may carry the URL.
    return ChannelError("transient", f"telegram request failed ({type(exc).__name__})")


async def send(
    token: str,
    chat_id: int | str,
    text: str,
    *,
    reply_to: int | str | None = None,
    client: httpx.AsyncClient | None = None,
) -> str:
    """Send ``text`` to ``chat_id`` and return the provider message id (a decimal string).

    ``reply_to`` is the id of a message in the same chat to thread under; it is sent with
    ``allow_sending_without_reply`` so a deleted original does not fail the delivery. ``client`` is
    an optional shared :class:`httpx.AsyncClient` (tests pass one with a mock transport; the worker
    may pass a long-lived one); without it a short-lived client is used. Text over 4096 characters
    is cut with an ellipsis instead of failing with HTTP 400.

    Raises :class:`~mtpanel.channels.ChannelError` for every failure; the token never appears in
    its message, repr, ``__cause__`` or ``__context__``.
    """
    if not is_valid_token(token):
        raise ChannelError("permanent", "telegram bot token is malformed")
    chat = _normalise_chat_id(chat_id)
    if not isinstance(text, str) or not text.strip():
        raise ChannelError("permanent", "message text is empty")
    payload: dict[str, Any] = {
        "chat_id": chat,
        "text": _truncate(text),
        "link_preview_options": {"is_disabled": True},
    }
    reply_id = _reply_message_id(reply_to)
    if reply_id is not None:
        payload["reply_parameters"] = {"message_id": reply_id, "allow_sending_without_reply": True}
    url = f"{TELEGRAM_API}/bot{token}/sendMessage"
    _protect_httpx_logs()

    outcome: str | ChannelError
    try:
        if client is None:
            async with httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=False) as own:
                response = await own.post(url, json=payload, timeout=TIMEOUT)
        else:
            response = await client.post(url, json=payload, timeout=TIMEOUT)
        outcome = _interpret(response, token)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        outcome = _transport_error(exc)
    # Raised here, outside the ``except``: the library exception is not chained to ours.
    if isinstance(outcome, ChannelError):
        raise outcome
    return outcome


class TelegramChannel:
    """A :class:`~mtpanel.channels.Channel` bound to one bot token.

    Keep one instance alive across sender cycles: the :class:`~mtpanel.channels.RateLimiter`
    (20 messages per second, the Bot API's bulk limit) lives in it.
    """

    def __init__(
        self,
        token: str,
        *,
        client: httpx.AsyncClient | None = None,
        limiter: RateLimiter | None = None,
    ) -> None:
        if not is_valid_token(token):
            raise ValueError("telegram bot token is malformed")
        self._token = token
        self._client = client
        self._limiter = limiter if limiter is not None else RateLimiter(20, 1.0)

    def __repr__(self) -> str:
        return "TelegramChannel(<token hidden>)"

    async def send(self, message: OutgoingMessage) -> str:
        await self._limiter.acquire()
        return await send(
            self._token,
            message.recipient,
            message.body,
            reply_to=message.reply_to,
            client=self._client,
        )
