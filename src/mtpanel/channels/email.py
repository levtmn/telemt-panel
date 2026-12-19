"""E-mail channel over ``aiosmtplib`` (design 8.1, 8.4, 8.5, 11.5).

Security properties, each pinned by a test:

* **Header injection.** Every header value (``From``, ``To``, ``Subject``, ``Message-ID``, ``Date``)
  is checked for CR, LF, other control characters (C0, DEL, C1 such as U+0085) and the Unicode
  line/paragraph separators U+2028/U+2029 *before* the message is built, and the
  message itself is an :class:`email.message.EmailMessage` with ``policy=SMTP``, which refuses
  line breaks in headers too. A value that fails raises :class:`UnsafeHeaderError` (a permanent
  :class:`~mtpanel.channels.ChannelError`); nothing is silently "cleaned". Addresses must be plain
  ASCII ``local@domain`` (internationalised domains in punycode); the envelope recipients are the
  same validated list, passed to SMTP explicitly instead of being re-parsed from headers.
* **TLS.** Port 465 uses implicit TLS. Otherwise ``starttls = true`` (the default) *requires*
  STARTTLS (``start_tls=True``: the transaction fails if the server does not offer it, so
  credentials are never sent in clear text after a downgrade). Certificates and host names are
  validated (``validate_certs=True``, the default context of ``aiosmtplib``). A configuration
  without TLS is accepted only for a loopback relay (``127.0.0.0/8``, ``::1``, ``localhost``);
  anything else is refused as a permanent error instead of sending a password in clear text.
* **Secrets.** The SMTP password is never part of an error text, a repr or a log line (it is passed
  to :func:`~mtpanel.channels.scrub_text`), and the original library exception is not chained to
  the :class:`~mtpanel.channels.ChannelError` that replaces it.
* **Encoding.** The body is UTF-8 with ``Content-Transfer-Encoding: base64`` so the message is 7-bit
  clean and does not depend on the server advertising ``8BITMIME``; non-ASCII subjects become
  RFC 2047 encoded words.

Error mapping: 4xx replies (a 4xx reply to AUTH included), disconnects, timeouts and socket errors
are ``transient``; 5xx replies, a refused login (535), a missing STARTTLS/AUTH feature and
certificate failures are ``permanent``.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import ssl
import unicodedata
from collections.abc import Awaitable, Callable, Sequence
from email import policy
from email.headerregistry import Address
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid, parseaddr
from typing import Any, Final, Protocol

import aiosmtplib

from mtpanel.channels import (
    ChannelError,
    ErrorKind,
    OutgoingMessage,
    RateLimiter,
    scrub_text,
)

__all__ = [
    "SMTP_TIMEOUT_S",
    "EmailChannel",
    "SmtpSettingsLike",
    "UnsafeHeaderError",
    "build_message",
    "send",
]

#: Per-command timeout handed to ``aiosmtplib`` (connect, each reply).
SMTP_TIMEOUT_S: Final = 10.0

#: Subject used when a message arrives without one.
DEFAULT_SUBJECT: Final = "Уведомление панели"

_IMPLICIT_TLS_PORT: Final = 465
#: Unicode categories refused in header values: control, line separator, paragraph separator.
_FORBIDDEN_CATEGORIES: Final = frozenset({"Cc", "Zl", "Zp"})
_ADDR_RE: Final = re.compile(
    r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?"
)
_HOST_RE: Final = re.compile(r"[A-Za-z0-9._:-]{1,253}")
_MAX_RECIPIENTS: Final = 20
_MAX_SUBJECT_CHARS: Final = 998

SmtpSend = Callable[..., Awaitable[Any]]


class SmtpSettingsLike(Protocol):
    """The part of ``mtpanel.config.Smtp`` the channel reads (any object with these attributes)."""

    @property
    def host(self) -> str | None: ...

    @property
    def port(self) -> int: ...

    @property
    def starttls(self) -> bool: ...

    @property
    def user(self) -> str | None: ...

    @property
    def from_addr(self) -> str | None: ...

    # ``reply_to`` and ``from_name`` are optional: read with ``getattr`` (see :func:`send`).


class UnsafeHeaderError(ChannelError, ValueError):
    """A header value contains a line break or another control character (never retried)."""

    def __init__(self, header: str) -> None:
        super().__init__("permanent", f"header {header} contains a line break or control character")
        self.header = header

    def __reduce__(self) -> tuple[object, ...]:
        return (UnsafeHeaderError, (self.header,))


def _has_control_chars(value: str) -> bool:
    """CR, LF, any other C0/C1 control character (tab excepted) or a Unicode line/paragraph
    separator (U+2028, U+2029): ``str.splitlines`` and some mail software treat all of them as
    line breaks, so none of them may appear in a header value."""
    return any(ch != "\t" and (unicodedata.category(ch) in _FORBIDDEN_CATEGORIES) for ch in value)


def _check_header(name: str, value: str) -> None:
    if not isinstance(value, str) or _has_control_chars(value):
        raise UnsafeHeaderError(name)


def _clean_address(raw: str, *, what: str) -> str:
    """``raw`` as a validated ASCII ``local@domain``; anything else is a permanent error."""
    if not isinstance(raw, str):
        raise ChannelError("permanent", f"{what} is not a string")
    _check_header(what, raw)
    addr = raw.strip()
    if _ADDR_RE.fullmatch(addr) is None or ".." in addr:
        raise ChannelError("permanent", f"{what} is not a plain e-mail address")
    return addr


def _parse_from(raw: str | None) -> tuple[str, str]:
    """``(header value, envelope address)`` of the configured sender."""
    if not raw:
        raise ChannelError("permanent", "smtp.from_addr is not configured")
    _check_header("From", raw)
    name, addr = parseaddr(raw)
    addr = _clean_address(addr, what="smtp.from_addr")
    _check_header("From", name)
    return (formataddr((name, addr)) if name else addr), addr


def _from_with_name(addr: str, name: str | None) -> str:
    """``"Name" <addr>`` built with :class:`~email.headerregistry.Address`, so a non-ASCII name
    becomes an RFC 2047 encoded word; ``addr`` alone when there is no name."""
    if not name:
        return addr
    _check_header("From", name)
    local, _, domain = addr.rpartition("@")
    try:
        return str(Address(display_name=name, username=local, domain=domain))
    except ValueError:
        raise UnsafeHeaderError("From") from None


def _parse_recipients(to: str | Sequence[str]) -> list[str]:
    items = [to] if isinstance(to, str) else list(to)
    flat: list[str] = []
    for item in items:
        if not isinstance(item, str):
            raise ChannelError("permanent", "recipient is not a string")
        _check_header("To", item)
        flat.extend(part for part in item.split(",") if part.strip())
    if not flat:
        raise ChannelError("permanent", "no e-mail recipients")
    if len(flat) > _MAX_RECIPIENTS:
        raise ChannelError("permanent", "too many e-mail recipients")
    cleaned = [_clean_address(addr, what="recipient") for addr in flat]
    return list(dict.fromkeys(cleaned))  # de-duplicate, keep order


def build_message(
    *,
    from_header: str,
    to: Sequence[str],
    subject: str,
    body: str,
    message_id: str,
    date: str,
    reply_to: str | None = None,
) -> EmailMessage:
    """The message to send. Raises :class:`UnsafeHeaderError` for a CR/LF in any header value."""
    _check_header("From", from_header)
    if reply_to is not None:
        _check_header("Reply-To", reply_to)
    for addr in to:
        _check_header("To", addr)
    _check_header("Subject", subject)
    _check_header("Message-ID", message_id)
    _check_header("Date", date)
    msg = EmailMessage(policy=policy.SMTP)
    try:
        msg["From"] = from_header
        msg["To"] = ", ".join(to)
        if reply_to is not None:
            msg["Reply-To"] = reply_to
        msg["Subject"] = subject
        msg["Date"] = date
        msg["Message-ID"] = message_id
        msg["Auto-Submitted"] = "auto-generated"
    except ValueError:
        # The policy refused a value (it is stricter than our own check); report it the same way.
        raise UnsafeHeaderError("value") from None
    msg.set_content(body, subtype="plain", charset="utf-8", cte="base64")
    return msg


def _is_loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _tls_options(host: str, port: int, starttls: bool) -> tuple[bool, bool]:
    """``(use_tls, start_tls)`` for ``aiosmtplib``; refuses a clear-text remote relay."""
    if port == _IMPLICIT_TLS_PORT:
        return True, False
    if starttls:
        return False, True
    if _is_loopback(host):
        return False, False
    raise ChannelError(
        "permanent",
        "smtp.starttls is off for a non-loopback host: refusing to send in clear text",
    )


def _code_kind(code: object) -> ErrorKind:
    return "permanent" if isinstance(code, int) and code >= 500 else "transient"


def _map_error(exc: BaseException, *secrets: str | None) -> ChannelError:
    """Map an ``aiosmtplib`` / socket / TLS failure to a :class:`ChannelError`."""

    def text(value: object) -> str:
        return scrub_text(str(value), *secrets, limit=160)

    message = text(getattr(exc, "message", ""))
    detail = f": {message}" if message else ""
    if isinstance(exc, ssl.SSLCertVerificationError):
        return ChannelError("permanent", "SMTP TLS certificate verification failed")
    if isinstance(exc, ssl.SSLError):
        return ChannelError("transient", "SMTP TLS error")
    if isinstance(exc, aiosmtplib.SMTPAuthenticationError):
        # 535 (wrong credentials) cannot fix itself; 454 ("temporary authentication failure") and
        # other 4xx replies can, and this is the channel the Telegram fallback depends on.
        return ChannelError(
            _code_kind(exc.code), f"SMTP authentication failed ({exc.code}){detail}"
        )
    if isinstance(exc, aiosmtplib.SMTPNotSupported) or (
        isinstance(exc, aiosmtplib.SMTPException)
        and not isinstance(exc, aiosmtplib.SMTPResponseException | ConnectionError | TimeoutError)
        and "not supported" in message.lower()
    ):
        # The server lacks what we require (STARTTLS, AUTH): a configuration problem, and
        # retrying cannot fix it.
        return ChannelError("permanent", f"SMTP feature not supported{detail}")
    if isinstance(exc, aiosmtplib.SMTPRecipientsRefused):
        codes = [refused.code for refused in exc.recipients]
        kind: ErrorKind = "permanent" if codes and all(c >= 500 for c in codes) else "transient"
        shown = ",".join(str(c) for c in codes[:5])
        return ChannelError(kind, f"SMTP recipients refused ({shown})")
    if isinstance(exc, aiosmtplib.SMTPConnectResponseError):
        return ChannelError("transient", f"SMTP server refused the connection ({exc.code}){detail}")
    if isinstance(exc, aiosmtplib.SMTPResponseException):
        return ChannelError(_code_kind(exc.code), f"SMTP error {exc.code}{detail}")
    if isinstance(exc, aiosmtplib.SMTPException | OSError):
        return ChannelError("transient", f"SMTP failure ({type(exc).__name__}){detail}")
    if isinstance(exc, ValueError):
        return ChannelError("permanent", f"SMTP request rejected ({type(exc).__name__}){detail}")
    return ChannelError("transient", f"SMTP failure ({type(exc).__name__})")


async def send(
    smtp: SmtpSettingsLike,
    password: str | None,
    to: str | Sequence[str],
    subject: str,
    body: str,
    *,
    smtp_send: SmtpSend | None = None,
) -> str:
    """Send one message and return its ``Message-ID``.

    ``password`` is the decrypted SMTP password (``None`` if the relay needs no login). ``to`` is
    one address, a comma-separated list or a sequence. ``smtp_send`` replaces
    :func:`aiosmtplib.send` (tests). Raises :class:`~mtpanel.channels.ChannelError`; an
    :class:`UnsafeHeaderError` for a CR/LF (or another control character) in a header value.
    """
    host = smtp.host
    if not host or _HOST_RE.fullmatch(host.strip()) is None:
        raise ChannelError("permanent", "smtp.host is not configured or malformed")
    host = host.strip()
    from_header, from_addr = _parse_from(smtp.from_addr)
    from_name = getattr(smtp, "from_name", None)
    if from_name:
        from_header = _from_with_name(from_addr, from_name)
    reply_to = getattr(smtp, "reply_to", None) or None
    if reply_to is not None:
        reply_to = _clean_address(reply_to, what="smtp.reply_to")
    recipients = _parse_recipients(to)
    subject = subject or DEFAULT_SUBJECT
    _check_header("Subject", subject)
    if len(subject) > _MAX_SUBJECT_CHARS:
        subject = subject[: _MAX_SUBJECT_CHARS - 1] + "…"
    use_tls, start_tls = _tls_options(host, smtp.port, smtp.starttls)
    username = smtp.user or None
    if username is not None and not password:
        raise ChannelError("permanent", "smtp.user is set but the SMTP password is missing")
    domain = from_addr.rpartition("@")[2]
    message_id = make_msgid(domain=domain)
    msg = build_message(
        from_header=from_header,
        to=recipients,
        subject=subject,
        body=body,
        message_id=message_id,
        date=formatdate(usegmt=True),
        reply_to=reply_to,
    )
    sender = smtp_send if smtp_send is not None else aiosmtplib.send

    error: ChannelError | None = None
    try:
        await sender(
            msg,
            sender=from_addr,
            recipients=recipients,
            hostname=host,
            port=smtp.port,
            username=username,
            password=password if username is not None else None,
            use_tls=use_tls,
            start_tls=start_tls,
            validate_certs=True,
            timeout=SMTP_TIMEOUT_S,
        )
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        error = _map_error(exc, password, username)
    # Raised outside the ``except`` block so the library exception is not chained to ours.
    if error is not None:
        raise error
    return message_id


class EmailChannel:
    """A :class:`~mtpanel.channels.Channel` bound to one SMTP configuration.

    Keep one instance alive across sender cycles: the rate limiter (one message per 2 seconds,
    design 8.4) lives in it.
    """

    def __init__(
        self,
        smtp: SmtpSettingsLike,
        password: str | None,
        *,
        limiter: RateLimiter | None = None,
        smtp_send: SmtpSend | None = None,
    ) -> None:
        self._smtp = smtp
        self._password = password
        self._limiter = limiter if limiter is not None else RateLimiter(1, 2.0)
        self._smtp_send = smtp_send

    def __repr__(self) -> str:
        return f"EmailChannel(host={self._smtp.host!r}, <password hidden>)"

    async def send(self, message: OutgoingMessage) -> str:
        await self._limiter.acquire()
        return await send(
            self._smtp,
            self._password,
            message.recipient,
            message.subject or DEFAULT_SUBJECT,
            message.body,
            smtp_send=self._smtp_send,
        )
