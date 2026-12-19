"""E-mail channel: message building, header injection, TLS, error mapping, a real SMTP dialog."""

from __future__ import annotations

import asyncio
import email
import ssl
from collections.abc import AsyncIterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email import policy
from types import SimpleNamespace
from typing import Any

import aiosmtplib
import pytest

from mtpanel.channels import ChannelError, OutgoingMessage, RateLimiter
from mtpanel.channels import email as mail
from mtpanel.channels.email import (
    SMTP_TIMEOUT_S,
    EmailChannel,
    UnsafeHeaderError,
    build_message,
    send,
)
from tests.unit.test_channels_core import FakeTime
from tests.unit.test_outbox_support import FAKE_SECRET, FAKE_SMTP_PASSWORD


def settings(**overrides: Any) -> SimpleNamespace:
    values: dict[str, Any] = {
        "host": "smtp.example.com",
        "port": 587,
        "starttls": True,
        "user": None,
        "from_addr": "panel@example.com",
    }
    values.update(overrides)
    return SimpleNamespace(**values)


class SpySend:
    """Replaces ``aiosmtplib.send``: records the call, optionally raises."""

    def __init__(self, exc: BaseException | None = None) -> None:
        self.exc = exc
        self.calls: list[tuple[Any, dict[str, Any]]] = []

    async def __call__(self, message: Any, /, **kwargs: Any) -> None:
        self.calls.append((message, kwargs))
        if self.exc is not None:
            raise self.exc

    @property
    def kwargs(self) -> dict[str, Any]:
        return self.calls[-1][1]

    @property
    def message(self) -> Any:
        return self.calls[-1][0]


async def deliver(spy: SpySend, *, smtp: Any = None, password: str | None = None, **kw: Any) -> str:
    args: dict[str, Any] = {"to": "admin@example.com", "subject": "Тема", "body": "Тело"}
    args.update(kw)
    return await send(
        smtp if smtp is not None else settings(),
        password,
        args["to"],
        args["subject"],
        args["body"],
        smtp_send=spy,
    )


# --- build_message --------------------------------------------------------------------------


def build(**overrides: Any) -> Any:
    args: dict[str, Any] = {
        "from_header": "panel@example.com",
        "to": ["a@example.com", "b@example.com"],
        "subject": "Тема письма",
        "body": "Первая строка\nВторая строка",
        "message_id": "<id1@example.com>",
        "date": "Wed, 07 Oct 2026 06:00:00 GMT",
    }
    args.update(overrides)
    return build_message(**args)


def roundtrip(msg: Any) -> Any:
    return email.message_from_bytes(msg.as_bytes(), policy=policy.default)


def normalised(text: str) -> str:
    """Body text with CRLF line ends (the SMTP policy) turned into LF and the final EOL dropped."""
    return text.replace("\r\n", "\n").rstrip("\n")


def test_message_headers_and_body_roundtrip() -> None:
    parsed = roundtrip(build())
    assert parsed["From"] == "panel@example.com"
    assert parsed["To"] == "a@example.com, b@example.com"
    assert parsed["Subject"] == "Тема письма"
    assert parsed["Date"].datetime == datetime(2026, 10, 7, 6, 0, tzinfo=UTC)
    assert parsed["Message-ID"] == "<id1@example.com>"
    assert parsed["Auto-Submitted"] == "auto-generated"
    assert parsed.get_content_type() == "text/plain"
    assert parsed.get_content_charset() == "utf-8"
    assert parsed["Content-Transfer-Encoding"] == "base64"
    assert normalised(parsed.get_content()) == "Первая строка\nВторая строка"


def test_the_wire_form_is_seven_bit_clean_with_crlf_line_ends() -> None:
    raw = build().as_bytes()
    assert all(byte < 128 for byte in raw)  # non-ASCII subject and body are encoded
    assert b"\r\n" in raw
    head = raw.split(b"\r\n\r\n", 1)[0]
    assert b"=?utf-8?" in head  # the subject is an RFC 2047 word


@pytest.mark.parametrize(
    "subject",
    [
        "[!!] Узел de-1: API не отвечает",
        "Сводка на 6 октября 2026: истекают сегодня: 2, завтра: 1; открытых тревог: 1",
        "[!!] Не устранено (напоминание №2): Узел de-1: API не отвечает",
        "ASCII only subject that is quite long long long long long long long long long long long",
    ],
)
def test_realistic_subjects_survive_folding_exactly(subject: str) -> None:
    assert roundtrip(build(subject=subject))["Subject"] == subject


def test_a_very_long_subject_is_folded_not_truncated() -> None:
    # CPython can drop a single space at a fold point of a long non-ASCII subject (the space
    # between two encoded words is ignored by decoders); the words themselves must all survive.
    subject = ("Очень длинная тема " * 20).strip()
    parsed = roundtrip(build(subject=subject))
    assert "".join(str(parsed["Subject"]).split()) == "".join(subject.split())


def test_a_body_with_cr_characters_does_not_break_the_message() -> None:
    parsed = roundtrip(build(body="a\rb\r\nc"))
    assert parsed.get_content().split() == ["a", "b", "c"]


HEADER_INJECTIONS = [
    "hi\r\nBcc: evil@example.org",
    "hi\nBcc: evil@example.org",
    "hi\rBcc: evil@example.org",
    "hi\r\n\r\nbody smuggled",
    "\nsubject",
    "subject\n",
    "nul\x00byte",
    "esc\x1bseq",
    "del\x7fchar",
    "vt\x0bchar",
    "ff\x0cchar",
    "fs\x1cchar",
    "nel\x85char",
    "ls\u2028char",
    "ps\u2029char",
]


@pytest.mark.parametrize("value", HEADER_INJECTIONS)
@pytest.mark.parametrize("header", ["from_header", "subject", "message_id", "date"])
def test_a_control_character_in_any_header_raises(header: str, value: str) -> None:
    with pytest.raises(UnsafeHeaderError) as info:
        build(**{header: value})
    assert isinstance(info.value, ChannelError)
    assert isinstance(info.value, ValueError)
    assert info.value.kind == "permanent"


@pytest.mark.parametrize("value", HEADER_INJECTIONS)
def test_a_control_character_in_a_recipient_raises(value: str) -> None:
    with pytest.raises(UnsafeHeaderError):
        build(to=["a@example.com", value])


def test_a_tab_in_a_header_is_allowed() -> None:
    assert roundtrip(build(subject="a\tb"))["Subject"] == "a\tb"


@pytest.mark.parametrize("value", HEADER_INJECTIONS)
async def test_send_refuses_an_injected_subject_and_sends_nothing(value: str) -> None:
    spy = SpySend()
    with pytest.raises(UnsafeHeaderError):
        await deliver(spy, subject=value)
    assert spy.calls == []


@pytest.mark.parametrize("value", HEADER_INJECTIONS)
async def test_send_refuses_an_injected_recipient_and_sender(value: str) -> None:
    spy = SpySend()
    with pytest.raises(ChannelError) as info:
        await deliver(spy, to=f"a@example.com,{value}")
    assert info.value.kind == "permanent"
    with pytest.raises(ChannelError):
        await deliver(spy, smtp=settings(from_addr=f"panel@example.com{value}"))
    assert spy.calls == []


# --- recipients and sender ------------------------------------------------------------------


@pytest.mark.parametrize(
    "to",
    ["a@b.co", "a.b+c@sub.example.org", "user_1%x@localhost", "A@EXAMPLE.COM", "x-y@x-y.example"],
)
async def test_valid_recipients(to: str) -> None:
    spy = SpySend()
    await deliver(spy, to=to)
    assert spy.kwargs["recipients"] == [to]
    assert parse_to(spy) == [to]


def parse_to(spy: SpySend) -> list[str]:
    return [addr.strip() for addr in str(spy.message["To"]).split(",")]


@pytest.mark.parametrize(
    "to",
    [
        "a@",
        "@b.c",
        "a b@c.d",
        "a@b.c, d",
        "<a@b.c>",
        "a@b..c",
        "a..b@c.d",
        "а@b.c",  # Cyrillic local part
        "a@пример.рф",  # IDN must arrive as punycode
        "a@b.c;d@e.f",
        '"a"@b.c',
        "a@b.c\\",
        "a@-b.c",
        "",
        "   ",
        ",",
    ],
)
async def test_invalid_recipients_are_permanent_errors(to: str) -> None:
    spy = SpySend()
    with pytest.raises(ChannelError) as info:
        await deliver(spy, to=to)
    assert info.value.kind == "permanent"
    assert spy.calls == []


async def test_a_comma_separated_list_and_a_sequence_are_split_and_deduplicated() -> None:
    spy = SpySend()
    await deliver(spy, to="a@example.com, b@example.com,a@example.com")
    assert spy.kwargs["recipients"] == ["a@example.com", "b@example.com"]
    spy2 = SpySend()
    await deliver(spy2, to=["x@example.com", "y@example.com,z@example.com"])
    assert spy2.kwargs["recipients"] == ["x@example.com", "y@example.com", "z@example.com"]


async def test_no_recipients_and_too_many_recipients() -> None:
    spy = SpySend()
    for to in ([], [""], ""):
        with pytest.raises(ChannelError, match="no e-mail recipients"):
            await deliver(spy, to=to)
    twenty = [f"u{i}@example.com" for i in range(20)]
    await deliver(spy, to=twenty)
    with pytest.raises(ChannelError, match="too many"):
        await deliver(spy, to=[*twenty, "extra@example.com"])


async def test_a_non_string_recipient_is_refused() -> None:
    with pytest.raises(ChannelError, match="not a string"):
        await deliver(SpySend(), to=["a@example.com", 5])


@pytest.mark.parametrize(
    ("from_addr", "header", "envelope"),
    [
        ("panel@example.com", "panel@example.com", "panel@example.com"),
        ("Panel <panel@example.com>", "Panel <panel@example.com>", "panel@example.com"),
        ("  panel@example.com ", "panel@example.com", "panel@example.com"),
    ],
)
async def test_sender_forms(from_addr: str, header: str, envelope: str) -> None:
    spy = SpySend()
    await deliver(spy, smtp=settings(from_addr=from_addr))
    assert spy.message["From"] == header
    assert spy.kwargs["sender"] == envelope


async def test_a_non_ascii_display_name_is_encoded() -> None:
    spy = SpySend()
    await deliver(spy, smtp=settings(from_addr="Панель <panel@example.com>"))
    parsed = roundtrip(spy.message)
    assert parsed["From"].addresses[0].display_name == "Панель"
    assert parsed["From"].addresses[0].addr_spec == "panel@example.com"


@pytest.mark.parametrize("from_addr", [None, "", "not an address", "a@", "<>", "x@y@z.com"])
async def test_a_bad_sender_is_a_permanent_error(from_addr: str | None) -> None:
    spy = SpySend()
    with pytest.raises(ChannelError) as info:
        await deliver(spy, smtp=settings(from_addr=from_addr))
    assert info.value.kind == "permanent"
    assert spy.calls == []


@pytest.mark.parametrize(
    "host", [None, "", "   ", "bad host", "ho/st", "h" * 254, "ho\nst", "[::1]", "host:25 x"]
)
async def test_a_bad_host_is_a_permanent_error(host: str | None) -> None:
    spy = SpySend()
    with pytest.raises(ChannelError) as info:
        await deliver(spy, smtp=settings(host=host))
    assert info.value.kind == "permanent"
    assert spy.calls == []


# --- the call into aiosmtplib: TLS, auth, timeout -------------------------------------------


async def test_the_standard_call_requires_starttls_and_validates_certificates() -> None:
    spy = SpySend()
    message_id = await deliver(spy, smtp=settings(user="mailer"), password=FAKE_SMTP_PASSWORD)
    kw = spy.kwargs
    assert kw["start_tls"] is True
    assert kw["use_tls"] is False
    assert kw["validate_certs"] is True
    assert "tls_context" not in kw  # the library's verifying default context is used
    assert kw["hostname"] == "smtp.example.com"
    assert kw["port"] == 587
    assert kw["username"] == "mailer"
    assert kw["password"] == FAKE_SMTP_PASSWORD
    assert kw["timeout"] == SMTP_TIMEOUT_S == 10.0
    assert kw["sender"] == "panel@example.com"
    assert message_id == spy.message["Message-ID"]
    assert message_id.endswith("@example.com>")


@pytest.mark.parametrize(
    ("host", "port", "starttls", "expected"),
    [
        ("smtp.example.com", 587, True, (False, True)),
        ("smtp.example.com", 25, True, (False, True)),
        ("smtp.example.com", 465, True, (True, False)),
        ("smtp.example.com", 465, False, (True, False)),
        ("localhost", 25, False, (False, False)),
        ("LOCALHOST", 25, False, (False, False)),
        ("127.0.0.1", 1025, False, (False, False)),
        ("127.5.5.5", 25, False, (False, False)),
        ("::1", 25, False, (False, False)),
        ("localhost", 587, True, (False, True)),
    ],
)
async def test_tls_option_table(
    host: str, port: int, starttls: bool, expected: tuple[bool, bool]
) -> None:
    spy = SpySend()
    await deliver(spy, smtp=settings(host=host, port=port, starttls=starttls))
    assert (spy.kwargs["use_tls"], spy.kwargs["start_tls"]) == expected
    assert spy.kwargs["validate_certs"] is True


@pytest.mark.parametrize(
    ("host", "port"),
    [
        ("smtp.example.com", 587),
        ("smtp.example.com", 25),
        ("10.0.0.1", 25),
        ("localhost.evil.com", 25),
        ("127.0.0.1.evil.com", 25),
        ("192.168.1.1", 25),
        ("::2", 25),
    ],
)
async def test_clear_text_to_a_remote_relay_is_refused(host: str, port: int) -> None:
    spy = SpySend()
    with pytest.raises(ChannelError, match="clear text") as info:
        await deliver(spy, smtp=settings(host=host, port=port, starttls=False))
    assert info.value.kind == "permanent"
    assert spy.calls == []


async def test_a_login_needs_the_password() -> None:
    spy = SpySend()
    for password in (None, ""):
        with pytest.raises(ChannelError, match="password is missing") as info:
            await deliver(spy, smtp=settings(user="mailer"), password=password)
        assert info.value.kind == "permanent"
    assert spy.calls == []


async def test_without_a_user_no_credentials_are_passed_even_if_a_password_is_known() -> None:
    spy = SpySend()
    await deliver(spy, smtp=settings(user=None), password=FAKE_SMTP_PASSWORD)
    assert spy.kwargs["username"] is None
    assert spy.kwargs["password"] is None


async def test_an_empty_subject_gets_the_default_subject() -> None:
    spy = SpySend()
    await deliver(spy, subject="")
    assert spy.message["Subject"] == mail.DEFAULT_SUBJECT


async def test_a_huge_subject_is_cut() -> None:
    spy = SpySend()
    await deliver(spy, subject="x" * 5000)
    assert len(spy.message["Subject"]) == 998


async def test_a_subject_of_exactly_998_characters_is_kept_whole() -> None:
    spy = SpySend()
    await deliver(spy, subject="x" * 998)
    assert spy.message["Subject"] == "x" * 998
    await deliver(spy, subject="x" * 999)
    assert spy.message["Subject"] == "x" * 997 + "…"


async def test_the_date_header_names_utc_explicitly() -> None:
    # "-0000" would mean "time zone unknown"; the header must say +0000.
    spy = SpySend()
    await deliver(spy)
    assert spy.message["Date"].datetime.utcoffset().total_seconds() == 0
    assert b"\r\nDate: " in spy.message.as_bytes()
    assert str(spy.message["Date"]).endswith("+0000")


@pytest.mark.parametrize(
    ("host", "loopback"),
    [
        ("localhost", True),
        ("LocalHost", True),
        ("127.0.0.1", True),
        ("127.9.9.9", True),
        ("::1", True),
        ("example.com", False),
        ("10.0.0.1", False),
        ("8.8.8.8", False),
        ("localhost.example.com", False),
        ("", False),
    ],
)
def test_only_loopback_hosts_may_skip_tls(host: str, loopback: bool) -> None:
    assert mail._is_loopback(host) is loopback


async def test_error_details_are_cut_at_exactly_160_characters() -> None:
    kept = SpySend(aiosmtplib.SMTPDataError(554, "q" * 160))
    with pytest.raises(ChannelError) as info:
        await deliver(kept)
    assert str(info.value) == "SMTP error 554: " + "q" * 160
    cut = SpySend(aiosmtplib.SMTPDataError(554, "q" * 161))
    with pytest.raises(ChannelError) as info:
        await deliver(cut)
    assert str(info.value) == "SMTP error 554: " + "q" * 159 + "…"


async def test_at_most_five_refusal_codes_are_listed() -> None:
    refused = [
        aiosmtplib.SMTPRecipientRefused(code, "no", f"u{code}@example.com")
        for code in (550, 551, 552, 553, 554, 555)
    ]
    spy = SpySend(aiosmtplib.SMTPRecipientsRefused(refused))
    with pytest.raises(ChannelError) as info:
        await deliver(spy)
    assert str(info.value) == "SMTP recipients refused (550,551,552,553,554)"


# --- error mapping --------------------------------------------------------------------------

SSL_CERT_ERROR = ssl.SSLCertVerificationError("certificate verify failed: host mismatch")


def _recipient_refused(code: int) -> aiosmtplib.SMTPRecipientRefused:
    return aiosmtplib.SMTPRecipientRefused(code, "no such user", "a@example.com")


ERROR_TABLE: list[tuple[str, BaseException, str]] = [
    ("auth", aiosmtplib.SMTPAuthenticationError(535, "5.7.8 not accepted"), "permanent"),
    ("not_supported", aiosmtplib.SMTPNotSupported("STARTTLS not supported"), "permanent"),
    (
        "starttls_missing",
        aiosmtplib.SMTPException("SMTP STARTTLS extension not supported by server."),
        "permanent",
    ),
    (
        "auth_missing",
        aiosmtplib.SMTPException("The SMTP AUTH extension is not supported by this server."),
        "permanent",
    ),
    ("rcpt_550", aiosmtplib.SMTPRecipientsRefused([_recipient_refused(550)]), "permanent"),
    ("rcpt_450", aiosmtplib.SMTPRecipientsRefused([_recipient_refused(450)]), "transient"),
    (
        "rcpt_mixed",
        aiosmtplib.SMTPRecipientsRefused([_recipient_refused(550), _recipient_refused(450)]),
        "transient",
    ),
    ("rcpt_500_boundary", aiosmtplib.SMTPRecipientsRefused([_recipient_refused(500)]), "permanent"),
    ("rcpt_499_boundary", aiosmtplib.SMTPRecipientsRefused([_recipient_refused(499)]), "transient"),
    ("rcpt_empty", aiosmtplib.SMTPRecipientsRefused([]), "transient"),
    ("data_554", aiosmtplib.SMTPDataError(554, "transaction failed"), "permanent"),
    ("data_500_boundary", aiosmtplib.SMTPDataError(500, "syntax"), "permanent"),
    ("data_499_boundary", aiosmtplib.SMTPDataError(499, "odd"), "transient"),
    ("data_451", aiosmtplib.SMTPDataError(451, "try later"), "transient"),
    ("sender_553", aiosmtplib.SMTPSenderRefused(553, "bad sender", "x@example.com"), "permanent"),
    ("helo_500", aiosmtplib.SMTPHeloError(500, "unknown"), "permanent"),
    ("response_421", aiosmtplib.SMTPResponseException(421, "shutting down"), "transient"),
    ("connect_response", aiosmtplib.SMTPConnectResponseError(554, "no service"), "transient"),
    ("connect_error", aiosmtplib.SMTPConnectError("refused"), "transient"),
    ("disconnected", aiosmtplib.SMTPServerDisconnected("closed"), "transient"),
    ("connect_timeout", aiosmtplib.SMTPConnectTimeoutError("slow"), "transient"),
    ("read_timeout", aiosmtplib.SMTPReadTimeoutError("slow"), "transient"),
    ("timeout", aiosmtplib.SMTPTimeoutError("slow"), "transient"),
    ("generic_smtp", aiosmtplib.SMTPException("odd"), "transient"),
    ("builtin_timeout", TimeoutError("t"), "transient"),
    ("refused", ConnectionRefusedError("no"), "transient"),
    ("reset", ConnectionResetError("no"), "transient"),
    ("oserror", OSError("no route"), "transient"),
    ("dns", OSError(-2, "Name or service not known"), "transient"),
    ("cert", SSL_CERT_ERROR, "permanent"),
    ("ssl", ssl.SSLError("handshake failure"), "transient"),
    ("value", ValueError("Address contains characters not permitted"), "permanent"),
    ("runtime", RuntimeError("weird"), "transient"),
]


@pytest.mark.parametrize(("name", "exc", "kind"), ERROR_TABLE, ids=[row[0] for row in ERROR_TABLE])
async def test_smtp_errors_are_mapped_to_a_kind(name: str, exc: BaseException, kind: str) -> None:
    spy = SpySend(exc)
    with pytest.raises(ChannelError) as info:
        await deliver(spy)
    assert info.value.kind == kind
    # The library exception is not chained to ours.
    assert info.value.__cause__ is None
    assert info.value.__context__ is None


async def test_smtp_status_codes_appear_in_the_message() -> None:
    spy = SpySend(aiosmtplib.SMTPDataError(554, "spam suspected"))
    with pytest.raises(ChannelError) as info:
        await deliver(spy)
    assert "554" in str(info.value)
    assert "spam suspected" in str(info.value)


async def test_the_password_and_user_are_scrubbed_from_error_texts() -> None:
    leaky = aiosmtplib.SMTPAuthenticationError(
        535, f"login failed for mailer with password {FAKE_SMTP_PASSWORD}"
    )
    spy = SpySend(leaky)
    with pytest.raises(ChannelError) as info:
        await deliver(spy, smtp=settings(user="mailer"), password=FAKE_SMTP_PASSWORD)
    err = info.value
    for text in (str(err), repr(err), err.message, str(err.args)):
        assert FAKE_SMTP_PASSWORD not in text
    assert err.kind == "permanent"


async def test_a_secret_shaped_text_in_an_error_is_scrubbed() -> None:
    spy = SpySend(aiosmtplib.SMTPDataError(554, f"rejected ee{FAKE_SECRET} Bearer abc123def"))
    with pytest.raises(ChannelError) as info:
        await deliver(spy)
    assert FAKE_SECRET not in str(info.value)
    assert "abc123def" not in str(info.value)


async def test_cancellation_is_not_swallowed() -> None:
    with pytest.raises(asyncio.CancelledError):
        await deliver(SpySend(asyncio.CancelledError()))


async def test_an_unexpected_error_keeps_only_its_class_name() -> None:
    spy = SpySend(RuntimeError(f"internal {FAKE_SMTP_PASSWORD}"))
    with pytest.raises(ChannelError) as info:
        await deliver(spy, smtp=settings(user="mailer"), password=FAKE_SMTP_PASSWORD)
    assert "RuntimeError" in str(info.value)
    assert FAKE_SMTP_PASSWORD not in str(info.value)


# --- EmailChannel ---------------------------------------------------------------------------


def test_channel_repr_hides_the_password() -> None:
    channel = EmailChannel(settings(user="mailer"), FAKE_SMTP_PASSWORD)
    assert FAKE_SMTP_PASSWORD not in repr(channel)
    assert "smtp.example.com" in repr(channel)


async def test_channel_splits_recipients_applies_the_default_subject_and_limits_the_rate() -> None:
    spy = SpySend()
    ft = FakeTime()
    limiter = RateLimiter(1, 2.0, monotonic=ft.monotonic, sleep=ft.sleep)
    channel = EmailChannel(settings(), None, limiter=limiter, smtp_send=spy)
    first = await channel.send(
        OutgoingMessage(recipient="a@example.com,b@example.com", subject="S", body="B")
    )
    second = await channel.send(OutgoingMessage(recipient="c@example.com", body="B2"))
    assert first != second
    assert ft.sleeps == [2.0]  # one message per two seconds
    assert spy.calls[0][1]["recipients"] == ["a@example.com", "b@example.com"]
    assert spy.calls[0][0]["Subject"] == "S"
    assert spy.calls[1][0]["Subject"] == mail.DEFAULT_SUBJECT


def test_default_limiter_is_one_per_two_seconds() -> None:
    channel = EmailChannel(settings(), None)
    assert (channel._limiter.max_events, channel._limiter.per_seconds) == (1, 2.0)


# --- a real SMTP dialog over loopback -------------------------------------------------------


@dataclass
class FakeSmtpServer:
    """A minimal SMTP server: records the envelope and the DATA, answers with scripted codes."""

    rcpt_reply: str = "250 OK"
    data_reply: str = "250 queued"
    greeting: str = "220 fake ESMTP ready"
    drop_after_data_command: bool = False
    commands: list[str] = field(default_factory=list)
    data: list[bytes] = field(default_factory=list)
    port: int = 0

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(self.greeting.encode() + b"\r\n")
        await writer.drain()
        try:
            while True:
                line = await reader.readline()
                if not line:
                    break
                command = line.decode(errors="replace").rstrip("\r\n")
                self.commands.append(command)
                verb = command.split(" ", 1)[0].upper()
                if verb in {"EHLO", "HELO"}:
                    writer.write(b"250 fake\r\n")
                elif verb == "MAIL":
                    writer.write(b"250 OK\r\n")
                elif verb == "RCPT":
                    writer.write(self.rcpt_reply.encode() + b"\r\n")
                elif verb == "DATA":
                    if self.drop_after_data_command:
                        break
                    writer.write(b"354 go ahead\r\n")
                    await writer.drain()
                    chunks: list[bytes] = []
                    while True:
                        chunk = await reader.readline()
                        if chunk == b".\r\n" or not chunk:
                            break
                        chunks.append(chunk)
                    self.data.append(b"".join(chunks))
                    writer.write(self.data_reply.encode() + b"\r\n")
                elif verb == "QUIT":
                    writer.write(b"221 bye\r\n")
                    await writer.drain()
                    break
                else:
                    writer.write(b"250 OK\r\n")
                await writer.drain()
        finally:
            writer.close()


async def run_server(**kwargs: Any) -> AsyncIterator[FakeSmtpServer]:
    fake = FakeSmtpServer(**kwargs)
    server = await asyncio.start_server(fake.handle, "127.0.0.1", 0)
    fake.port = server.sockets[0].getsockname()[1]
    try:
        yield fake
    finally:
        server.close()
        await server.wait_closed()


@pytest.fixture
async def smtp_server() -> AsyncIterator[FakeSmtpServer]:
    async for fake in run_server():
        yield fake


def local(server: FakeSmtpServer, **overrides: Any) -> SimpleNamespace:
    return settings(host="127.0.0.1", port=server.port, starttls=False, **overrides)


async def test_a_real_delivery_over_loopback(smtp_server: FakeSmtpServer) -> None:
    message_id = await send(
        local(smtp_server),
        None,
        ["admin@example.com", "ops@example.com"],
        "Сводка на 7 октября",
        "Первая строка\nВторая строка с кириллицей",
    )
    assert message_id.startswith("<")
    assert message_id.endswith("@example.com>")
    commands = [c for c in smtp_server.commands if c.split(" ", 1)[0].upper() in {"MAIL", "RCPT"}]
    assert commands == [
        "MAIL FROM:<panel@example.com>",
        "RCPT TO:<admin@example.com>",
        "RCPT TO:<ops@example.com>",
    ]
    assert len(smtp_server.data) == 1
    parsed = email.message_from_bytes(smtp_server.data[0], policy=policy.default)
    assert parsed["Subject"] == "Сводка на 7 октября"
    assert parsed["From"] == "panel@example.com"
    assert parsed["To"] == "admin@example.com, ops@example.com"
    assert parsed["Message-ID"] == message_id
    assert parsed["Auto-Submitted"] == "auto-generated"
    assert normalised(parsed.get_content()) == "Первая строка\nВторая строка с кириллицей"
    assert all(byte < 128 for byte in smtp_server.data[0])
    assert "Bcc" not in parsed


async def test_a_real_delivery_through_the_channel_object(smtp_server: FakeSmtpServer) -> None:
    channel = EmailChannel(local(smtp_server), None)
    message_id = await channel.send(
        OutgoingMessage(recipient="admin@example.com", subject="Тема", body="Тело")
    )
    assert message_id in smtp_server.data[0].decode()


@pytest.mark.parametrize(
    ("reply", "kind"),
    [("550 5.1.1 no such user", "permanent"), ("450 mailbox busy", "transient")],
)
async def test_a_refused_recipient_over_the_wire(reply: str, kind: str) -> None:
    async for server in run_server(rcpt_reply=reply):
        with pytest.raises(ChannelError) as info:
            await send(local(server), None, "admin@example.com", "S", "B")
        assert info.value.kind == kind
        assert server.data == []


@pytest.mark.parametrize(
    ("reply", "kind"),
    [("554 spam", "permanent"), ("451 try again", "transient")],
)
async def test_a_rejected_message_over_the_wire(reply: str, kind: str) -> None:
    async for server in run_server(data_reply=reply):
        with pytest.raises(ChannelError) as info:
            await send(local(server), None, "admin@example.com", "S", "B")
        assert info.value.kind == kind


async def test_a_dropped_connection_over_the_wire_is_transient() -> None:
    async for server in run_server(drop_after_data_command=True):
        with pytest.raises(ChannelError) as info:
            await send(local(server), None, "admin@example.com", "S", "B")
        assert info.value.kind == "transient"


async def test_a_greeting_refusal_over_the_wire_is_transient() -> None:
    async for server in run_server(greeting="554 no service for you"):
        with pytest.raises(ChannelError) as info:
            await send(local(server), None, "admin@example.com", "S", "B")
        assert info.value.kind == "transient"


async def test_nothing_listening_is_transient() -> None:
    server = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    server.close()
    await server.wait_closed()
    with pytest.raises(ChannelError) as info:
        await send(
            settings(host="127.0.0.1", port=port, starttls=False),
            None,
            "admin@example.com",
            "S",
            "B",
        )
    assert info.value.kind == "transient"


async def test_a_server_without_auth_support_is_a_permanent_error_and_hides_the_password(
    smtp_server: FakeSmtpServer,
) -> None:
    with pytest.raises(ChannelError) as info:
        await send(
            local(smtp_server, user="mailer"),
            FAKE_SMTP_PASSWORD,
            "admin@example.com",
            "S",
            "B",
        )
    assert info.value.kind == "permanent"
    assert FAKE_SMTP_PASSWORD not in str(info.value)
    assert not any(FAKE_SMTP_PASSWORD in c for c in smtp_server.commands)
    assert smtp_server.data == []


async def test_a_server_without_starttls_is_never_sent_a_password_or_a_message(
    smtp_server: FakeSmtpServer,
) -> None:
    # starttls = true (the default) *requires* TLS: a server that does not offer it is refused
    # instead of being talked to in clear text.
    with pytest.raises(ChannelError) as info:
        await send(
            settings(host="127.0.0.1", port=smtp_server.port, starttls=True, user="mailer"),
            FAKE_SMTP_PASSWORD,
            "admin@example.com",
            "S",
            "B",
        )
    assert info.value.kind == "permanent"  # "STARTTLS extension not supported"
    assert smtp_server.data == []
    assert not any(FAKE_SMTP_PASSWORD in c for c in smtp_server.commands)


def test_recipients_type_accepts_a_tuple() -> None:
    sequence: Sequence[str] = ("a@example.com",)
    assert mail._parse_recipients(sequence) == ["a@example.com"]
