"""Unit tests for mtpanel.redact (design section 11.5)."""

from __future__ import annotations

import io
import json
import logging
import re
from collections import namedtuple
from collections.abc import Iterator
from typing import Any
from unittest import mock

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from pydantic import BaseModel, Field, ValidationError

from mtpanel import redact
from mtpanel.redact import (
    REDACTED,
    RedactingFilter,
    is_sensitive_key,
    redact_obj,
    redact_text,
)

PROP = settings(max_examples=300, deadline=None, derandomize=True)

# All of these are obviously fake.
SECRET = "00112233445566778899aabbccddeeff"
SECRET_UPPER = SECRET.upper()
DOMAIN_HEX = b"a.example.com".hex()
BOT_ID = "123456789"
BOT_SECRET = "AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsawX"  # 35 characters, like a real token
BOT_TOKEN = f"{BOT_ID}:{BOT_SECRET}"
AGE_KEY = "AGE-SECRET-KEY-1" + "Q" * 58
PEM = (
    "-----BEGIN OPENSSH PRIVATE KEY-----\n"
    "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n"
    "QyNTUxOQAAACBmYWtla2V5ZmFrZWtleWZha2VrZXlmYWtla2V5ZmFrZWtleQAAAJBmYWtl\n"
    "-----END OPENSSH PRIVATE KEY-----"
)


def test_fixtures_are_what_the_tests_claim() -> None:
    assert len(BOT_SECRET) == 35
    assert len(SECRET) == 32
    assert len(AGE_KEY.removeprefix("AGE-SECRET-KEY-1")) == 58


# ---------------------------------------------------------------------------
# redact_text: one case per design pattern
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        # 1. bot tokens in Bot API URLs
        (
            f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage",
            "https://api.telegram.org/bot[REDACTED]/sendMessage",
        ),
        (f"bot{BOT_ID}:{'x' * 30}", "bot[REDACTED]"),  # the 30-character minimum
        (f"bot{BOT_ID}:{'x' * 29}", f"bot{BOT_ID}:{'x' * 29}"),  # too short to be a token
        # 2. bare tokens
        (f"token {BOT_TOKEN} rejected", "token [REDACTED] rejected"),
        (f"1234567890:{BOT_SECRET}", "[REDACTED]"),
        (f"12345678:{BOT_SECRET}", "[REDACTED]"),
        (f"1234567:{BOT_SECRET}", f"1234567:{BOT_SECRET}"),  # fewer than 8 digits
        (f"{BOT_ID}:{BOT_SECRET}tail", "[REDACTED]"),  # tokens longer than 35 are fully removed
        # 3. secret=...
        (f"secret={SECRET}", "secret=[REDACTED]"),
        ("secret=not-hex-at-all&x=1", "secret=[REDACTED]&x=1"),
        ("SECRET=abc", "SECRET=[REDACTED]"),
        ("a=1&secret=abc def", "a=1&secret=[REDACTED] def"),
        # 4. Authorization header
        ("Authorization: Bearer abc.def-ghi", "Authorization: [REDACTED]"),
        ("Authorization: s3cr3t-api-auth", "Authorization: [REDACTED]"),
        ("authorization:abc", "authorization:[REDACTED]"),
        ("AUTHORIZATION:    abc", "AUTHORIZATION:    [REDACTED]"),
        # two tokens are taken (design pattern), so a quoted value may swallow its closing quote
        ("-H 'Authorization: abc' --url x", "-H 'Authorization: [REDACTED] x"),
        # 5. Bearer
        ("sent Bearer abc.def.ghi to node", "sent Bearer [REDACTED] to node"),
        ("bearer   abc", "bearer   [REDACTED]"),
        # 6. ee/dd + 32+ hex, bare hex
        (SECRET, "[REDACTED]"),
        (SECRET_UPPER, "[REDACTED]"),
        (f"ee{SECRET}{DOMAIN_HEX}", "[REDACTED]"),
        (f"dd{SECRET}", "[REDACTED]"),
        (f"user secret is {SECRET}.", "user secret is [REDACTED]."),
        ("a" * 64, "[REDACTED]"),
        ("0" * 31, "0" * 31),  # one short of a secret
        ("deadbeef" * 3, "deadbeef" * 3),  # 24 hex
        # additions: AGE keys and PEM blocks
        (f"identity {AGE_KEY} loaded", "identity [REDACTED] loaded"),
        (f"identity {AGE_KEY.lower()} loaded", "identity [REDACTED] loaded"),
        (f"key:\n{PEM}\nafter", "key:\n[REDACTED]\nafter"),
        (
            "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----",
            "[REDACTED]",
        ),
        (
            "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----",
            "[REDACTED]",
        ),
        (
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nabc\n-----END ENCRYPTED PRIVATE KEY-----",
            "[REDACTED]",
        ),
        (
            "-----BEGIN PGP PRIVATE KEY BLOCK-----\nabc\n-----END PGP PRIVATE KEY BLOCK-----",
            "[REDACTED]",
        ),
        # a truncated block (no END line) is redacted to the end of the text
        ("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNz\nmore", "[REDACTED]"),
        ("before -----BEGIN PRIVATE KEY-----\nabc", "before [REDACTED]"),
        # a public key / certificate is not secret
        (
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
        ),
    ],
)
def test_redact_text_patterns(text: str, expected: str) -> None:
    assert redact_text(text) == expected
    assert redact_text(expected) == expected  # idempotent


def test_two_pem_blocks_are_both_removed() -> None:
    text = f"{PEM}\nmiddle\n{PEM}"
    assert redact_text(text) == "[REDACTED]\nmiddle\n[REDACTED]"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        # dict / JSON / query-string forms of sensitive keys
        ("{'password': 'hunter2', 'user': 'bob'}", "{'password': '[REDACTED]', 'user': 'bob'}"),
        ('{"password": "hunter2", "user": "bob"}', '{"password": "[REDACTED]", "user": "bob"}'),
        ("password: 'my secret phrase', user='bob'", "password: '[REDACTED]', user='bob'"),
        (
            "headers={'Authorization': 'Bearer abc', 'X': 1}",
            "headers={'Authorization': '[REDACTED]', 'X': 1}",
        ),
        ("GET /x?token=abc&y=2", "GET /x?token=[REDACTED]&y=2"),
        ("smtp_password=pw123 host=mail", "smtp_password=[REDACTED] host=mail"),
        ("bot_token: 123", "bot_token: [REDACTED]"),
        ("api_auth_prev=old api_auth=new", "api_auth_prev=[REDACTED] api_auth=[REDACTED]"),
        ("private_key=abc", "private_key=[REDACTED]"),
        ("master_key = abc", "master_key = [REDACTED]"),
        ("{'secret': 'zzz'}", "{'secret': '[REDACTED]'}"),
        # keys that merely contain the word are not touched
        ("secret_fp=0123456789abcdef", "secret_fp=0123456789abcdef"),
        ("secret_rotated_at=1700000000", "secret_rotated_at=1700000000"),
        ("tokens=5 passwords=3", "tokens=5 passwords=3"),
        ("token expired", "token expired"),
        ("password is required", "password is required"),
        # an already redacted value is left alone
        ("password=[REDACTED]", "password=[REDACTED]"),
        # the repr of bytes: the ``b`` prefix must not be taken for the whole value
        ("{'password': b'hunter2'}", "{'password': b'[REDACTED]'}"),
        ('{"password": b"hunter2"}', '{"password": b"[REDACTED]"}'),
        ("headers={'authorization': b'Bearer abc'}", "headers={'authorization': b'[REDACTED]'}"),
        ("token=u'abc' x=1", "token=u'[REDACTED]' x=1"),
        # escaped quotes do not end a quoted value
        (r"{'password': 'it\'s \"x\" secret'}", "{'password': '[REDACTED]'}"),
        (r'{"password": "ab\"cd", "user": "bob"}', '{"password": "[REDACTED]", "user": "bob"}'),
        (r"{'password': 'trailing backslash\\', 'u': 1}", "{'password': '[REDACTED]', 'u': 1}"),
        # a truncated message: the unclosed quote runs to the end of the text
        ('{"password": "hunter2', '{"password": "[REDACTED]"'),
        ("password='hunter2\\", "password='[REDACTED]'"),
        # a quoted ``secret=`` value is handled by the quoted rule, not clipped at & or a space
        ("secret='a b&c'", "secret='[REDACTED]'"),
        ('secret="x y" rest', 'secret="[REDACTED]" rest'),
        ("secret=b'g&hWZJ'", "secret=b'[REDACTED]'"),
        ("secret=abc def", "secret=[REDACTED] def"),
        # compound keys written with a hyphen, in camel case or without a separator
        ("X-Api-Key: abc123", "X-Api-Key: [REDACTED]"),
        ("x-api-key=abc123&y=1", "x-api-key=[REDACTED]&y=1"),
        ("apiKey=abc123", "apiKey=[REDACTED]"),
        ("privatekey=abc123", "privatekey=[REDACTED]"),
        ("secret-key=abc123", "secret-key=[REDACTED]"),
        ("SECRET_KEY='abc123'", "SECRET_KEY='[REDACTED]'"),
        ("{'passphrase': 'abc'}", "{'passphrase': '[REDACTED]'}"),
        ("access_key=abc", "access_key=[REDACTED]"),
        (
            "deadman_url=https://hc-ping.example/6f1f1c2e-aaaa-bbbb-cccc-0123456789ab fail",
            "deadman_url=[REDACTED] fail",
        ),
        ("{'deadman_url': 'https://hc.example/abc'}", "{'deadman_url': '[REDACTED]'}"),
        ("access_key_id=AKIA1234", "access_key_id=AKIA1234"),
        # cookies
        ("Cookie: session=abc; csrf=def\nnext", "Cookie: [REDACTED]\nnext"),
        ("Set-Cookie: sid=abc; Path=/; HttpOnly", "Set-Cookie: [REDACTED]"),
        ("cookie:sid=abc", "cookie:[REDACTED]"),
        ("{'cookie': 'sid=abc'}", "{'cookie': '[REDACTED]'}"),
        ("Cookie: [REDACTED]", "Cookie: [REDACTED]"),
        # the password in URL userinfo
        ("postgres://user:hunter2@db/x", "postgres://user:[REDACTED]@db/x"),
        ("https://:hunter2@host/", "https://:[REDACTED]@host/"),
        (
            "see https://u:p%40ss@h.example/path?x=1 now",
            "see https://u:[REDACTED]@h.example/path?x=1 now",
        ),
        ("https://user@host/path", "https://user@host/path"),
        ("https://host:8080/a@b", "https://host:8080/a@b"),
        ("mailto:alice@example.org", "mailto:alice@example.org"),
        # argon2 password hashes
        (
            "[parameters: ('admin', '$argon2id$v=19$m=65536,t=3,p=2$c2FsdHNhbHQ$aGFzaGhhc2g')]",
            "[parameters: ('admin', '[REDACTED]')]",
        ),
        ("$argon2i$v=19$m=8,t=1,p=1$YQ$YQ and $argon2d$x", "[REDACTED] and [REDACTED]"),
    ],
)
def test_redact_text_key_value_forms(text: str, expected: str) -> None:
    assert redact_text(text) == expected
    assert redact_text(expected) == expected


def test_marker_in_front_of_a_secret_does_not_hide_it() -> None:
    assert redact_text("Authorization: [REDACTED]mysecret") == "Authorization: [REDACTED]"
    assert redact_text("secret=[REDACTED]abc&x=1") == "secret=[REDACTED]&x=1"
    assert redact_text("Bearer [REDACTED]abc") == "Bearer [REDACTED]"


def test_authorization_does_not_swallow_the_next_line() -> None:
    text = "Authorization: abc\nnext line stays"
    assert redact_text(text) == "Authorization: [REDACTED]\nnext line stays"
    assert redact_text("Authorization:\nstays") == "Authorization:\nstays"
    assert redact_text("Bearer\nstays") == "Bearer\nstays"


@pytest.mark.parametrize(
    "text",
    [
        "",
        "plain message",
        "User alice expired on 2026-10-05",
        "Node 3 (203.0.113.10:443) is down since 2026-10-05T20:59:00Z",
        "GET /v1/users/alice 200 in 12ms",
        "rev=17 applied_rev=16 hash=0123456789abcdef",  # 16-hex fingerprints are not secrets
        "secret rotated, fingerprint 89abcdef01234567",
        "ip 2001:db8::1 port 9091",
        "Мой логин: алиса, срок до 05.10.2026",
        "100% done",
    ],
)
def test_benign_text_is_unchanged(text: str) -> None:
    assert redact_text(text) == text


def test_redact_text_multiple_secrets_in_one_line() -> None:
    link = f"tg://proxy?server=1.2.3.4&port=443&secret=ee{SECRET}{DOMAIN_HEX}"
    line = f"user=alice secret={SECRET} link={link} Bearer abc"
    out = redact_text(line)
    assert SECRET not in out
    assert DOMAIN_HEX not in out
    assert "abc" not in out
    assert out.startswith(
        "user=alice secret=[REDACTED] link=tg://proxy?server=1.2.3.4&port=443&secret=[REDACTED]"
    )


# ---------------------------------------------------------------------------
# realistic log lines
# ---------------------------------------------------------------------------


def test_bot_token_inside_an_httpx_url() -> None:
    line = (
        f'HTTP Request: POST https://api.telegram.org/bot{BOT_TOKEN}/getUpdates "HTTP/1.1 200 OK"'
    )
    out = redact_text(line)
    assert BOT_TOKEN not in out
    assert BOT_SECRET not in out
    assert (
        out
        == 'HTTP Request: POST https://api.telegram.org/bot[REDACTED]/getUpdates "HTTP/1.1 200 OK"'
    )


def test_httpx_error_with_token_in_url() -> None:
    line = f"Client error '401 Unauthorized' for url 'https://api.telegram.org/bot{BOT_TOKEN}/sendMessage'"
    out = redact_text(line)
    assert BOT_SECRET not in out
    assert "401 Unauthorized" in out


def test_tg_link_in_a_message() -> None:
    link = f"tg://proxy?server=203.0.113.10&port=443&secret=ee{SECRET}{DOMAIN_HEX}"
    out = redact_text(f"alice links shown: {link}")
    assert SECRET not in out
    assert DOMAIN_HEX not in out
    assert out == "alice links shown: tg://proxy?server=203.0.113.10&port=443&secret=[REDACTED]"


def test_https_t_me_link_with_secret_in_the_middle() -> None:
    link = f"https://t.me/proxy?secret=ee{SECRET}{DOMAIN_HEX}&server=203.0.113.10&port=443"
    out = redact_text(link)
    assert out == "https://t.me/proxy?secret=[REDACTED]&server=203.0.113.10&port=443"


def test_bearer_header_in_a_request_dump() -> None:
    out = redact_text(
        "POST /v1/users HTTP/1.1\nHost: 10.99.0.2:9091\n"
        "Authorization: Bearer abc123.def\nAccept: */*"
    )
    assert "abc123" not in out
    assert (
        out
        == "POST /v1/users HTTP/1.1\nHost: 10.99.0.2:9091\nAuthorization: [REDACTED]\nAccept: */*"
    )


def test_traceback_text_containing_a_secret() -> None:
    try:
        try:
            raise ValueError(f"cannot create user alice with secret={SECRET}")
        except ValueError as inner:
            raise RuntimeError(f"sync failed for ee{SECRET}{DOMAIN_HEX}") from inner
    except RuntimeError:
        import traceback

        text = traceback.format_exc()
    assert SECRET in text  # sanity: the raw traceback does leak
    out = redact_text(text)
    assert SECRET not in out
    assert DOMAIN_HEX not in out
    assert "Traceback (most recent call last)" in out
    assert "RuntimeError: sync failed for [REDACTED]" in out
    assert "ValueError: cannot create user alice with secret=[REDACTED]" in out


def test_pydantic_style_validation_error_with_input_value() -> None:
    text = (
        "1 validation error for UserIn\nsecret\n  String should match pattern "
        f"[type=string_pattern_mismatch, input_value='{SECRET}x', input_type=str]"
    )
    out = redact_text(text)
    assert SECRET not in out


def test_real_pydantic_validation_error_does_not_echo_a_rejected_secret() -> None:
    class Smtp(BaseModel):
        password: str = Field(min_length=8)
        port: int

    class NodeIn(BaseModel):
        api_auth: bytes | None = None
        smtp: Smtp
        bot_token: str = Field(pattern=r"^[0-9]+:[A-Za-z0-9_-]{35}$")

    with pytest.raises(ValidationError) as info:
        NodeIn(
            api_auth=12345,  # type: ignore[arg-type]
            smtp={"password": "hunter2", "port": "not-a-port"},  # type: ignore[arg-type]
            bot_token="hunter3",
        )
    raw = str(info.value)
    assert "hunter2" in raw  # sanity: pydantic really echoes the rejected input
    assert "hunter3" in raw
    out = redact_text(raw)
    assert "hunter" not in out
    assert "12345" not in out
    # the useful part stays: the field names, the messages and the harmless input
    assert "4 validation errors for NodeIn" in out
    assert "smtp.port" in out
    assert "input_value='not-a-port'" in out
    assert "String should have at least 8 characters" in out
    assert redact_text(out) == out


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "api_auth\n  bad [type=x, input_value='hunter2', input_type=str]",
            "api_auth\n  bad [type=x, input_value=[REDACTED], input_type=str]",
        ),
        (  # only indented lines under the field line, and only until the next field
            "password\n  a [type=x, input_value='s1', input_type=str]\n"
            "port\n  b [type=y, input_value='p1', input_type=str]",
            "password\n  a [type=x, input_value=[REDACTED], input_type=str]\n"
            "port\n  b [type=y, input_value='p1', input_type=str]",
        ),
        (  # a value that itself contains commas and brackets
            "smtp.password\n  a [type=x, input_value=['a, b', 'c'], input_type=list]",
            "smtp.password\n  a [type=x, input_value=[REDACTED], input_type=list]",
        ),
        (  # not a validation error: untouched
            "  note [type=x, input_value='visible', input_type=str]",
            "  note [type=x, input_value='visible', input_type=str]",
        ),
        (
            "name\n  a [type=x, input_value='visible', input_type=str]",
            "name\n  a [type=x, input_value='visible', input_type=str]",
        ),
    ],
)
def test_validation_error_input_value_under_a_sensitive_field(text: str, expected: str) -> None:
    assert redact_text(text) == expected
    assert redact_text(expected) == expected


def test_input_value_without_a_terminator_is_redacted_to_the_end_of_the_line() -> None:
    assert redact_text("token\n  oops input_value=hunter2]\nnext") == (
        "token\n  oops input_value=[REDACTED]\nnext"
    )
    assert redact_text("token\n  a input_value=h1 b input_value=h2") == (
        "token\n  a input_value=[REDACTED]"
    )


def test_sqlalchemy_style_parameters_dump() -> None:
    text = (
        "[SQL: INSERT INTO users (username, secret) VALUES (?, ?)]\n"
        f"[parameters: ('alice', '{SECRET}')]"
    )
    out = redact_text(text)
    assert SECRET not in out
    assert "alice" in out


# ---------------------------------------------------------------------------
# redact_text: properties and robustness
# ---------------------------------------------------------------------------

FRAGMENTS = [
    SECRET,
    SECRET_UPPER,
    f"ee{SECRET}{DOMAIN_HEX}",
    f"secret={SECRET}",
    f"bot{BOT_TOKEN}",
    BOT_TOKEN,
    "Authorization: Bearer abc",
    "Authorization: abc def ghi",
    "Bearer xyz",
    "token=abc",
    "{'password': 'p w'}",
    '"api_auth": "zzz"',
    AGE_KEY,
    PEM,
    "-----BEGIN PRIVATE KEY-----\nabc",
    "[REDACTED]",
    "secret=[REDACTED]x",
    "\n",
    " ",
    "plain words",
    "'",
    '"',
    ":",
    "=",
    "&",
]


@given(st.lists(st.sampled_from(FRAGMENTS), max_size=12).map("".join))
@PROP
def test_redact_text_is_idempotent_on_secret_like_text(text: str) -> None:
    once = redact_text(text)
    assert redact_text(once) == once


@given(st.text(max_size=300))
@PROP
def test_redact_text_never_raises_and_is_idempotent_on_arbitrary_text(text: str) -> None:
    once = redact_text(text)
    assert isinstance(once, str)
    assert redact_text(once) == once


@given(st.lists(st.sampled_from(FRAGMENTS), max_size=12).map(" ".join))
@PROP
def test_no_known_secret_survives(text: str) -> None:
    out = redact_text(text)
    for needle in (SECRET, SECRET_UPPER, DOMAIN_HEX, BOT_SECRET, "AGE-SECRET-KEY-1", "b3BlbnNz"):
        assert needle not in out


@given(st.from_regex(r"[0-9a-fA-F]{32,80}", fullmatch=True))
@PROP
def test_every_long_hex_run_is_redacted(value: str) -> None:
    assert redact_text(value) == REDACTED
    assert redact_text(f"x {value} y") == "x [REDACTED] y"


@given(st.from_regex(r"[0-9a-fA-F]{1,31}", fullmatch=True))
@PROP
def test_short_hex_runs_are_kept(value: str) -> None:
    assert redact_text(f"fp {value}") == f"fp {value}"


KEY_NAMES = [
    "password",
    "token",
    "secret",
    "api_key",
    "Authorization",
    "auth_header",
    "private_key",
    "smtp_password",
    "bot_token",
    "api_auth",
    "cookie",
    "passphrase",
    "X-Api-Key",
    "secret_key",
    "apiKey",
]
CORE = "QXZJWV"
ARBITRARY_TEXT = st.text(st.characters(blacklist_categories=("Cs",)), max_size=12)


@given(a=ARBITRARY_TEXT, b=ARBITRARY_TEXT, key=st.sampled_from(KEY_NAMES))
@PROP
def test_arbitrary_non_hex_value_of_a_sensitive_key_never_survives(
    a: str, b: str, key: str
) -> None:
    # The value is anything, quotes and backslashes included; it is shown the way a dict repr, a
    # JSON dump, a kwarg repr or the repr of bytes would show it.
    value = a + CORE + b
    forms = [
        repr({key: value, "x": 1}),
        repr({key: value.encode()}),
        repr({"a": [{"b": {key: value}}]}),
        json.dumps({key: value, "x": 1}),
        json.dumps({key: value}, ensure_ascii=False),
        json.dumps({key: value}, indent=2),
        f"{key}={value!r}",
        f"{key}={value.encode()!r}",
        f"{key}: {value!r}",
        f"{key} = {value.encode()!r}",
    ]
    for form in forms:
        out = redact_text(form)
        assert CORE not in out
        assert redact_text(out) == out


NEW_RULE_FRAGMENTS = [
    "Cookie: sid=hunter2; x=y",
    "Set-Cookie: sid=hunter2",
    "https://user:hunter2@host/path",
    "$argon2id$v=19$m=65536,t=3,p=2$hunter2$hunter2",
    "{'password': b'hunter2'}",
    "secret='hunter2 x&y'",
    "X-Api-Key: hunter2",
    r'"token": "hunter\"2"',
    "[REDACTED]",
    "\n",
    " ",
    "'",
    '"',
    "\\",
]


@given(st.lists(st.sampled_from(NEW_RULE_FRAGMENTS), max_size=10).map(" ".join))
@PROP
def test_new_rules_hide_their_secret_and_stay_idempotent(text: str) -> None:
    out = redact_text(text)
    assert "hunter" not in out
    assert redact_text(out) == out


LINE_FRAGMENTS = [
    "Cookie: sid=hunter2; x=y",
    "https://user:hunter2@host/path",
    "X-Api-Key: hunter2",
    "{'password': b'hunter2'}",
    "password",
    "api_auth",
    "port",
    "  Input should be valid [type=string_type, input_value='hunter2', input_type=str]",
    "    For further information visit https://errors.pydantic.dev/2.7/v/string_type",
    "[REDACTED]",
    "",
]


@given(st.lists(st.sampled_from(LINE_FRAGMENTS), max_size=10).map("\n".join))
@PROP
def test_line_based_rules_stay_idempotent_and_never_leak_under_a_sensitive_field(text: str) -> None:
    out = redact_text(text)
    assert redact_text(out) == out
    lines = text.split("\n")
    for i, line in enumerate(lines):
        # an echoed input is hidden when the nearest non-indented line above is a sensitive field
        if "input_value='hunter2'" not in line:
            continue
        j = i - 1
        while j >= 0 and lines[j][:1] in (" ", "\t"):
            j -= 1
        if j >= 0 and lines[j] in ("password", "api_auth"):
            assert "hunter2" not in out.split("\n")[i]


@given(
    st.lists(st.sampled_from(FRAGMENTS + NEW_RULE_FRAGMENTS + LINE_FRAGMENTS), max_size=12).map(
        " ".join
    )
)
@PROP
def test_the_sensitive_stem_pre_check_is_only_an_optimisation(text: str) -> None:
    expected = redact_text(text)
    with mock.patch.object(redact, "_STEM_HINT_RE", re.compile("")):  # always "has a stem"
        assert redact_text(text) == expected


def test_lines_without_a_sensitive_word_skip_the_key_rules(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_args: Any, **_kwargs: Any) -> str:
        raise AssertionError("key rule ran on text without a sensitive stem")

    class Spy:
        sub = staticmethod(boom)

    monkeypatch.setattr(redact, "_KEY_QUOTED_VALUE_RE", Spy)
    monkeypatch.setattr(redact, "_KEY_BARE_VALUE_RE", Spy)
    line = "node=3 poll ok users=412 active_ips=57 url=http://10.99.0.2:9091/v1/users"
    assert redact_text(line) == line


PATHOLOGICAL = {
    "long-word": "a" * 200_000,
    "underscores": "a_" * 100_000,
    "token-stem": "token" * 40_000,
    "secret-stem": "secret_" * 30_000,
    "authorization": "Authorization:" * 20_000,
    "bearer": "Bearer " * 30_000,
    "quoted-key": "'password': " * 15_000,
    "pem-begin": "-----BEGIN PRIVATE KEY-----" * 5_000,
    "bare-token": "1234567890:" * 20_000,
    "bot-prefix": "bot123:" * 30_000,
    "backslashes": "\\" * 100_000,
    "hex-prefix": "ee" * 100_000,
    "unclosed-quote": 'password: "' + "\\" * 100_000,
    "escaped-quotes": "token='" + "\\'" * 50_000,
    "cookie": "Cookie:" * 30_000,
    "scheme-separators": "://" * 60_000,
    "userinfo-colons": "://" + ":" * 100_000,
    "hyphenated-stems": "api-" * 50_000,
    "string-prefixes": "token='" + "b'" * 50_000,
    "input-value-no-terminator": "password\n  " + "input_value=" * 30_000,
    "input-value-with-terminators": "password\n  " + "input_value=x, input_type=" * 20_000,
    "field-lines": "password\n  input_value=x\n" * 30_000,
}


@pytest.mark.parametrize("name", list(PATHOLOGICAL))
def test_pathological_inputs_finish(name: str) -> None:
    # a regression guard against catastrophic backtracking: this must return promptly
    assert isinstance(redact_text(PATHOLOGICAL[name]), str)


# ---------------------------------------------------------------------------
# is_sensitive_key
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "key",
    [
        "secret",
        "password",
        "token",
        "api_auth",
        "private_key",
        "authorization",
        "Authorization",
        "SECRET",
        "bot_token",
        "smtp_password",
        "SMTP-Password",
        "user_secret",
        "api_auth_prev",
        "apiAuth",
        "botToken",
        "auth_header",
        "master_key",
        "api_key",
        "passwd",
        "  token  ",
        "passphrase",
        "secret_key",
        "SECRET-KEY",
        "access_key",
        "cookie",
        "Set-Cookie",
        "deadman_url",
        "monitoring.deadman_url",
    ],
)
def test_sensitive_keys(key: str) -> None:
    assert is_sensitive_key(key)


@pytest.mark.parametrize(
    "key",
    [
        "",
        "username",
        "secret_fp",
        "obs_secret_fp",
        "secret_rotated_at",
        "tokens",
        "passwords",
        "label",
        "port",
        "auth",
        "access_key_id",
        "cookies",
        "secret_keys",
    ],
)
def test_non_sensitive_keys(key: str) -> None:
    assert not is_sensitive_key(key)


@pytest.mark.parametrize("key", [None, 1, ("secret",), b"secret", 1.5])
def test_non_string_keys_are_not_sensitive(key: object) -> None:
    assert not is_sensitive_key(key)


# ---------------------------------------------------------------------------
# redact_obj
# ---------------------------------------------------------------------------


def test_redact_obj_scrubs_strings_everywhere() -> None:
    obj = {
        "message": f"failed for secret={SECRET}",
        "nested": {"items": [f"ee{SECRET}{DOMAIN_HEX}", "fine", 3, None, True, 1.5]},
        "tuple": ("Bearer abc", 1),
    }
    out = redact_obj(obj)
    assert out == {
        "message": "failed for secret=[REDACTED]",
        "nested": {"items": ["[REDACTED]", "fine", 3, None, True, 1.5]},
        "tuple": ("Bearer [REDACTED]", 1),
    }


def test_redact_obj_does_not_mutate_the_input() -> None:
    obj = {"password": "hunter2", "list": [f"secret={SECRET}"]}
    snapshot = {"password": "hunter2", "list": [f"secret={SECRET}"]}
    redact_obj(obj)
    assert obj == snapshot


@pytest.mark.parametrize(
    "value",
    ["hunter2", None, 12345, True, b"bytes", ["a", "b"], {"nested": "dict"}, 1.5, ""],
)
def test_sensitive_key_value_is_replaced_entirely(value: Any) -> None:
    assert redact_obj({"password": value, "user": "alice"}) == {
        "password": REDACTED,
        "user": "alice",
    }


def test_sensitive_keys_at_every_depth_and_case() -> None:
    obj = {
        "a": [{"Token": "t", "ok": 1}],
        "b": {
            "SMTP-Password": "p",
            "nested": {"api_auth": "z", "private_key": PEM, "authorization": "Bearer x"},
        },
        "secret": SECRET,
        "secret_fp": "89abcdef01234567",
    }
    assert redact_obj(obj) == {
        "a": [{"Token": REDACTED, "ok": 1}],
        "b": {
            "SMTP-Password": REDACTED,
            "nested": {"api_auth": REDACTED, "private_key": REDACTED, "authorization": REDACTED},
        },
        "secret": REDACTED,
        "secret_fp": "89abcdef01234567",
    }


def test_redact_obj_keeps_container_types() -> None:
    point = namedtuple("point", "x y")
    out = redact_obj(
        {
            "list": [1],
            "tuple": (1,),
            "set": {"a"},
            "frozenset": frozenset({"a"}),
            "named": point("x", f"secret={SECRET}"),
        }
    )
    assert isinstance(out["list"], list)
    assert isinstance(out["tuple"], tuple)
    assert isinstance(out["set"], set)
    assert isinstance(out["frozenset"], frozenset)
    assert out["named"] == point("x", "secret=[REDACTED]")
    assert isinstance(out["named"], point)


def test_redact_obj_mappings_become_plain_dicts() -> None:
    from collections import OrderedDict
    from types import MappingProxyType

    assert redact_obj(OrderedDict(a="x")) == {"a": "x"}
    assert type(redact_obj(OrderedDict(a="x"))) is dict
    assert type(redact_obj(MappingProxyType({"a": f"ee{SECRET}"}))) is dict
    assert redact_obj(MappingProxyType({"a": f"ee{SECRET}"})) == {"a": REDACTED}


def test_redact_obj_bytes() -> None:
    assert redact_obj(b"Bearer abc") == b"Bearer [REDACTED]"
    assert redact_obj(bytearray(b"secret=abc")) == bytearray(b"secret=[REDACTED]")
    assert redact_obj(b"\xff\xfe binary \x00") == b"\xff\xfe binary \x00"
    assert isinstance(redact_obj(bytearray(b"x")), bytearray)


def test_redact_obj_scrubs_string_keys() -> None:
    out = redact_obj({SECRET: ["alice"], "plain": 1})
    assert SECRET not in out
    assert out == {REDACTED: ["alice"], "plain": 1}


def test_redact_obj_keys_that_collide_after_redaction_are_kept_apart() -> None:
    other = "ffeeddccbbaa99887766554433221100"
    out = redact_obj({SECRET: 1, other: 2})
    assert sorted(out.values()) == [1, 2]
    assert len(out) == 2
    assert SECRET not in out
    assert other not in out


def test_redact_obj_non_string_keys_are_preserved() -> None:
    assert redact_obj({1: "a", (1, 2): "b", None: "c"}) == {1: "a", (1, 2): "b", None: "c"}


def test_redact_obj_leaves_unknown_objects_alone() -> None:
    marker = object()
    assert redact_obj([marker]) == [marker]
    assert redact_obj(marker) is marker
    assert redact_obj(None) is None
    assert redact_obj(5) == 5


def test_redact_obj_cycles() -> None:
    a: dict[str, Any] = {"name": "a"}
    a["self"] = a
    out = redact_obj(a)
    assert out == {"name": "a", "self": "[CYCLE]"}
    lst: list[Any] = [1]
    lst.append(lst)
    assert redact_obj(lst) == [1, "[CYCLE]"]


def test_redact_obj_shared_but_acyclic_references_are_not_cycles() -> None:
    shared = {"x": 1}
    assert redact_obj({"a": shared, "b": shared, "c": [shared, shared]}) == {
        "a": {"x": 1},
        "b": {"x": 1},
        "c": [{"x": 1}, {"x": 1}],
    }


def test_redact_obj_deep_nesting_is_truncated_not_a_crash() -> None:
    deep: Any = "leaf"
    for _ in range(500):
        deep = [deep]
    out = redact_obj(deep)
    depth = 0
    while isinstance(out, list):
        out = out[0]
        depth += 1
    assert out == "[TRUNCATED]"
    assert depth <= 65


safe_keys = st.text(alphabet="abc", max_size=4)  # none of these is a sensitive key name
json_like = st.recursive(
    st.one_of(st.none(), st.booleans(), st.integers(), st.text(max_size=20)),
    lambda children: st.one_of(
        st.lists(children, max_size=4),
        st.dictionaries(safe_keys, children, max_size=4),
    ),
    max_leaves=25,
)


def skeleton(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: skeleton(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [skeleton(v) for v in obj]
    return type(obj).__name__


@given(json_like)
@PROP
def test_redact_obj_same_shape_and_idempotent(obj: Any) -> None:
    out = redact_obj(obj)
    assert skeleton(out) == skeleton(obj)
    assert redact_obj(out) == out


# ---------------------------------------------------------------------------
# RedactingFilter
# ---------------------------------------------------------------------------


@pytest.fixture
def captured() -> Iterator[tuple[logging.Logger, io.StringIO]]:
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(levelname)s %(message)s"))
    handler.addFilter(RedactingFilter())
    logger = logging.getLogger("tests.unit.test_redact.captured")
    logger.handlers = [handler]
    logger.propagate = False
    logger.setLevel(logging.DEBUG)
    yield logger, stream
    logger.handlers.clear()


def make_record(msg: object, args: Any = None, **kwargs: Any) -> logging.LogRecord:
    return logging.LogRecord(
        "t", logging.INFO, __file__, 1, msg, args, kwargs.pop("exc_info", None), **kwargs
    )


def test_filter_scrubs_plain_message() -> None:
    record = make_record(f"link secret={SECRET}")
    assert RedactingFilter().filter(record) is True
    assert record.getMessage() == "link secret=[REDACTED]"


def test_filter_scrubs_tuple_args() -> None:
    record = make_record("user %s has secret %s (%d times)", ("alice", SECRET, 3))
    RedactingFilter().filter(record)
    assert record.getMessage() == "user alice has secret [REDACTED] (3 times)"
    assert SECRET not in str(record.__dict__)


def test_filter_scrubs_mapping_args() -> None:
    args = {"user": "alice", "secret": SECRET}
    record = make_record("user %(user)s has secret %(secret)s", args)
    RedactingFilter().filter(record)
    assert record.getMessage() == "user alice has secret [REDACTED]"
    assert SECRET not in str(record.__dict__)


def test_filter_scrubs_via_real_logger_mapping_args(
    captured: tuple[logging.Logger, io.StringIO],
) -> None:
    logger, stream = captured
    logger.info("user %(user)s has secret %(secret)s", {"user": "alice", "secret": SECRET})
    assert stream.getvalue() == "INFO user alice has secret [REDACTED]\n"


def test_filter_catches_secrets_split_between_message_and_args() -> None:
    # neither the format string nor the argument looks secret on its own
    record = make_record("Authorization: %s", ("opaque-api-auth-value",))
    RedactingFilter().filter(record)
    assert record.getMessage() == "Authorization: [REDACTED]"
    record = make_record("secret=%s&x=1", ("not-hex",))
    RedactingFilter().filter(record)
    assert record.getMessage() == "secret=[REDACTED]&x=1"


def test_filter_scrubs_objects_whose_str_contains_a_secret() -> None:
    class Link:
        def __str__(self) -> str:
            return f"tg://proxy?server=1.2.3.4&port=443&secret=ee{SECRET}"

        __repr__ = __str__

    record = make_record("link: %s / %r", (Link(), Link()))
    RedactingFilter().filter(record)
    assert SECRET not in record.getMessage()
    assert "secret=[REDACTED]" in record.getMessage()

    record = make_record(Link())  # the message itself is an object
    RedactingFilter().filter(record)
    assert SECRET not in record.getMessage()


def test_filter_does_not_reinterpret_percent_signs_in_scrubbed_text() -> None:
    record = make_record("100%% done, secret=%s", (SECRET,))
    RedactingFilter().filter(record)
    assert record.getMessage() == "100% done, secret=[REDACTED]"
    record = make_record("rate 50% of %(x)s", None)
    RedactingFilter().filter(record)  # no args: the text is left alone and must not be %-formatted
    assert record.getMessage() == "rate 50% of %(x)s"


def test_filter_survives_a_malformed_format_string(
    captured: tuple[logging.Logger, io.StringIO], capsys: pytest.CaptureFixture[str]
) -> None:
    logger, stream = captured
    logger.info("count %d and secret=%s", "not-a-number", SECRET)
    logger.info("only one placeholder %s", SECRET, "extra-argument")
    out = stream.getvalue()
    assert SECRET not in out
    assert "Logging error" not in capsys.readouterr().err
    assert "count %d and secret=[REDACTED]" in out
    assert "only one placeholder" in out


def test_filter_survives_unprintable_objects() -> None:
    class Bad:
        def __str__(self) -> str:
            raise RuntimeError("no str")

        def __repr__(self) -> str:
            raise RuntimeError("no repr")

    record = make_record("value %s", (Bad(),))
    assert RedactingFilter().filter(record) is True
    assert "unprintable" in record.getMessage()
    record = make_record(Bad(), ("x",))
    assert RedactingFilter().filter(record) is True
    assert "unprintable" in record.getMessage()


def test_filter_scrubs_exception_text_from_exc_info(
    captured: tuple[logging.Logger, io.StringIO],
) -> None:
    logger, stream = captured
    try:
        try:
            raise ValueError(f"bad secret={SECRET}")
        except ValueError as inner:
            raise RuntimeError(f"wrapped ee{SECRET}{DOMAIN_HEX} Bearer abc.def") from inner
    except RuntimeError:
        logger.exception("sync failed")
    out = stream.getvalue()
    assert out.startswith("ERROR sync failed\nTraceback (most recent call last):")
    assert SECRET not in out
    assert DOMAIN_HEX not in out
    assert "abc.def" not in out
    assert "RuntimeError: wrapped [REDACTED]" in out
    assert "ValueError: bad secret=[REDACTED]" in out
    assert "The above exception was the direct cause" in out


def test_filter_clears_raw_exc_info_so_no_formatter_can_render_it() -> None:
    try:
        raise ValueError(f"secret={SECRET}")
    except ValueError:
        import sys

        record = make_record("boom", None, exc_info=sys.exc_info())
    RedactingFilter().filter(record)
    assert record.exc_info is None
    assert record.exc_text is not None
    assert SECRET not in record.exc_text
    assert "ValueError: secret=[REDACTED]" in record.exc_text
    # a custom formatter that renders exc_info itself finds nothing raw to render
    assert logging.Formatter().format(record).count(SECRET) == 0


def test_filter_scrubs_a_precomputed_exc_text() -> None:
    record = make_record("boom")
    record.exc_text = f"Traceback...\nValueError: secret={SECRET}"
    RedactingFilter().filter(record)
    assert record.exc_text == "Traceback...\nValueError: secret=[REDACTED]"


def test_filter_replaces_a_stale_cached_exc_text_with_the_redacted_rendering() -> None:
    import sys

    try:
        raise ValueError(f"secret={SECRET}")
    except ValueError:
        record = make_record("boom", None, exc_info=sys.exc_info())
    # another (unfiltered) handler formatted the record first and cached the raw traceback
    logging.Formatter().format(record)
    assert SECRET in (record.exc_text or "")
    RedactingFilter().filter(record)
    assert record.exc_text is not None
    assert SECRET not in record.exc_text


def test_filter_survives_a_garbage_exc_info() -> None:
    record = make_record("boom", None, exc_info=("not", "an", f"exc_info secret={SECRET}"))
    assert RedactingFilter().filter(record) is True
    assert record.exc_info is None
    assert record.exc_text is not None
    assert "could not be rendered" in record.exc_text
    assert SECRET not in record.exc_text


def test_filter_handles_exc_info_without_an_active_exception() -> None:
    record = make_record("no exception", None, exc_info=(None, None, None))
    assert RedactingFilter().filter(record) is True
    assert "NoneType: None" in (record.exc_text or "")


def test_filter_scrubs_stack_info() -> None:
    record = make_record("with stack")
    record.stack_info = f"Stack (most recent call last):\n  File x, secret={SECRET}"
    RedactingFilter().filter(record)
    assert SECRET not in (record.stack_info or "")


def test_filter_never_drops_records(captured: tuple[logging.Logger, io.StringIO]) -> None:
    logger, stream = captured
    logger.info("one")
    logger.warning("two %s", "x")
    assert stream.getvalue() == "INFO one\nWARNING two x\n"
    assert RedactingFilter().filter(make_record("x")) is True


def test_filter_fails_closed_when_redaction_itself_breaks(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(_: str) -> str:
        raise RuntimeError("regex engine exploded")

    monkeypatch.setattr(redact, "redact_text", boom)
    record = make_record(f"secret={SECRET}", ("arg",))
    record.exc_text = f"old {SECRET}"
    record.stack_info = f"stack {SECRET}"
    assert RedactingFilter().filter(record) is True
    assert SECRET not in record.getMessage()
    assert record.getMessage() == "[log record could not be redacted and was suppressed]"
    assert record.exc_info is None
    assert record.exc_text is None
    assert record.stack_info is None


def test_filter_is_visible_to_every_handler_that_shares_the_record() -> None:
    first, second = io.StringIO(), io.StringIO()
    h1, h2 = logging.StreamHandler(first), logging.StreamHandler(second)
    h1.addFilter(RedactingFilter())  # only the first handler is filtered, and runs first
    logger = logging.getLogger("tests.unit.test_redact.shared")
    logger.handlers = [h1, h2]
    logger.propagate = False
    try:
        logger.warning("secret=%s", SECRET)
    finally:
        logger.handlers.clear()
    assert SECRET not in first.getvalue()
    assert SECRET not in second.getvalue()  # the record was scrubbed in place


@given(
    st.text(max_size=100),
    st.lists(st.one_of(st.text(max_size=30), st.integers(), st.none()), max_size=3),
)
@PROP
def test_filter_never_raises_property(msg: str, args: list[Any]) -> None:
    record = make_record(msg, tuple(args) if args else None)
    assert RedactingFilter().filter(record) is True
    assert isinstance(record.getMessage(), str)
