# ruff: noqa: F401, F811  (fixtures are imported and used as parameters)
"""Secrets never leave the client except on the wire: not in an exception, a repr, a log record or
captured output, whatever the node answers (design 11.5, CONTRIBUTING.md ground rules).

The scenarios make a node (or a failure rule) put every kind of secret into its answers, run every
client method, and then scan all the text that came out.
"""

from __future__ import annotations

import logging
import traceback
from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from mtpanel.redact import redact_text
from mtpanel.telemt import TelemtClient, TelemtError, UserLimits
from tests.integration.fake_telemt import SECRET_A, SECRET_B, SECRET_C
from tests.integration.fake_telemt.fixtures import fake_clock, fake_node
from tests.integration.fake_telemt.node import FakeNode

Factory = Callable[..., FakeNode]

AUTH = "fake-auth-secret-leak-test-1"
AUTH_PREV = "fake-auth-secret-leak-test-0"
UPSTREAM_PW = "fake-upstream-password-zz"
TLS_HEX = "746c732e6578616d706c652e636f6d"
EE_LINK_A = f"tg://proxy?server=203.0.113.10&port=443&secret=ee{SECRET_A}{TLS_HEX}"
FORBIDDEN = (
    SECRET_A,
    SECRET_B,
    SECRET_C,
    SECRET_A.upper(),
    f"ee{SECRET_A}",
    EE_LINK_A,
    "tg://proxy",
    AUTH,
    AUTH_PREV,
    UPSTREAM_PW,
)
LEAK = f"{SECRET_A} {SECRET_B} {EE_LINK_A} {AUTH} {AUTH_PREV} {UPSTREAM_PW}"


def texts_of(error: BaseException) -> list[str]:
    """Every string an exception can show: message, repr, args, attributes, the full traceback and
    every chained exception."""
    out = [
        str(error),
        repr(error),
        repr(error.args),
        repr(getattr(error, "__dict__", {})),
        "".join(traceback.format_exception(error)),
    ]
    for chained in (error.__cause__, error.__context__):
        if chained is not None:
            out.extend(texts_of(chained))
    return out


def assert_clean(*texts: str) -> None:
    for text in texts:
        for fragment in FORBIDDEN:
            assert fragment not in text, f"{fragment[:12]}... leaked into: {text[:200]}"


async def attempt(call: Callable[[], Awaitable[Any]]) -> TelemtError | None:
    """Run a client call; its TelemtError (or None when it succeeded)."""
    try:
        await call()
    except TelemtError as error:
        return error
    return None


def make_node(fake_node: Factory) -> FakeNode:
    node = fake_node(
        "node-a",
        auth_header=AUTH,
        initial_users={"alice": SECRET_A, "bob": SECRET_B},
        tls_domain="tls.example.com",
    )
    node.state.set_config_section(
        "upstreams", [{"type": "socks5", "address": "10.0.0.1:1080", "password": UPSTREAM_PW}]
    )
    return node


def all_calls(client: TelemtClient) -> list[tuple[str, Callable[[], Awaitable[Any]]]]:
    return [
        ("users", lambda: client.users()),
        ("user", lambda: client.user("alice")),
        ("create_user", lambda: client.create_user("carol", SECRET_C, expiration=1792270740)),
        (
            "create_user limits",
            lambda: client.create_user("dave", SECRET_C, limits=UserLimits(user_ad_tag=SECRET_B)),
        ),
        ("patch secret", lambda: client.patch_user("alice", {"secret": SECRET_C})),
        ("patch ad tag", lambda: client.patch_user("alice", {"user_ad_tag": SECRET_B})),
        ("enable", lambda: client.enable_user("alice")),
        ("disable", lambda: client.disable_user("alice")),
        ("delete", lambda: client.delete_user("bob")),
        ("active_ips", lambda: client.active_ips()),
        ("health", lambda: client.health()),
        ("ready", lambda: client.ready()),
        ("system_info", lambda: client.system_info()),
        ("stats_summary", lambda: client.stats_summary()),
        ("config_domains", lambda: client.config_domains()),
        ("security_posture", lambda: client.security_posture()),
    ]


HOSTILE_RULES: list[tuple[str, Callable[[Any], object]]] = [
    ("500 with secrets in the message", lambda f: f.http_error(500, "internal_error", LEAK)),
    ("400 with secrets in the message", lambda f: f.http_error(400, "bad_request", LEAK)),
    ("404 with secrets", lambda f: f.http_error(404, "not_found", LEAK)),
    ("409 with secrets", lambda f: f.http_error(409, "user_exists", LEAK)),
    ("401 with secrets", lambda f: f.http_error(401, "unauthorized", LEAK)),
    ("secret as the error code", lambda f: f.http_error(500, SECRET_A, "x")),
    # a secret that starts with a letter is a well-formed lowercase token for the code pattern
    ("letter-first secret as the error code", lambda f: f.http_error(500, SECRET_B, "x")),
    (
        "ee link head as the error code",
        lambda f: f.http_error(409, f"ee{SECRET_B}{TLS_HEX}"[:64], "x"),
    ),
    ("secret inside a longer error code", lambda f: f.http_error(400, f"bad_{SECRET_B}", "x")),
    ("html page with secrets", lambda f: f.raw_response(502, f"<p>{LEAK}</p>".encode())),
    ("200 text with secrets", lambda f: f.raw_response(200, LEAK.encode())),
    (
        "200 json with secrets",
        lambda f: f.raw_response(200, f'["{LEAK}"]'.encode(), "application/json"),
    ),
    ("truncated answer", lambda f: f.truncated_json(keep=300)),
    ("answer cut at 3 bytes", lambda f: f.truncated_json(keep=3)),
    ("wrong shape: no data", lambda f: f.wrong_shape("data")),
    ("wrong shape: ok false", lambda f: f.wrong_shape("ok")),
    ("reset while reading", lambda f: f.reset_mid_body()),
    ("drop after the request was applied", lambda f: f.drop(when="after")),
    ("down", lambda f: f.down()),
    (
        "redirect carrying the secret",
        lambda f: f.redirect(f"http://198.51.100.7/?secret={SECRET_A}"),
    ),
]


@pytest.mark.parametrize(("name", "inject"), HOSTILE_RULES, ids=[n for n, _ in HOSTILE_RULES])
async def test_no_hostile_answer_puts_a_secret_into_an_error(
    fake_node: Factory, name: str, inject: Callable[[Any], object]
) -> None:
    node = make_node(fake_node)
    inject(node.failures)
    client = node.client(auth_header=AUTH, auth_header_prev=AUTH_PREV)
    failures = 0
    for call_name, call in all_calls(client):
        error = await attempt(call)
        if error is None:
            continue
        failures += 1
        assert_clean(*texts_of(error))
        assert redact_text(str(error)) == str(error), (call_name, str(error))
        assert error.__cause__ is None
        assert error.__context__ is None
    assert failures > 0
    assert_clean(repr(client), str(client))


async def test_a_schema_mismatch_that_contains_secrets_is_reported_without_them(
    fake_node: Factory,
) -> None:
    node = make_node(fake_node)
    # Corrupt the fake's state so that answers carry secrets in places the models reject.
    node.state._users["alice"].total_octets = SECRET_A  # type: ignore[assignment]
    node.state.link_hosts = (SECRET_B,)
    client = node.client(auth_header=AUTH)
    with pytest.raises(TelemtError) as caught:
        await client.users()
    assert caught.value.kind == "server"
    assert "total_octets" in str(caught.value)
    assert_clean(*texts_of(caught.value))
    with pytest.raises(TelemtError) as one:
        await client.user("alice")
    assert_clean(*texts_of(one.value))


async def test_replies_and_models_do_not_show_secrets_in_repr_or_str(fake_node: Factory) -> None:
    node = make_node(fake_node)
    client = node.client(auth_header=AUTH)
    node.state.set_active_ips("alice", ["203.0.113.5"])
    created = await client.create_user("carol", SECRET_C)
    listing = await client.users()
    single = await client.user("alice")
    patched = await client.patch_user("alice", {"secret": SECRET_B})
    config = await client.config_domains()
    objects: list[object] = [created, listing, single, patched, config]
    objects += [created.data, *listing.data, patched.data, patched.data.links]
    objects += [u.links.tls_domains for u in listing.data]
    for obj in objects:
        assert_clean(repr(obj), str(obj))
    # the data is still there for the code that needs it ...
    assert single is not None
    assert single.data.observed_secret() == SECRET_A
    assert patched.data.observed_secret() == SECRET_B
    # ... and serialising without the links is the supported way to log a user
    dumped = single.data.model_dump(exclude={"links"})
    assert_clean(str(dumped))


async def test_logs_and_output_stay_clean_through_a_whole_session(
    fake_node: Factory, caplog: pytest.LogCaptureFixture, capsys: pytest.CaptureFixture[str]
) -> None:
    logging.getLogger().setLevel(logging.DEBUG)
    caplog.set_level(logging.DEBUG)
    node = make_node(fake_node)
    client = node.client(auth_header=AUTH, auth_header_prev=AUTH_PREV)
    node.state.set_auth_header(
        AUTH_PREV
    )  # the node still has the previous value: a WARNING is logged
    await client.create_user("carol", SECRET_C, expiration=1792270740)
    await client.patch_user("carol", {"secret": SECRET_B, "enabled": False})
    await client.users()
    node.failures.http_error(500, "internal_error", LEAK, times=1)
    node.failures.truncated_json(endpoint="GET /v1/user*", times=1)
    node.failures.reset_mid_body(endpoint="GET /v1/system/info", times=1)
    node.failures.drop(endpoint="GET /v1/health", times=1)
    for call in (
        lambda: client.disable_user("carol"),
        lambda: client.users(),
        lambda: client.system_info(),
        lambda: client.health(),
    ):
        with pytest.raises(TelemtError):
            await call()
    await client.delete_user("carol")
    await client.delete_user("carol")
    out = capsys.readouterr()
    assert_clean(caplog.text, out.out, out.err)
    assert any(r.name == "mtpanel.telemt.client" for r in caplog.records)  # capture worked
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1
    assert "previous Authorization" in warnings[0].getMessage()


async def test_the_records_of_the_fake_are_the_only_place_a_secret_is_kept(
    fake_node: Factory,
) -> None:
    node = make_node(fake_node)
    client = node.client(auth_header=AUTH)
    await client.create_user("carol", SECRET_C)
    # (the fake's request log holds the payload so tests can assert on it; the client keeps none)
    assert node.requests[0].json["secret"] == SECRET_C
    assert_clean(repr(client), str(vars(client).keys()))
    assert SECRET_C not in repr(vars(client))
    assert AUTH not in repr({k: v for k, v in vars(client).items() if k != "_auth_header"})


async def test_validation_errors_of_the_client_itself_do_not_echo_secrets(
    fake_node: Factory,
) -> None:
    node = make_node(fake_node)
    client = node.client(auth_header=AUTH)
    bad_secret = SECRET_A[:-1] + "x"
    calls: tuple[Callable[[], Awaitable[object]], ...] = (
        lambda: client.create_user("carol", bad_secret),
        lambda: client.patch_user("alice", {"secret": bad_secret}),
        lambda: client.patch_user("alice", {"user_ad_tag": bad_secret}),
        lambda: client.create_user(f"x/{SECRET_A}", SECRET_B),
        lambda: client.user(f"../{SECRET_A}"),
    )
    for call in calls:
        with pytest.raises(ValueError) as caught:  # noqa: PT011
            await call()
        assert_clean(*texts_of(caught.value))
        assert bad_secret not in "".join(texts_of(caught.value))
    assert node.requests == []


def test_constructor_errors_do_not_echo_credentials() -> None:
    cases: tuple[dict[str, str | None], ...] = (
        {"base_url": f"http://admin:{AUTH}@node-a.test:9091", "auth_header": AUTH},
        {"base_url": "http://node-a.test:9091", "auth_header": AUTH + "\n"},
        {
            "base_url": "http://node-a.test:9091",
            "auth_header": AUTH,
            "auth_header_prev": AUTH + "\r",
        },
        {"base_url": "http://node-a.test:9091", "auth_header": None, "auth_header_prev": AUTH_PREV},
    )
    for kwargs in cases:
        base_url = kwargs["base_url"]
        assert base_url is not None
        with pytest.raises(ValueError) as caught:  # noqa: PT011
            TelemtClient(
                base_url,
                kwargs["auth_header"],
                auth_header_prev=kwargs.get("auth_header_prev"),
            )
        assert_clean(*texts_of(caught.value))
        assert AUTH not in "".join(texts_of(caught.value)).replace("\n", "")
