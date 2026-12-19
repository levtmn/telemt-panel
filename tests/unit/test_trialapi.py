"""T16: the trial API app: the two endpoint pairs, the peer allowlist, limits of the request."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from starlette.applications import Starlette

from mtpanel.config import Settings
from mtpanel.db.engine import write_tx
from mtpanel.db.models import Notification, Trial, TrialCode, User
from mtpanel.timeutil import FakeClock
from mtpanel.trialapi import MAX_BODY_BYTES, create_app
from mtpanel.trialapi.app import peer_allowed
from tests.unit.trial_support import (
    BOX,
    EMAIL,
    NOW,
    code_mails,
    code_of,
    managed_node,
    trial_settings,
)

FRONT = ("10.99.0.222", 40000)
BAD = {"ok": False, "error": "Некорректный запрос"}


def client_for(
    app: Starlette, peer: tuple[str, int] | None = FRONT, **kw: Any
) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, client=peer), base_url="http://trial", **kw
    )


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock(NOW)


@pytest.fixture
async def setup(
    sessionmaker: async_sessionmaker[AsyncSession], tmp_path: Path, clock: FakeClock
) -> tuple[Starlette, Settings]:
    settings = trial_settings(tmp_path)
    async with write_tx(sessionmaker) as session:
        await managed_node(session)
    app = create_app(settings, clock=clock, sessionmaker=sessionmaker, box=BOX)
    return app, settings


async def post(
    app: Starlette, path: str, body: object, *, peer: tuple[str, int] | None = FRONT, **kw: Any
) -> httpx.Response:
    async with client_for(app, peer) as client:
        return await client.post(path, json=body, **kw)


async def last_code(sessionmaker: async_sessionmaker[AsyncSession]) -> str:
    async with sessionmaker() as session:
        return code_of((await code_mails(session))[-1])


# --- the happy path, both spellings -----------------------------------------------------------


@pytest.mark.parametrize(
    ("req", "ver"), [("/api/trial/request", "/api/trial/verify"), ("/request", "/verify")]
)
async def test_request_then_verify_gives_the_links_json(
    setup: tuple[Starlette, Settings],
    sessionmaker: async_sessionmaker[AsyncSession],
    req: str,
    ver: str,
) -> None:
    app, _ = setup
    response = await post(app, req, {"email": EMAIL, "consent": True, "website": ""})
    assert (response.status_code, response.json()) == (200, {"ok": True})
    code = await last_code(sessionmaker)
    done = await post(app, ver, {"email": EMAIL, "code": code})
    assert done.status_code == 200
    body = done.json()
    assert set(body) == {"ok", "link", "expires", "until"}
    assert body["ok"] is True
    assert body["link"].startswith("tg://proxy?")
    assert body["expires"] == "2026-09-22T14:13:20Z"  # NOW + 24 h, RFC 3339 UTC
    assert body["until"] == "22.09.2026 17:13 МСК"
    assert done.headers["content-type"].startswith("application/json")
    async with sessionmaker() as session:
        assert await session.scalar(select(func.count()).select_from(User)) == 1


async def test_a_second_verify_with_the_same_address_is_the_409(
    setup: tuple[Starlette, Settings], sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    app, _ = setup
    await post(app, "/request", {"email": EMAIL, "consent": True})
    code = await last_code(sessionmaker)
    await post(app, "/verify", {"email": EMAIL, "code": code})
    again = await post(app, "/verify", {"email": EMAIL, "code": code})
    assert (again.status_code, again.json()) == (
        409,
        {"ok": False, "error": "Бесплатный тест для этого адреса уже был выдан"},
    )


async def test_the_honeypot_answers_ok_and_sends_nothing(
    setup: tuple[Starlette, Settings], sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    app, _ = setup
    for filled in ("http://spam.example", "x", 1, True):
        response = await post(
            app, "/api/trial/request", {"email": EMAIL, "consent": True, "website": filled}
        )
        assert (response.status_code, response.json()) == (200, {"ok": True})
    async with sessionmaker() as session:
        assert await session.scalar(select(func.count()).select_from(Notification)) == 0
        assert await session.scalar(select(func.count()).select_from(TrialCode)) == 0


@pytest.mark.parametrize(
    ("body", "status", "error"),
    [
        ({"email": EMAIL}, 400, "Нужно согласие на обработку email"),
        ({"email": EMAIL, "consent": False}, 400, "Нужно согласие на обработку email"),
        ({"email": "nope", "consent": True}, 400, "Проверьте адрес электронной почты"),
        ({"consent": True}, 400, "Проверьте адрес электронной почты"),
        (
            {"email": "a@mailinator.com", "consent": True},
            400,
            "Временные почтовые ящики не поддерживаются — укажите постоянный адрес",
        ),
    ],
)
async def test_request_errors_use_the_old_texts(
    setup: tuple[Starlette, Settings], body: dict[str, object], status: int, error: str
) -> None:
    app, _ = setup
    response = await post(app, "/request", body)
    assert (response.status_code, response.json()) == (status, {"ok": False, "error": error})


async def test_the_limits_come_through_as_429(
    setup: tuple[Starlette, Settings], clock: FakeClock
) -> None:
    app, _ = setup
    ok = await post(app, "/request", {"email": EMAIL, "consent": True})
    assert ok.status_code == 200
    clock.advance(59)
    cooldown = await post(app, "/request", {"email": EMAIL, "consent": True})
    assert (cooldown.status_code, cooldown.json()["error"]) == (
        429,
        "Код уже отправлен. Повторно — через минуту.",
    )
    clock.advance(1)
    assert (await post(app, "/request", {"email": EMAIL, "consent": True})).status_code == 200


@pytest.mark.parametrize(
    ("body", "status", "error"),
    [
        ({"email": EMAIL, "code": "12"}, 400, "Введите 6-значный код из письма"),
        ({"email": EMAIL}, 400, "Введите 6-значный код из письма"),
        (
            {"email": EMAIL, "code": "123456"},
            400,
            "Код истёк или не запрашивался — запросите новый",
        ),
    ],
)
async def test_verify_errors_use_the_old_texts(
    setup: tuple[Starlette, Settings], body: dict[str, object], status: int, error: str
) -> None:
    app, _ = setup
    response = await post(app, "/verify", body)
    assert (response.status_code, response.json()) == (status, {"ok": False, "error": error})


async def test_a_wrong_code_counts_down_the_attempts(
    setup: tuple[Starlette, Settings], sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    app, _ = setup
    await post(app, "/request", {"email": EMAIL, "consent": True})
    code = await last_code(sessionmaker)
    wrong = "000000" if code != "000000" else "111111"
    response = await post(app, "/verify", {"email": EMAIL, "code": wrong})
    assert (response.status_code, response.json()) == (
        400,
        {"ok": False, "error": "Неверный код. Осталось попыток: 4"},
    )


async def test_observe_mode_and_a_disabled_feature_answer_502(
    sessionmaker: async_sessionmaker[AsyncSession], tmp_path: Path, clock: FakeClock
) -> None:
    async with write_tx(sessionmaker) as session:
        await managed_node(session, managed=False)
    app = create_app(trial_settings(tmp_path), clock=clock, sessionmaker=sessionmaker, box=BOX)
    response = await post(app, "/request", {"email": EMAIL, "consent": True})
    assert (response.status_code, response.json()["error"]) == (
        502,
        "Не удалось отправить письмо. Попробуйте позже.",
    )
    off = create_app(
        trial_settings(tmp_path, enabled=False), clock=clock, sessionmaker=sessionmaker, box=BOX
    )
    assert (await post(off, "/request", {"email": EMAIL, "consent": True})).status_code == 502


async def test_verify_in_observe_mode_is_the_create_failure(
    sessionmaker: async_sessionmaker[AsyncSession], tmp_path: Path, clock: FakeClock
) -> None:
    from sqlalchemy import update

    from mtpanel.db.models import Node

    settings = trial_settings(tmp_path)
    async with write_tx(sessionmaker) as session:
        await managed_node(session)
    app = create_app(settings, clock=clock, sessionmaker=sessionmaker, box=BOX)
    await post(app, "/request", {"email": EMAIL, "consent": True})
    code = await last_code(sessionmaker)
    async with write_tx(sessionmaker) as session:
        await session.execute(update(Node).values(mode="observe"))
    response = await post(app, "/verify", {"email": EMAIL, "code": code})
    assert (response.status_code, response.json()) == (
        502,
        {"ok": False, "error": "Не удалось создать доступ. Попробуйте ещё раз через минуту."},
    )
    async with sessionmaker() as session:
        assert await session.scalar(select(func.count()).select_from(Trial)) == 0


# --- bad bodies -------------------------------------------------------------------------------


@pytest.mark.parametrize("path", ["/request", "/verify", "/api/trial/request", "/api/trial/verify"])
async def test_malformed_bodies_are_a_400(setup: tuple[Starlette, Settings], path: str) -> None:
    app, _ = setup
    async with client_for(app) as client:
        for kwargs in (
            {"content": b"{not json", "headers": {"content-type": "application/json"}},
            {"content": b"[1, 2]", "headers": {"content-type": "application/json"}},
            {"content": b'"text"', "headers": {"content-type": "application/json"}},
            {"content": b"\xff\xfe", "headers": {"content-type": "application/json"}},
            {"content": b"", "headers": {"content-type": "application/json"}},
            {"content": b'{"email": "a@example.com"}', "headers": {"content-type": "text/plain"}},
            {"data": {"email": "a@example.com"}},  # a form, not JSON
        ):
            response = await client.post(path, **kwargs)
            assert (response.status_code, response.json()) == (400, BAD), kwargs


async def test_the_body_limit_is_4_kb(setup: tuple[Starlette, Settings]) -> None:
    app, _ = setup
    ok_body = json.dumps({"email": EMAIL, "consent": True, "website": ""})
    assert len(ok_body) < MAX_BODY_BYTES
    padded = json.dumps({"email": EMAIL, "consent": True, "pad": "x" * MAX_BODY_BYTES})
    response = await post(
        app, "/request", None, content=padded, headers={"content-type": "application/json"}
    )
    assert response.status_code == 413
    assert response.json()["ok"] is False

    # the streaming case: no Content-Length at all
    async def chunks() -> Any:
        yield b'{"email": "a@example.com", "pad": "'
        yield b"x" * (MAX_BODY_BYTES + 10)
        yield b'"}'

    async with client_for(app) as client:
        streamed = await client.post(
            "/request", content=chunks(), headers={"content-type": "application/json"}
        )
    assert streamed.status_code == 413
    exactly = json.dumps({"email": "a@example.com", "pad": "x" * 100})
    assert (
        await post(
            app, "/request", None, content=exactly, headers={"content-type": "application/json"}
        )
    ).status_code != 413


# --- only the two endpoint pairs --------------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "/", "/docs", "/redoc", "/openapi.json", "/login", "/static/app.css", "/healthz",
        "/api/trial", "/api/trial/", "/api/trial/request/", "/request/", "/api/trial/other",
        "/users", "/metrics", "/api/trial/../login",
    ],
)  # fmt: skip
async def test_every_other_path_is_a_plain_404(
    setup: tuple[Starlette, Settings], path: str
) -> None:
    app, _ = setup
    async with client_for(app) as client:
        for method in ("GET", "POST", "PUT", "DELETE", "HEAD"):
            response = await client.request(method, path)
            assert response.status_code == 404, (method, path)
    assert (await post(app, path, {"email": EMAIL})).text == "Not Found"


@pytest.mark.parametrize("path", ["/request", "/verify", "/api/trial/request", "/api/trial/verify"])
async def test_the_endpoints_take_post_only(setup: tuple[Starlette, Settings], path: str) -> None:
    app, _ = setup
    async with client_for(app) as client:
        for method in ("GET", "PUT", "DELETE", "PATCH", "OPTIONS"):
            assert (await client.request(method, path)).status_code == 404


async def test_the_app_has_exactly_four_routes_and_no_docs() -> None:
    app = create_app(Settings(env="dev"), sessionmaker=None)  # type: ignore[arg-type]
    paths = sorted(getattr(route, "path", "") for route in app.routes)
    assert paths == ["/api/trial/request", "/api/trial/verify", "/request", "/verify"]
    assert not hasattr(app, "openapi_url")


# --- the peer allowlist -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("host", "allowed"),
    [
        ("10.99.0.222", True),
        ("::ffff:10.99.0.222", True),
        ("10.99.0.223", False),
        ("10.99.0.1", False),
        ("127.0.0.1", False),
        ("203.0.113.9", False),
        ("::1", False),
        ("not-an-ip", False),
        ("", False),
        (None, False),
    ],
)
def test_peer_allowed(host: str | None, allowed: bool) -> None:
    nets = Settings(env="dev").trial.allowed_sources
    assert peer_allowed(host, nets) is allowed


async def test_only_the_allowed_peer_is_served_and_xff_is_ignored(
    setup: tuple[Starlette, Settings], sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    app, _ = setup
    body = {"email": EMAIL, "consent": True}
    other = await post(app, "/api/trial/request", body, peer=("203.0.113.9", 5))
    assert (other.status_code, other.text) == (404, "Not Found")
    # a forged X-Forwarded-For (or X-Real-IP / Forwarded) from a foreign peer changes nothing
    forged = await post(
        app,
        "/api/trial/request",
        body,
        peer=("203.0.113.9", 5),
        headers={
            "x-forwarded-for": "10.99.0.222",
            "x-real-ip": "10.99.0.222",
            "forwarded": "for=10.99.0.222",
        },
    )
    assert forged.status_code == 404
    assert (await post(app, "/api/trial/request", body, peer=None)).status_code == 404
    # and the allowed peer is not made foreign by an XFF naming somebody else
    ok = await post(app, "/api/trial/request", body, headers={"x-forwarded-for": "203.0.113.9"})
    assert ok.status_code == 200
    async with sessionmaker() as session:
        assert await session.scalar(select(func.count()).select_from(TrialCode)) == 1


async def test_a_wider_allowlist_and_ipv6_peers(
    sessionmaker: async_sessionmaker[AsyncSession], tmp_path: Path, clock: FakeClock
) -> None:
    settings = trial_settings(tmp_path, allowed_sources=["10.99.0.0/24", "fd00::/8"])
    async with write_tx(sessionmaker) as session:
        await managed_node(session)
    app = create_app(settings, clock=clock, sessionmaker=sessionmaker, box=BOX)
    body = {"email": EMAIL, "consent": True}
    assert (await post(app, "/request", body, peer=("10.99.0.77", 1))).status_code == 200
    assert (
        await post(app, "/request", {**body, "email": "b@example.com"}, peer=("fd00::5", 1))
    ).status_code == 200
    assert (await post(app, "/request", body, peer=("fe80::1", 1))).status_code == 404


# --- hygiene ----------------------------------------------------------------------------------


async def test_responses_carry_the_security_headers_and_never_a_cookie(
    setup: tuple[Starlette, Settings],
) -> None:
    app, _ = setup
    ok = await post(app, "/request", {"email": EMAIL, "consent": True}, headers={"cookie": "a=b"})
    missing = await post(app, "/nothing", {})
    for response in (ok, missing):
        headers = response.headers
        assert headers["cache-control"] == "no-store"
        assert headers["x-content-type-options"] == "nosniff"
        assert headers["x-frame-options"] == "DENY"
        assert headers["content-security-policy"].startswith("default-src 'none'")
        assert headers["referrer-policy"] == "no-referrer"
        assert "set-cookie" not in headers
        assert "server" not in headers


async def test_an_internal_failure_is_a_502_without_details(
    sessionmaker: async_sessionmaker[AsyncSession],
    tmp_path: Path,
    clock: FakeClock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    settings = trial_settings(tmp_path)
    broken: Any = object()  # not a sessionmaker: every database call raises
    app = create_app(settings, clock=clock, sessionmaker=broken, box=BOX)
    caplog.set_level("INFO", logger="mtpanel")
    response = await post(app, "/request", {"email": EMAIL, "consent": True})
    assert (response.status_code, response.json()["error"]) == (
        502,
        "Не удалось отправить письмо. Попробуйте позже.",
    )
    verify = await post(app, "/verify", {"email": EMAIL, "code": "123456"})
    assert verify.status_code == 502
    assert EMAIL.lower() not in caplog.text.lower()
    assert "123456" not in caplog.text
    assert "request failed (" in caplog.text
