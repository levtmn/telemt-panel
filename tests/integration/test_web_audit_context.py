# ruff: noqa: F811  (imported fixtures are used as parameters)
"""Audit rows written by domain code during a request carry the client IP and request id."""

from __future__ import annotations

import re

from fastapi.responses import PlainTextResponse

from mtpanel.db.engine import write_tx
from mtpanel.domain import audit
from mtpanel.web.deps import Sessionmaker
from tests.unit.test_web_harness import (
    ALLOWED_IP,
    WebEnv,
    add_route,
    fast_argon2,  # noqa: F401  (autouse fixture)
    logged_in,
    web_env,  # noqa: F401  (fixture)
)


async def test_domain_audit_rows_get_client_ip_and_request_id(web_env: WebEnv) -> None:
    async def probe(sm: Sessionmaker) -> PlainTextResponse:
        async with write_tx(sm) as session:
            await audit.record(session, actor="cli", action="test.context")
            await audit.record(
                session, actor="cli", action="test.explicit", ip="203.0.113.9", request_id="mine"
            )
        return PlainTextResponse("ok")

    add_route(web_env, "/__audit_probe", probe, ["GET"])
    async with logged_in(web_env) as client:
        response = await client.get("/__audit_probe")
    assert response.status_code == 200
    (implicit,) = await web_env.audit("test.context")
    assert implicit.ip == ALLOWED_IP
    assert implicit.request_id is not None
    assert re.fullmatch(r"[0-9a-f]{16}", implicit.request_id)
    (explicit,) = await web_env.audit("test.explicit")
    assert (explicit.ip, explicit.request_id) == ("203.0.113.9", "mine")


async def test_each_request_gets_its_own_request_id(web_env: WebEnv) -> None:
    async def probe(sm: Sessionmaker) -> PlainTextResponse:
        async with write_tx(sm) as session:
            await audit.record(session, actor="cli", action="test.each")
        return PlainTextResponse("ok")

    add_route(web_env, "/__audit_probe", probe, ["GET"])
    async with logged_in(web_env) as client:
        await client.get("/__audit_probe")
        await client.get("/__audit_probe")
    rows = await web_env.audit("test.each")
    assert len(rows) == 2
    assert rows[0].request_id != rows[1].request_id


async def test_context_does_not_leak_after_the_request(web_env: WebEnv) -> None:
    async def probe() -> PlainTextResponse:
        assert audit.current_audit_context() is not None
        return PlainTextResponse("ok")

    add_route(web_env, "/__audit_probe", probe, ["GET"])
    async with logged_in(web_env) as client:
        assert (await client.get("/__audit_probe")).status_code == 200
    assert audit.current_audit_context() is None
