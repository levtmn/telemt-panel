"""No secret reaches a log line, a ``last_poll_error``, the settings JSON or any stored text.

The planted values are obviously fake: two API auth headers (current and previous), the 32-hex
secrets of the users (the fake telemt puts them into ``ee`` links, which the full poll parses) and
hostile error texts from the nodes. Everything the pollers write and log is scanned for them.
"""

from __future__ import annotations

import logging
from typing import Any

import pytest
from sqlalchemy import text

from mtpanel.db.engine import write_tx
from mtpanel.domain import nodes as nodes_domain
from tests.integration.fake_telemt import state as fake_state
from tests.integration.worker_poller.support import Fleet

AUTH_NEW = "fake-auth-PLANTED-NEW-HEADER-1234"
AUTH_OLD = "fake-auth-PLANTED-OLD-HEADER-5678"
USER_SECRETS = {
    "alice": "a1a2a3a4a5a6a7a8a9aaabacadaeafa0",
    "bob": "b1b2b3b4b5b6b7b8b9babbbcbdbebfb0",
    "erin": "e1e2e3e4e5e6e7e8e9eaebecedeeefe0",
}
NODE_ONLY_SECRET = "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf"
NEEDLES = [AUTH_NEW, AUTH_OLD, NODE_ONLY_SECRET, *USER_SECRETS.values()]
HOSTILE = f"Authorization: {AUTH_OLD} secret={NODE_ONLY_SECRET} ee{USER_SECRETS['alice']}"


async def planted_world(fleet: Fleet) -> None:
    await fleet.add_node("node-a", auth_header=AUTH_OLD)
    await fleet.add_node("node-b", auth_header=AUTH_NEW)
    async with write_tx(
        fleet.sm
    ) as session:  # node-a: rotation in progress (new current, old prev)
        await nodes_domain.set_api_auth(
            session, fleet.node_ids["node-a"], AUTH_NEW, box=fleet.box, actor="admin:1"
        )
    for name, secret in USER_SECRETS.items():
        await fleet.add_user(name, secret=secret)
    # the node holds another secret for erin: a secret_mismatch, and one user the panel lacks
    fleet.nodes["node-b"].state.edit_user("erin", secret=NODE_ONLY_SECRET)
    fleet.nodes["node-a"].state.add_user("stranger", NODE_ONLY_SECRET)
    for name in ("node-a", "node-b"):
        fleet.nodes[name].state.set_active_ips("alice", ["203.0.113.5"])


async def stored_text(fleet: Fleet) -> str:
    """Every table except ``users`` (which legitimately holds the secrets), as one string."""
    parts: list[str] = []
    async with fleet.sm() as session:
        names = (
            await session.execute(
                text("SELECT name FROM sqlite_master WHERE type = 'table' AND name != 'users'")
            )
        ).scalars()
        for name in list(names):
            rows = await session.execute(text(f"SELECT * FROM {name}"))
            parts.append(repr([tuple(row) for row in rows]))
    return "\n".join(parts)


def assert_clean(blob: str) -> None:
    for needle in NEEDLES:
        assert needle not in blob, needle[:12]


async def test_nothing_secret_is_logged_or_stored_whatever_goes_wrong(
    fleet: Fleet, caplog: pytest.LogCaptureFixture
) -> None:
    await planted_world(fleet)
    caplog.set_level(logging.DEBUG)
    fast, full = fleet.fast(), fleet.full()
    reports: list[Any] = []

    reports.append(await fast.run_tick())  # a normal tick (node-a answers with the old header)
    reports.append(await full.run_round())  # a normal round: classification with a mismatch
    plans = [
        lambda f: f.http_error(500, "internal_error", HOSTILE),
        lambda f: f.http_error(500, USER_SECRETS["bob"]),  # a secret-shaped "code"
        lambda f: f.http_error(403, "forbidden", HOSTILE),
        lambda f: f.raw_response(500, HOSTILE.encode()),
        lambda f: f.raw_response(200, HOSTILE.encode()),
        lambda f: f.truncated_json(),
        lambda f: f.unauthorized(),
        lambda f: f.down(),
        lambda f: f.hang(),
    ]
    fast_short, full_short = fleet.fast(node_timeout_s=0.2), fleet.full(node_timeout_s=0.2)
    for plan in plans:
        for node in fleet.nodes.values():
            node.failures.clear()
            plan(node.failures)
        fleet.clock.advance(60)
        reports.append(await fast_short.run_tick())
        reports.append(await full_short.run_round())
    for node in fleet.nodes.values():
        node.failures.clear()
    fleet.clock.advance(60)
    reports.append(await fast.run_tick())

    assert_clean(caplog.text)
    assert_clean(await stored_text(fleet))
    assert_clean(repr(reports))
    assert_clean(repr(vars(fleet.pool)))
    # the stored error texts are tokens only
    for name in ("node-a", "node-b"):
        error = (await fleet.node_row(name))["last_poll_error"]
        assert error is None or len(error) < 40


async def test_the_observation_stores_fingerprints_not_secrets(fleet: Fleet) -> None:
    await planted_world(fleet)
    await fleet.full().run_round()
    rows = await fleet.rows(
        "SELECT obs_secret_fp FROM node_user_state WHERE obs_secret_fp IS NOT NULL"
    )
    assert rows
    assert all(len(r["obs_secret_fp"]) == 16 for r in rows)
    assert_clean(await stored_text(fleet))


async def test_a_hostile_version_string_is_stored_sanitised(
    fleet: Fleet, monkeypatch: pytest.MonkeyPatch
) -> None:
    await fleet.add_node("node-a")
    monkeypatch.setattr(fake_state, "TELEMT_VERSION", "3.5.11\n" + "x" * 200)
    await fleet.fast().run_tick()
    version = (await fleet.node_row("node-a"))["telemt_version"]
    assert len(version) == 64
    assert "\n" not in version
