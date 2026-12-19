# ruff: noqa: F811
"""Review tests of the unknown-user commands: gates at execution time, forged mailbox rows."""

from __future__ import annotations

import json

import pytest
from sqlalchemy import select, update

from mtpanel.db.engine import write_tx
from mtpanel.db.models import Node, Setting
from mtpanel.domain.reconcile_ops import COMMAND_PREFIX, _command_key, list_commands
from mtpanel.domain.restore import SAFE_MODE_KEY
from mtpanel.domain.sync_queue import GLOBAL_PAUSE_KEY
from tests.unit.test_node_mode_support import NOW, SECRET_A, put_setting
from tests.unit.test_reconcile_ops_exec import STRANGER_SECRET, Env, env  # noqa: F401


async def _arm(env: Env) -> None:
    env.fake.state.add_user("stranger", STRANGER_SECRET)
    env.fake.state.add_user("bystander", SECRET_A)  # telemt refuses to delete its last user
    await env.request_delete("stranger")


@pytest.mark.parametrize(
    ("setting", "value"),
    [(GLOBAL_PAUSE_KEY, True), (SAFE_MODE_KEY, {"on": True, "since": NOW})],
)
async def test_delete_is_refused_while_a_global_gate_is_closed(
    env: Env, setting: str, value: object
) -> None:
    await _arm(env)
    async with write_tx(env.sm) as s:
        await put_setting(s, setting, value)
    outcome = await env.run()
    assert [o[:2] for o in outcome] == [("delete", "failed")]
    assert await env.mutations() == []
    assert "stranger" in env.fake.state.usernames


@pytest.mark.parametrize("status", ["paused", "error", "provisioning", "removed"])
async def test_delete_is_refused_for_a_node_that_is_not_active(env: Env, status: str) -> None:
    await _arm(env)
    async with write_tx(env.sm) as s:
        await s.execute(update(Node).where(Node.id == env.node_id).values(status=status))
    assert (await env.run())[0][1] == "failed"
    assert await env.mutations() == []


async def test_a_replayed_command_is_not_executed_twice(env: Env) -> None:
    await _arm(env)
    assert (await env.run())[0][:2] == ("delete", "done")
    env.fake.state.add_user("stranger", STRANGER_SECRET)  # it came back; nobody asked again
    assert await env.run() == []
    assert "stranger" in env.fake.state.usernames


async def test_a_forged_row_with_a_mismatching_key_is_ignored(env: Env) -> None:
    """A mailbox row must be exactly what request_delete would have written."""
    env.fake.state.add_user("victim", STRANGER_SECRET)
    body = {"kind": "delete", "username": "victim", "state": "pending", "at": NOW, "by": "x"}
    forged = f"{COMMAND_PREFIX}{env.node_id}.delete.{'0' * 16}"
    async with write_tx(env.sm) as s:
        await put_setting(s, forged, body)
    assert await env.run() == []
    assert "victim" in env.fake.state.usernames
    async with env.sm() as s:
        assert await list_commands(s) == []


async def test_a_row_whose_body_kind_differs_from_its_key_is_ignored(env: Env) -> None:
    env.fake.state.add_user("victim", STRANGER_SECRET)
    key = _command_key(env.node_id, "accept", "victim")
    body = {"kind": "delete", "username": "victim", "state": "pending", "at": NOW, "by": "x"}
    async with write_tx(env.sm) as s:
        await put_setting(s, key, body)
    assert await env.run() == []


@pytest.mark.parametrize("name", ["../etc", "a/b", "x\n", "..", "a b", ""])
async def test_a_row_with_an_unsupported_name_is_ignored(env: Env, name: str) -> None:
    key = _command_key(env.node_id, "delete", name)
    body = {"kind": "delete", "username": name, "state": "pending", "at": NOW, "by": "x"}
    async with write_tx(env.sm) as s:
        await put_setting(s, key, body)
    assert await env.run() == []
    assert await env.mutations() == []


async def test_a_well_formed_row_still_works(env: Env) -> None:
    key = _command_key(env.node_id, "delete", "stranger")
    env.fake.state.add_user("stranger", STRANGER_SECRET)
    env.fake.state.add_user("bystander", SECRET_A)
    body = {"kind": "delete", "username": "stranger", "state": "pending", "at": NOW, "by": "cli"}
    async with write_tx(env.sm) as s:
        await put_setting(s, key, body)
        raw = await s.scalar(select(Setting.value_json).where(Setting.key == key))
    assert json.loads(raw or "{}")["kind"] == "delete"
    assert (await env.run())[0][:2] == ("delete", "done")
