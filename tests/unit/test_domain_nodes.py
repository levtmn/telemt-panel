"""``domain.nodes``: registry validation, the API credential and the sync rows."""

from __future__ import annotations

import dataclasses
import json
import logging
from typing import Any

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from mtpanel.config import Net, Settings
from mtpanel.crypto import CryptoError
from mtpanel.db.models import Node, NodeUserState, User
from mtpanel.domain import nodes, users
from mtpanel.domain.errors import Conflict, NotFound, ValidationError
from mtpanel.timeutil import FakeClock
from tests.unit.test_domain_support import (
    ACTOR,
    START,
    QueryCounter,
    audit_rows,
    audit_text,
    make_box,
    make_clock,
    make_node,
    make_plan,
    make_settings,
    make_user,
)

PLAINTEXT = "Zk3-obviously-fake-auth-header-1"
OLD_PLAINTEXT = "Qm9-obviously-fake-old-header-2"


async def create(session: AsyncSession, **overrides: Any) -> nodes.NodeRow:
    params: dict[str, Any] = {
        "name": "node-a",
        "public_ipv4": "8.8.8.8",
        "awg_ip": "10.66.0.11",
        "tls_domain": "www.example.com",
    }
    params.update(overrides)
    return await nodes.create_node(
        session,
        actor=ACTOR,
        settings=params.pop("settings", make_settings()),
        clock=make_clock(),
        **params,
    )


async def remove(session: AsyncSession, node_id: int) -> None:
    await session.execute(text("UPDATE nodes SET status='removed' WHERE id=:i"), {"i": node_id})


# --- create_node ----------------------------------------------------------------------------


async def test_create_node_defaults(session: AsyncSession) -> None:
    clock = make_clock()
    row = await nodes.create_node(
        session,
        actor=ACTOR,
        name="node-a",
        public_ipv4=" 8.8.8.8 ",
        awg_ip="10.66.0.11",
        tls_domain="WWW.Example.com",
        settings=make_settings(),
        clock=clock,
    )
    assert row.id is not None
    assert (row.name, row.status, row.mode, row.layout) == ("node-a", "new", "observe", "managed")
    assert (row.public_ipv4, row.public_ipv6, row.awg_ip) == ("8.8.8.8", None, "10.66.0.11")
    assert (row.listen_port, row.mirror_listen_port, row.api_port, row.ssh_port) == (
        443,
        8443,
        9091,
        22,
    )
    assert (row.ssh_user, row.tls_domain, row.notes) == ("mtpanel", "www.example.com", None)
    assert (row.use_middle_proxy, row.max_connections, row.fast_fail_streak) == (True, 50000, 0)
    assert (row.sync_paused, row.ssh_key_id, row.ssh_host_key) == (False, None, None)
    assert (row.has_api_auth, row.has_api_auth_prev) == (False, False)
    assert row.created_at == row.updated_at == clock.now()
    (audit,) = await audit_rows(session, "node.create")
    assert (audit.actor, audit.entity_type, audit.entity_id) == (ACTOR, "node", row.id)
    diff = json.loads(audit.diff_json or "")
    assert diff["awg_ip"] == "10.66.0.11"
    assert diff["credential"] == "unset"


async def test_create_node_with_every_option(session: AsyncSession) -> None:
    row = await nodes.create_node(
        session,
        actor=ACTOR,
        name="ams_2",
        public_ipv4="1.1.1.1",
        public_ipv6="2606:4700:4700::1111",
        awg_ip="10.66.0.50",
        tls_domain="cdn.example.org",
        listen_port=8444,
        mirror_listen_port=9443,
        api_port=9092,
        ssh_port=2222,
        ssh_user="svc_panel",
        notes="  Амстердам\nрезервная  ",
        layout="legacy",
        settings=make_settings(),
        clock=make_clock(),
    )
    assert row.public_ipv6 == "2606:4700:4700::1111"
    assert (row.listen_port, row.mirror_listen_port, row.api_port, row.ssh_port) == (
        8444,
        9443,
        9092,
        2222,
    )
    assert (row.ssh_user, row.layout, row.notes) == ("svc_panel", "legacy", "Амстердам\nрезервная")


@pytest.mark.parametrize(
    "bad", ["", "Node", "has space", "-x", "_x", "x" * 33, "узел", "a/b", "a.b", None, 5, "a\nb"]
)
async def test_node_name_must_be_a_slug(session: AsyncSession, bad: object) -> None:
    with pytest.raises(ValidationError) as err:
        await create(session, name=bad)
    assert err.value.field == "name"


@pytest.mark.parametrize("good", ["a", "node-1", "n_2", "0day", "x" * 32])
async def test_node_name_accepts_slugs(session: AsyncSession, good: str) -> None:
    assert (await create(session, name=good)).name == good


async def test_node_name_is_stripped_first(session: AsyncSession) -> None:
    assert (await create(session, name="  node-x \n")).name == "node-x"


@pytest.mark.parametrize(
    "bad",
    [
        "10.0.0.1",
        "192.168.1.1",
        "172.16.5.5",
        "127.0.0.1",
        "169.254.1.1",
        "100.64.0.1",  # carrier-grade NAT space is not global
        "0.0.0.0",  # noqa: S104
        "255.255.255.255",
        "224.0.0.1",
        "192.0.2.1",  # documentation range
        "198.18.0.1",  # benchmarking range
        "2001:db8::1",
        "::ffff:8.8.8.8",
        "2606:4700:4700::1111",  # IPv6 in the IPv4 field
        "8.8.8",
        "08.8.8.8",
        "8.8.8.8.8",
        "a.b.c.d",
        "8.8.8.8/32",
        "",
        "  ",
        None,
        8,
    ],
)
async def test_public_ipv4_must_be_a_global_ipv4_address(
    session: AsyncSession, bad: object
) -> None:
    with pytest.raises(ValidationError) as err:
        await create(session, public_ipv4=bad)
    assert err.value.field == "public_ipv4"
    assert (await session.scalar(select(func.count(Node.id)))) == 0


@pytest.mark.parametrize("good", ["8.8.8.8", "1.1.1.1", "93.184.216.34", " 9.9.9.9 "])
async def test_public_ipv4_accepts_global_addresses(session: AsyncSession, good: str) -> None:
    assert (await create(session, public_ipv4=good)).public_ipv4 == good.strip()


@pytest.mark.parametrize(
    "bad",
    [
        "fd00::1",
        "::1",
        "::",
        "fe80::1",
        "2001:db8::1",
        "ff02::1",  # multicast
        "ff0e::1",  # global-scope multicast
        "8.8.8.8",
        "::ffff:8.8.8.8",
        "zzz",
        "2606:4700::1111%eth0",
        5,
    ],
)
async def test_public_ipv6_must_be_a_global_ipv6_address(
    session: AsyncSession, bad: object
) -> None:
    with pytest.raises(ValidationError) as err:
        await create(session, public_ipv6=bad)
    assert err.value.field == "public_ipv6"


async def test_blank_public_ipv6_means_none_and_is_compressed(session: AsyncSession) -> None:
    assert (
        await create(session, name="a", awg_ip="10.66.0.21", public_ipv6="")
    ).public_ipv6 is None
    row = await create(
        session, name="b", awg_ip="10.66.0.22", public_ipv6="2606:4700:4700:0:0:0:0:1111"
    )
    assert row.public_ipv6 == "2606:4700:4700::1111"


@pytest.mark.parametrize(
    "bad",
    [
        "10.67.0.11",  # outside the AWG subnet
        "192.168.1.5",
        "8.8.8.8",
        "10.66.0.0",  # the network address
        "10.66.0.255",  # the broadcast address
        "10.66.0.1",  # the hub
        "10.66.0.200",  # the probe
        "10.66.1.5",
        "fd00::1",
        "abc",
        "",
        None,
    ],
)
async def test_awg_ip_must_be_a_free_address_inside_the_subnet(
    session: AsyncSession, bad: object
) -> None:
    with pytest.raises(ValidationError) as err:
        await create(session, awg_ip=bad)
    assert err.value.field == "awg_ip"


async def test_awg_ip_follows_the_configured_subnet(session: AsyncSession) -> None:
    custom = Settings(
        env="dev",
        net=Net(
            awg_subnet="192.168.77.0/24",
            hub_awg_ip="192.168.77.1",
            probe_awg_ip="192.168.77.200",
        ),
    )
    row = await create(session, awg_ip="192.168.77.9", settings=custom)
    assert row.awg_ip == "192.168.77.9"
    with pytest.raises(ValidationError):
        await create(session, name="b", awg_ip="10.66.0.11", settings=custom)
    with pytest.raises(ValidationError):
        await create(session, name="c", awg_ip="192.168.77.1", settings=custom)


async def test_node_name_and_awg_ip_must_be_unique(session: AsyncSession) -> None:
    await create(session)
    with pytest.raises(Conflict) as err:
        await create(session, awg_ip="10.66.0.12")
    assert err.value.field == "name"
    with pytest.raises(Conflict) as err2:
        await create(session, name="node-b")
    assert err2.value.field == "awg_ip"
    assert (await session.scalar(select(func.count(Node.id)))) == 1


async def test_a_removed_nodes_name_and_awg_ip_are_free(session: AsyncSession) -> None:
    first = await create(session)
    await remove(session, first.id)
    again = await create(session)  # same name and AWG address: only live nodes count (0009)
    assert again.id != first.id
    with pytest.raises(Conflict):
        await create(session)  # but not twice among live nodes


async def test_name_lookup_prefers_the_live_node(session: AsyncSession) -> None:
    first = await create(session)
    only = await nodes.get_node_by_name(session, "node-a")
    assert only is not None
    assert only.id == first.id  # a lone row is found whatever its status
    await remove(session, first.id)
    only = await nodes.get_node_by_name(session, "node-a")
    assert only is not None
    assert only.id == first.id
    second = await create(session)
    found = await nodes.get_node_by_name(session, "node-a")
    assert found is not None
    assert found.id == second.id
    assert (await nodes.get_node(session, first.id)).status == "removed"  # still reachable by id


async def test_unique_race_is_a_conflict_and_the_session_survives(
    session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    await create(session)

    async def no_precheck(*_args: object, **_kwargs: object) -> None:
        return None

    monkeypatch.setattr(nodes, "_ensure_unique", no_precheck)
    with pytest.raises(Conflict):
        await create(session, awg_ip="10.66.0.12")  # same name: the UNIQUE index catches it
    with pytest.raises(Conflict):
        await create(session, name="node-b")  # same AWG address
    other = await create(session, name="node-c", awg_ip="10.66.0.13")  # the session still works
    assert other.name == "node-c"
    with pytest.raises(Conflict):
        await nodes.update_node(session, other.id, actor=ACTOR, name="node-a")
    assert (await session.scalar(select(func.count(Node.id)))) == 2


@pytest.mark.parametrize("field", ["listen_port", "mirror_listen_port", "api_port", "ssh_port"])
@pytest.mark.parametrize("bad", [0, -1, 65536, 99999, "22", None, True, 22.0])
async def test_ports_must_be_integers_in_range(
    session: AsyncSession, field: str, bad: object
) -> None:
    with pytest.raises(ValidationError) as err:
        await create(session, **{field: bad})
    assert err.value.field == field


@pytest.mark.parametrize("value", [1, 65535])
async def test_port_boundaries(session: AsyncSession, value: int) -> None:
    row = await create(session, listen_port=value, mirror_listen_port=2, api_port=3, ssh_port=4)
    assert row.listen_port == value


@pytest.mark.parametrize(
    ("ports", "field"),
    [
        ({"listen_port": 443, "mirror_listen_port": 443}, "mirror_listen_port"),
        ({"listen_port": 9091, "api_port": 9091}, "api_port"),
        ({"api_port": 22}, "ssh_port"),
        ({"mirror_listen_port": 22}, "ssh_port"),
        ({"listen_port": 22}, "ssh_port"),
    ],
)
async def test_the_four_ports_of_a_node_must_differ(
    session: AsyncSession, ports: dict[str, int], field: str
) -> None:
    with pytest.raises(ValidationError) as err:
        await create(session, **ports)
    assert err.value.field == field


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "nodot",
        "bad domain.com",
        "1.2.3.4",
        "-x.example.com",
        "точка.рф",
        "example.com.",
        None,
        5,
    ],
)
async def test_tls_domain_must_be_a_hostname(session: AsyncSession, bad: object) -> None:
    with pytest.raises(ValidationError) as err:
        await create(session, tls_domain=bad)
    assert err.value.field == "tls_domain"


@pytest.mark.parametrize("bad", ["", "Root", "1abc", "a b", "x" * 33, "a;b", "$(id)", None])
async def test_ssh_user_must_be_a_unix_name(session: AsyncSession, bad: object) -> None:
    with pytest.raises(ValidationError) as err:
        await create(session, ssh_user=bad)
    assert err.value.field == "ssh_user"


@pytest.mark.parametrize("bad", ["", "other", "Managed", None])
async def test_layout_must_be_known(session: AsyncSession, bad: object) -> None:
    with pytest.raises(ValidationError) as err:
        await create(session, layout=bad)
    assert err.value.field == "layout"


async def test_notes_are_bounded_and_blank_means_none(session: AsyncSession) -> None:
    with pytest.raises(ValidationError) as err:
        await create(session, notes="x" * 2001)
    assert err.value.field == "notes"
    assert (await create(session, notes="  ")).notes is None


async def test_create_node_neither_commits_nor_survives_a_rollback(
    sessionmaker: Any,
) -> None:
    from mtpanel.db.engine import read_session, write_tx

    async def create_then_fail() -> None:
        async with write_tx(sessionmaker) as s:
            await create(s)
            raise RuntimeError("boom")

    with pytest.raises(RuntimeError, match="boom"):
        await create_then_fail()
    async with read_session(sessionmaker) as s:
        assert (await s.scalar(select(func.count(Node.id)))) == 0
        assert await audit_rows(s) == []


# --- sync rows (design 5.1) -------------------------------------------------------------------


async def test_creating_a_node_creates_sync_rows_for_every_live_user(session: AsyncSession) -> None:
    plan = await make_plan(session)
    alice = await make_user(session, plan, "alice")
    bob = await make_user(session, plan, "bob")
    gone = await make_user(session, plan, "gone")
    await users.soft_delete_user(session, gone.id, actor=ACTOR)
    system = User(
        username="_probe", display_name="p", is_system=True, status="active", plan_id=None,
        secret="1" * 32, rev=1, expiry_nonstandard=False, notify_email=False, notify_telegram=False,
        created_at=1, updated_at=1,
    )  # fmt: skip
    session.add(system)
    await session.flush()
    node = await create(session)
    states = (await session.scalars(select(NodeUserState).order_by(NodeUserState.user_id))).all()
    assert [(s.node_id, s.user_id, s.applied_rev, s.attempts) for s in states] == [
        (node.id, alice.id, 0, 0),
        (node.id, bob.id, 0, 0),
        (node.id, system.id, 0, 0),
    ]


async def test_ensure_node_user_states_is_idempotent_and_selective(session: AsyncSession) -> None:
    plan = await make_plan(session)
    node_a = await create(session, name="a", awg_ip="10.66.0.11")
    node_b = await create(session, name="b", awg_ip="10.66.0.12")
    node_c = await create(session, name="c", awg_ip="10.66.0.13")
    await remove(session, node_c.id)
    u1 = await make_user(session, plan, "u1")
    u2 = await make_user(session, plan, "u2")
    assert (await session.scalar(select(func.count(NodeUserState.user_id)))) == 4
    assert await nodes.ensure_node_user_states(session) == 0

    await session.execute(text("DELETE FROM node_user_state WHERE node_id = :n"), {"n": node_a.id})
    assert await nodes.ensure_node_user_states(session, node_ids=[node_b.id]) == 0
    assert await nodes.ensure_node_user_states(session, user_ids=[u1.id]) == 1
    assert await nodes.ensure_node_user_states(session, node_ids=[node_a.id]) == 1
    assert await nodes.ensure_node_user_states(session) == 0
    assert await nodes.ensure_node_user_states(session, user_ids=[]) == 0
    assert await nodes.ensure_node_user_states(session, node_ids=[]) == 0
    assert (await session.scalar(select(func.count(NodeUserState.user_id)))) == 4
    # the removed node never got rows
    removed_rows = await session.scalar(
        select(func.count(NodeUserState.user_id)).where(NodeUserState.node_id == node_c.id)
    )
    assert removed_rows == 0
    assert u2.id is not None


async def test_ensure_node_user_states_leaves_existing_rows_alone(session: AsyncSession) -> None:
    plan = await make_plan(session)
    node = await create(session)
    user = await make_user(session, plan, "alice")
    await session.execute(
        text(
            "UPDATE node_user_state SET applied_rev = 7, attempts = 2 "
            "WHERE node_id = :n AND user_id = :u"
        ),
        {"n": node.id, "u": user.id},
    )
    assert await nodes.ensure_node_user_states(session) == 0
    state = (await session.execute(select(NodeUserState.applied_rev, NodeUserState.attempts))).one()
    assert tuple(state) == (7, 2)


# --- views ----------------------------------------------------------------------------------


async def test_get_list_and_find_nodes(session: AsyncSession) -> None:
    b = await create(session, name="b-node", awg_ip="10.66.0.12")
    a = await create(session, name="a-node", awg_ip="10.66.0.11")
    gone = await create(session, name="c-node", awg_ip="10.66.0.13")
    await remove(session, gone.id)
    assert [row.name for row in await nodes.list_nodes(session)] == ["a-node", "b-node"]
    assert [row.name for row in await nodes.list_nodes(session, include_removed=True)] == [
        "a-node",
        "b-node",
        "c-node",
    ]
    assert (await nodes.get_node(session, a.id)).name == "a-node"
    assert (await nodes.get_node(session, gone.id)).status == "removed"
    found = await nodes.get_node_by_name(session, "b-node")
    assert found is not None
    assert found.id == b.id
    assert await nodes.get_node_by_name(session, "B-NODE") is None
    assert await nodes.get_node_by_name(session, "nope") is None
    with pytest.raises(NotFound):
        await nodes.get_node(session, 424242)


async def test_list_nodes_is_one_query_and_loads_no_ciphertext(
    session: AsyncSession, engine: AsyncEngine
) -> None:
    for i in range(5):
        row = await create(session, name=f"n{i}", awg_ip=f"10.66.0.{20 + i}")
        await nodes.set_api_auth(session, row.id, PLAINTEXT + str(i), box=make_box(), actor=ACTOR)
    with QueryCounter(engine) as counter:
        rows = await nodes.list_nodes(session)
    assert len(rows) == 5
    assert all(row.has_api_auth for row in rows)
    assert len(counter.selects) == 1
    sql = counter.selects[0].replace("\n", " ")
    for presence_flag in ("nodes.api_auth_enc IS NOT NULL", "nodes.api_auth_prev_enc IS NOT NULL"):
        assert presence_flag in sql
        sql = sql.replace(presence_flag, "")
    assert "api_auth" not in sql  # the ciphertext columns are not selected
    assert "facts_json" not in sql


# --- the API credential ---------------------------------------------------------------------


async def test_create_node_seals_the_credential(session: AsyncSession) -> None:
    box = make_box()
    row = await nodes.create_node(
        session,
        actor=ACTOR,
        name="node-a",
        public_ipv4="8.8.8.8",
        awg_ip="10.66.0.11",
        tls_domain="www.example.com",
        api_auth=PLAINTEXT,
        box=box,
        settings=make_settings(),
        clock=make_clock(),
    )
    assert row.has_api_auth is True
    assert await nodes.get_api_auth(session, row.id, box=box) == PLAINTEXT
    blob = (await session.execute(select(Node.api_auth_enc).where(Node.id == row.id))).scalar_one()
    assert isinstance(blob, bytes)
    assert PLAINTEXT.encode() not in blob
    assert box.open_str(blob, nodes.api_auth_context(row.id)) == PLAINTEXT
    with pytest.raises(CryptoError):  # the blob is bound to this node
        box.open(blob, nodes.api_auth_context(row.id + 1))
    (audit,) = await audit_rows(session, "node.create")
    assert json.loads(audit.diff_json or "")["credential"] == "set"


async def test_create_node_with_a_credential_needs_a_box(session: AsyncSession) -> None:
    with pytest.raises(ValueError, match="box"):
        await create(session, api_auth=PLAINTEXT)
    assert (await session.scalar(select(func.count(Node.id)))) == 0


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "short",
        "x" * 513,
        " leading-space-1234",
        "trailing-space-1234 ",
        "tab\there-1234567",
        "new\nline-1234567",
        "ключ-кириллица-12345",
        "nul\x00byte-1234567",
        None,
        12345678,
    ],
)
async def test_credential_must_be_a_usable_header_value(session: AsyncSession, bad: object) -> None:
    node = await create(session)
    with pytest.raises(ValidationError) as err:
        await nodes.set_api_auth(session, node.id, bad, box=make_box(), actor=ACTOR)  # type: ignore[arg-type]
    assert err.value.field == "api_auth"
    assert (await nodes.get_node(session, node.id)).has_api_auth is False
    if bad is not None:  # None means "no credential" for create_node
        with pytest.raises(ValidationError):
            await create(session, name="other", awg_ip="10.66.0.12", api_auth=bad, box=make_box())


@pytest.mark.parametrize("good", ["Bearer abc.def-123", "a" * 8, "x" * 512, "with space inside 12"])
async def test_credential_accepts_printable_ascii(session: AsyncSession, good: str) -> None:
    node = await create(session)
    box = make_box()
    await nodes.set_api_auth(session, node.id, good, box=box, actor=ACTOR)
    assert await nodes.get_api_auth(session, node.id, box=box) == good


async def test_set_and_rotate_the_credential(session: AsyncSession) -> None:
    box = make_box()
    node = await create(session)
    assert await nodes.get_api_auth(session, node.id, box=box) is None
    assert await nodes.get_api_auth_prev(session, node.id, box=box) is None

    later = FakeClock(START.timestamp() + 60)
    first = await nodes.set_api_auth(
        session, node.id, OLD_PLAINTEXT, box=box, actor=ACTOR, clock=later
    )
    assert (first.has_api_auth, first.has_api_auth_prev, first.updated_at) == (
        True,
        False,
        later.now(),
    )
    assert await nodes.get_api_auth(session, node.id, box=box) == OLD_PLAINTEXT

    second = await nodes.set_api_auth(session, node.id, PLAINTEXT, box=box, actor=ACTOR)
    assert (second.has_api_auth, second.has_api_auth_prev) == (True, True)
    assert await nodes.get_api_auth(session, node.id, box=box) == PLAINTEXT
    assert await nodes.get_api_auth_prev(session, node.id, box=box) == OLD_PLAINTEXT

    third = "Third-obviously-fake-header-3"
    await nodes.set_api_auth(session, node.id, third, box=box, actor=ACTOR)
    assert await nodes.get_api_auth(session, node.id, box=box) == third
    assert (
        await nodes.get_api_auth_prev(session, node.id, box=box) == PLAINTEXT
    )  # only one step back

    kinds = [
        json.loads(r.diff_json or "")["credential"]
        for r in await audit_rows(session, "node.api_auth")
    ]
    assert kinds == ["set", "rotated", "rotated"]


async def test_setting_the_current_value_again_is_a_no_op(session: AsyncSession) -> None:
    box = make_box()
    node = await create(session)
    await nodes.set_api_auth(session, node.id, OLD_PLAINTEXT, box=box, actor=ACTOR)
    await nodes.set_api_auth(session, node.id, PLAINTEXT, box=box, actor=ACTOR)
    stamp = (await nodes.get_node(session, node.id)).updated_at
    again = await nodes.set_api_auth(
        session, node.id, PLAINTEXT, box=box, actor=ACTOR, clock=FakeClock(START.timestamp() + 999)
    )
    assert again.updated_at == stamp
    assert len(await audit_rows(session, "node.api_auth")) == 2
    assert await nodes.get_api_auth_prev(session, node.id, box=box) == OLD_PLAINTEXT  # kept


async def test_an_unreadable_current_credential_is_dropped_not_kept_as_previous(
    session: AsyncSession,
) -> None:
    box = make_box()
    node = await create(session)
    await nodes.set_api_auth(session, node.id, OLD_PLAINTEXT, box=box, actor=ACTOR)
    other_box = make_box(bytes(range(1, 33)))  # a different master key: the stored blob is garbage
    row = await nodes.set_api_auth(session, node.id, PLAINTEXT, box=other_box, actor=ACTOR)
    assert (row.has_api_auth, row.has_api_auth_prev) == (True, False)
    assert await nodes.get_api_auth(session, node.id, box=other_box) == PLAINTEXT
    (second,) = (await audit_rows(session, "node.api_auth"))[1:]
    assert json.loads(second.diff_json or "")["credential"] == "set"


async def test_clear_the_previous_credential(session: AsyncSession) -> None:
    box = make_box()
    node = await create(session)
    await nodes.set_api_auth(session, node.id, OLD_PLAINTEXT, box=box, actor=ACTOR)
    await nodes.set_api_auth(session, node.id, PLAINTEXT, box=box, actor=ACTOR)
    cleared = await nodes.clear_api_auth_prev(session, node.id, actor=ACTOR)
    assert (cleared.has_api_auth, cleared.has_api_auth_prev) == (True, False)
    assert await nodes.get_api_auth(session, node.id, box=box) == PLAINTEXT
    assert await nodes.get_api_auth_prev(session, node.id, box=box) is None
    assert len(await audit_rows(session, "node.api_auth_prev_clear")) == 1
    await nodes.clear_api_auth_prev(session, node.id, actor=ACTOR)  # nothing left: a no-op
    assert len(await audit_rows(session, "node.api_auth_prev_clear")) == 1
    with pytest.raises(NotFound):
        await nodes.clear_api_auth_prev(session, 424242, actor=ACTOR)


async def test_credential_errors(session: AsyncSession) -> None:
    box = make_box()
    node = await create(session)
    with pytest.raises(NotFound):
        await nodes.set_api_auth(session, 424242, PLAINTEXT, box=box, actor=ACTOR)
    with pytest.raises(NotFound):
        await nodes.get_api_auth(session, 424242, box=box)
    with pytest.raises(NotFound):
        await nodes.get_api_auth_prev(session, 424242, box=box)
    await remove(session, node.id)
    with pytest.raises(Conflict):
        await nodes.set_api_auth(session, node.id, PLAINTEXT, box=box, actor=ACTOR)


async def test_reading_with_the_wrong_key_or_a_swapped_blob_fails_loudly(
    session: AsyncSession,
) -> None:
    box = make_box()
    first = await create(session)
    second = await create(session, name="node-b", awg_ip="10.66.0.12")
    await nodes.set_api_auth(session, first.id, PLAINTEXT, box=box, actor=ACTOR)
    await nodes.set_api_auth(session, second.id, OLD_PLAINTEXT, box=box, actor=ACTOR)
    with pytest.raises(CryptoError):
        await nodes.get_api_auth(session, first.id, box=make_box(bytes(range(1, 33))))
    # copy the first node's ciphertext into the second node's row: the context binding refuses it
    await session.execute(
        text(
            "UPDATE nodes SET api_auth_enc = (SELECT api_auth_enc FROM nodes WHERE id = :a) "
            "WHERE id = :b"
        ),
        {"a": first.id, "b": second.id},
    )
    with pytest.raises(CryptoError):
        await nodes.get_api_auth(session, second.id, box=box)


async def test_the_credential_never_leaves_through_a_view(session: AsyncSession) -> None:
    box = make_box()
    created = await nodes.create_node(
        session,
        actor=ACTOR,
        name="node-a",
        public_ipv4="8.8.8.8",
        awg_ip="10.66.0.11",
        tls_domain="www.example.com",
        api_auth=OLD_PLAINTEXT,
        box=box,
        settings=make_settings(),
        clock=make_clock(),
    )
    rotated = await nodes.set_api_auth(session, created.id, PLAINTEXT, box=box, actor=ACTOR)
    updated = await nodes.update_node(session, created.id, actor=ACTOR, notes="заметка")
    views = [created, rotated, updated, await nodes.get_node(session, created.id)]
    views.extend(await nodes.list_nodes(session))
    for view in views:
        fields = dataclasses.asdict(view)
        assert not any(isinstance(value, bytes | bytearray) for value in fields.values())
        assert not any("_enc" in key for key in fields)
        dump = repr(view) + str(fields)
        assert PLAINTEXT not in dump
        assert OLD_PLAINTEXT not in dump
    named = await nodes.get_node_by_name(session, "node-a")
    assert named is not None
    assert PLAINTEXT not in repr(named)


async def test_the_credential_never_reaches_the_audit_log_or_the_logs(
    session: AsyncSession, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    box = make_box()
    node = await nodes.create_node(
        session,
        actor=ACTOR,
        name="node-a",
        public_ipv4="8.8.8.8",
        awg_ip="10.66.0.11",
        tls_domain="www.example.com",
        api_auth=OLD_PLAINTEXT,
        box=box,
        settings=make_settings(),
        clock=make_clock(),
    )
    await nodes.set_api_auth(session, node.id, PLAINTEXT, box=box, actor=ACTOR)
    await nodes.update_node(session, node.id, actor=ACTOR, notes="x", name="renamed")
    await nodes.clear_api_auth_prev(session, node.id, actor=ACTOR)
    with pytest.raises(ValidationError):
        await nodes.set_api_auth(session, node.id, "bad value\n", box=box, actor=ACTOR)
    assert await nodes.get_api_auth(session, node.id, box=box) == PLAINTEXT

    everything = await audit_text(session)
    assert len(await audit_rows(session)) == 4
    for needle in (PLAINTEXT, OLD_PLAINTEXT):
        assert needle not in everything
        assert needle not in caplog.text
    raw_rows = (await session.execute(text("SELECT summary, diff_json FROM audit_log"))).all()
    assert PLAINTEXT not in str(raw_rows)


async def test_validation_errors_do_not_echo_the_credential(session: AsyncSession) -> None:
    node = await create(session)
    bad = "secret-with-newline\n" + PLAINTEXT
    with pytest.raises(ValidationError) as err:
        await nodes.set_api_auth(session, node.id, bad, box=make_box(), actor=ACTOR)
    assert PLAINTEXT not in err.value.message
    assert PLAINTEXT not in repr(err.value)


# --- update_node ----------------------------------------------------------------------------


async def test_update_node_changes_fields_and_audits_the_diff(session: AsyncSession) -> None:
    node = await create(session)
    later = FakeClock(START.timestamp() + 30)
    result = await nodes.update_node(
        session,
        node.id,
        actor=ACTOR,
        settings=make_settings(),
        clock=later,
        name="renamed",
        public_ipv4="1.1.1.1",
        public_ipv6="2606:4700:4700::1111",
        awg_ip="10.66.0.40",
        tls_domain="cdn.example.org",
        listen_port=8444,
        mirror_listen_port=9443,
        api_port=9092,
        ssh_port=2222,
        ssh_user="svc",
        notes="новые заметки",
    )
    assert (result.name, result.public_ipv4, result.public_ipv6, result.awg_ip) == (
        "renamed",
        "1.1.1.1",
        "2606:4700:4700::1111",
        "10.66.0.40",
    )
    assert (result.listen_port, result.mirror_listen_port, result.api_port, result.ssh_port) == (
        8444,
        9443,
        9092,
        2222,
    )
    assert (result.ssh_user, result.tls_domain, result.notes) == (
        "svc",
        "cdn.example.org",
        "новые заметки",
    )
    assert result.updated_at == later.now()
    assert (result.status, result.mode, result.layout) == ("new", "observe", "managed")
    (audit,) = await audit_rows(session, "node.update")
    diff = json.loads(audit.diff_json or "")
    assert diff["name"] == {"from": "node-a", "to": "renamed"}
    assert diff["awg_ip"] == {"from": "10.66.0.11", "to": "10.66.0.40"}


async def test_update_node_clears_the_ipv6_address(session: AsyncSession) -> None:
    node = await create(session, public_ipv6="2606:4700:4700::1111")
    assert (
        await nodes.update_node(session, node.id, actor=ACTOR, public_ipv6=None)
    ).public_ipv6 is None


async def test_update_node_no_op_writes_nothing(session: AsyncSession) -> None:
    node = await create(session)
    result = await nodes.update_node(
        session,
        node.id,
        actor=ACTOR,
        name="node-a",
        listen_port=443,
        clock=FakeClock(START.timestamp() + 500),
    )
    assert result.updated_at == node.updated_at
    assert await audit_rows(session, "node.update") == []
    await nodes.update_node(session, node.id, actor=ACTOR)
    assert await audit_rows(session, "node.update") == []


async def test_update_node_checks_the_merged_ports(session: AsyncSession) -> None:
    node = await create(session)
    with pytest.raises(ValidationError) as err:
        await nodes.update_node(session, node.id, actor=ACTOR, api_port=443)  # == listen_port
    assert err.value.field == "api_port"
    swapped = await nodes.update_node(
        session, node.id, actor=ACTOR, listen_port=8443, mirror_listen_port=443
    )
    assert (swapped.listen_port, swapped.mirror_listen_port) == (8443, 443)
    assert (await nodes.get_node(session, node.id)).api_port == 9091


async def test_update_node_uniqueness(session: AsyncSession) -> None:
    first = await create(session)
    second = await create(session, name="node-b", awg_ip="10.66.0.12")
    with pytest.raises(Conflict) as err:
        await nodes.update_node(session, second.id, actor=ACTOR, name="node-a")
    assert err.value.field == "name"
    with pytest.raises(Conflict) as err2:
        await nodes.update_node(
            session, second.id, actor=ACTOR, awg_ip="10.66.0.11", settings=make_settings()
        )
    assert err2.value.field == "awg_ip"
    # a node never collides with itself
    ok = await nodes.update_node(
        session, first.id, actor=ACTOR, name="node-a", awg_ip="10.66.0.11", settings=make_settings()
    )
    assert ok.name == "node-a"


async def test_update_node_awg_ip_needs_the_settings(session: AsyncSession) -> None:
    node = await create(session)
    with pytest.raises(ValueError, match="settings"):
        await nodes.update_node(session, node.id, actor=ACTOR, awg_ip="10.66.0.40")
    with pytest.raises(ValidationError) as err:
        await nodes.update_node(
            session, node.id, actor=ACTOR, awg_ip="10.99.0.40", settings=make_settings()
        )
    assert err.value.field == "awg_ip"
    assert (await nodes.get_node(session, node.id)).awg_ip == "10.66.0.11"


@pytest.mark.parametrize(
    ("fields", "field"),
    [
        ({"name": "Bad Name"}, "name"),
        ({"public_ipv4": "10.0.0.1"}, "public_ipv4"),
        ({"public_ipv6": "fd00::1"}, "public_ipv6"),
        ({"tls_domain": "nodot"}, "tls_domain"),
        ({"listen_port": 0}, "listen_port"),
        ({"ssh_user": "Root"}, "ssh_user"),
        ({"notes": "x" * 2001}, "notes"),
        ({"status": "active"}, "status"),
        ({"mode": "managed"}, "mode"),
        ({"layout": "legacy"}, "layout"),
        ({"api_auth_enc": b"x"}, "api_auth_enc"),
        ({"api_auth": PLAINTEXT}, "api_auth"),
        ({"facts_json": "{}"}, "facts_json"),
        ({"sync_paused": True}, "sync_paused"),
        ({"id": 3}, "id"),
        ({"nonsense": 1}, "nonsense"),
    ],
)
async def test_update_node_validation(
    session: AsyncSession, fields: dict[str, Any], field: str
) -> None:
    node = await create(session)
    with pytest.raises(ValidationError) as err:
        await nodes.update_node(session, node.id, actor=ACTOR, settings=make_settings(), **fields)
    assert err.value.field == field
    assert await audit_rows(session, "node.update") == []
    assert PLAINTEXT not in err.value.message


async def test_update_node_missing_and_removed(session: AsyncSession) -> None:
    node = await create(session)
    with pytest.raises(NotFound):
        await nodes.update_node(session, 424242, actor=ACTOR, notes="x")
    await remove(session, node.id)
    with pytest.raises(Conflict):
        await nodes.update_node(session, node.id, actor=ACTOR, notes="x")


async def test_update_node_does_not_touch_user_revs(session: AsyncSession) -> None:
    plan = await make_plan(session)
    node = await create(session)
    user = await make_user(session, plan, "alice")
    await nodes.update_node(session, node.id, actor=ACTOR, tls_domain="other.example.org")
    assert (await users.get_user(session, user.id)).rev == 1
    assert (await session.scalar(select(NodeUserState.applied_rev))) == 0


async def test_update_node_rereads_the_row(session: AsyncSession) -> None:
    node = await create(session)
    await session.execute(text("UPDATE nodes SET notes = 'raw' WHERE id = :i"), {"i": node.id})
    result = await nodes.update_node(session, node.id, actor=ACTOR, notes=None)
    assert result.notes is None  # the identity map would have said "already None"


async def test_the_helper_factory_round_trip(session: AsyncSession) -> None:
    row = await make_node(session)
    assert (row.name, row.awg_ip) == ("node-a", "10.66.0.11")
