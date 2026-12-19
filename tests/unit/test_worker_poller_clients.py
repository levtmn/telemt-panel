# ruff: noqa: F811  (the imported fixture is used by name)
"""``NodeClientPool``: the client cache, credential handling and key-rotation promotion."""

from __future__ import annotations

import functools
import logging

import pytest
from sqlalchemy import select

from mtpanel.crypto import SecretBox
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import Node
from mtpanel.domain import nodes as nodes_domain
from mtpanel.telemt import ClientTimeouts, TelemtAuthError
from mtpanel.worker.clients import NodeClientPool, NodeCredentialError, node_base_url
from tests.integration.worker_poller.conftest import fleet  # noqa: F401  (fixture)
from tests.integration.worker_poller.support import BOX_KEY, Fleet

OLD = "fake-auth-old-0001"
NEW = "fake-auth-new-0002"

BOX = SecretBox(BOX_KEY)


@functools.cache
def sealed(value: str, node_id: int) -> bytes:
    """The same ciphertext for the same value (the cache key of the pool is the ciphertext)."""
    return BOX.seal(value, nodes_domain.api_auth_context(node_id))


def make_node(
    box: SecretBox,
    node_id: int = 1,
    *,
    awg_ip: str = "10.66.0.11",
    api_port: int = 9091,
    auth: str | None = NEW,
    prev: str | None = None,
) -> Node:
    return Node(
        id=node_id,
        name=f"node-{node_id}",
        status="active",
        awg_ip=awg_ip,
        api_port=api_port,
        api_auth_enc=None if auth is None else sealed(auth, node_id),
        api_auth_prev_enc=None if prev is None else sealed(prev, node_id),
    )


@pytest.fixture
def box() -> SecretBox:
    return BOX


def closed(client: object) -> bool:
    return bool(client._http.is_closed)  # type: ignore[attr-defined]


def test_base_url() -> None:
    assert node_base_url("10.66.0.11", 9091) == "http://10.66.0.11:9091"
    assert node_base_url("fd00::1", 9092) == "http://[fd00::1]:9092"


async def test_the_client_talks_to_the_nodes_awg_address(box: SecretBox) -> None:
    pool = NodeClientPool(box)
    client = await pool.client_for(make_node(box, awg_ip="10.66.0.12", api_port=9191))
    assert client.base_url == "http://10.66.0.12:9191"
    await pool.close()


async def test_the_client_is_cached_per_node(box: SecretBox) -> None:
    pool = NodeClientPool(box)
    node = make_node(box)
    first = await pool.client_for(node)
    assert await pool.client_for(node) is first
    assert await pool.client_for(make_node(box)) is first  # equal row data, equal client
    other = await pool.client_for(make_node(box, 2, awg_ip="10.66.0.12"))
    assert other is not first
    assert await pool.client_for(node) is first
    await pool.close()


@pytest.mark.parametrize(
    "change",
    [
        {"awg_ip": "10.66.0.99"},
        {"api_port": 9999},
        {"auth": OLD},  # the credential changed
        {"auth": None},
        {"prev": OLD},  # a previous credential appeared
    ],
)
async def test_the_client_is_rebuilt_and_the_old_one_closed_when_the_row_changes(
    box: SecretBox, change: dict[str, object]
) -> None:
    pool = NodeClientPool(box)
    first = await pool.client_for(make_node(box))
    second = await pool.client_for(make_node(box, **change))  # type: ignore[arg-type]
    assert second is not first
    assert closed(first)
    assert not closed(second)
    assert await pool.client_for(make_node(box, **change)) is second  # type: ignore[arg-type]
    await pool.close()


async def test_a_resealed_value_is_a_new_cache_key(box: SecretBox) -> None:
    # The key is the ciphertext (a fresh nonce each time): the same value sealed again rebuilds.
    pool = NodeClientPool(box)
    first = await pool.client_for(make_node(box))
    again = make_node(box)
    again.api_auth_enc = box.seal(NEW, nodes_domain.api_auth_context(1))
    second = await pool.client_for(again)
    assert second is not first
    assert closed(first)
    await pool.close()


async def test_credentials_are_decrypted_with_the_nodes_context(
    box: SecretBox, fleet: Fleet
) -> None:
    fake = await fleet.add_node("node-a", auth_header=OLD)
    node = make_node(box, 1, auth=OLD, prev=None)
    pool = NodeClientPool(box, transport_factory=lambda url: fake.transport)
    client = await pool.client_for(node)
    assert (await client.health()).data.status == "ok"
    assert [r.authorization for r in fake.requests] == [OLD]
    await pool.close()


async def test_a_blob_sealed_for_another_node_cannot_be_used(box: SecretBox) -> None:
    node = make_node(box, 1)
    node.api_auth_enc = box.seal(NEW, nodes_domain.api_auth_context(2))
    pool = NodeClientPool(box)
    with pytest.raises(NodeCredentialError) as caught:
        await pool.client_for(node)
    assert NEW not in str(caught.value)
    await pool.close()


async def test_a_wrong_master_key_is_a_credential_error_without_leaks(box: SecretBox) -> None:
    node = make_node(box)
    pool = NodeClientPool(SecretBox(bytes(32)))
    with pytest.raises(NodeCredentialError) as caught:
        await pool.client_for(node)
    assert caught.value.__cause__ is None
    assert caught.value.__suppress_context__
    text_ = f"{caught.value!s} {caught.value!r}"
    assert NEW not in text_
    assert bytes(node.api_auth_enc or b"").hex() not in text_
    await pool.close()


async def test_a_credential_error_drops_the_stale_cached_client(box: SecretBox) -> None:
    pool = NodeClientPool(box)
    first = await pool.client_for(make_node(box))
    broken = make_node(box)
    broken.api_auth_enc = b"not a blob at all, not a blob at all"
    with pytest.raises(NodeCredentialError):
        await pool.client_for(broken)
    assert closed(first)
    # the node can be used again once the row is fixed
    assert not closed(await pool.client_for(make_node(box)))
    await pool.close()


async def test_a_header_value_that_cannot_be_sent_is_a_credential_error(box: SecretBox) -> None:
    pool = NodeClientPool(box)
    node = make_node(box)
    node.api_auth_enc = box.seal("bad\r\nheader: x", nodes_domain.api_auth_context(1))
    with pytest.raises(NodeCredentialError) as caught:
        await pool.client_for(node)
    assert "bad" not in str(caught.value)
    await pool.close()


async def test_an_undecryptable_previous_credential_is_ignored(
    box: SecretBox, caplog: pytest.LogCaptureFixture
) -> None:
    node = make_node(box, prev=OLD)
    node.api_auth_prev_enc = b"x" * 60
    pool = NodeClientPool(box)
    with caplog.at_level(logging.WARNING, logger="mtpanel.worker.clients"):
        client = await pool.client_for(node)
    assert client.base_url == "http://10.66.0.11:9091"
    assert any("previous API credential" in r.getMessage() for r in caplog.records)
    assert NEW not in caplog.text
    await pool.close()


async def test_a_previous_credential_without_a_current_one_is_ignored(box: SecretBox) -> None:
    node = make_node(box, auth=None, prev=OLD)
    pool = NodeClientPool(box)
    assert await pool.client_for(node) is not None
    await pool.close()


async def test_a_node_without_credentials_sends_no_header(fleet: Fleet) -> None:
    fake = await fleet.add_node("node-a", auth_header=None, with_auth=False)
    node = make_node(fleet.box, 1, auth=None)
    pool = NodeClientPool(fleet.box, transport_factory=lambda url: fake.transport)
    await (await pool.client_for(node)).health()
    assert [r.authorization for r in fake.requests] == [None]
    await pool.close()


async def test_the_transport_factory_gets_the_base_url_and_none_means_the_network(
    box: SecretBox,
) -> None:
    asked: list[str] = []

    def factory(url: str) -> None:
        asked.append(url)

    pool = NodeClientPool(box, transport_factory=factory)
    await pool.client_for(make_node(box, awg_ip="10.66.0.13", api_port=9092))
    assert asked == ["http://10.66.0.13:9092"]
    await pool.close()


async def test_timeouts_reach_the_client(box: SecretBox) -> None:
    timeouts = ClientTimeouts(connect=1.0, read=2.0, total=3.0)
    pool = NodeClientPool(box, timeouts=timeouts)
    client = await pool.client_for(make_node(box))
    assert client._timeouts is timeouts
    await pool.close()


async def test_forget_closes_lazily_and_the_node_can_come_back(box: SecretBox) -> None:
    pool = NodeClientPool(box)
    first = await pool.client_for(make_node(box))
    pool.forget(1)
    pool.forget(1)  # idempotent
    pool.forget(404)  # unknown id: nothing happens
    second = await pool.client_for(make_node(box))
    assert second is not first
    assert closed(first)
    await pool.close()


async def test_close_closes_everything_and_is_idempotent(box: SecretBox) -> None:
    pool = NodeClientPool(box)
    clients = [await pool.client_for(make_node(box, i)) for i in (1, 2, 3)]
    await pool.close()
    await pool.close()
    assert all(closed(c) for c in clients)
    again = await pool.client_for(make_node(box, 1))
    assert not closed(again)
    await pool.close()


async def test_the_pool_holds_no_plaintext_credential(box: SecretBox) -> None:
    pool = NodeClientPool(box)
    await pool.client_for(make_node(box, auth=NEW, prev=OLD))
    dump = repr(vars(pool)) + repr(vars(pool)["_entries"])
    assert NEW not in dump
    assert OLD not in dump
    await pool.close()


# ---------------------------------------------------------------------------
# promote_auth_if_confirmed
# ---------------------------------------------------------------------------


async def rotated(fleet: Fleet, *, node_accepts: str) -> tuple[NodeClientPool, int]:
    """A node whose row says current=NEW, previous=OLD; the node itself accepts ``node_accepts``."""
    await fleet.add_node("node-a", auth_header=OLD)
    node_id = fleet.node_ids["node-a"]
    async with write_tx(fleet.sm) as s:
        await nodes_domain.set_api_auth(s, node_id, NEW, box=fleet.box, actor="admin:1")
    fleet.nodes["node-a"].state.set_auth_header(node_accepts)
    return fleet.pool, node_id


async def load(fleet: Fleet, node_id: int) -> Node:
    async with read_session(fleet.sm) as s:
        return (await s.execute(select(Node).where(Node.id == node_id))).scalar_one()


async def promote(fleet: Fleet, node_id: int, now: int = 5000) -> bool:
    async with write_tx(fleet.sm) as s:
        return await fleet.pool.promote_auth_if_confirmed(node_id, s, now=now)


async def prev_blob(fleet: Fleet, node_id: int) -> bytes | None:
    return (await load(fleet, node_id)).api_auth_prev_enc


async def test_promotion_when_the_node_accepts_the_new_value(fleet: Fleet) -> None:
    pool, node_id = await rotated(fleet, node_accepts=NEW)
    client = await pool.client_for(await load(fleet, node_id))
    await client.health()
    assert client.auth_slot == "current"
    assert await prev_blob(fleet, node_id) is not None
    assert await promote(fleet, node_id, 5000) is True
    assert await prev_blob(fleet, node_id) is None
    audit = await fleet.rows(
        "SELECT actor, action, entity_id, at FROM audit_log "
        "WHERE action = 'node.api_auth_prev_clear'"
    )
    assert audit == [
        {"actor": "worker", "action": "node.api_auth_prev_clear", "entity_id": node_id, "at": 5000}
    ]
    assert await promote(fleet, node_id) is False  # nothing left to promote


async def test_no_promotion_while_the_node_still_wants_the_old_value(fleet: Fleet) -> None:
    pool, node_id = await rotated(fleet, node_accepts=OLD)
    client = await pool.client_for(await load(fleet, node_id))
    await client.health()
    assert client.auth_slot == "previous"
    assert await promote(fleet, node_id) is False
    assert await prev_blob(fleet, node_id) is not None


async def test_no_promotion_before_the_client_has_been_answered(fleet: Fleet) -> None:
    pool, node_id = await rotated(fleet, node_accepts=NEW)
    client = await pool.client_for(await load(fleet, node_id))
    assert client.auth_slot is None
    assert await promote(fleet, node_id) is False


async def test_no_promotion_for_a_node_without_a_cached_client(fleet: Fleet) -> None:
    await rotated(fleet, node_accepts=NEW)
    assert await promote(fleet, fleet.node_ids["node-a"]) is False
    assert await promote(fleet, 424242) is False


async def test_no_promotion_without_a_previous_credential(fleet: Fleet) -> None:
    await fleet.add_node("node-a")
    node_id = fleet.node_ids["node-a"]
    client = await fleet.pool.client_for(await load(fleet, node_id))
    await client.health()
    assert client.auth_slot == "current"
    assert await promote(fleet, node_id) is False
    cleared = await fleet.rows("SELECT * FROM audit_log WHERE action = 'node.api_auth_prev_clear'")
    assert cleared == []


async def test_a_second_rotation_in_the_meantime_is_not_undone(fleet: Fleet) -> None:
    pool, node_id = await rotated(fleet, node_accepts=NEW)
    client = await pool.client_for(await load(fleet, node_id))
    await client.health()
    assert client.auth_slot == "current"
    async with write_tx(fleet.sm) as s:  # the admin rotates again: NEW becomes the previous value
        await nodes_domain.set_api_auth(
            s, node_id, "fake-auth-third-0003", box=fleet.box, actor="admin:1"
        )
    before = await prev_blob(fleet, node_id)
    assert before is not None
    assert await promote(fleet, node_id) is False
    assert await prev_blob(fleet, node_id) == before


async def test_a_non_telemt_answer_never_confirms_the_new_value(fleet: Fleet) -> None:
    pool, node_id = await rotated(fleet, node_accepts=OLD)
    fake = fleet.nodes["node-a"]
    fake.failures.raw_response(200, b"")  # an empty gray_action=200 answer: no envelope
    client = await pool.client_for(await load(fleet, node_id))
    with pytest.raises(Exception, match=r"not an envelope|not JSON"):
        await client.health()
    assert client.auth_slot is None
    assert await promote(fleet, node_id) is False


async def test_api_disabled_is_answered_before_auth_and_confirms_nothing(fleet: Fleet) -> None:
    pool, node_id = await rotated(fleet, node_accepts=OLD)
    fake = fleet.nodes["node-a"]
    fake.failures.http_error(503, "api_disabled")
    client = await pool.client_for(await load(fleet, node_id))
    with pytest.raises(Exception, match="503"):
        await client.health()
    assert client.auth_slot is None
    assert await promote(fleet, node_id) is False


async def test_an_auth_failure_of_both_values_keeps_everything(fleet: Fleet) -> None:
    pool, node_id = await rotated(fleet, node_accepts="fake-auth-third-0003")
    client = await pool.client_for(await load(fleet, node_id))
    with pytest.raises(TelemtAuthError):
        await client.health()
    assert await promote(fleet, node_id) is False
    assert await prev_blob(fleet, node_id) is not None


async def _promote_then_fail(fleet: Fleet, pool: NodeClientPool, node_id: int) -> None:
    async with write_tx(fleet.sm) as s:
        assert await pool.promote_auth_if_confirmed(node_id, s, now=1) is True
        raise RuntimeError("boom")


async def test_promotion_writes_inside_the_callers_transaction(fleet: Fleet) -> None:
    pool, node_id = await rotated(fleet, node_accepts=NEW)
    await (await pool.client_for(await load(fleet, node_id))).health()
    with pytest.raises(RuntimeError, match="boom"):
        await _promote_then_fail(fleet, pool, node_id)
    assert await prev_blob(fleet, node_id) is not None  # rolled back with the caller
    cleared = await fleet.rows("SELECT * FROM audit_log WHERE action LIKE '%prev_clear'")
    assert cleared == []


async def test_no_promotion_when_the_node_row_has_vanished(fleet: Fleet) -> None:
    pool = fleet.pool
    ghost = make_node(fleet.box, 999, auth=NEW, prev=OLD)
    fake = await fleet.add_node("node-a", auth_header=NEW)
    pool._transport_factory = lambda _url: fake.transport  # type: ignore[assignment]
    client = await pool.client_for(ghost)
    await client.health()
    assert client.auth_slot == "current"
    assert await promote(fleet, 999) is False
