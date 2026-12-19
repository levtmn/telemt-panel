# ruff: noqa: PT018  (compound asserts keep the failing operand readable)
"""«Вывести из эксплуатации» and «Вернуть в панель» on the server card (release 2026-12-18)."""

from __future__ import annotations

from sqlalchemy import select

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import AuditLog, Job
from mtpanel.domain import entry_points as ep_domain
from tests.integration.ui_servers_lifecycle.conftest import (
    Ui,
    World,
    flash_texts,
    get_node_row,
    set_node,
    text_of,
)

RETIRE_LABEL = "Вывести из эксплуатации"
RESTORE_LABEL = "Вернуть в панель"


async def retire_entries(ui: Ui, *entry_ids: int) -> None:
    async with write_tx(ui.env.sm) as session:
        for entry_id in entry_ids:
            await ep_domain.retire_entry_point(session, entry_id, actor="cli")


async def audit_actions(ui: Ui, prefix: str) -> list[AuditLog]:
    async with read_session(ui.env.sm) as session:
        stmt = select(AuditLog).where(AuditLog.action.like(f"{prefix}%")).order_by(AuditLog.id)
        return list((await session.execute(stmt)).scalars())


async def card(ui: Ui, node_id: int) -> str:
    response = await ui.get(f"/servers/{node_id}")
    assert response.status_code == 200
    return response.text


async def test_the_card_offers_retire_for_live_nodes_only(ui: Ui, world: World) -> None:
    node_id = world.node_ids["node-1"]
    for status in ("new", "active", "error", "paused"):
        await set_node(ui.env, node_id, status=status)
        page = await card(ui, node_id)
        assert f'action="/servers/{node_id}/retire"' in page, status
        assert RETIRE_LABEL in text_of(page)
        assert f"/servers/{node_id}/restore" not in page
        assert 'name="confirm_name"' in page
    await set_node(ui.env, node_id, status="provisioning")
    assert f"/servers/{node_id}/retire" not in await card(ui, node_id)


async def test_retire_with_the_typed_name_and_live_entry_points_is_refused(
    ui: Ui, world: World
) -> None:
    node_id = world.node_ids["node-1"]
    response = await ui.post(f"/servers/{node_id}/retire", {"confirm_name": "node-1"})
    assert response.status_code == 409
    (message,) = flash_texts(response.text)
    assert message.startswith("Не удалось вывести сервер «node-1» из эксплуатации: ")
    assert "действующие точки входа" in message and "proxy1.example.com:443" in message
    assert (await get_node_row(ui.env, node_id)).status == "new"
    assert await audit_actions(ui, "node.retire") == []


async def test_retire_needs_the_name_typed_exactly(ui: Ui, world: World) -> None:
    node_id = world.node_ids["node-2"]
    await retire_entries(ui, world.entry_ids["second"])
    for typed in ("", "node-1", "NODE-2", "node-2x"):
        response = await ui.post(f"/servers/{node_id}/retire", {"confirm_name": typed})
        assert response.status_code == 409, typed
        assert "введите имя сервера точно" in flash_texts(response.text)[0]
    assert (await get_node_row(ui.env, node_id)).status == "new"
    assert (await ui.post(f"/servers/{node_id}/retire")).status_code == 409  # field missing


async def test_retire_refused_for_a_running_job(ui: Ui, world: World) -> None:
    node_id = world.node_ids["node-2"]
    await retire_entries(ui, world.entry_ids["second"])
    async with write_tx(ui.env.sm) as session:
        session.add(
            Job(
                kind="node_probe",
                payload_json="{}",
                node_id=node_id,
                status="running",
                run_after=0,
                created_at=1,
                created_by="test",
            )
        )
    response = await ui.post(f"/servers/{node_id}/retire", {"confirm_name": "node-2"})
    assert response.status_code == 409
    assert "незавершённые задачи" in flash_texts(response.text)[0]


async def test_retire_then_restore_round_trip(ui: Ui, world: World) -> None:
    node_id = world.node_ids["node-2"]
    await retire_entries(ui, world.entry_ids["second"])
    response = await ui.post(f"/servers/{node_id}/retire", {"confirm_name": "node-2"})
    assert response.status_code == 303 and response.headers["location"] == f"/servers/{node_id}"
    page = (await ui.follow(response)).text
    (message,) = flash_texts(page)
    assert "выведен из эксплуатации" in message and "ничего не менялось" in message
    assert (await get_node_row(ui.env, node_id)).status == "removed"
    (row,) = await audit_actions(ui, "node.retire")
    assert row.entity_id == node_id and row.actor.startswith("admin")

    # the removed node: read-only card with the badge, restore button, no retire/observe forms
    text = text_of(page)
    assert "Выведена из эксплуатации" in text and RESTORE_LABEL in text
    assert "Вывод из эксплуатации" not in text  # no retire section any more
    assert f"/servers/{node_id}/retire" not in page and "/observe/" not in page
    assert f'action="/servers/{node_id}/restore"' in page

    # hidden from the list, shown with ?all=1
    assert "node-2" not in (await ui.get("/servers")).text
    shown = (await ui.get("/servers?all=1")).text
    assert "node-2" in shown and "Выведена из эксплуатации" in shown

    # a second retire is a no-op with an info flash
    again = await ui.post(f"/servers/{node_id}/retire", {"confirm_name": "node-2"})
    assert again.status_code == 303
    assert "уже выведен" in flash_texts((await ui.follow(again)).text)[0]
    assert len(await audit_actions(ui, "node.retire")) == 1

    restored = await ui.post(f"/servers/{node_id}/restore")
    assert restored.status_code == 303
    assert "возвращён в панель на паузе" in flash_texts((await ui.follow(restored)).text)[0]
    assert (await get_node_row(ui.env, node_id)).status == "paused"
    assert len(await audit_actions(ui, "node.restore")) == 1
    assert "node-2" in (await ui.get("/servers")).text


async def test_restore_refused_when_a_live_node_took_the_name(ui: Ui, world: World) -> None:
    node_id = world.node_ids["node-2"]
    await retire_entries(ui, world.entry_ids["second"])
    await ui.post(f"/servers/{node_id}/retire", {"confirm_name": "node-2"})
    created = await ui.post(
        "/servers",
        {
            "name": "node-2",
            "public_ipv4": "93.184.216.40",
            "awg_ip": "10.66.0.12",
            "tls_domain": "www.example.com",
            "listen_port": "443",
            "mirror_listen_port": "8443",
            "api_port": "9091",
            "ssh_port": "22",
            "ssh_user": "mtpanel",
            "layout": "managed",
        },
    )
    assert created.status_code == 303, created.text[:500]  # the name is free again
    response = await ui.post(f"/servers/{node_id}/restore")
    assert response.status_code == 409
    assert "Не удалось вернуть сервер «node-2» в панель" in flash_texts(response.text)[-1]
    assert (await get_node_row(ui.env, node_id)).status == "removed"


async def test_restore_of_a_node_that_is_not_retired_is_a_409(ui: Ui, world: World) -> None:
    node_id = world.node_ids["node-1"]
    response = await ui.post(f"/servers/{node_id}/restore")
    assert response.status_code == 409
    assert "нода не выведена из эксплуатации" in flash_texts(response.text)[0]


async def test_retire_and_restore_need_csrf_and_a_known_node(ui: Ui, world: World) -> None:
    node_id = world.node_ids["node-2"]
    assert (await ui.post(f"/servers/{node_id}/retire", csrf=False)).status_code in (400, 403)
    assert (await ui.post(f"/servers/{node_id}/restore", csrf=False)).status_code in (400, 403)
    assert (await ui.post("/servers/999999/retire", {"confirm_name": "x"})).status_code == 404
    assert (await ui.post("/servers/999999/restore")).status_code == 404
    assert (await get_node_row(ui.env, node_id)).status == "new"
