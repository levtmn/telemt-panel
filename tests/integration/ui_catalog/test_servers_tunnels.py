# ruff: noqa: PT018  (compound asserts keep the failing operand readable)
"""Server form: the panel-side tunnel address (``panel_ip``) and the loopback server."""

from __future__ import annotations

import pytest

from tests.integration.ui_catalog.conftest import (
    Ui,
    World,
    assert_field_error,
    audit_rows,
    catalog_audit,
    db_node,
    input_value,
    text_of,
)
from tests.integration.ui_catalog.test_servers import edit_form, node_form


async def test_new_form_has_the_panel_address_field_and_the_loopback_hint(
    ui: Ui, world: World
) -> None:
    page = (await ui.get("/servers/new")).text
    assert 'name="panel_ip"' in page
    assert input_value(page, "panel_ip") == ""
    text = text_of(page)
    assert "Адрес панели в туннеле узла" in text
    assert "адрес хаба" in text
    assert "127.0.0.1" in text
    assert "разрешённых подсетей: 10.66.0.0/24" in text


async def test_create_with_a_panel_address_and_it_is_audited_and_shown(
    ui: Ui, world: World
) -> None:
    response = await ui.post("/servers", node_form(panel_ip="10.66.0.77"))
    assert response.status_code == 303
    node = await db_node(ui.env, "node-3")
    assert node is not None and node.panel_ip == "10.66.0.77"
    (row,) = await audit_rows(ui.env, "node.create")
    assert "10.66.0.77" in (row.diff_json or "")
    card = text_of((await ui.follow(response)).text)
    assert "Адрес панели в туннеле" in card and "10.66.0.77" in card


async def test_create_without_a_panel_address_stores_null(ui: Ui, world: World) -> None:
    assert (await ui.post("/servers", node_form(panel_ip="  "))).status_code == 303
    node = await db_node(ui.env, "node-3")
    assert node is not None and node.panel_ip is None
    assert "адрес хаба" in text_of((await ui.get(f"/servers/{node.id}")).text)


async def test_create_the_loopback_server_once(ui: Ui, world: World) -> None:
    response = await ui.post("/servers", node_form(awg_ip="127.0.0.1"))
    assert response.status_code == 303
    assert "сервер самой панели" in text_of((await ui.follow(response)).text)
    second = await ui.post("/servers", node_form(name="node-4", awg_ip="127.0.0.1"))
    assert second.status_code == 422
    assert_field_error(second.text, "awg_ip")
    assert await db_node(ui.env, "node-4") is None


@pytest.mark.parametrize(
    ("overrides", "field"),
    [
        ({"panel_ip": "10.66.0.13"}, "panel_ip"),  # the node's own address
        ({"panel_ip": "10.67.0.5"}, "panel_ip"),  # outside the allowed subnets
        ({"panel_ip": "8.8.8.8"}, "panel_ip"),  # public
        ({"panel_ip": "127.0.0.1"}, "panel_ip"),  # loopback for an ordinary server
        ({"panel_ip": "not-an-ip"}, "panel_ip"),
        ({"panel_ip": "1" * 200}, "panel_ip"),
        ({"awg_ip": "127.0.0.1", "panel_ip": "10.66.0.77"}, "panel_ip"),
        ({"awg_ip": "127.0.0.2"}, "awg_ip"),
        ({"awg_ip": "10.67.0.5"}, "awg_ip"),
    ],
)
async def test_each_error_class_rerenders_the_form(
    ui: Ui, world: World, overrides: dict[str, str], field: str
) -> None:
    response = await ui.post("/servers", node_form(**overrides))
    assert response.status_code == 422
    assert_field_error(response.text, field)
    if len(overrides.get("panel_ip", "")) < 100:
        assert input_value(response.text, "panel_ip") == overrides.get("panel_ip", "")
    assert await db_node(ui.env, "node-3") is None
    assert await audit_rows(ui.env, "node.create") == []


async def test_edit_sets_and_clears_the_panel_address(ui: Ui, world: World) -> None:
    node_id = world.node_ids["node-1"]
    page = (await ui.get(f"/servers/{node_id}/edit")).text
    assert input_value(page, "panel_ip") == ""
    assert (
        await ui.post(f"/servers/{node_id}", edit_form(panel_ip="10.66.0.88"))
    ).status_code == 303
    node = await db_node(ui.env, "node-1")
    assert node is not None and node.panel_ip == "10.66.0.88"
    assert input_value((await ui.get(f"/servers/{node_id}/edit")).text, "panel_ip") == "10.66.0.88"
    (row,) = await audit_rows(ui.env, "node.update")
    assert "panel_ip" in row.summary

    assert (await ui.post(f"/servers/{node_id}", edit_form(panel_ip=""))).status_code == 303
    node = await db_node(ui.env, "node-1")
    assert node is not None and node.panel_ip is None


async def test_invalid_edit_changes_nothing(ui: Ui, world: World) -> None:
    node_id = world.node_ids["node-1"]
    response = await ui.post(f"/servers/{node_id}", edit_form(panel_ip="10.66.0.11"))
    assert response.status_code == 422
    assert_field_error(response.text, "panel_ip")
    node = await db_node(ui.env, "node-1")
    assert node is not None and node.panel_ip is None
    assert await audit_rows(ui.env, "node.update") == []


async def test_csrf_still_protects_the_form_with_a_panel_address(ui: Ui, world: World) -> None:
    data = node_form(panel_ip="10.66.0.77")
    assert (await ui.post("/servers", data, csrf=False)).status_code == 403
    assert await db_node(ui.env, "node-3") is None
    assert await catalog_audit(ui.env) == []
