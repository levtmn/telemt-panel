# ruff: noqa: F811
"""The mode section of the server card."""

from __future__ import annotations

from tests.integration.ui_reconcile.conftest import (
    Ui,
    World,
    assert_no_active_content,
    fast_argon2,  # noqa: F401
    node_row,
    observe_ready,
    set_node,
    text_of,
    ui,  # noqa: F401
    web_env,  # noqa: F401
    world,  # noqa: F401
)


async def test_observed_node_offers_the_flow_link(ui: Ui, world: World) -> None:
    nid = world.node_ids["node-1"]
    await observe_ready(ui.env, nid)
    page = (await ui.get(f"/servers/{nid}")).text
    assert f'href="/reconcile#node-{nid}"' in page
    assert "Перевести в управление" in text_of(page)
    assert "Вернуть в наблюдение" not in text_of(page)
    assert_no_active_content(page)


async def test_managed_node_offers_the_back_button(ui: Ui, world: World) -> None:
    nid = world.node_ids["node-1"]
    await observe_ready(ui.env, nid)
    await set_node(ui.env, nid, mode="managed")
    page = (await ui.get(f"/servers/{nid}")).text
    assert f'action="/reconcile/nodes/{nid}/observe"' in page
    assert 'name="csrf_token"' in page
    await ui.post(f"/reconcile/nodes/{nid}/observe", {})
    assert (await node_row(ui.env, nid))["mode"] == "observe"


async def test_new_nodes_have_no_mode_section(ui: Ui, world: World) -> None:
    nid = world.node_ids["node-2"]  # status new
    page = (await ui.get(f"/servers/{nid}")).text
    assert 'id="mode"' not in page
