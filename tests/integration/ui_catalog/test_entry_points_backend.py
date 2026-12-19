"""The entry point form: «Адрес узла для зеркала» / «Порт узла для зеркала» (mirror backend)."""

from __future__ import annotations

import pytest

from mtpanel.domain import entry_points as ep_domain
from tests.integration.ui_catalog.conftest import (
    Ui,
    World,
    assert_field_error,
    catalog_audit,
    db_entry,
    input_value,
    text_of,
)
from tests.integration.ui_catalog.test_entry_points import ep_form, live_entries

TUNNEL = "10.66.0.12"  # the awg address of node-2 (inside the default allowed subnet)


def mirror_form(world: World, **overrides: str) -> dict[str, str]:
    data = ep_form(
        world,
        kind="mirror",
        label="Фронт",
        host="front.example.net",
        mirror_source_ip="10.66.0.99",
        backend_host=TUNNEL,
        backend_port="8444",
    )
    data.update(overrides)
    return data


async def test_the_form_has_both_fields_with_help(ui: Ui, world: World) -> None:
    page = (await ui.get("/entry-points/new")).text
    text = text_of(page)
    assert "Адрес узла для зеркала" in text
    assert "Порт узла для зеркала" in text
    assert "Пусто — публичный адрес сервера" in text
    assert input_value(page, "backend_host") == ""
    assert input_value(page, "backend_port") == ""


async def test_create_a_mirror_with_a_tunnel_backend(ui: Ui, world: World) -> None:
    response = await ui.post("/entry-points", mirror_form(world))
    assert response.status_code == 303, response.text[:300]
    rows = [r for r in await live_entries(ui) if r.label == "Фронт"]
    (row,) = rows
    assert (row.backend_host, row.backend_port) == (TUNNEL, 8444)
    assert row.effective_backend == (TUNNEL, 8444)
    listing = text_of((await ui.get("/entry-points")).text)
    assert f"→ {TUNNEL}:8444" in listing
    server = text_of((await ui.get(f"/servers/{world.node_ids['node-2']}")).text)
    assert f"→ {TUNNEL}:8444" in server


async def test_a_default_mirror_shows_the_default_backend(ui: Ui, world: World) -> None:
    listing = text_of((await ui.get("/entry-points")).text)
    assert "→ 93.184.216.34:8443 (по умолчанию)" in listing


async def test_edit_form_shows_and_changes_the_backend(ui: Ui, world: World) -> None:
    entry_id = world.entry_ids["mirror"]
    page = (await ui.get(f"/entry-points/{entry_id}/edit")).text
    assert input_value(page, "backend_host") == ""
    node1 = str(world.node_ids["node-1"])
    response = await ui.post(
        f"/entry-points/{entry_id}",
        ep_form(
            world,
            node_id=node1,
            kind="mirror",
            label="Зеркало 1",
            host="mirror1.example.com",
            tls_domain="a.example.com",
            mirror_source_ip="198.51.100.7",
            backend_host="10.66.0.11",
            backend_port="8444",
        ),
    )
    assert response.status_code == 303, response.text[:300]
    entry = await db_entry(ui.env, entry_id)
    assert entry is not None
    assert (entry.backend_host, entry.backend_port) == ("10.66.0.11", 8444)
    again = (await ui.get(f"/entry-points/{entry_id}/edit")).text
    assert input_value(again, "backend_host") == "10.66.0.11"
    assert input_value(again, "backend_port") == "8444"


@pytest.mark.parametrize(
    ("overrides", "field"),
    [
        ({"backend_host": "front.example.net"}, "backend_host"),
        ({"backend_host": "127.0.0.1"}, "backend_host"),
        ({"backend_host": "10.9.9.9"}, "backend_host"),
        ({"backend_host": "9.9.9.9"}, "backend_host"),
        ({"backend_port": "0"}, "backend_port"),
        ({"backend_port": "65536"}, "backend_port"),
        ({"backend_port": "abc"}, "backend_port"),
        ({"kind": "direct", "mirror_source_ip": ""}, "backend_host"),
        ({"kind": "direct", "mirror_source_ip": "", "backend_host": ""}, "backend_port"),
    ],
)
async def test_invalid_backend_values_are_shown_as_errors(
    ui: Ui, world: World, overrides: dict[str, str], field: str
) -> None:
    before = len(await live_entries(ui))
    response = await ui.post("/entry-points", mirror_form(world, **overrides))
    assert response.status_code == 422
    assert_field_error(response.text, field)
    assert len(await live_entries(ui)) == before
    assert await catalog_audit(ui.env) == []


@pytest.mark.parametrize("boundary", ["1", "65535"])
async def test_backend_port_boundaries_are_accepted(ui: Ui, world: World, boundary: str) -> None:
    response = await ui.post("/entry-points", mirror_form(world, backend_port=boundary))
    assert response.status_code == 303


async def test_create_needs_the_csrf_token(ui: Ui, world: World) -> None:
    response = await ui.post("/entry-points", mirror_form(world), csrf=False)
    assert response.status_code == 403
    assert not any(r.label == "Фронт" for r in await live_entries(ui))


async def test_a_mirror_only_node_pages_render(ui: Ui, world: World) -> None:
    """node-2 loses its direct entry point: the server, entry point and overview pages work."""
    async with ui.env.sm() as s:
        await ep_domain.retire_entry_point(s, world.entry_ids["second"], actor="cli")
        await s.commit()
    assert (await ui.post("/entry-points", mirror_form(world))).status_code == 303
    for url in (
        f"/servers/{world.node_ids['node-2']}",
        "/servers",
        "/entry-points",
        "/overview",
        "/observe",
    ):
        response = await ui.get(url)
        assert response.status_code == 200, url
