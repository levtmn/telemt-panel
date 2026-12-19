"""The observe-mode notice depends on the live nodes' modes (release 2026-11-19, item 3).

Three cases on every page that shows it: all live nodes observing (the old text), a mix
(``Наблюдение: <names> — ...``), every node managed or no live node (nothing). Removed nodes
do not count.
"""

from __future__ import annotations

import pytest
from sqlalchemy import update

from mtpanel.db.engine import write_tx
from mtpanel.db.models import Node
from mtpanel.domain.observe_banner import ALL_OBSERVE_TEXT, banner_text
from tests.integration.ui_catalog.conftest import Ui, World, text_of

MIXED = "Наблюдение: node-2 — изменения туда пока не отправляются."


def test_banner_text_rules() -> None:
    assert banner_text([]) is None
    assert banner_text([("a", "managed"), ("b", "managed")]) is None
    assert banner_text([("a", "observe")]) == ALL_OBSERVE_TEXT
    assert banner_text([("a", "observe"), ("b", "observe")]) == ALL_OBSERVE_TEXT
    assert banner_text([("b", "observe"), ("a", "managed"), ("c", "observe")]) == (
        "Наблюдение: b, c — изменения туда пока не отправляются."
    )


async def _set(ui: Ui, **modes: str) -> None:
    async with write_tx(ui.env.sm) as s:
        for name, mode in modes.items():
            await s.execute(
                update(Node).where(Node.name == name.replace("_", "-")).values(mode=mode)
            )


async def _remove(ui: Ui, name: str) -> None:
    async with write_tx(ui.env.sm) as s:
        await s.execute(update(Node).where(Node.name == name).values(status="removed"))


def _pages(world: World) -> list[str]:
    node = world.node_ids["node-1"]
    return [
        "/overview",
        f"/users/{world.user_ids['alice']}",
        "/users/new",
        "/servers",
        f"/servers/{node}",
        f"/servers/{node}/edit",
        "/servers/new",
        "/entry-points",
        "/entry-points/new",
    ]


async def _texts(ui: Ui, world: World) -> dict[str, str]:
    out: dict[str, str] = {}
    for url in _pages(world):
        response = await ui.get(url)
        assert response.status_code == 200, url
        out[url] = text_of(response.text)
    return out


async def test_all_nodes_observing_keeps_the_old_text(ui: Ui, world: World) -> None:
    for url, text in (await _texts(ui, world)).items():
        assert ALL_OBSERVE_TEXT in text, url
        assert "Наблюдение: node-" not in text, url


async def test_mixed_modes_name_the_observing_nodes(ui: Ui, world: World) -> None:
    await _set(ui, node_1="managed")
    for url, text in (await _texts(ui, world)).items():
        assert MIXED in text, url
        assert ALL_OBSERVE_TEXT not in text, url


async def test_all_managed_shows_nothing(ui: Ui, world: World) -> None:
    await _set(ui, node_1="managed", node_2="managed")
    for url, text in (await _texts(ui, world)).items():
        assert ALL_OBSERVE_TEXT not in text, url
        assert "изменения туда пока не отправляются" not in text, url


async def test_removed_nodes_do_not_count(ui: Ui, world: World) -> None:
    await _set(ui, node_1="managed")
    await _remove(ui, "node-2")
    for url, text in (await _texts(ui, world)).items():
        assert "пока не отправляются" not in text, url


async def test_no_nodes_shows_nothing(ui: Ui, world: World) -> None:
    await _remove(ui, "node-2")
    await _remove(ui, "node-1")
    for url in ("/overview", "/users/new", "/servers", "/entry-points"):
        response = await ui.get(url)
        assert response.status_code == 200, url
        assert "пока не отправляются" not in text_of(response.text), url


@pytest.mark.parametrize("url", ["/servers", "/overview"])
async def test_the_nodes_are_read_once_per_request(ui: Ui, world: World, url: str) -> None:
    from sqlalchemy import event

    engine = ui.env.sm.kw["bind"]
    seen: list[str] = []

    def count(conn, cursor, statement, params, context, executemany):  # type: ignore[no-untyped-def]
        if "FROM nodes" in statement and "mode" in statement and "name" in statement:
            seen.append(statement)

    event.listen(engine.sync_engine, "before_cursor_execute", count)
    try:
        await ui.get(url)
    finally:
        event.remove(engine.sync_engine, "before_cursor_execute", count)
    banner_queries = [
        s for s in seen if s.lstrip().upper().startswith("SELECT NODES.NAME, NODES.MODE")
    ]
    assert len(banner_queries) == 1
