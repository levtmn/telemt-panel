"""Admin-ordered links and the "not for Russia" mark in the web UI (T12)."""

from __future__ import annotations

import json
import re

import pytest

from mtpanel.db.engine import read_session, write_tx
from mtpanel.domain import entry_points as ep_domain
from tests.integration.ui_catalog.conftest import (
    Ui,
    World,
    audit_rows,
    catalog_audit,
    db_entry,
    flash_texts,
    input_value,
    is_checked,
    text_of,
)
from tests.integration.ui_catalog.test_entry_points import ep_form

HEADING = "Могут не работать из России:"


async def user_order_labels(ui: Ui) -> list[str]:
    async with read_session(ui.env.sm) as s:
        return [e.label for e in await ep_domain.list_link_entry_points(s)]


async def mark(ui: Ui, entry_id: int, flag: bool = True) -> None:
    async with write_tx(ui.env.sm) as s:
        await ep_domain.update_entry_point(
            s, entry_id, actor="cli", ru_blocked=flag, clock=ui.env.clock
        )


def order_block(page: str) -> str:
    return page.split('id="user-order-title"', 1)[1].split("</section>", 1)[0]


def arrow_states(block: str, entry_id: int) -> dict[str, bool]:
    """``{"up": enabled, "down": enabled}`` of the arrows of one entry in the order block."""
    item = block.split(f'id="uo-{entry_id}"', 1)[1].split("</li>", 1)[0]
    states: dict[str, bool] = {}
    for form in item.split("<form")[1:]:
        direction = re.search(r'name="direction" value="(up|down)"', form)
        assert direction is not None
        states[direction.group(1)] = " disabled" not in form.split("</button>", 1)[0]
    return states


# --- the form ----------------------------------------------------------------------------------


async def test_the_form_has_the_checkbox_with_its_help(ui: Ui, world: World) -> None:
    new = (await ui.get("/entry-points/new")).text
    assert 'name="ru_blocked"' in new
    assert not is_checked(new, "ru_blocked")
    assert "Не работает из России" in new
    assert (
        "Отмечайте ссылки, которые блокируются внутри России; пользователи увидят их последними "
        "с пометкой" in text_of(new)
    )
    await mark(ui, world.entry_ids["main"])
    edit = (await ui.get(f"/entry-points/{world.entry_ids['main']}/edit")).text
    assert is_checked(edit, "ru_blocked")
    other = (await ui.get(f"/entry-points/{world.entry_ids['second']}/edit")).text
    assert not is_checked(other, "ru_blocked")


async def test_create_with_the_flag_and_without(ui: Ui, world: World) -> None:
    on = await ui.post("/entry-points", ep_form(world, host="on.example.com", ru_blocked="1"))
    off = await ui.post("/entry-points", ep_form(world, host="off.example.com"))
    assert on.status_code == off.status_code == 303
    async with read_session(ui.env.sm) as s:
        flags = {e.host: e.ru_blocked for e in await ep_domain.list_entry_points(s)}
    assert flags["on.example.com"] is True
    assert flags["off.example.com"] is False
    (create_on,) = [
        r
        for r in await audit_rows(ui.env, "entry_point.create")
        if json.loads(r.diff_json or "")["host"] == "on.example.com"
    ]
    assert json.loads(create_on.diff_json or "")["ru_blocked"] is True


async def test_edit_toggles_the_flag_and_audits_the_diff(ui: Ui, world: World) -> None:
    entry_id = world.entry_ids["main"]
    node = str(world.node_ids["node-1"])
    form = ep_form(
        world,
        node_id=node,
        label="Основной",
        host="proxy1.example.com",
        tls_domain="a.example.com",
        sort_order="10",
    )
    saved = await ui.post(f"/entry-points/{entry_id}", {**form, "ru_blocked": "1"})
    assert saved.status_code == 303
    entry = await db_entry(ui.env, entry_id)
    assert entry is not None
    assert entry.ru_blocked is True
    (row,) = await audit_rows(ui.env, "entry_point.update")
    assert json.loads(row.diff_json or "") == {"ru_blocked": {"from": False, "to": True}}
    # an unchecked box (the browser sends nothing) clears it
    cleared = await ui.post(f"/entry-points/{entry_id}", form)
    assert cleared.status_code == 303
    entry = await db_entry(ui.env, entry_id)
    assert entry is not None
    assert entry.ru_blocked is False


async def test_a_failed_form_keeps_the_checkbox_as_posted(ui: Ui, world: World) -> None:
    response = await ui.post("/entry-points", ep_form(world, host="", ru_blocked="1"))
    assert response.status_code == 422
    assert is_checked(response.text, "ru_blocked")


# --- the list ----------------------------------------------------------------------------------


async def test_a_marked_entry_has_a_badge_with_a_text_alternative(ui: Ui, world: World) -> None:
    page = (await ui.get("/entry-points")).text
    assert "text-bg-warning" not in page  # no badge anywhere (the help text names the mark only)
    await mark(ui, world.entry_ids["main"])
    page = (await ui.get("/entry-points")).text
    row = page.split(f'id="ep-{world.entry_ids["main"]}"', 1)[1].split("</tr>", 1)[0]
    assert "не для РФ" in row
    assert "(не работает из России)" in row  # readable without the colour of the badge
    other = page.split(f'id="ep-{world.entry_ids["second"]}"', 1)[1].split("</tr>", 1)[0]
    assert "не для РФ" not in other


async def test_the_order_block_lists_the_links_in_the_user_facing_order(
    ui: Ui, world: World
) -> None:
    page = (await ui.get("/entry-points")).text
    block = order_block(page)
    assert list(re.findall(r'id="uo-(\d+)"', block)) == [
        str(world.entry_ids[k]) for k in ("main", "mirror", "second")
    ]
    assert "Порядок ссылок у пользователей" in text_of(page)
    await mark(ui, world.entry_ids["main"])
    block = order_block((await ui.get("/entry-points")).text)
    assert list(re.findall(r'id="uo-(\d+)"', block)) == [
        str(world.entry_ids[k]) for k in ("mirror", "second", "main")
    ]
    assert "не для РФ" in block.split(f'id="uo-{world.entry_ids["main"]}"', 1)[1]


async def test_the_order_block_leaves_out_what_users_do_not_get(ui: Ui, world: World) -> None:
    async with write_tx(ui.env.sm) as s:
        await ep_domain.update_entry_point(
            s, world.entry_ids["second"], actor="cli", in_links=False, clock=ui.env.clock
        )
        await ep_domain.retire_entry_point(
            s, world.entry_ids["mirror"], actor="cli", clock=ui.env.clock
        )
    block = order_block((await ui.get("/entry-points?retired=1")).text)
    assert re.findall(r'id="uo-(\d+)"', block) == [str(world.entry_ids["main"])]


async def test_arrows_are_disabled_at_the_edges_and_at_the_border_of_the_groups(
    ui: Ui, world: World
) -> None:
    await mark(ui, world.entry_ids["second"])  # user order: main, mirror | second
    block = order_block((await ui.get("/entry-points")).text)
    main, mirror, second = (world.entry_ids[k] for k in ("main", "mirror", "second"))
    assert arrow_states(block, main) == {"up": False, "down": True}
    assert arrow_states(block, mirror) == {"up": True, "down": False}  # next one is marked
    assert arrow_states(block, second) == {"up": False, "down": False}  # alone in its group


# --- the global move ---------------------------------------------------------------------------


async def test_global_move_swaps_across_servers_and_audits(ui: Ui, world: World) -> None:
    assert await user_order_labels(ui) == ["Основной", "Зеркало 1", "Второй"]
    response = await ui.post(
        "/entry-points/reorder",
        {"id": str(world.entry_ids["mirror"]), "direction": "down", "scope": "global"},
    )
    assert response.status_code == 303
    assert response.headers["location"] == f"/entry-points#ep-{world.entry_ids['mirror']}"
    # node-1's mirror and node-2's entry exchanged places
    assert await user_order_labels(ui) == ["Основной", "Второй", "Зеркало 1"]
    (row,) = await audit_rows(ui.env, "entry_point.reorder")
    assert row.actor.startswith("admin:")
    up = await ui.post(
        "/entry-points/reorder",
        {"id": str(world.entry_ids["mirror"]), "direction": "up", "scope": "global"},
    )
    assert up.status_code == 303
    assert await user_order_labels(ui) == ["Основной", "Зеркало 1", "Второй"]


async def test_global_move_follows_the_user_facing_order(ui: Ui, world: World) -> None:
    await mark(ui, world.entry_ids["main"])  # users see: mirror, second, main
    assert await user_order_labels(ui) == ["Зеркало 1", "Второй", "Основной"]
    await ui.post(
        "/entry-points/reorder",
        {"id": str(world.entry_ids["second"]), "direction": "up", "scope": "global"},
    )
    assert await user_order_labels(ui) == ["Второй", "Зеркало 1", "Основной"]


@pytest.mark.parametrize(
    ("key", "direction", "flash"),
    [
        ("main", "up", "Эта точка входа уже первая в списке пользователей."),
        ("second", "down", "Эта точка входа уже последняя в списке пользователей."),
    ],
)
async def test_global_move_at_the_edge_only_says_so(
    ui: Ui, world: World, key: str, direction: str, flash: str
) -> None:
    response = await ui.post(
        "/entry-points/reorder",
        {"id": str(world.entry_ids[key]), "direction": direction, "scope": "global"},
    )
    page = (await ui.follow(response)).text
    assert flash in flash_texts(page)
    assert await user_order_labels(ui) == ["Основной", "Зеркало 1", "Второй"]
    assert await audit_rows(ui.env, "entry_point.reorder") == []


async def test_a_marked_and_an_unmarked_link_never_swap(ui: Ui, world: World) -> None:
    await mark(ui, world.entry_ids["second"])
    response = await ui.post(
        "/entry-points/reorder",
        {"id": str(world.entry_ids["mirror"]), "direction": "down", "scope": "global"},
    )
    assert response.status_code == 303
    assert await user_order_labels(ui) == ["Основной", "Зеркало 1", "Второй"]
    assert await audit_rows(ui.env, "entry_point.reorder") == []


async def test_global_move_of_an_entry_users_do_not_get_is_refused_with_a_message(
    ui: Ui, world: World
) -> None:
    async with write_tx(ui.env.sm) as s:
        await ep_domain.update_entry_point(
            s, world.entry_ids["second"], actor="cli", in_links=False, clock=ui.env.clock
        )
    response = await ui.post(
        "/entry-points/reorder",
        {"id": str(world.entry_ids["second"]), "direction": "up", "scope": "global"},
    )
    assert response.status_code == 303
    assert flash_texts((await ui.follow(response)).text) == [
        "Точка входа не показывается пользователям"
    ]


async def test_global_move_keeps_the_retired_toggle(ui: Ui, world: World) -> None:
    response = await ui.post(
        "/entry-points/reorder",
        {
            "id": str(world.entry_ids["mirror"]),
            "direction": "down",
            "scope": "global",
            "retired": "1",
        },
    )
    assert response.headers["location"] == f"/entry-points?retired=1#ep-{world.entry_ids['mirror']}"


@pytest.mark.parametrize("scope", ["", "all", "GLOBAL", "server;"])
async def test_an_unknown_scope_is_a_bad_request(ui: Ui, world: World, scope: str) -> None:
    response = await ui.post(
        "/entry-points/reorder",
        {"id": str(world.entry_ids["mirror"]), "direction": "up", "scope": scope},
    )
    assert response.status_code == 400
    assert await user_order_labels(ui) == ["Основной", "Зеркало 1", "Второй"]


@pytest.mark.parametrize("bad_id", ["", "abc", "999999", "0", "-3"])
async def test_global_move_rejects_unknown_ids(ui: Ui, world: World, bad_id: str) -> None:
    response = await ui.post(
        "/entry-points/reorder", {"id": bad_id, "direction": "up", "scope": "global"}
    )
    assert response.status_code == 404


async def test_global_move_refuses_a_retired_entry(ui: Ui, world: World) -> None:
    async with write_tx(ui.env.sm) as s:
        await ep_domain.retire_entry_point(
            s, world.entry_ids["mirror"], actor="cli", clock=ui.env.clock
        )
    response = await ui.post(
        "/entry-points/reorder",
        {"id": str(world.entry_ids["mirror"]), "direction": "down", "scope": "global"},
    )
    assert response.status_code == 409


async def test_global_move_needs_the_csrf_token(ui: Ui, world: World) -> None:
    data = {"id": str(world.entry_ids["mirror"]), "direction": "down", "scope": "global"}
    assert (await ui.post("/entry-points/reorder", data, csrf=False)).status_code == 403
    wrong = await ui.client.post("/entry-points/reorder", data={**data, "csrf_token": "x" * 43})
    assert wrong.status_code == 403
    assert await user_order_labels(ui) == ["Основной", "Зеркало 1", "Второй"]
    assert await catalog_audit(ui.env) == []


async def test_the_arrows_of_the_block_post_to_the_global_scope_with_csrf(
    ui: Ui, world: World
) -> None:
    block = order_block((await ui.get("/entry-points")).text)
    assert block.count('name="scope" value="global"') == 6  # two arrows for each of 3 entries
    assert input_value(block, "csrf_token") == ui.csrf
    assert 'action="/entry-points/reorder"' in block


# --- the user page -----------------------------------------------------------------------------


def _alice(world: World) -> str:
    return f"/users/{world.user_ids['alice']}"


async def test_the_user_page_shows_marked_links_last_with_the_note(ui: Ui, world: World) -> None:
    plain = (await ui.get(_alice(world))).text
    assert HEADING not in plain
    assert "не для РФ" not in plain
    await mark(ui, world.entry_ids["main"])
    page = (await ui.get(_alice(world))).text
    text = text_of(page)
    assert HEADING in text
    assert text.index("Зеркало 1") < text.index("Второй") < text.index(HEADING)
    assert text.index(HEADING) < text.index("Основной")
    assert page.count(HEADING) == 1
    assert "(не работает из России)" in page


async def test_the_note_comes_once_before_the_first_marked_link(ui: Ui, world: World) -> None:
    await mark(ui, world.entry_ids["main"])
    await mark(ui, world.entry_ids["second"])
    page = (await ui.get(_alice(world))).text
    assert page.count(HEADING) == 1
    text = text_of(page)
    assert text.index("Зеркало 1") < text.index(HEADING) < text.index("Основной")
    assert text.index(HEADING) < text.index("Второй")


async def test_nothing_on_the_entry_point_pages_says_a_link_works(ui: Ui, world: World) -> None:
    await mark(ui, world.entry_ids["main"])
    for url in (
        "/entry-points",
        "/entry-points?retired=1",
        "/entry-points/new",
        f"/entry-points/{world.entry_ids['main']}/edit",
        _alice(world),
    ):
        text = text_of((await ui.get(url)).text).lower()
        assert "ссылка работает" not in text
        assert "ссылки работают" not in text
        assert "рабочие ссылки" not in text
        assert "рабочая ссылка" not in text
