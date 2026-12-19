# ruff: noqa: PT018, E501  (compound asserts keep the failing operand readable; divider lines)
# ruff: noqa: F811
"""The reconciliation screen (/reconcile): view, switch flow, pause, unknown users, security."""

from __future__ import annotations

import re

import pytest

from tests.integration.ui_reconcile.conftest import (
    XSS,
    Ui,
    World,
    assert_escaped,
    assert_no_active_content,
    audit_actions,
    audit_count,
    fast_argon2,  # noqa: F401  (autouse fixture)
    forms_of,
    node_row,
    observe_ready,
    set_node,
    setting_value,
    text_of,
    ui,  # noqa: F401
    web_env,  # noqa: F401
    world,  # noqa: F401
)


def node_section(page: str, node_id: int) -> str:
    match = re.search(rf'<section[^>]*id="node-{node_id}".*?</section>', page, flags=re.DOTALL)
    assert match is not None
    return match.group(0)


async def test_page_renders_and_is_in_the_nav(ui: Ui, world: World) -> None:
    response = await ui.get("/reconcile")
    assert response.status_code == 200
    page = response.text
    assert "Сверка с серверами" in text_of(page)
    assert re.search(r'href="/reconcile"[^>]*>\s*(?:\S+\s+)?Сверка', page)
    assert_no_active_content(page)
    for node_id in world.node_ids.values():
        assert f'id="node-{node_id}"' in page


async def test_a_ready_node_shows_the_list_and_the_confirm_form(ui: Ui, world: World) -> None:
    nid = world.node_ids["node-1"]
    await observe_ready(ui.env, nid)
    page = (await ui.get("/reconcile")).text
    section = node_section(page, nid)
    assert 'name="confirm_all"' in section and 'name="digest"' in section
    assert "probe_create:_probe" in section  # the virtual _probe the switch will create
    assert "Перевести в управление" in section
    assert f'action="/reconcile/nodes/{nid}/managed"' in section


async def test_blocked_node_shows_reasons_and_no_form(ui: Ui, world: World) -> None:
    nid = world.node_ids["node-1"]  # status new, never observed
    section = node_section((await ui.get("/reconcile")).text, nid)
    assert "Перевести в управление</button>" not in section
    assert "не опрашивается" in text_of(section)


async def test_unexpected_discrepancy_blocks_and_is_listed(ui: Ui, world: World) -> None:
    nid = world.node_ids["node-1"]
    await observe_ready(ui.env, nid, unknown=["stranger"])
    section = node_section((await ui.get("/reconcile")).text, nid)
    assert "stranger" in section
    assert 'name="confirm_all"' not in section
    assert "неожиданные расхождения" in text_of(section).lower()


# --- the switch ------------------------------------------------------------------------------------


async def switch_page(ui: Ui, nid: int) -> tuple[str, dict[str, str]]:
    page = (await ui.get("/reconcile")).text
    section = node_section(page, nid)
    digest = re.search(r'name="digest" value="([^"]+)"', section)
    assert digest is not None
    return section, {"digest": digest.group(1)}


async def test_switch_with_the_single_confirmation(ui: Ui, world: World) -> None:
    nid = world.node_ids["node-1"]
    await observe_ready(ui.env, nid)
    _, fields = await switch_page(ui, nid)
    response = await ui.post(f"/reconcile/nodes/{nid}/managed", {**fields, "confirm_all": "1"})
    assert response.status_code == 303 and response.headers["location"] == f"/reconcile#node-{nid}"
    assert (await node_row(ui.env, nid))["mode"] == "managed"
    record = await setting_value(ui.env, f"managed.switch.{nid}")
    assert record["state"] == "pending" and record["expected_count"] == 1
    assert "node.mode_managed" in await audit_actions(ui.env)
    page = (await ui.get("/reconcile")).text
    assert "переведён в режим управления" in text_of(page)
    assert "Вернуть в наблюдение" in node_section(page, nid)


async def test_switch_with_every_item_ticked(ui: Ui, world: World) -> None:
    nid = world.node_ids["node-1"]
    await observe_ready(ui.env, nid)
    response = await ui.post(f"/reconcile/nodes/{nid}/managed", {"confirm": "probe_create:_probe"})
    assert response.status_code == 303
    assert (await node_row(ui.env, nid))["mode"] == "managed"


async def test_switch_without_any_confirmation_is_refused(ui: Ui, world: World) -> None:
    nid = world.node_ids["node-1"]
    await observe_ready(ui.env, nid)
    before = await audit_count(ui.env)
    response = await ui.post(f"/reconcile/nodes/{nid}/managed", {})
    assert response.status_code == 303
    assert (await node_row(ui.env, nid))["mode"] == "observe"
    assert await audit_count(ui.env) == before
    assert "Отметьте" in text_of((await ui.get("/reconcile")).text)


async def test_switch_with_a_stale_digest_is_refused(ui: Ui, world: World) -> None:
    nid = world.node_ids["node-1"]
    await observe_ready(ui.env, nid)
    await ui.post(f"/reconcile/nodes/{nid}/managed", {"digest": "0" * 16, "confirm_all": "1"})
    assert (await node_row(ui.env, nid))["mode"] == "observe"
    assert "Список изменился" in text_of((await ui.get("/reconcile")).text)


async def test_switch_with_a_wrong_item_list_is_refused(ui: Ui, world: World) -> None:
    nid = world.node_ids["node-1"]
    await observe_ready(ui.env, nid)
    await ui.post(f"/reconcile/nodes/{nid}/managed", {"confirm": "limits_clear:bob"})
    assert (await node_row(ui.env, nid))["mode"] == "observe"


async def test_switch_of_a_blocked_node_is_refused(ui: Ui, world: World) -> None:
    nid = world.node_ids["node-1"]
    await observe_ready(ui.env, nid, unknown=["intruder"])
    _, fields = await switch_page_blind(ui)
    await ui.post(f"/reconcile/nodes/{nid}/managed", {**fields, "confirm_all": "1"})
    assert (await node_row(ui.env, nid))["mode"] == "observe"
    assert "не переведён" in text_of((await ui.get("/reconcile")).text)


async def switch_page_blind(ui: Ui) -> tuple[str, dict[str, str]]:
    return "", {"digest": "0" * 16}


async def test_back_to_observe(ui: Ui, world: World) -> None:
    nid = world.node_ids["node-1"]
    await observe_ready(ui.env, nid)
    await ui.post(
        f"/reconcile/nodes/{nid}/managed",
        {"confirm_all": "1", "digest": (await switch_page(ui, nid))[1]["digest"]},
    )
    response = await ui.post(f"/reconcile/nodes/{nid}/observe", {})
    assert response.status_code == 303
    assert (await node_row(ui.env, nid))["mode"] == "observe"
    assert "node.mode_observe" in await audit_actions(ui.env)
    again = await ui.post(f"/reconcile/nodes/{nid}/observe", {})
    assert again.status_code == 303
    assert (await audit_actions(ui.env)).count("node.mode_observe") == 1


# --- pause -----------------------------------------------------------------------------------------


async def test_allow_button_only_for_mass_change_pauses(ui: Ui, world: World) -> None:
    nid = world.node_ids["node-1"]
    await set_node(
        ui.env,
        nid,
        mode="managed",
        status="active",
        sync_paused=True,
        sync_paused_reason="mass_delete",
    )
    section = node_section((await ui.get("/reconcile")).text, nid)
    assert f'action="/reconcile/nodes/{nid}/allow"' in section
    assert "массовое удаление" in text_of(section)
    await set_node(ui.env, nid, sync_paused_reason="switch_mismatch")
    section = node_section((await ui.get("/reconcile")).text, nid)
    assert f'action="/reconcile/nodes/{nid}/allow"' not in section
    assert "не совпало" in text_of(section)


async def test_allow_posts_a_request_and_audits(ui: Ui, world: World) -> None:
    nid = world.node_ids["node-1"]
    await set_node(ui.env, nid, mode="managed", sync_paused=True, sync_paused_reason="mass_delete")
    response = await ui.post(f"/reconcile/nodes/{nid}/allow", {})
    assert response.status_code == 303
    assert (await setting_value(ui.env, f"sync.allow.{nid}"))["by"].startswith("admin:")
    assert "node.sync_allow" in await audit_actions(ui.env)


async def test_global_pause_needs_confirmation_and_toggles(ui: Ui, world: World) -> None:
    before = await audit_count(ui.env)
    await ui.post("/reconcile/global-pause", {"paused": "1"})
    assert await audit_count(ui.env) == before
    assert await setting_value(ui.env, "sync.global_paused") is None
    await ui.post("/reconcile/global-pause", {"paused": "1", "confirm": "1"})
    assert await setting_value(ui.env, "sync.global_paused") is True
    page = (await ui.get("/reconcile")).text
    assert 'id="global-state">включена' in page
    await ui.post("/reconcile/global-pause", {"paused": "0", "confirm": "1"})
    assert await setting_value(ui.env, "sync.global_paused") is False
    assert (await audit_actions(ui.env)).count("sync.global_pause") == 2


# --- unknown users ---------------------------------------------------------------------------------


async def test_unknown_users_listed_with_accept_and_delete_forms(ui: Ui, world: World) -> None:
    nid = world.node_ids["node-1"]
    await set_node(ui.env, nid, mode="managed", status="active")
    await observe_ready(ui.env, nid, unknown=["stranger", "bad name"], unknown_total=5)
    section = node_section((await ui.get("/reconcile")).text, nid)
    assert 'value="stranger"' in section
    assert 'value="bad name"' not in section  # no accept box for a name the panel cannot hold
    assert "И ещё 3" in text_of(section)
    assert f'action="/reconcile/nodes/{nid}/delete"' in section


async def test_delete_form_is_absent_for_an_observed_node(ui: Ui, world: World) -> None:
    nid = world.node_ids["node-1"]
    await observe_ready(ui.env, nid, unknown=["stranger"])
    section = node_section((await ui.get("/reconcile")).text, nid)
    assert f'action="/reconcile/nodes/{nid}/delete"' not in section


async def test_accept_queues_a_command(ui: Ui, world: World) -> None:
    nid = world.node_ids["node-1"]
    await observe_ready(ui.env, nid, unknown=["stranger"])
    response = await ui.post(f"/reconcile/nodes/{nid}/accept", {"username": "stranger"})
    assert response.status_code == 303
    assert "node.unknown_accept_requested" in await audit_actions(ui.env)
    section = node_section((await ui.get("/reconcile")).text, nid)
    assert "ждёт воркера" in text_of(section)


async def test_accept_without_a_selection(ui: Ui, world: World) -> None:
    nid = world.node_ids["node-1"]
    await ui.post(f"/reconcile/nodes/{nid}/accept", {})
    assert "Не выбрано" in text_of((await ui.get("/reconcile")).text)


async def test_delete_needs_the_typed_name(ui: Ui, world: World) -> None:
    nid = world.node_ids["node-1"]
    await set_node(ui.env, nid, mode="managed", status="active")
    await observe_ready(ui.env, nid, unknown=["stranger"])
    await ui.post(f"/reconcile/nodes/{nid}/delete", {"username": "stranger", "confirm": "nope"})
    assert "node.unknown_delete_requested" not in await audit_actions(ui.env)
    await ui.post(f"/reconcile/nodes/{nid}/delete", {"username": "stranger", "confirm": "stranger"})
    assert "node.unknown_delete_requested" in await audit_actions(ui.env)


# --- hostile input and security -----------------------------------------------------------------


async def test_hostile_unknown_names_are_escaped(ui: Ui, world: World) -> None:
    nid = world.node_ids["node-1"]
    await observe_ready(ui.env, nid, unknown=[XSS])
    page = (await ui.get("/reconcile")).text
    assert_escaped(page)
    assert_no_active_content(page)


@pytest.mark.parametrize(
    "path",
    [
        "/reconcile/nodes/{n}/allow",
        "/reconcile/nodes/{n}/managed",
        "/reconcile/nodes/{n}/observe",
        "/reconcile/nodes/{n}/accept",
        "/reconcile/nodes/{n}/delete",
        "/reconcile/global-pause",
    ],
)
async def test_posts_without_csrf_are_rejected(ui: Ui, world: World, path: str) -> None:
    url = path.format(n=world.node_ids["node-1"])
    before = await audit_count(ui.env)
    response = await ui.post(url, {"confirm_all": "1", "confirm": "1", "paused": "1"}, csrf=False)
    assert response.status_code == 403
    assert await audit_count(ui.env) == before


@pytest.mark.parametrize("bad", ["0", "99999", "abc", "-1", "9" * 30])
async def test_unknown_node_ids_are_404(ui: Ui, world: World, bad: str) -> None:
    for action in ("allow", "managed", "observe", "accept", "delete"):
        response = await ui.post(f"/reconcile/nodes/{bad}/{action}", {"confirm_all": "1"})
        assert response.status_code == 404


async def test_anonymous_is_redirected(ui: Ui, world: World) -> None:
    import httpx

    transport = ui.client._transport  # same app, no cookies
    async with httpx.AsyncClient(
        transport=transport,
        base_url=str(ui.client.base_url),
        headers={"X-Forwarded-For": "203.0.113.5"},
    ) as anon:
        response = await anon.get("/reconcile")
        assert response.status_code in (303, 401)
        assert "/login" in response.headers.get("location", "/login")


async def test_secrets_never_appear(ui: Ui, world: World) -> None:
    from tests.integration.ui_ops.conftest import ALL_SECRETS

    nid = world.node_ids["node-1"]
    await observe_ready(ui.env, nid, unknown=["stranger"])
    page = (await ui.get("/reconcile")).text
    assert not any(secret in page for secret in ALL_SECRETS)


async def test_forms_all_carry_the_csrf_token(ui: Ui, world: World) -> None:
    nid = world.node_ids["node-1"]
    await observe_ready(ui.env, nid, unknown=["stranger"])
    page = (await ui.get("/reconcile")).text
    assert len(re.findall(r'<form[^>]*method="post"', page)) == page.count('name="csrf_token"')
    assert forms_of(page)
