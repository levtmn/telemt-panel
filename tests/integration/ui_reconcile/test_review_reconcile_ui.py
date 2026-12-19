# ruff: noqa: F811
"""Review tests of the /reconcile routes: safety of destructive and permission actions."""

from __future__ import annotations

import pytest

from tests.integration.ui_reconcile.conftest import (
    Ui,
    World,
    audit_actions,
    fast_argon2,  # noqa: F401  (autouse fixture)
    set_node,
    setting_value,
    ui,  # noqa: F401
    web_env,  # noqa: F401
    world,  # noqa: F401
)


@pytest.mark.parametrize(
    "columns",
    [
        {"sync_paused": False, "sync_paused_reason": None},
        {"sync_paused": False, "sync_paused_reason": "mass_delete"},
        {"sync_paused": True, "sync_paused_reason": "switch_mismatch"},
        {"sync_paused": True, "sync_paused_reason": None},
    ],
)
async def test_allow_is_refused_unless_the_node_is_paused_by_a_mass_change(
    ui: Ui, world: World, columns: dict[str, object]
) -> None:
    """A forged POST must not open a 30 minute no-guard window on a healthy node."""
    nid = world.node_ids["node-1"]
    await set_node(ui.env, nid, mode="managed", status="active", **columns)
    response = await ui.post(f"/reconcile/nodes/{nid}/allow", {})
    assert response.status_code == 303
    assert await setting_value(ui.env, f"sync.allow.{nid}") is None
    assert "node.sync_allow" not in await audit_actions(ui.env)


async def test_allow_works_for_a_mass_pause(ui: Ui, world: World) -> None:
    nid = world.node_ids["node-1"]
    await set_node(ui.env, nid, mode="managed", sync_paused=True, sync_paused_reason="mass_disable")
    await ui.post(f"/reconcile/nodes/{nid}/allow", {})
    assert await setting_value(ui.env, f"sync.allow.{nid}") is not None


# --- the hidden _probe user ----------------------------------------------------------------------


async def _make_probe(ui: Ui) -> tuple[int, str]:
    from mtpanel.db.engine import write_tx
    from mtpanel.domain.probe_user import ensure_probe_user

    async with write_tx(ui.env.sm) as s:
        probe = await ensure_probe_user(s, actor="cli", clock=ui.env.clock)
        return probe.id, probe.secret


_PAGES = (
    "/users",
    "/users?q=probe",
    "/users?q=_probe&status=all",
    "/devices",
    "/traffic",
    "/observe",
    "/reconcile",
    "/overview",
    "/overview/live",
    "/payments",
    "/audit",
    "/alerts",
    "/backups",
    "/servers",
    "/plans",
)


@pytest.mark.parametrize("page", _PAGES)
async def test_probe_secret_is_on_no_page(ui: Ui, world: World, page: str) -> None:
    _id, secret = await _make_probe(ui)
    response = await ui.get(page)
    assert response.status_code in (200, 404)
    assert secret not in response.text


@pytest.mark.parametrize(
    "suffix", ["", "/stats", "/stats/devices.json", "/stats/traffic.json", "/billing", "/renew"]
)
async def test_probe_user_pages_do_not_exist(ui: Ui, world: World, suffix: str) -> None:
    probe_id, secret = await _make_probe(ui)
    response = await ui.get(f"/users/{probe_id}{suffix}")
    assert response.status_code == 404
    assert secret not in response.text


@pytest.mark.parametrize(
    "suffix",
    ["/edit", "/disable", "/enable", "/delete", "/renew", "/secret", "/expiry", "/rotate-secret"],
)
async def test_probe_user_cannot_be_changed_through_the_users_routes(
    ui: Ui, world: World, suffix: str
) -> None:
    probe_id, secret = await _make_probe(ui)
    from sqlalchemy import select

    from mtpanel.db.engine import read_session
    from mtpanel.db.models import User

    async with read_session(ui.env.sm) as s:
        before = (
            await s.execute(select(User.rev, User.status, User.secret).where(User.id == probe_id))
        ).one()
    response = await ui.post(
        f"/users/{probe_id}{suffix}", {"confirm": "1", "months": "1", "expires": "2030-01-01"}
    )
    assert response.status_code in (303, 400, 404, 405, 409, 422)
    assert secret not in response.text
    async with read_session(ui.env.sm) as s:
        after = (
            await s.execute(select(User.rev, User.status, User.secret).where(User.id == probe_id))
        ).one()
    assert tuple(after) == tuple(before)


async def test_hostile_names_in_flash_messages_are_escaped(ui: Ui, world: World) -> None:
    from tests.integration.ui_reconcile.conftest import (
        XSS,
        assert_escaped,
        assert_no_active_content,
    )

    nid = world.node_ids["node-1"]
    response = await ui.post(f"/reconcile/nodes/{nid}/accept", {"username": XSS})
    assert response.status_code == 303
    page = (await ui.get("/reconcile")).text
    assert "поддерживается" in page  # the refusal was flashed
    assert_escaped(page)
    assert_no_active_content(page)


async def test_get_cannot_trigger_any_action(ui: Ui, world: World) -> None:
    nid = world.node_ids["node-1"]
    for action in ("allow", "managed", "observe", "accept", "delete"):
        response = await ui.get(f"/reconcile/nodes/{nid}/{action}")
        assert response.status_code in (404, 405)
    assert (await ui.get("/reconcile/global-pause")).status_code in (404, 405)


def test_long_server_names_wrap_in_the_card_header() -> None:
    from pathlib import Path

    import mtpanel.web

    css = (Path(mtpanel.web.__file__).parent / "static" / "reconcile.css").read_text()
    header = [line for line in css.splitlines() if "card-header h2 {" in line]
    assert header
    assert "overflow-wrap: anywhere" in header[0]
