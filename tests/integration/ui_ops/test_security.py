# ruff: noqa: F811  (imported fixtures are used as parameters)
"""Cross-cutting checks of the operations screens: auth, CSRF, escaping, secrets, CSP, read-only."""

from __future__ import annotations

import json
import re

import pytest
from fastapi.routing import APIRoute

from mtpanel.web.templating import STATIC_DIR, TEMPLATES_DIR
from tests.integration.ui_ops.conftest import (
    ALL_SECRETS,
    XSS,
    Ui,
    World,
    add_alert,
    add_live,
    add_node_day,
    add_overage,
    assert_escaped,
    assert_no_active_content,
    audit_count,
    fast_argon2,  # noqa: F401  (autouse fixture)
    poll_ok,
    set_heartbeat,
    set_last_tick,
    set_node,
    set_summary,
    summary,
    ui,  # noqa: F401  (fixture)
    web_env,  # noqa: F401  (fixture)
    world,  # noqa: F401  (fixture)
)
from tests.unit.test_web_harness import api_routes
from tests.unit.test_web_templates_lint import lint_template

GET_PAGES = ("/overview", "/overview/live", "/alerts", "/alerts?state=resolved", "/observe")
OPS_TEMPLATES = (
    "overview/index.html",
    "overview/_live.html",
    "servers/detail.html",
    "servers/_parts.html",
    "alerts/list.html",
    "alerts/_parts.html",
    "observe/index.html",
)


async def populate(ui: Ui, world: World) -> int:
    """Every kind of row the operations screens render, with hostile text in the free fields."""
    env = ui.env
    n1, n2 = world.node_ids["node-1"], world.node_ids["node-2"]
    await poll_ok(env, n1, last_poll_error=XSS)
    await poll_ok(env, n2, fast_fail_streak=5, status="error", clock_skew_s=75.0)
    await set_heartbeat(env)
    await set_last_tick(env)
    await add_live(env, world.user_ids["alice"], sustained=3, connections=7)
    await add_overage(env, world.user_ids["alice"])
    alert_id = await add_alert(
        env,
        title=f"{XSS} 00112233445566778899aabbccddeeff",
        details_json=json.dumps({"k": XSS, "api_auth": "hunter2"}),
    )
    await add_alert(env, state="resolved", title=XSS, resolved_at=env.clock.now() - 9)
    await add_node_day(env, n1, 0)
    await add_node_day(env, n1, 1, polls_failed=30)
    await set_summary(
        env,
        n1,
        summary(
            env,
            counts={"unknown_user": 2, "limits_clear": 1},
            samples={"unknown_user": [XSS, "00112233445566778899aabbccddeeff"]},
        ),
    )
    await set_node(env, n2, name=XSS)
    return alert_id


# --- routes --------------------------------------------------------------------------------------


def ops_routes(ui: Ui) -> list[APIRoute]:
    prefixes = ("/alerts", "/observe", "/overview")
    return [r for r in api_routes(ui.env.app) if r.path.startswith(prefixes)]


def test_the_expected_routes_exist(ui: Ui) -> None:
    found = {(m, r.path) for r in ops_routes(ui) for m in r.methods}
    assert found == {
        ("GET", "/overview"),
        ("GET", "/overview/live"),
        ("GET", "/alerts"),
        ("POST", "/alerts/{alert_id}/ack"),
        ("POST", "/alerts/{alert_id}/mute"),
        ("POST", "/alerts/{alert_id}/unmute"),
        ("GET", "/observe"),
    }


async def test_every_page_needs_a_session(ui: Ui, world: World) -> None:
    async with ui.env.client() as anonymous:
        for path in (*GET_PAGES, "/servers/1"):
            response = await anonymous.get(path)
            assert response.status_code == 303, path
            assert response.headers["location"].startswith("/login"), path


async def test_every_post_route_rejects_a_missing_token_and_an_anonymous_caller(
    ui: Ui, world: World
) -> None:
    alert_id = await add_alert(ui.env)
    before = await audit_count(ui.env)
    for route in ops_routes(ui):
        if "POST" not in route.methods:
            continue
        path = route.path.replace("{alert_id}", str(alert_id))
        assert (await ui.post(path, {"duration": "1h"}, csrf=False)).status_code == 403, path
        async with ui.env.client() as anonymous:
            response = await anonymous.post(path, data={"duration": "1h"})
            assert response.status_code in (303, 403), path
    assert await audit_count(ui.env) == before


async def test_the_pages_have_no_state_changing_get(ui: Ui, world: World) -> None:
    await populate(ui, world)
    before = await audit_count(ui.env)
    for path in (*GET_PAGES, f"/servers/{world.node_ids['node-1']}"):
        assert (await ui.get(path)).status_code in (200, 422), path
    assert await audit_count(ui.env) == before


# --- content -------------------------------------------------------------------------------------


async def test_hostile_text_is_escaped_everywhere(ui: Ui, world: World) -> None:
    await populate(ui, world)
    for path in (*GET_PAGES, f"/servers/{world.node_ids['node-1']}"):
        page = (await ui.get(path)).text
        assert_no_active_content(page)
        for marker in ("<script>alert(1)", "<img src=x onerror"):
            assert marker not in page, path
    for path in ("/overview", "/overview/live", "/alerts", "/observe"):
        assert "&lt;script&gt;alert(1)" in (await ui.get(path)).text, path
    assert_escaped((await ui.get(f"/servers/{world.node_ids['node-1']}")).text)


async def test_no_secret_reaches_any_page_or_flash(ui: Ui, world: World) -> None:
    alert_id = await populate(ui, world)
    await ui.post(f"/alerts/{alert_id}/ack")  # queues a flash that quotes the title
    for path in (*GET_PAGES, f"/servers/{world.node_ids['node-1']}", "/alerts"):
        page = (await ui.get(path)).text
        for secret in ALL_SECRETS:
            assert secret not in page, path
        assert "hunter2" not in page, path
        assert not re.search(r"\b[0-9a-f]{32}\b", page), path
        assert "tg://proxy" not in page
        assert not re.search(r"\bee[0-9a-f]{32}", page)


async def test_the_pages_send_the_strict_security_headers(ui: Ui, world: World) -> None:
    for path in GET_PAGES:
        headers = (await ui.get(path)).headers
        assert "script-src 'self'" in headers["content-security-policy"], path
        assert "style-src 'self'" in headers["content-security-policy"], path
        assert "no-store" in headers["cache-control"], path
        assert headers["x-content-type-options"] == "nosniff", path


# --- templates and assets ------------------------------------------------------------------------


@pytest.mark.parametrize("name", OPS_TEMPLATES)
def test_the_templates_pass_the_inline_code_lint(name: str) -> None:
    assert lint_template((TEMPLATES_DIR / name).read_text(encoding="utf-8")) == []


@pytest.mark.parametrize("name", ["alerts/list.html", "alerts/_parts.html", "observe/index.html"])
def test_the_new_templates_do_not_poll(name: str) -> None:
    text = (TEMPLATES_DIR / name).read_text(encoding="utf-8")
    assert "hx-post" not in text
    assert "hx-get" not in text
    assert "hx-trigger" not in text


def test_the_only_polled_element_is_the_live_block_and_it_is_get() -> None:
    polling = sorted(
        str(path.relative_to(TEMPLATES_DIR))
        for path in TEMPLATES_DIR.rglob("*.html")
        if "every " in path.read_text(encoding="utf-8")
        and "hx-trigger" in path.read_text(encoding="utf-8")
    )
    assert [name for name in polling if name.startswith("overview/")] == ["overview/_live.html"]
    text = (TEMPLATES_DIR / "overview/_live.html").read_text(encoding="utf-8")
    assert 'hx-get="/overview/live"' in text
    assert "hx-post" not in text
    assert "hx-vals" not in text


def test_the_script_does_not_evaluate_strings_or_inject_html() -> None:
    code = (STATIC_DIR / "ops.js").read_text(encoding="utf-8")
    forbidden = r"\beval\s*\(|new\s+Function\b|\binnerHTML\b|outerHTML|document\.write"
    assert not re.search(forbidden, code)
    assert not re.search(r"https?://", code)


def test_the_script_and_the_template_agree_on_the_hooks() -> None:
    code = (STATIC_DIR / "ops.js").read_text(encoding="utf-8")
    template = (TEMPLATES_DIR / "overview/_live.html").read_text(encoding="utf-8")
    for hook in ("data-ops-live", "data-ops-error"):
        assert hook in template
    assert "[data-ops-live]" in code
    assert "[data-ops-error]" in code
    assert "ops:refresh" in code
    assert "ops:refresh" in template


def test_the_stylesheet_loads_nothing_from_elsewhere_and_has_dark_safe_colours() -> None:
    css = (STATIC_DIR / "ops.css").read_text(encoding="utf-8")
    assert not re.search(r"https?://|@import|url\(", css)
    assert re.search(r"@media \(max-width: *\d", css)  # a phone layout
    # colours come from Bootstrap's theme variables, so dark mode follows data-bs-theme
    assert re.findall(r"(?<![-\w])#[0-9a-fA-F]{3,8}\b", css) == []
    assert "--bs-body-color" in css


async def test_the_assets_are_served(ui: Ui) -> None:
    for name, kind in (("ops.css", "text/css"), ("ops.js", "javascript")):
        response = await ui.get(f"/static/{name}")
        assert response.status_code == 200
        assert kind in response.headers["content-type"]
