# ruff: noqa: F811  (imported fixtures are used as parameters)
"""Cross-cutting guarantees of the system screens: access, CSRF, active content, secrets."""

from __future__ import annotations

import json
import re
from urllib.parse import quote

import pytest

from mtpanel.db.engine import write_tx
from mtpanel.domain import restore
from tests.integration.ui_system.conftest import (
    ALL_SECRETS,
    LEAKY_HEX,
    PAGES,
    XSS,
    Ui,
    World,
    add_audit_rows,
    add_backup,
    assert_no_active_content,
    fast_argon2,  # noqa: F401  (autouse fixture)
    main_of,
    scan_html,
    ui,  # noqa: F401  (fixture)
    web_env,  # noqa: F401  (fixture)
    world,  # noqa: F401  (fixture)
)
from tests.unit.test_web_harness import (
    EXPECTED_CSP,
    FOREIGN_IP,
    WebEnv,
    api_routes,
)

OWNED_ROUTES = {
    ("GET", "/overview"),
    ("GET", "/audit"),
    ("GET", "/settings"),
    ("POST", "/settings/logout-all"),
    ("GET", "/backups"),
}


async def fill_everything(ui: Ui, world: World) -> None:
    """Data that exercises every rendering path of the four pages, hostile text included."""
    env = ui.env
    await add_audit_rows(
        env,
        [
            {
                "action": "test.rich",
                "actor": "admin:1",
                "summary": f"{XSS} {LEAKY_HEX}",
                "entity_type": "user",
                "entity_id": world.user_ids["alice"],
                "diff_json": json.dumps({"secret": LEAKY_HEX, "note": XSS}),
            },
            {"action": "test.rich", "entity_type": XSS, "entity_id": 3, "diff_json": "{bad"},
        ],
    )
    await add_backup(
        env,
        status="failed",
        error=f"boom {XSS} secret={LEAKY_HEX}",
        local_path=f"/x/{LEAKY_HEX}.age",
    )
    async with write_tx(env.sm) as s:
        await restore.enter_safe_mode(
            s, actor="cli", source=XSS, backup_taken_at=env.clock.now(), now=env.clock.now()
        )


# --- routes ------------------------------------------------------------------------------------


async def test_the_system_routes_are_registered(web_env: WebEnv) -> None:
    registered = {
        (method, route.path)
        for route in api_routes(web_env.app)
        for method in route.methods or set()
        if method not in ("HEAD", "OPTIONS")
    }
    assert registered >= OWNED_ROUTES


async def test_every_page_needs_a_session(web_env: WebEnv) -> None:
    async with web_env.client() as anonymous:
        for path in PAGES:
            response = await anonymous.get(path)
            assert response.status_code == 303, path
            assert response.headers["location"].startswith("/login"), path
        post = await anonymous.post("/settings/logout-all", data={"confirm": "1"})
        assert post.status_code == 303
        assert post.headers["location"].startswith("/login")


async def test_a_stranger_gets_the_same_404_as_for_an_unknown_route(web_env: WebEnv) -> None:
    async with web_env.client(ip=FOREIGN_IP) as stranger:
        unknown = await stranger.get("/no-such-page")
        assert unknown.status_code == 404
        for path in PAGES:
            response = await stranger.get(path)
            assert response.status_code == 404, path
            assert response.content == unknown.content
        post = await stranger.post("/settings/logout-all", data={"confirm": "1"})
        assert post.status_code == 404


async def test_every_post_route_refuses_a_request_without_the_token(ui: Ui) -> None:
    posts = [
        route.path
        for route in api_routes(ui.env.app)
        if "POST" in (route.methods or set()) and route.path in {p for _m, p in OWNED_ROUTES}
    ]
    assert posts == ["/settings/logout-all"]
    for path in posts:
        assert (await ui.post(path, {"confirm": "1"}, csrf=False)).status_code == 403
    assert len(await ui.env.sessions()) == 1
    assert (await ui.env.sessions())[0].revoked_at is None


@pytest.mark.parametrize("path", PAGES)
async def test_no_other_method_is_accepted(ui: Ui, path: str) -> None:
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        response = await ui.client.request(method, path, headers={"X-CSRF-Token": ui.csrf})
        assert response.status_code == 405, (method, path)


# --- headers and active content ----------------------------------------------------------------


@pytest.mark.parametrize("path", PAGES)
async def test_security_headers(ui: Ui, path: str) -> None:
    response = await ui.get(path)
    assert response.headers["content-security-policy"] == EXPECTED_CSP
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["content-type"].startswith("text/html")


@pytest.mark.parametrize("path", PAGES)
async def test_pages_have_no_active_content_even_with_hostile_data(
    ui: Ui, world: World, path: str
) -> None:
    await fill_everything(ui, world)
    response = await ui.get(path)
    assert response.status_code == 200
    assert_no_active_content(response.text)
    for marker in ("<script>alert(1)", "<img src=x onerror"):
        assert marker not in response.text


async def test_the_pages_load_only_local_resources(ui: Ui, world: World) -> None:
    for path in PAGES:
        scanner = scan_html((await ui.get(path)).text)
        for tag, name, value in scanner.attrs:
            if name in ("src", "href", "action") and tag in ("script", "link", "img", "form"):
                assert value.startswith("/") or value.startswith("data:"), (path, tag, value)


# --- secrets -----------------------------------------------------------------------------------


@pytest.mark.parametrize("path", PAGES)
async def test_no_secret_shape_appears_on_any_page(ui: Ui, world: World, path: str) -> None:
    await fill_everything(ui, world)
    page = (await ui.get(path)).text
    for secret in (*ALL_SECRETS, LEAKY_HEX):
        assert secret not in page
    assert not re.search(r"(?i)(?:ee|dd)?[0-9a-f]{32,}", re.sub(r"csrf[^>]*", "", page))
    assert "tg://proxy" not in page


async def test_the_csrf_token_is_the_only_long_random_string(ui: Ui, world: World) -> None:
    page = (await ui.get("/settings")).text
    tokens = set(re.findall(r"[A-Za-z0-9_-]{40,}", page))
    assert tokens <= {ui.csrf}


# --- robustness --------------------------------------------------------------------------------


@pytest.mark.parametrize("path", PAGES)
@pytest.mark.parametrize(
    "query",
    [
        "",
        "?page=%FF",
        "?page=99999999999999999999",
        "?q=" + quote("я" * 3000),
        "?" + "&".join(f"k{i}=v" for i in range(200)),
        "?actor=%00&action=%1f&q=%ef%bf%be",
        "?date_from=2026-01-01&date_to=2026-01-01&entity_type=user&entity_id=1",
    ],
)
async def test_odd_query_strings_never_cause_a_server_error(ui: Ui, path: str, query: str) -> None:
    response = await ui.get(path + query)
    assert response.status_code in (200, 422), (path, query[:60], response.status_code)


@pytest.mark.parametrize("path", PAGES)
async def test_pages_are_accessible_enough(ui: Ui, world: World, path: str) -> None:
    page = (await ui.get(path)).text
    main = main_of(page)
    assert len(re.findall(r"<h1\b", main)) == 1
    assert 'name="viewport"' in page
    assert '<html lang="ru">' in page
    # every table header cell says what it heads
    assert "<th>" not in main
    # every visible form control has a label
    for tag, attrs in re.findall(r"<(input|select|textarea)\b([^>]*)>", main):
        if 'type="hidden"' in attrs:
            continue
        control_id = re.search(r'\bid="([^"]+)"', attrs)
        assert control_id is not None, (path, tag, attrs)
        assert f'for="{control_id.group(1)}"' in main, (path, control_id.group(1))
