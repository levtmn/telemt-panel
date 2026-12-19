"""Cross-cutting guarantees of the catalog screens: CSRF, login, headers, routing."""

from __future__ import annotations

import re

import pytest
from fastapi.routing import APIRoute

from mtpanel.web.app import discover_routes
from tests.integration.ui_catalog.conftest import (
    ALL_SECRETS,
    Ui,
    World,
    assert_no_active_content,
    audit_rows,
    catalog_audit,
)
from tests.unit.test_web_harness import EXPECTED_CSP, api_routes

PREFIXES = ("/plans", "/entry-points", "/servers")


def own_routes(ui: Ui) -> list[APIRoute]:
    return [
        route
        for route in api_routes(ui.env.app)
        if route.path == PREFIXES[0]
        or route.path.startswith(tuple(prefix + "/" for prefix in PREFIXES))
        or route.path in PREFIXES
    ]


def concrete(path: str, world: World) -> str:
    """Fill the path parameters with ids of seeded objects."""
    ids = {
        "plan_id": world.plan_ids["m1d2"],
        "entry_id": world.entry_ids["main"],
        "node_id": world.node_ids["node-1"],
    }
    return re.sub(r"\{(\w+)\}", lambda m: str(ids[m.group(1)]), path)


def test_the_expected_routes_exist(ui: Ui) -> None:
    pairs = {(m, r.path) for r in own_routes(ui) for m in r.methods}
    assert pairs >= {
        ("GET", "/plans"),
        ("GET", "/plans/new"),
        ("POST", "/plans"),
        ("GET", "/plans/{plan_id}/edit"),
        ("POST", "/plans/{plan_id}"),
        ("POST", "/plans/{plan_id}/deactivate"),
        ("POST", "/plans/{plan_id}/delete"),
        ("GET", "/entry-points"),
        ("GET", "/entry-points/new"),
        ("POST", "/entry-points"),
        ("GET", "/entry-points/{entry_id}/edit"),
        ("POST", "/entry-points/{entry_id}"),
        ("POST", "/entry-points/{entry_id}/retire"),
        ("POST", "/entry-points/reorder"),
        ("GET", "/servers"),
        ("GET", "/servers/new"),
        ("POST", "/servers"),
        ("GET", "/servers/{node_id}"),
        ("GET", "/servers/{node_id}/edit"),
        ("POST", "/servers/{node_id}"),
        ("POST", "/servers/{node_id}/api-auth"),
        ("POST", "/servers/{node_id}/observe/start"),
        ("POST", "/servers/{node_id}/observe/pause"),
        ("POST", "/servers/{node_id}/observe/resume"),
        ("POST", "/servers/{node_id}/retire"),
        ("POST", "/servers/{node_id}/restore"),
    }


def test_only_get_and_post_are_used_and_every_mutation_is_a_post(ui: Ui) -> None:
    for route in own_routes(ui):
        assert route.methods <= {"GET", "POST"}, route.path


def test_literal_paths_are_registered_before_parameterised_ones(ui: Ui) -> None:
    order = [(sorted(r.methods)[0], r.path) for r in own_routes(ui)]
    assert order.index(("POST", "/entry-points/reorder")) < order.index(
        ("POST", "/entry-points/{entry_id}")
    )
    assert order.index(("GET", "/servers/new")) < order.index(("GET", "/servers/{node_id}"))
    assert order.index(("GET", "/plans/new")) < order.index(("GET", "/plans/{plan_id}/edit"))


async def test_every_post_without_a_token_is_refused_and_changes_nothing(
    ui: Ui, world: World
) -> None:
    posts = [r for r in own_routes(ui) if "POST" in r.methods]
    assert len(posts) == 16
    for route in posts:
        url = concrete(route.path, world)
        for data in ({}, {"csrf_token": ""}, {"csrf_token": "not-the-token"}):
            response = await ui.client.post(url, data=data)
            assert response.status_code == 403, (url, data, response.status_code)
        # also with a body that would have been accepted
        response = await ui.client.post(url, data={"confirm": "1", "id": "1", "direction": "up"})
        assert response.status_code == 403, url
    assert await catalog_audit(ui.env) == []
    assert [e for e in await audit_rows(ui.env) if e.action != "auth.login"] == []


async def test_a_csrf_token_in_the_header_is_accepted_like_the_form_field(
    ui: Ui, world: World
) -> None:
    response = await ui.client.post(
        f"/plans/{world.plan_ids['unused']}/deactivate", headers={"X-CSRF-Token": ui.csrf}
    )
    assert response.status_code == 303


async def test_every_get_and_post_requires_a_login(ui: Ui, world: World) -> None:
    async with ui.env.client() as anonymous:
        for route in own_routes(ui):
            url = concrete(route.path, world)
            response = (
                await anonymous.get(url)
                if "GET" in route.methods
                else await anonymous.post(url, data={})
            )
            assert response.status_code in (303, 403), (url, response.status_code)
            if response.status_code == 303:
                assert response.headers["location"].startswith("/login"), url
    # nothing was done on behalf of a stranger
    assert await catalog_audit(ui.env) == []


async def test_foreign_ip_gets_the_canonical_404(ui: Ui, world: World) -> None:
    async with ui.env.client(ip="198.51.100.9") as stranger:
        for route in own_routes(ui):
            url = concrete(route.path, world)
            response = (
                await stranger.get(url)
                if "GET" in route.methods
                else await stranger.post(url, data={})
            )
            assert response.status_code == 404, url


async def test_pages_carry_the_csp_headers_no_active_content_and_the_catalog_stylesheet(
    ui: Ui, world: World
) -> None:
    for route in own_routes(ui):
        if "GET" not in route.methods:
            continue
        response = await ui.get(concrete(route.path, world))
        assert response.status_code == 200, route.path
        assert response.headers["content-security-policy"] == EXPECTED_CSP
        assert "no-store" in response.headers["cache-control"]
        assert_no_active_content(response.text)
        assert '<link rel="stylesheet" href="/static/catalog.css">' in response.text, route.path
        inline = re.findall(r"<script(?![^>]*\bsrc=)[^>]*>", response.text)
        assert inline == [], route.path


async def test_every_form_carries_the_session_token(ui: Ui, world: World) -> None:
    for path in (
        "/plans/new",
        f"/plans/{world.plan_ids['unused']}/edit",
        "/entry-points",
        "/entry-points/new",
        f"/entry-points/{world.entry_ids['main']}/edit",
        "/servers/new",
        f"/servers/{world.node_ids['node-1']}",
        f"/servers/{world.node_ids['node-1']}/edit",
    ):
        page = (await ui.get(path)).text
        main = page.split('<main class="app-main">', 1)[1]
        forms = re.findall(r"<form\b.*?</form>", main, flags=re.DOTALL)
        assert forms, path
        for form in forms:
            if 'method="post"' in form:
                assert f'name="csrf_token" value="{ui.csrf}"' in form, path
            else:
                pytest.fail(f"{path}: a form that is not a POST form")


def test_navigation_entries_and_their_order() -> None:
    _, nav = discover_routes()
    entries = {item.href: (item.label_ru, item.order) for item in nav}
    assert entries["/plans"] == ("Тарифы", 40)
    assert entries["/entry-points"] == ("Точки входа", 50)
    assert entries["/servers"] == ("Серверы", 60)
    hrefs = [item.href for item in nav]
    assert hrefs.index("/plans") < hrefs.index("/entry-points") < hrefs.index("/servers")


@pytest.mark.parametrize(
    "query",
    [
        "?retired=%00",
        "?retired[]=1",
        "?x=<script>alert(1)</script>",
        "?node=%27%22%3E%3Cscript%3E",
        "?" + "a=1&" * 500,
        "?retired=" + "1" * 5000,
    ],
)
async def test_hostile_query_strings_never_break_a_page(ui: Ui, world: World, query: str) -> None:
    for path in ("/plans", "/entry-points", "/entry-points/new", "/servers", "/servers/new"):
        response = await ui.get(path + query)
        assert response.status_code == 200, (path, query)
        assert "<script>alert(1)" not in response.text


async def test_user_secrets_never_leave_the_user_card(ui: Ui, world: World) -> None:
    paths = [
        "/plans",
        "/plans/new",
        "/entry-points",
        "/entry-points?retired=1",
        "/servers",
        "/servers/new",
    ]
    paths += [f"/plans/{pid}/edit" for pid in world.plan_ids.values()]
    paths += [f"/servers/{nid}" for nid in world.node_ids.values()]
    paths += [f"/servers/{nid}/edit" for nid in world.node_ids.values()]
    paths += [f"/entry-points/{eid}/edit" for eid in world.entry_ids.values()]
    for path in paths:
        response = await ui.get(path)
        assert response.status_code == 200, path
        for secret in ALL_SECRETS:
            assert secret not in response.text, (path, secret)
        # not even in the form of a ready-made ee-link of a real user
        assert "secret=ee" not in response.text.replace(
            "secret=ee00112233445566778899aabbccddeeff", ""
        )
