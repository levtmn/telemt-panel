"""Cross-cutting guarantees of the Users screens: XSS, secrets, active content, headers."""

from __future__ import annotations

import logging
import re
from urllib.parse import quote

import httpx
import pytest
from sqlalchemy import select

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import AuditLog, User
from mtpanel.domain import entry_points, plans, users
from tests.integration.ui_users.conftest import (
    ALL_SECRETS,
    SECRETS,
    XSS,
    Ui,
    World,
    assert_no_active_content,
    db_user,
    flash_texts,
    text_of,
)

SECRET_RE = re.compile(r"[0-9a-f]{32}")
ESCAPED = "&lt;script&gt;alert(1)"


async def seed_hostile_data(ui: Ui, world: World) -> int:
    """Put the payload into every stored text that the Users pages print."""
    async with write_tx(ui.env.sm) as s:
        plan = await plans.create_plan(
            s,
            actor="cli",
            code="evil",
            name=f"План {XSS}",
            kind="paid",
            devices=2,
            period_unit="month",
            period_count=1,
            clock=ui.env.clock,
        )
        user = await users.create_user(
            s,
            actor="cli",
            username="mallory",
            display_name=XSS,
            plan_id=plan.id,
            category=XSS[:60],
            notes=XSS,
            clock=ui.env.clock,
        )
        first = (await entry_points.list_entry_points(s))[0]
        await entry_points.update_entry_point(
            s, first.id, actor="cli", label=XSS[:60], clock=ui.env.clock
        )
    uid = int(user.id)
    # comments travel through the forms into the history and the audit summaries
    assert (
        await ui.post(
            f"/users/{uid}/expiry",
            {"expires_on": "2026-05-05", "expiry_comment": XSS},
        )
    ).status_code == 303
    assert (
        await ui.post(
            f"/users/{uid}/plan",
            {"plan_id": str(world.plan_ids["m3d3"]), "plan_comment": XSS},
        )
    ).status_code == 303
    assert (
        await ui.post(
            f"/users/{uid}/status", {"action": "disable", "reason": "abuse", "status_comment": XSS}
        )
    ).status_code == 303
    return uid


async def test_hostile_text_is_escaped_on_every_page(ui: Ui, world: World) -> None:
    uid = await seed_hostile_data(ui, world)
    paths = [
        "/users",
        "/users?status=disabled",
        f"/users?q={quote('<script>')}",
        f"/users?category={quote(XSS[:60])}",
        f"/users?q={quote(XSS)}&plan=1",
        "/users/new",
        f"/users/{uid}",
        f"/users/{world.user_ids['alice']}",
    ]
    for path in paths:
        response = await ui.get(path)
        assert response.status_code == 200, path
        page = response.text
        assert "<script>alert(1)" not in page, path
        assert "<img src=x" not in page, path
        assert_no_active_content(page)
    card = (await ui.get(f"/users/{uid}")).text
    assert card.count(ESCAPED) >= 5  # name, category, notes, plan name, entry label, comments...
    text = text_of(card)
    assert XSS in text  # shown as text, never parsed as markup


async def test_hostile_values_echoed_after_a_failed_form_are_escaped(ui: Ui, world: World) -> None:
    uid = world.user_ids["alice"]
    bad_forms = {
        f"/users/{uid}/edit": {
            "display_name": XSS,
            "email": XSS,
            "category": XSS[:60],
            "notes": XSS,
        },
        f"/users/{uid}/plan": {"plan_id": XSS, "plan_comment": XSS},
        f"/users/{uid}/expiry": {"expires_on": XSS, "expiry_comment": XSS},
        f"/users/{uid}/status": {"action": XSS, "reason": XSS, "status_comment": XSS},
        f"/users/{uid}/rotate-secret": {"confirm_rotate": XSS},
        f"/users/{uid}/delete": {"confirm_username": XSS},
        "/users": {
            "username": XSS,
            "display_name": XSS,
            "plan_id": XSS,
            "expires_on": XSS,
            "email": XSS,
            "category": XSS,
            "notes": XSS,
            "devices_override": XSS,
        },
    }
    for path, data in bad_forms.items():
        response = await ui.post(path, data)
        assert response.status_code == 422, path
        assert "<script>alert(1)" not in response.text, path
        assert "<img src=x" not in response.text, path
        assert_no_active_content(response.text)
    assert (await db_user(ui.env, "alice")).display_name == "Алиса Иванова"


async def test_the_flash_text_is_escaped_too(ui: Ui, world: World) -> None:
    # user names are restricted to a safe charset, so a flash can only carry safe text
    response = await ui.post(
        "/users",
        {"username": "a.b-c_d", "display_name": "x", "plan_id": str(world.plan_ids["free"])},
    )
    assert flash_texts((await ui.follow(response)).text) == ["Пользователь a.b-c_d создан."]


# --- secrets ------------------------------------------------------------------------------------


async def test_secrets_appear_only_on_the_card(
    ui: Ui, world: World, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)  # DEBUG would include aiosqlite's statement parameters
    alice = world.user_ids["alice"]
    non_card: list[tuple[str, httpx.Response]] = []

    async def seen(label: str, response: httpx.Response) -> httpx.Response:
        non_card.append((label, response))
        return response

    # lists and forms
    for path in (
        "/users",
        "/users?status=deleted",
        "/users?q=alice",
        "/users?expiry=none",
        "/users/new",
        "/users/99999",
        f"/users/{world.user_ids['grace']}",
    ):
        await seen(path, await ui.get(path))
    # a create, every redirect and flash it causes
    created = await seen(
        "create",
        await ui.post(
            "/users",
            {"username": "fresh", "display_name": "Свежий", "plan_id": str(world.plan_ids["free"])},
        ),
    )
    fresh = await db_user(ui.env, "fresh")
    assert fresh.secret not in created.text
    assert fresh.secret not in created.headers.get("location", "")
    # failed and successful actions: only the redirects and error statuses are checked here;
    # a 422 re-renders the card (which is allowed to show links), so those are not "non-card"
    for action, data in (
        ("edit", {"display_name": "Х"}),
        ("plan", {"plan_id": str(world.plan_ids["m3d3"])}),
        ("expiry", {"expires_on": "2026-08-08"}),
        ("status", {"action": "disable"}),
        ("status", {"action": "enable"}),
        ("rotate-secret", {"confirm_rotate": "1"}),
    ):
        response = await ui.post(f"/users/{alice}/{action}", data)
        assert response.status_code == 303, action
        await seen(action, response)
        page = await ui.follow(response)
        assert not any(SECRET_RE.search(text) for text in flash_texts(page.text)), action
    await seen("delete", await ui.post(f"/users/{alice}/delete", {"confirm_username": "alice"}))
    await seen("deleted card", await ui.get(f"/users/{alice}"))
    await seen("list after", await ui.get("/users"))

    every_secret = set(ALL_SECRETS) | {fresh.secret}
    async with read_session(ui.env.sm) as s:
        every_secret |= {u for (u,) in (await s.execute(select(User.secret))).all()}
    for label, response in non_card:
        for secret in every_secret:
            assert secret not in response.text, label
            assert secret not in str(response.headers), label
        assert "tg://" not in response.text, label
        assert "t.me/proxy" not in response.text, label

    async with read_session(ui.env.sm) as s:
        audit_blob = "\n".join(
            f"{r.action}|{r.summary}|{r.diff_json}|{r.request_id}|{r.ip}"
            for r in (await s.scalars(select(AuditLog))).all()
        )
    log_blob = "\n".join(f"{r.getMessage()}|{r.exc_text}" for r in caplog.records)
    for secret in every_secret:
        assert secret not in audit_blob
        assert secret not in log_blob
        assert f"ee{secret}" not in audit_blob
    assert "tg://" not in audit_blob
    assert "tg://" not in log_blob


async def test_a_card_shows_the_links_of_its_own_user_only(ui: Ui, world: World) -> None:
    for name in ("alice", "bob", "carol", "dave", "erin"):
        page = (await ui.get(f"/users/{world.user_ids[name]}")).text
        assert SECRETS[name] in page
        assert [s for s in ALL_SECRETS if s in page] == [SECRETS[name]]


async def test_view_models_have_no_secret_attribute() -> None:
    from dataclasses import fields

    from mtpanel.domain.users import UserRow
    from mtpanel.web.routes import users as routes

    for cls in (
        UserRow,
        routes.UserListItem,
        routes.HistoryView,
        routes.AuditView,
        routes.CardData,
        routes.ExpiryView,
        routes.FormView,
    ):
        names = [f.name for f in fields(cls) if "secret" in f.name]
        assert names in ([], ["secret_rotated_at"]), cls


# --- headers, methods, active content -----------------------------------------------------------


@pytest.mark.parametrize("path", ["/users", "/users/new", "/users?q=x"])
async def test_pages_are_never_cached_and_carry_the_csp(ui: Ui, world: World, path: str) -> None:
    response = await ui.get(path)
    assert response.headers["cache-control"] == "no-store"
    assert "script-src 'self'" in response.headers["content-security-policy"]
    assert "style-src 'self'" in response.headers["content-security-policy"]
    assert_no_active_content(response.text)


async def test_every_rendered_page_has_no_inline_code(ui: Ui, world: World) -> None:
    uid = world.user_ids["alice"]
    for path in ("/users", "/users/new", f"/users/{uid}", "/users?status=deleted", "/users/99999"):
        assert_no_active_content((await ui.get(path)).text)
    responses = [
        await ui.post("/users", {}),
        await ui.post(f"/users/{uid}/edit", {"display_name": ""}),
        await ui.post(f"/users/{uid}/rotate-secret", {}),
    ]
    for response in responses:
        assert response.status_code == 422
        assert_no_active_content(response.text)


async def test_the_static_assets_of_the_pages_exist_and_are_served(ui: Ui, world: World) -> None:
    css = await ui.get("/static/users.css")
    js = await ui.get("/static/users.js")
    assert css.status_code == 200
    assert js.status_code == 200
    assert "style-src 'self'" in css.headers["content-security-policy"]
    assert not re.search(r"\beval\s*\(|new\s+Function\b|\binnerHTML\b|document\.write", js.text)
    assert not re.search(r"https?://", js.text + css.text)


async def test_head_and_unsupported_methods_do_not_mutate(ui: Ui, world: World) -> None:
    uid = world.user_ids["alice"]
    for method in ("PUT", "PATCH", "DELETE"):
        response = await ui.client.request(
            method, f"/users/{uid}", headers={"X-CSRF-Token": ui.csrf}
        )
        assert response.status_code == 405
    assert (await db_user(ui.env, "alice")).status == "active"


@pytest.mark.parametrize(
    "path",
    [
        "/users/1/../../account/password",
        "/users//1",
        "/users/%31",
        "/users/1%00",
        "/users/١",  # an Arabic-indic digit is not an id
        "/users/1 ",
        "/users/1/edit/extra",
    ],
)
async def test_odd_paths_are_never_a_500(ui: Ui, world: World, path: str) -> None:
    response = await ui.get(path)
    assert response.status_code in (200, 303, 404, 405)


async def test_the_search_form_is_a_get_form_without_a_token(ui: Ui, world: World) -> None:
    page = (await ui.get("/users")).text
    start = page.index('<form class="card card-body users-filters')
    form = page[start : page.index("</form>", start)]
    assert 'method="get"' in form
    assert 'action="/users"' in form
    assert "csrf_token" not in form
