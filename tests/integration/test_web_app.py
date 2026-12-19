# ruff: noqa: PT018, F811  (narrowing asserts; imported fixtures are used as parameters)
"""The application factory: discovery, state, lifespan, health, error pages, static files."""

from __future__ import annotations

import logging
import re
import sys
import textwrap
from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import httpx
import pytest
from fastapi import HTTPException, Request
from fastapi.responses import PlainTextResponse, RedirectResponse
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.domain import auth
from mtpanel.timeutil import FakeClock, SystemClock
from mtpanel.web import routes as routes_package
from mtpanel.web.app import create_app, discover_routes
from mtpanel.web.deps import public
from mtpanel.web.errors import WebError
from mtpanel.web.flash import flash
from mtpanel.web.nav import NavItem
from tests.unit.test_web_harness import (
    ALLOWED_IP,
    WebEnv,
    add_route,
    build_env,
    dev_env,  # noqa: F401  (fixture)
    fast_argon2,  # noqa: F401  (autouse fixture)
    logged_in,
    make_dev_settings,
    make_settings,
    web_env,  # noqa: F401  (fixture)
)

# --- the factory --------------------------------------------------------------------------------


async def test_create_app_state_and_disabled_docs(web_env: WebEnv) -> None:
    app = web_env.app
    assert app.docs_url is None and app.redoc_url is None and app.openapi_url is None
    assert app.state.settings is web_env.settings
    assert app.state.clock is web_env.clock
    assert app.state.sessionmaker is web_env.sm
    # not ``== ()``: business pages (users, plans, ...) add their own NAV entries later
    assert isinstance(app.state.nav, tuple) and all(isinstance(i, NavItem) for i in app.state.nav)
    assert app.state.login_limiter.limit == web_env.settings.sessions.login_rate_per_min


def test_create_app_defaults_to_the_system_clock_and_loads_settings_from_the_environment(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    config = tmp_path / "mtpanel.toml"
    config.write_text(
        textwrap.dedent(
            """
            env = "dev"
            base_url = "http://panel.test"
            [access]
            allowed_admin_ips = ["203.0.113.0/24"]
            """
        )
    )
    monkeypatch.setenv("MTPANEL_CONFIG", str(config))
    app = create_app()
    assert app.state.settings.env == "dev"
    assert isinstance(app.state.clock, SystemClock)
    assert app.state.sessionmaker is None  # created by the lifespan, from paths.db_path


def test_create_app_is_a_factory_each_call_has_its_own_state() -> None:
    one = create_app(make_settings(), clock=FakeClock())
    two = create_app(make_settings(), clock=FakeClock())
    assert one is not two
    assert one.state.flashes is not two.state.flashes
    assert one.state.login_limiter is not two.state.login_limiter


# --- lifespan -----------------------------------------------------------------------------------


async def test_lifespan_creates_and_disposes_the_engine_when_none_is_injected(
    migrated_db_path: Path,
) -> None:
    settings = make_settings(paths={"state_dir": str(migrated_db_path.parent)})
    app = create_app(settings, clock=FakeClock())
    assert app.state.sessionmaker is None
    async with app.router.lifespan_context(app):
        assert app.state.sessionmaker is not None
        assert app.state.engine is not None
        assert auth._dummy is not None  # the dummy hash was prepared (no timing signature)
        transport = httpx.ASGITransport(app=app, client=("198.51.100.1", 1))
        async with httpx.AsyncClient(
            transport=transport,
            base_url=settings.base_origin,
            headers={"X-Forwarded-For": ALLOWED_IP},
        ) as client:
            assert (await client.get("/healthz")).json() == {"status": "ok"}
    assert app.state.sessionmaker is None and app.state.engine is None


async def test_lifespan_does_not_touch_an_injected_sessionmaker(web_env: WebEnv) -> None:
    async with web_env.app.router.lifespan_context(web_env.app):
        assert web_env.app.state.sessionmaker is web_env.sm
        assert web_env.app.state.engine is None
    assert web_env.app.state.sessionmaker is web_env.sm  # still usable afterwards
    async with web_env.client() as client:
        assert (await client.get("/healthz")).status_code == 200


async def test_lifespan_fails_fast_when_the_database_is_missing(tmp_path: Path) -> None:
    settings = make_settings(paths={"state_dir": str(tmp_path / "nothing-here")})
    app = create_app(settings, clock=FakeClock())
    with pytest.raises(FileNotFoundError, match="database not found"):
        async with app.router.lifespan_context(app):
            pass


# --- router and NAV discovery -------------------------------------------------------------------


@pytest.fixture
def extra_routes(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[Path]:
    """A directory searched for route modules in addition to the real package."""
    monkeypatch.setattr(routes_package, "__path__", [*routes_package.__path__, str(tmp_path)])
    yield tmp_path
    for name in [n for n in sys.modules if n.startswith("mtpanel.web.routes.zz_")]:
        del sys.modules[name]


GOOD_MODULE = """
from fastapi import APIRouter, Request
from mtpanel.web.deps import CurrentAdmin, render
from mtpanel.web.nav import NavItem

router = APIRouter()
NAV = [
    NavItem("Аудит", "/zz/audit", order=90),
    NavItem("Пользователи <b>", "/zz/users", order=10, icon="👥"),
]


@router.get("/zz/users")
async def users(request: Request, admin: CurrentAdmin):
    return render(request, "error.html", code=200, title="Пользователи", message="список")


@router.get("/zz/audit")
async def audit(request: Request, admin: CurrentAdmin):
    return render(request, "error.html", code=200, title="Аудит", message="журнал")
"""


async def test_routers_and_nav_are_discovered_without_registration(
    extra_routes: Path, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    (extra_routes / "zz_users.py").write_text(GOOD_MODULE)
    (extra_routes / "_zz_private.py").write_text(
        "raise RuntimeError('private modules are skipped')"
    )
    env = await build_env(sessionmaker)
    # only the entries of this test: real business pages may have registered theirs as well
    assert [(n.label_ru, n.href) for n in env.app.state.nav if n.href.startswith("/zz/")] == [
        ("Пользователи <b>", "/zz/users"),
        ("Аудит", "/zz/audit"),
    ]
    async with logged_in(env) as client:
        page = await client.get("/zz/users")
        assert page.status_code == 200
        html = page.text
        assert "&lt;b&gt;" in html and "<b>" not in html  # labels are escaped
        assert 'class="nav-link active" href="/zz/users"' in html
        assert 'aria-current="page"' in html
        assert 'class="nav-link" href="/zz/audit"' in html
        assert 'class="nav-icon" aria-hidden="true">👥' in html
        assert html.index("/zz/users") < html.index("/zz/audit")  # sorted by order
        other = await client.get("/zz/audit")
        assert 'class="nav-link active" href="/zz/audit"' in other.text
    async with env.client() as anonymous:
        root = await anonymous.get("/")
        # the first sidebar entry, whichever pages are installed
        assert root.status_code == 303 and root.headers["location"] == env.app.state.nav[0].href
        protected = await anonymous.get("/zz/users")
        assert protected.status_code == 303 and protected.headers["location"].startswith("/login")


async def test_the_root_goes_to_healthz_without_nav_items(
    monkeypatch: pytest.MonkeyPatch, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    from mtpanel.web import app as app_module

    real_discover = app_module.discover_routes
    # business pages bring their own NAV; this test is about the core alone
    monkeypatch.setattr(app_module, "discover_routes", lambda: (real_discover()[0], []))
    env = await build_env(sessionmaker)
    assert env.app.state.nav == ()
    async with env.client() as client:
        response = await client.get("/")
        assert response.status_code == 303 and response.headers["location"] == "/healthz"
        followed = await client.get(response.headers["location"])
        assert followed.json() == {"status": "ok"}


def test_a_route_module_with_a_broken_nav_stops_the_app(extra_routes: Path) -> None:
    (extra_routes / "zz_bad_nav.py").write_text(
        "from fastapi import APIRouter\nrouter = APIRouter()\nNAV = ['/users']\n"
    )
    with pytest.raises(TypeError, match="NAV must be a list"):
        discover_routes()


def test_a_route_module_that_fails_to_import_stops_the_app(extra_routes: Path) -> None:
    (extra_routes / "zz_broken.py").write_text("import module_that_does_not_exist_anywhere\n")
    with pytest.raises(ModuleNotFoundError):
        discover_routes()


def test_a_module_without_a_router_is_fine_and_nav_only_modules_count(extra_routes: Path) -> None:
    (extra_routes / "zz_helpers.py").write_text("VALUE = 1\n")
    (extra_routes / "zz_navonly.py").write_text(
        "from mtpanel.web.nav import NavItem\nNAV = [NavItem('Только меню', '/zz/x', order=5)]\n"
    )
    routers, nav = discover_routes()
    assert [i.href for i in nav if i.href.startswith("/zz/")] == ["/zz/x"]
    assert len(routers) >= 2  # auth and health at least


def test_the_real_routes_package_exposes_auth_and_health() -> None:
    from mtpanel.web.routes import auth as auth_routes
    from mtpanel.web.routes import health as health_routes

    routers, nav = discover_routes()
    paths = {r.path for router in routers for r in router.routes}  # type: ignore[attr-defined]
    assert {"/login", "/logout", "/logout/all", "/account/password", "/healthz", "/"} <= paths
    # the core contributes no sidebar entry; business pages add theirs (so ``nav`` may be filled)
    assert getattr(auth_routes, "NAV", None) is None and getattr(health_routes, "NAV", None) is None
    assert all(isinstance(item, NavItem) for item in nav)


def test_nav_items_sort_by_order_then_label() -> None:
    items = [NavItem("B", "/b", 10), NavItem("A", "/a", 10), NavItem("C", "/c", 5)]
    assert [i.label_ru for i in sorted(items, key=lambda i: (i.order, i.label_ru, i.href))] == [
        "C",
        "A",
        "B",
    ]


# --- health -------------------------------------------------------------------------------------


async def test_healthz_is_minimal(web_env: WebEnv) -> None:
    async with web_env.client() as client:
        response = await client.get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert response.headers["content-type"] == "application/json"
    assert "set-cookie" not in response.headers
    text = response.text.lower()
    for word in ("version", "python", "sqlite", "path", "secret", "uvicorn"):
        assert word not in text


async def test_healthz_reports_a_database_failure_without_details(
    web_env: WebEnv, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    from mtpanel.web.routes import health

    def broken(sm: object) -> object:
        raise RuntimeError(
            "sqlite3.OperationalError: disk I/O error at /var/lib/mtpanel/mtpanel.db"
        )

    monkeypatch.setattr(health, "read_session", broken)
    caplog.set_level(logging.ERROR)
    async with web_env.client() as client:
        response = await client.get("/healthz")
    assert response.status_code == 503 and response.json() == {"status": "error"}
    assert "mtpanel.db" not in response.text
    assert any("health check" in r.getMessage() for r in caplog.records)


async def test_healthz_is_available_without_a_session_but_not_to_strangers(
    web_env: WebEnv,
) -> None:
    async with web_env.client() as client:
        assert (await client.get("/healthz")).status_code == 200
    async with web_env.client(ip="198.51.100.9") as stranger:
        assert (await stranger.get("/healthz")).status_code == 404


# --- error pages --------------------------------------------------------------------------------


async def test_method_not_allowed_is_a_russian_page_with_an_allow_header(web_env: WebEnv) -> None:
    async with web_env.client() as client:
        response = await client.post("/healthz")
    assert response.status_code == 405
    assert "Метод не поддерживается" in response.text
    assert "GET" in response.headers["allow"]


async def test_http_exception_details_are_never_shown(web_env: WebEnv) -> None:
    async def teapot(request: Request) -> PlainTextResponse:
        # 418 has no dedicated Russian title, so the generic "Ошибка" page is used
        raise HTTPException(status_code=418, detail="row 17 of table users violates ck_secret")

    add_route(web_env, "/_t/teapot", teapot, ["GET"])
    async with logged_in(web_env) as client:
        response = await client.get("/_t/teapot")
    assert response.status_code == 418
    assert "violates" not in response.text and "row 17" not in response.text
    assert "Ошибка" in response.text
    assert "app-sidebar" in response.text  # an authenticated page keeps the admin layout


async def test_conflict_has_its_own_russian_title_and_hides_details(web_env: WebEnv) -> None:
    async def conflict(request: Request) -> PlainTextResponse:
        raise HTTPException(status_code=409, detail="duplicate key value violates ux_username")

    add_route(web_env, "/_t/conflict", conflict, ["GET"])
    async with logged_in(web_env) as client:
        response = await client.get("/_t/conflict")
    assert response.status_code == 409
    assert "Конфликт" in response.text
    assert "violates" not in response.text and "ux_username" not in response.text


async def test_web_error_shows_its_russian_message_and_status(web_env: WebEnv) -> None:
    async def duplicate(request: Request) -> PlainTextResponse:
        raise WebError(409, "Пользователь с таким именем уже есть <b>")

    add_route(web_env, "/_t/duplicate", duplicate, ["GET"])
    async with logged_in(web_env) as client:
        response = await client.get("/_t/duplicate")
    assert response.status_code == 409
    assert "Пользователь с таким именем уже есть &lt;b&gt;" in response.text
    assert "<b>" not in response.text


async def test_a_404_inside_the_admin_area_is_a_friendly_page_but_a_stranger_sees_nothing(
    web_env: WebEnv,
) -> None:
    async def missing(request: Request) -> PlainTextResponse:
        raise HTTPException(status_code=404)

    add_route(web_env, "/_t/missing-user", missing, ["GET"])
    async with logged_in(web_env) as client:
        response = await client.get("/_t/missing-user")
        assert response.status_code == 404
        assert "Страница не найдена" in response.text and "app-sidebar" in response.text
        unknown = await client.get("/_t/never-registered")  # an unknown route stays generic
        assert unknown.status_code == 404 and unknown.text == "Not Found"
    async with web_env.client() as anonymous:
        response = await anonymous.get("/_t/missing-user")  # needs a session first
        assert response.status_code == 303


async def test_validation_errors_do_not_echo_the_input(web_env: WebEnv) -> None:
    async with web_env.client() as client:
        token = re.search(r'name="csrf_token" value="([^"]+)"', (await client.get("/login")).text)
        assert token is not None
        secret = "p" * 1500
        response = await client.post(
            "/login", data={"username": "a", "password": secret, "csrf_token": token.group(1)}
        )
    assert response.status_code == 422
    assert "pppp" not in response.text
    assert "Некорректные данные" in response.text
    assert response.headers["content-type"].startswith("text/html")


async def test_streaming_bodies_without_a_length_are_cut_off_at_the_limit(
    web_env: WebEnv,
) -> None:
    async def chunks() -> AsyncIterator[bytes]:
        for _ in range(12):
            yield b"x" * (128 * 1024)  # 1.5 MiB in total, no Content-Length

    async with web_env.client() as client:
        response = await client.post(
            "/login",
            content=chunks(),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
    assert response.status_code == 413
    assert "Слишком большой запрос" in response.text


# --- templates, flash messages, banner ----------------------------------------------------------


async def test_flash_messages_are_escaped_one_shot_and_private_to_the_session(
    web_env: WebEnv,
) -> None:
    async def poke(request: Request) -> RedirectResponse:
        flash(request, "<script>alert(1)</script> готово", "warning")
        flash(request, "второе", "info")
        return RedirectResponse("/account/password", status_code=303)

    add_route(web_env, "/_t/poke", poke, ["GET"])
    async with logged_in(web_env) as a, logged_in(web_env, ip="203.0.113.77") as b:
        assert (await a.get("/_t/poke")).status_code == 303
        page = await a.get("/account/password")
        assert "&lt;script&gt;alert(1)&lt;/script&gt; готово" in page.text
        assert "<script>alert" not in page.text
        assert "alert-warning" in page.text and "alert-info" in page.text and "второе" in page.text
        assert "готово" not in (await a.get("/account/password")).text  # shown once
        await a.get("/_t/poke")
        assert (
            "готово" not in (await b.get("/account/password")).text
        )  # not leaked to another session


async def test_flash_for_an_anonymous_request_is_a_no_op(web_env: WebEnv) -> None:
    @public
    async def poke(request: Request) -> RedirectResponse:
        flash(request, "должно пропасть")
        return RedirectResponse("/login", status_code=303)

    add_route(web_env, "/_t/anon-poke", poke, ["GET"])
    async with web_env.client() as client:
        assert (await client.get("/_t/anon-poke")).status_code == 303
        assert "должно пропасть" not in (await client.get("/login")).text
    assert len(web_env.app.state.flashes) == 0


async def test_non_production_environments_show_a_banner(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    dev = await build_env(sessionmaker, make_dev_settings())
    async with dev.client() as client:
        page = await client.get("/login")
    assert "Среда: DEV" in page.text and "env-banner" in page.text
    prod = await build_env(sessionmaker, make_settings(), seed_admin=False)
    async with prod.client() as client:
        assert "env-banner" not in (await client.get("/login")).text


async def test_pages_are_russian_and_declare_it(web_env: WebEnv) -> None:
    async with logged_in(web_env) as client:
        page = await client.get("/account/password")
    assert '<html lang="ru">' in page.text
    for phrase in ("Смена пароля", "Выйти", "Сменить пароль"):
        assert phrase in page.text


# --- static files -------------------------------------------------------------------------------


async def test_static_files_are_served_with_the_right_types(web_env: WebEnv) -> None:
    async with web_env.client() as client:
        css = await client.get("/static/app.css")
        assert css.status_code == 200 and css.headers["content-type"].startswith("text/css")
        js = await client.get("/static/vendor/htmx.min.js")
        assert js.status_code == 200 and "javascript" in js.headers["content-type"]
        assert js.content[:200]
        for path in ("/static/app.js", "/static/theme.js", "/static/vendor/bootstrap.min.css"):
            assert (await client.get(path)).status_code == 200, path


@pytest.mark.parametrize(
    "path",
    [
        "/static",
        "/static/",
        "/static/vendor/",
        "/static/../app.py",
        "/static/%2e%2e/app.py",
        "/static/..%2fapp.py",
        "/static/vendor/../../app.py",
        "/static//etc/passwd",
        "/static/%00",
        "/static/app.css/../../../../etc/passwd",
        "/static/.hidden",
    ],
)
async def test_static_paths_do_not_list_or_traverse(web_env: WebEnv, path: str) -> None:
    async with web_env.client() as client:
        response = await client.get(path)
    assert response.status_code == 404, (path, response.status_code)
    assert "root:" not in response.text and "def create_app" not in response.text


async def test_static_does_not_accept_mutations(web_env: WebEnv) -> None:
    async with web_env.client() as client:
        for method in ("POST", "PUT", "DELETE", "PATCH"):
            response = await client.request(method, "/static/app.css")
            assert response.status_code in (403, 405), method


@pytest.mark.parametrize(
    "path", ["/healthz/", "/login/", "/account/password/", "/static", "/logout/"]
)
async def test_a_trailing_slash_is_an_unknown_path_never_a_redirect(
    web_env: WebEnv, path: str
) -> None:
    """Starlette's slash redirect would build ``Location`` from the Host header and the ASGI scheme.

    Uvicorn runs without ``--proxy-headers`` behind Caddy, so the scheme is always ``http``: the
    redirect would send an https panel to ``http://<attacker-chosen host>/...``. The panel answers
    the canonical 404 instead (found with a raw request against a real uvicorn).
    """
    async with web_env.client(headers={"Host": "evil.example"}) as client:
        response = await client.get(path)
    assert response.status_code == 404, (path, response.status_code)
    assert "location" not in response.headers
    assert response.text == "Not Found"
