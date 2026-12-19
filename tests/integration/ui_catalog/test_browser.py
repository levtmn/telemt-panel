"""The catalog pages in a real browser (headless Chromium through Playwright).

What HTML assertions cannot show: the stylesheet at work. The pages are rendered by the app and
loaded into Chromium under a fake origin whose ``/static/`` files are served from the real static
directory, so ``catalog.css``, Bootstrap and the page scripts behave as in production (the CSP
header is not replayed: ``test_security`` and ``ui_demo.py`` cover it). The tests skip themselves
when Playwright or Chromium is not installed (set ``MTPANEL_CHROMIUM`` for another binary).
"""

from __future__ import annotations

import mimetypes
import os
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
import pytest_asyncio

from tests.integration.ui_catalog.conftest import Ui, World
from tests.integration.ui_catalog.test_entry_points import ep_form
from tests.integration.ui_catalog.test_plans import plan_form
from tests.integration.ui_catalog.test_servers import edit_form

async_api = pytest.importorskip("playwright.async_api")

CHROMIUM = Path(
    os.environ.get("MTPANEL_CHROMIUM", "/opt/pw-browsers/chromium-1194/chrome-linux/chrome")
)
STATIC = Path(__file__).resolve().parents[3] / "src" / "mtpanel" / "web" / "static"
ORIGIN = "http://panel.test"

pytestmark = [
    pytest.mark.slow,
    pytest.mark.skipif(not CHROMIUM.exists(), reason="Chromium is not installed"),
]

#: Does the page scroll sideways?
OVERFLOWS = "document.documentElement.scrollWidth > document.documentElement.clientWidth + 1"
LONG_HOST = "a" * 60 + ".example.com"
LONG_LABEL = "Зеркало " + "очень-" * 9


@pytest_asyncio.fixture
async def browser() -> AsyncIterator[Any]:
    if CHROMIUM is None:  # also for modules that import this fixture (their marks do not apply)
        pytest.skip("Chromium is not installed")
    async with async_api.async_playwright() as pw:
        instance = await pw.chromium.launch(executable_path=str(CHROMIUM), args=["--no-sandbox"])
        try:
            yield instance
        finally:
            await instance.close()


async def open_page(
    browser: Any,
    html: str,
    path: str,
    *,
    width: int = 1280,
    height: int = 900,
    scheme: str = "light",
) -> Any:
    """Load rendered ``html`` as ``ORIGIN + path`` with the real static files next to it."""
    context = await browser.new_context(
        viewport={"width": width, "height": height}, color_scheme=scheme, locale="ru-RU"
    )
    page = await context.new_page()

    async def serve(route: Any) -> None:
        url = route.request.url
        if url == ORIGIN + path:
            await route.fulfill(body=html, content_type="text/html; charset=utf-8")
            return
        relative = url.removeprefix(ORIGIN + "/static/")
        target = (STATIC / relative).resolve()
        if url.startswith(ORIGIN + "/static/") and target.is_file() and STATIC in target.parents:
            kind = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
            await route.fulfill(body=target.read_bytes(), content_type=kind)
            return
        await route.abort()

    await page.route(ORIGIN + "/**", serve)
    await page.goto(ORIGIN + path)
    await page.wait_for_load_state("load")
    return page


async def page_html(ui: Ui, path: str, *, status: int = 200) -> str:
    response = await ui.get(path)
    assert response.status_code == status, path
    return response.text


# --- the mirror IP field is pure CSS ------------------------------------------------------------


async def test_the_mirror_ip_field_follows_the_kind_select(
    browser: Any, ui: Ui, world: World
) -> None:
    page = await open_page(browser, await page_html(ui, "/entry-points/new"), "/entry-points/new")
    field = page.locator("#f-mirror_source_ip")
    assert not await field.is_visible()
    await page.select_option("#f-kind", "mirror")
    assert await field.is_visible()
    await page.select_option("#f-kind", "direct")
    assert not await field.is_visible()
    await page.close()


async def test_a_mirror_ip_with_an_error_stays_visible_even_for_direct(
    browser: Any, ui: Ui, world: World
) -> None:
    """A leftover value is posted although the field is hidden; its refusal must be readable."""
    response = await ui.post(
        "/entry-points", ep_form(world, kind="direct", mirror_source_ip="198.51.100.9")
    )
    assert response.status_code == 422
    page = await open_page(browser, response.text, "/entry-points")
    assert await page.locator("#f-mirror_source_ip").is_visible()
    assert await page.locator("#e-mirror_source_ip").is_visible()
    await page.close()


# --- no sideways scrolling, whatever the data and the width -------------------------------------


async def _add_awkward_entry_points(ui: Ui, world: World) -> None:
    for kwargs in (
        {"label": LONG_LABEL, "host": LONG_HOST, "kind": "mirror", "mirror_source_ip": "10.0.0.5"},
        {"label": "Шестой", "host": "2001:db8::1"},
    ):
        response = await ui.post(
            "/entry-points", ep_form(world, node_id=str(world.node_ids["node-1"]), **kwargs)
        )
        assert response.status_code == 303, response.text[:300]


@pytest.mark.parametrize("width", [390, 820, 1100, 1280, 1600])
async def test_the_entry_point_list_never_scrolls_sideways(
    browser: Any, ui: Ui, world: World, width: int
) -> None:
    await _add_awkward_entry_points(ui, world)
    page = await open_page(
        browser, await page_html(ui, "/entry-points"), "/entry-points", width=width
    )
    assert not await page.evaluate(OVERFLOWS), width
    await page.close()


@pytest.mark.parametrize("width", [390, 820, 1280])
async def test_the_plan_list_and_forms_never_scroll_sideways(
    browser: Any, ui: Ui, world: World, width: int
) -> None:
    long_name = "Очень длинное название тарифа " * 3
    assert (
        await ui.post("/plans", plan_form(code="long1", name=long_name.strip()))
    ).status_code == 303
    for path in ("/plans", "/plans/new", f"/plans/{world.plan_ids['m1d2']}/edit"):
        page = await open_page(browser, await page_html(ui, path), path, width=width)
        assert not await page.evaluate(OVERFLOWS), (path, width)
        await page.close()


@pytest.mark.parametrize("width", [390, 1280])
async def test_the_server_pages_never_scroll_sideways(
    browser: Any, ui: Ui, world: World, width: int
) -> None:
    node_id = world.node_ids["node-1"]
    for path in ("/servers", "/servers/new", f"/servers/{node_id}", f"/servers/{node_id}/edit"):
        page = await open_page(browser, await page_html(ui, path), path, width=width)
        assert not await page.evaluate(OVERFLOWS), (path, width)
        await page.close()


async def test_a_long_unbroken_note_wraps_inside_the_server_card(
    browser: Any, ui: Ui, world: World
) -> None:
    node_id = world.node_ids["node-1"]
    assert (await ui.post(f"/servers/{node_id}", edit_form(notes="ы" * 2000))).status_code == 303
    path = f"/servers/{node_id}"
    for width in (390, 1280):
        page = await open_page(browser, await page_html(ui, path), path, width=width)
        assert not await page.evaluate(OVERFLOWS), width
        await page.close()


# --- the table turns into cards when the room is narrow -----------------------------------------


async def test_the_table_is_a_table_on_a_wide_screen_and_cards_on_a_phone(
    browser: Any, ui: Ui, world: World
) -> None:
    html = await page_html(ui, "/plans")
    wide = await open_page(browser, html, "/plans", width=1400)
    cell = "table.cat-table tbody td"
    assert await wide.locator(cell).first.evaluate("e => getComputedStyle(e).display") == (
        "table-cell"
    )
    assert await wide.locator("table.cat-table thead th").first.is_visible()
    await wide.close()

    phone = await open_page(browser, html, "/plans", width=390)
    assert await phone.locator(cell).first.evaluate("e => getComputedStyle(e).display") != (
        "table-cell"
    )
    head = await phone.locator("table.cat-table thead").bounding_box()
    assert head is None or head["width"] <= 1  # visually hidden, still there for screen readers
    # each data cell is labelled by its column, taken from data-label
    label = await phone.locator("td[data-label='Цена']").first.evaluate(
        "e => getComputedStyle(e, '::before').content"
    )
    assert "Цена" in label
    await phone.close()


# --- dark theme ---------------------------------------------------------------------------------

BACKGROUND = "e => getComputedStyle(e).backgroundColor"


async def test_the_system_badge_is_visible_on_a_dark_page(
    browser: Any, ui: Ui, world: World
) -> None:
    """Bootstrap's "dark" badge is the page colour on a dark theme: it needs its own fill."""
    page = await open_page(browser, await page_html(ui, "/plans"), "/plans", scheme="dark")
    assert await page.evaluate("document.documentElement.dataset.bsTheme") == "dark"
    badge = page.locator("td .badge.text-bg-dark").first
    assert await badge.is_visible()
    page_background = await page.locator("body").evaluate(BACKGROUND)
    assert await badge.evaluate(BACKGROUND) != page_background
    assert await badge.evaluate("e => getComputedStyle(e).borderTopWidth") != "0px"
    await page.close()


async def test_the_system_badge_keeps_its_dark_pill_on_a_light_page(
    browser: Any, ui: Ui, world: World
) -> None:
    page = await open_page(browser, await page_html(ui, "/plans"), "/plans", scheme="light")
    badge = page.locator("td .badge.text-bg-dark").first
    assert await badge.evaluate("e => getComputedStyle(e).borderTopWidth") == "0px"
    await page.close()
