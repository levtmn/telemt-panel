# ruff: noqa: PT018  (compound asserts keep the failing operand readable)
"""The "Наблюдение" section of the server card in a real browser (headless Chromium, Playwright).

HTML assertions cannot show the stylesheet at work, so the card is rendered by the app and loaded
into Chromium under a fake origin whose ``/static/`` files come from the real static directory
(Bootstrap, ``catalog.css``, ``app.js``). Checked, for every status, at phone, tablet and desktop
width and in light and dark themes: no sideways scrolling, the section and its buttons are inside
the viewport with a usable tap target, the state badge is readable (contrast), and the pause
button's confirmation really stops the submit when cancelled. Set ``MTPANEL_SHOTS_DIR`` to keep a
PNG of the section for each combination. The tests skip themselves without Playwright/Chromium
(``MTPANEL_CHROMIUM`` names another binary).
"""

from __future__ import annotations

import mimetypes
import os
import re
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
import pytest_asyncio

from tests.integration.ui_servers_lifecycle.conftest import Ui, World, set_node

async_api = pytest.importorskip("playwright.async_api")


def _find_chromium() -> Path:
    if os.environ.get("MTPANEL_CHROMIUM"):
        return Path(os.environ["MTPANEL_CHROMIUM"])
    found = sorted(Path("/opt/pw-browsers").glob("chromium-*/chrome-linux*/chrome"))
    return found[-1] if found else Path("/nonexistent/chromium")


CHROMIUM = _find_chromium()
STATIC = Path(__file__).resolve().parents[3] / "src" / "mtpanel" / "web" / "static"
ORIGIN = "http://panel.test"
SHOTS = os.environ.get("MTPANEL_SHOTS_DIR")  # a directory that exists, or None

pytestmark = [
    pytest.mark.slow,
    pytest.mark.skipif(not CHROMIUM.exists(), reason="Chromium is not installed"),
]

OVERFLOWS = "document.documentElement.scrollWidth > document.documentElement.clientWidth + 1"
STATUSES = ("new", "active", "error", "paused", "provisioning")
BUTTONS = {
    "new": ["Начать наблюдение"],
    "active": ["Приостановить опрос"],
    "error": ["Приостановить опрос"],
    "paused": ["Возобновить опрос"],
    "provisioning": [],
}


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
    posts: list[str] | None = None,
) -> Any:
    """Load ``html`` as ``ORIGIN + path`` with the real static files; POSTs are recorded."""
    context = await browser.new_context(
        viewport={"width": width, "height": height}, color_scheme=scheme, locale="ru-RU"
    )
    page = await context.new_page()

    async def serve(route: Any) -> None:
        request = route.request
        url = request.url
        if request.method == "POST":
            if posts is not None:
                posts.append(url.removeprefix(ORIGIN))
            await route.fulfill(status=204, body="")
            return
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


def luminance(rgb: tuple[float, float, float]) -> float:
    def channel(value: float) -> float:
        value /= 255
        return value / 12.92 if value <= 0.03928 else ((value + 0.055) / 1.055) ** 2.4

    r, g, b = (channel(v) for v in rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast(foreground: str, background: str) -> float:
    def parse(color: str) -> tuple[float, float, float]:
        numbers = [float(n) for n in re.findall(r"[\d.]+", color)[:3]]
        assert len(numbers) == 3, color
        return numbers[0], numbers[1], numbers[2]

    a, b = luminance(parse(foreground)), luminance(parse(background))
    lighter, darker = max(a, b), min(a, b)
    return (lighter + 0.05) / (darker + 0.05)


async def card_html(ui: Ui, node_id: int) -> str:
    response = await ui.get(f"/servers/{node_id}")
    assert response.status_code == 200
    return response.text


@pytest.mark.parametrize("status", STATUSES)
async def test_the_section_fits_and_is_readable(
    browser: Any, ui: Ui, world: World, status: str
) -> None:
    """Every width and both themes for one status (one browser launch per status)."""
    node_id = world.node_ids["node-1"]
    await set_node(ui.env, node_id, status=status)
    html = await card_html(ui, node_id)
    for scheme in ("light", "dark"):
        for width in (390, 820, 1280):
            page = await open_page(browser, html, f"/servers/{node_id}", width=width, scheme=scheme)
            await check_section(page, status, width, scheme)
            await page.close()


async def check_section(page: Any, status: str, width: int, scheme: str) -> None:
    where = (status, width, scheme)
    assert await page.evaluate("document.documentElement.dataset.bsTheme") == scheme, where
    assert not await page.evaluate(OVERFLOWS), where

    section = page.locator("#observing")
    assert await section.is_visible(), where
    box = await section.bounding_box()
    assert box is not None and box["x"] >= 0 and box["x"] + box["width"] <= width + 1, where

    buttons = section.locator("button[type=submit]")
    assert await buttons.count() == len(BUTTONS[status]), where
    card_bg = await section.evaluate("e => getComputedStyle(e).backgroundColor")
    for index, label in enumerate(BUTTONS[status]):
        button = buttons.nth(index)
        assert (await button.inner_text()).strip() == label, where
        spot = await button.bounding_box()
        assert spot is not None, where
        assert spot["x"] >= 0 and spot["x"] + spot["width"] <= width + 1, where
        assert spot["height"] >= 32, where  # a finger can hit it
        text_color, fill = await button.evaluate(
            "e => [getComputedStyle(e).color, getComputedStyle(e).backgroundColor]"
        )
        # an outline button has a transparent fill: its text sits on the card
        background = card_bg if fill.startswith("rgba(0, 0, 0, 0") else fill
        assert contrast(text_color, background) >= 4.5, (where, label, text_color, background)

    badge_color, badge_fill = await page.locator("#observing-state").evaluate(
        "e => [getComputedStyle(e).color, getComputedStyle(e).backgroundColor]"
    )
    assert contrast(badge_color, badge_fill) >= 4.5, (where, badge_color, badge_fill)

    if SHOTS:
        await section.screenshot(path=str(Path(SHOTS) / f"observing_{status}_{width}_{scheme}.png"))


@pytest.mark.parametrize("width", [390, 1280])
async def test_the_whole_card_still_never_scrolls_sideways(
    browser: Any, ui: Ui, world: World, width: int
) -> None:
    node_id = world.node_ids["node-1"]
    for status in ("new", "paused", "error"):
        await set_node(ui.env, node_id, status=status)
        page = await open_page(
            browser, await card_html(ui, node_id), f"/servers/{node_id}", width=width
        )
        assert not await page.evaluate(OVERFLOWS), (status, width)
        await page.close()


async def test_a_409_card_shows_the_refusal_inside_the_viewport(
    browser: Any, ui: Ui, world: World
) -> None:
    node_id = world.node_ids["node-1"]
    response = await ui.post(f"/servers/{node_id}/observe/pause")
    assert response.status_code == 409
    page = await open_page(browser, response.text, f"/servers/{node_id}/observe/pause", width=390)
    assert not await page.evaluate(OVERFLOWS)
    alert = page.locator(".alert-danger").first
    assert await alert.is_visible()
    assert "сначала начните наблюдение" in await alert.inner_text()
    await page.close()


async def test_the_pause_confirmation_stops_the_submit_when_cancelled(
    browser: Any, ui: Ui, world: World
) -> None:
    node_id = world.node_ids["node-1"]
    await set_node(ui.env, node_id, status="active")
    posts: list[str] = []
    page = await open_page(
        browser, await card_html(ui, node_id), f"/servers/{node_id}", posts=posts
    )
    questions: list[str] = []

    async def cancel(dialog: Any) -> None:
        questions.append(dialog.message)
        await dialog.dismiss()

    page.on("dialog", cancel)
    await page.locator("#observing button[type=submit]").click(no_wait_after=True)
    await page.wait_for_timeout(300)
    assert len(questions) == 1 and questions[0].startswith("Приостановить опрос сервера?")
    assert posts == []

    async def accept(dialog: Any) -> None:
        await dialog.accept()

    page.remove_listener("dialog", cancel)
    page.on("dialog", accept)
    await page.locator("#observing button[type=submit]").click(no_wait_after=True)
    await page.wait_for_timeout(300)
    assert posts == [f"/servers/{node_id}/observe/pause"]
    await page.close()


async def test_start_and_resume_submit_without_a_question(
    browser: Any, ui: Ui, world: World
) -> None:
    node_id = world.node_ids["node-1"]
    for status, verb in (("new", "start"), ("paused", "resume")):
        await set_node(ui.env, node_id, status=status)
        posts: list[str] = []
        page = await open_page(
            browser, await card_html(ui, node_id), f"/servers/{node_id}", posts=posts
        )
        page.on("dialog", lambda dialog: pytest.fail(f"unexpected dialog: {dialog.message}"))
        await page.locator("#observing button[type=submit]").click(no_wait_after=True)
        await page.wait_for_timeout(300)
        assert posts == [f"/servers/{node_id}/observe/{verb}"]
        await page.close()
