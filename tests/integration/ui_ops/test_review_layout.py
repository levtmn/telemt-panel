# ruff: noqa: F811  (imported fixtures are used as parameters)
"""Review regression: long names must wrap on the statistics and operations pages (real Chromium).

The pages are rendered by the real app (through the ASGI test client) and displayed by headless
Chromium at the width of a phone; Playwright's request routing serves the page, the real static
files and (for the chart script) the real JSON endpoints. A server name or an alert subject of 114
letters without a space used to widen the whole page (observe card header, alert "Объект" line,
chart legend). The tests skip themselves when Playwright or Chromium is not installed.
"""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import pytest
import pytest_asyncio

from mtpanel.web.templating import STATIC_DIR
from tests.integration.ui_ops.conftest import (
    Ui,
    World,
    add_alert,
    add_live,
    add_node_day,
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

async_api = pytest.importorskip("playwright.async_api")

CANDIDATES = (
    os.environ.get("MTPANEL_CHROMIUM", ""),
    "/opt/pw-browsers/chromium-1243/chrome-linux64/chrome",
    "/opt/pw-browsers/chromium-1194/chrome-linux/chrome",
)
CHROMIUM = next((Path(c) for c in CANDIDATES if c and Path(c).exists()), None)

pytestmark = [
    pytest.mark.slow,
    pytest.mark.skipif(CHROMIUM is None, reason="Chromium is not installed"),
]

ORIGIN = "http://panel.test"
LONG = "Константинопольский" * 6  # 114 letters, no space to break at
TYPES = {".js": "application/javascript", ".css": "text/css"}
PHONE = 390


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


@asynccontextmanager
async def page_of(
    browser: Any, ui: Ui, path: str, *, width: int = PHONE, scheme: str = "light"
) -> AsyncIterator[tuple[Any, list[str]]]:
    """Chromium showing ``path`` of the test app; yields ``(page, console problems)``.

    The page, the real static files and every other GET (the chart JSON, the htmx fragments) are
    served through Playwright's request routing from the ASGI test client.
    """
    context = await browser.new_context(
        viewport={"width": width, "height": 800}, color_scheme=scheme, locale="ru-RU"
    )
    page = await context.new_page()
    problems: list[str] = []
    page.on(
        "console",
        lambda m: (
            problems.append(f"{m.type}: {m.text}") if m.type in ("error", "warning") else None
        ),
    )
    page.on("pageerror", lambda e: problems.append(f"pageerror: {e}"))

    async def handle(route: Any) -> None:
        url = route.request.url
        target = url.removeprefix(ORIGIN)
        if target.startswith("/static/"):
            file = STATIC_DIR / target.removeprefix("/static/").split("?", 1)[0]
            await route.fulfill(
                status=200,
                headers={"content-type": TYPES.get(file.suffix, "text/plain")},
                body=file.read_bytes(),
            )
            return
        response = await ui.get(target)
        await route.fulfill(
            status=response.status_code,
            headers={"content-type": response.headers.get("content-type", "text/html")},
            body=response.content,
        )

    await page.route(f"{ORIGIN}/**", handle)
    try:
        await page.goto(f"{ORIGIN}{path}")
        await page.wait_for_load_state("networkidle")
        yield page, problems
    finally:
        await context.close()


async def overflow_of(
    browser: Any, ui: Ui, path: str, *, width: int = PHONE, scheme: str = "light"
) -> tuple[bool, list[str]]:
    """``(page is wider than the viewport, console problems)`` of ``path`` shown by Chromium."""
    async with page_of(browser, ui, path, width=width, scheme=scheme) as (page, problems):
        wider = await page.evaluate(
            "document.documentElement.scrollWidth > document.documentElement.clientWidth + 1"
        )
    return bool(wider), problems


#: Smallest WCAG contrast ratio of the text inside the elements matching ``selector``.
CONTRAST_JS = r"""
(selector) => {
  const parse = (c) => {
    const m = c.match(/rgba?\(([^)]+)\)/);
    const p = m[1].split(/[ ,\/]+/).filter(Boolean).map(Number);
    return {r: p[0], g: p[1], b: p[2], a: p.length > 3 ? p[3] : 1};
  };
  const lum = (c) => {
    const f = (v) => {
      v /= 255;
      return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
    };
    return 0.2126 * f(c.r) + 0.7152 * f(c.g) + 0.0722 * f(c.b);
  };
  const blend = (fg, bg) => ({
    r: fg.r * fg.a + bg.r * (1 - fg.a),
    g: fg.g * fg.a + bg.g * (1 - fg.a),
    b: fg.b * fg.a + bg.b * (1 - fg.a),
    a: 1,
  });
  const backdrop = (el) => {
    const layers = [];
    for (let e = el; e; e = e.parentElement) {
      const c = parse(getComputedStyle(e).backgroundColor);
      if (c.a > 0) { layers.push(c); if (c.a >= 1) break; }
    }
    const opaque = layers.length > 0 && layers[layers.length - 1].a >= 1;
    let base = opaque ? layers.pop() : {r: 255, g: 255, b: 255, a: 1};
    while (layers.length) { base = blend(layers.pop(), base); }
    return base;
  };
  const ratios = [];
  document.querySelectorAll(selector).forEach((el) => {
    const bg = backdrop(el);
    const fg = blend(parse(getComputedStyle(el).color), bg);
    const [hi, lo] = [lum(fg), lum(bg)].sort((a, b) => b - a);
    ratios.push((hi + 0.05) / (lo + 0.05));
  });
  return ratios.length ? Math.min(...ratios) : null;
}
"""


async def min_contrast(page: Any, selector: str) -> float | None:
    """The smallest contrast ratio found for ``selector`` (``None``: no such element)."""
    value = await page.evaluate(CONTRAST_JS, selector)
    return None if value is None else float(value)


async def long_names(ui: Ui, world: World) -> None:
    """A server and an alert subject with a very long name, plus the rows that show them."""
    env = ui.env
    n1, n2 = world.node_ids["node-1"], world.node_ids["node-2"]
    await poll_ok(env, n1)
    await poll_ok(env, n2)
    await set_heartbeat(env)
    await set_last_tick(env)
    await set_node(env, n1, name=LONG)
    await set_node(env, n2, name=LONG + "2")
    await add_alert(env, title=LONG * 2, subject_key=f"node:{n1}")
    await add_node_day(env, n1, 0)
    await add_node_day(env, n2, 0)
    await add_node_day(env, n1, 1)
    await add_node_day(env, n2, 1)
    await set_summary(env, n1, summary(env, counts={"limits_clear": 1}))


@pytest.mark.parametrize("path", ["/observe", "/alerts", "/overview", "/servers/1", "/traffic"])
@pytest.mark.parametrize("scheme", ["light", "dark"])
async def test_a_long_server_name_wraps_on_a_phone(
    browser: Any, ui: Ui, world: World, path: str, scheme: str
) -> None:
    await long_names(ui, world)
    wider, problems = await overflow_of(browser, ui, path, scheme=scheme)
    assert not wider, f"{path} is wider than the phone screen"
    assert problems == []


async def test_a_long_server_name_wraps_on_a_desktop(browser: Any, ui: Ui, world: World) -> None:
    await long_names(ui, world)
    for path in ("/observe", "/alerts", "/traffic"):
        wider, problems = await overflow_of(browser, ui, path, width=1280)
        assert not wider, path
        assert problems == []


#: Scrollable table containers whose content is wider than the box (a table that had to scroll).
SCROLLING_TABLES_JS = """
() => Array.from(document.querySelectorAll(
  ".table-responsive, .ops-table-wrap, .stats-table-wrap, .sys-table-wrap"
)).filter((el) => el.scrollWidth > el.clientWidth + 1)
  .map((el) => `${el.className} ${el.scrollWidth}/${el.clientWidth}`)
"""


async def test_a_long_server_name_does_not_make_a_table_scroll_on_a_desktop(
    browser: Any, ui: Ui, world: World
) -> None:
    """The "По нодам" cell of the Devices table used to run past the table's right edge."""
    await long_names(ui, world)
    n1 = world.node_ids["node-1"]
    for name in ("alice", "bob"):
        await add_live(
            ui.env,
            world.user_ids[name],
            ips={"198.51.100.1": [n1], "198.51.100.2": [n1]},
            per_node={str(n1): 2},
            sustained=2,
        )
    for path in ("/devices", "/traffic"):
        async with page_of(browser, ui, path, width=1280) as (page, problems):
            scrolling = await page.evaluate(SCROLLING_TABLES_JS)
        assert scrolling == [], path
        assert problems == []
