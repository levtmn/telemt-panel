# ruff: noqa: PT018  (``assert x and y`` on one object is clearer than two asserts here)
"""``static/charts.js`` in a real browser (headless Chromium through Playwright).

The page is served by Playwright's request routing: the real ``charts.js``, ``stats.css``,
``theme.js``, uPlot and htmx come from the static directory, the JSON endpoints are fakes. The page
response carries the panel's real Content-Security-Policy, so an inline style or script of the
chart code would show up as a console error. The tests skip themselves when Playwright or Chromium
is not installed (set ``MTPANEL_CHROMIUM`` to point at another binary).
"""

from __future__ import annotations

import json
import os
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any

import pytest
import pytest_asyncio

from mtpanel.web.templating import STATIC_DIR
from tests.unit.test_web_harness import EXPECTED_CSP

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
TYPES = {".js": "application/javascript", ".css": "text/css"}
NOW = 1_767_225_600
GIB = 1024**3


def line_payload() -> dict[str, Any]:
    xs = [NOW - 3600 + 60 * i for i in range(61)]
    main = [1 if i < 30 else 3 for i in range(61)]
    return {
        "x": xs,
        "series": [
            {"label": "Устройства", "values": main, "role": "main", "slot": 1},
            {
                "label": "Неполный опрос",
                "values": [None] * 40 + [3] * 21,
                "role": "partial",
                "slot": 2,
            },
            {"label": "Лимит", "values": [2] * 61, "role": "limit", "slot": 8},
        ],
        "unit": "count",
        "partial": [],
    }  # fmt: skip


def stack_payload() -> dict[str, Any]:
    day = 86400
    xs = [NOW - (6 - i) * day for i in range(7)]
    return {
        "x": xs,
        "series": [
            {"label": "node-1", "values": [GIB * (i + 1) for i in range(7)], "slot": 1},
            {"label": "node-2", "values": [None, None, GIB, GIB, GIB, GIB, GIB], "slot": 2},
        ],
        "unit": "bytes",
        "partial": [xs[3]],
    }


BOX = """
<div class="stats-chart">
  <div class="stats-plot" id="{id}" data-chart="{kind}" data-url="{url}" data-height="200"
       data-empty="Пусто" role="group" aria-label="График {id}"></div>
  <details class="stats-details" data-chart-details open>
    <summary>Таблица значений</summary>
    <div class="stats-table-wrap">{inside}</div>
  </details>
</div>
"""


def page_html(boxes: str, *, htmx: bool = False, extra: str = "") -> str:
    scripts = ['<script src="/static/vendor/htmx.min.js"></script>'] if htmx else []
    scripts += [
        '<script src="/static/vendor/uPlot.iife.min.js"></script>',
        '<script src="/static/charts.js"></script>',
    ]
    return f"""<!doctype html><html lang="ru"><head><meta charset="utf-8">
<link rel="stylesheet" href="/static/vendor/bootstrap.min.css">
<link rel="stylesheet" href="/static/vendor/uPlot.min.css">
<link rel="stylesheet" href="/static/stats.css">
<script src="/static/theme.js"></script></head>
<body class="p-3"><div class="container-fluid">{boxes}{extra}</div>
{"".join(scripts)}</body></html>"""


class Site:
    """The routed fake panel: pages, static files and JSON responses, with a request log."""

    def __init__(self, page: Any) -> None:
        self.page = page
        self.pages: dict[str, str] = {}
        self.json: dict[str, Callable[[int], Any] | Any] = {}
        self.requests: list[str] = []
        self.problems: list[str] = []
        page.on(
            "console",
            lambda m: (
                self.problems.append(f"{m.type}: {m.text}")
                if m.type in ("error", "warning")
                else None
            ),
        )
        page.on("pageerror", lambda e: self.problems.append(f"pageerror: {e}"))

    async def handle(self, route: Any) -> None:
        url = route.request.url
        self.requests.append(url)
        path = url.removeprefix(ORIGIN).split("?", 1)[0]
        if path.startswith("/static/"):
            file = STATIC_DIR / path.removeprefix("/static/")
            body = file.read_bytes()
            await route.fulfill(
                status=200,
                headers={"content-type": TYPES.get(file.suffix, "text/plain")},
                body=body,
            )
        elif path in self.pages:
            await route.fulfill(
                status=200,
                headers={
                    "content-type": "text/html; charset=utf-8",
                    "content-security-policy": EXPECTED_CSP,
                },
                body=self.pages[path],
            )
        else:
            handler = self.json.get(path)
            count = sum(1 for r in self.requests if r.removeprefix(ORIGIN).split("?", 1)[0] == path)
            result = handler(count) if callable(handler) else handler
            if isinstance(result, tuple):
                status, ctype, body = result
                await route.fulfill(status=status, headers={"content-type": ctype}, body=body)
            elif result is None:
                await route.fulfill(status=404, body="not found")
            else:
                await route.fulfill(
                    status=200,
                    headers={"content-type": "application/json"},
                    body=json.dumps(result),
                )

    def count(self, path: str) -> int:
        return sum(1 for r in self.requests if r.removeprefix(ORIGIN).split("?", 1)[0] == path)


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


async def open_site(
    browser: Any,
    site_pages: dict[str, str],
    json_routes: dict[str, Any],
    *,
    scheme: str = "light",
    width: int = 1000,
) -> tuple[Any, Site]:
    context = await browser.new_context(
        viewport={"width": width, "height": 800}, color_scheme=scheme, locale="ru-RU"
    )
    page = await context.new_page()
    site = Site(page)
    site.pages.update(site_pages)
    site.json.update(json_routes)
    await page.route(f"{ORIGIN}/**", site.handle)
    await page.goto(f"{ORIGIN}/page")
    return page, site


def one_chart(kind: str = "line", url: str = "/d.json", inside: str = "") -> str:
    return page_html(BOX.format(id="c1", kind=kind, url=url, inside=inside))


# --- rendering -----------------------------------------------------------------------------------


async def test_a_line_chart_draws_a_canvas_a_legend_and_a_text_table(browser: Any) -> None:
    page, site = await open_site(browser, {"/page": one_chart()}, {"/d.json": line_payload()})
    await page.wait_for_selector("#c1 canvas")
    assert await page.locator("#c1 canvas").count() >= 1
    legend = await page.locator("#c1 .stats-legend-item").all_inner_texts()
    assert [t.strip() for t in legend] == ["Устройства", "Неполный опрос", "Лимит"]
    table = page.locator("#c1 + details table, details table").first
    await table.wait_for()
    head = await table.locator("thead th").all_inner_texts()
    assert head == ["Время (МСК)", "Устройства", "Неполный опрос"]  # the limit is not a column
    rows = await table.locator("tbody tr").count()
    assert 2 <= rows <= 4  # a step line lists only the moments the value changes
    assert site.problems == []  # includes every CSP violation


async def test_the_time_axis_is_24_hour_moscow_time(browser: Any) -> None:
    page, site = await open_site(browser, {"/page": one_chart()}, {"/d.json": line_payload()})
    await page.wait_for_selector("#c1 canvas")
    first_row = await page.locator("details tbody tr").first.locator("th").inner_text()
    assert first_row == "01.01.2026 02:00"  # NOW - 3600 is 02:00 in Moscow
    assert site.problems == []


async def test_a_bar_stack_sums_the_series_and_keeps_a_server_rendered_table(
    browser: Any,
) -> None:
    server_table = '<table data-static><tbody><tr><td id="mine">server</td></tr></tbody></table>'
    html = one_chart("stack", "/s.json", server_table)
    page, site = await open_site(browser, {"/page": html}, {"/s.json": stack_payload()})
    await page.wait_for_selector("#c1 canvas")
    assert await page.locator("#mine").count() == 1  # charts.js did not replace it
    assert await page.locator("details tbody tr").count() == 1
    assert site.problems == []


async def test_a_stack_chart_builds_its_own_table_with_totals_and_a_partial_note(
    browser: Any,
) -> None:
    page, site = await open_site(
        browser, {"/page": one_chart("stack", "/s.json")}, {"/s.json": stack_payload()}
    )
    await page.wait_for_selector("#c1 canvas")
    head = await page.locator("details thead th").all_inner_texts()
    assert head == ["День", "node-1", "node-2", "Всего"]
    rows = page.locator("details tbody tr")
    assert await rows.count() == 7
    third = (await rows.nth(2).inner_text()).replace("\xa0", " ")
    assert "3 ГБ" in third and "1 ГБ" in third and "4 ГБ" in third
    first = await rows.nth(0).inner_text()
    assert "—" in first  # node-2 has no value on the first day: a gap, not zero
    assert "неполные данные" in await rows.nth(3).inner_text()
    legend = (await page.locator("#c1 .stats-legend").inner_text()).replace("\n", " ")
    assert "node-1" in legend and "node-2" in legend and "день с неполным опросом" in legend
    assert site.problems == []


async def test_the_hover_tooltip_shows_values_first_and_a_total(browser: Any) -> None:
    page, _ = await open_site(
        browser, {"/page": one_chart("stack", "/s.json")}, {"/s.json": stack_payload()}
    )
    over = page.locator("#c1 .u-over")
    await over.wait_for()
    box = await over.bounding_box()
    assert box is not None
    await page.mouse.move(box["x"] + box["width"] * 0.75, box["y"] + box["height"] * 0.5)
    tip = page.locator("#c1 .stats-tip")
    await tip.wait_for(state="visible")
    text = (await tip.inner_text()).replace("\xa0", " ")
    assert "ГБ" in text and "node-1" in text and "Всего" in text


# --- empty, error and retry ----------------------------------------------------------------------


async def test_an_empty_answer_shows_the_empty_state_and_a_note_in_the_table(
    browser: Any,
) -> None:
    empty = {"x": [], "series": [], "unit": "count", "partial": []}
    page, site = await open_site(browser, {"/page": one_chart()}, {"/d.json": empty})
    await page.wait_for_selector("#c1 .stats-state-empty")
    assert "Пусто" in await page.locator("#c1 .stats-state-empty").inner_text()
    assert await page.locator("#c1 canvas").count() == 0
    assert "Пусто" in await page.locator("details .stats-table-wrap").inner_text()
    assert site.problems == []


async def test_all_null_values_are_an_empty_state_not_a_flat_line(browser: Any) -> None:
    nulls = {
        "x": [1, 2, 3],
        "series": [{"label": "a", "values": [None, None, None]}],
        "unit": "count",
    }
    page, _ = await open_site(browser, {"/page": one_chart()}, {"/d.json": nulls})
    await page.wait_for_selector("#c1 .stats-state-empty")
    assert await page.locator("#c1 canvas").count() == 0


async def test_a_server_error_shows_an_error_and_retry_loads_the_chart(browser: Any) -> None:
    def answer(n: int) -> Any:
        return (500, "text/plain", "boom") if n == 1 else line_payload()

    page, site = await open_site(browser, {"/page": one_chart()}, {"/d.json": answer})
    await page.wait_for_selector("#c1 .stats-state-error")
    assert (
        "Не удалось загрузить график." in await page.locator("#c1 .stats-state-error").inner_text()
    )
    await page.locator("#c1 .stats-retry").click()
    await page.wait_for_selector("#c1 canvas")
    assert site.count("/d.json") == 2
    assert await page.locator("#c1 .stats-state-error").count() == 0
    assert [p for p in site.problems if "500" not in p] == []  # only the failed request is logged


async def test_a_login_page_instead_of_json_is_reported_as_an_expired_session(
    browser: Any,
) -> None:
    html = (200, "text/html", "<html>login</html>")
    page, _ = await open_site(browser, {"/page": one_chart()}, {"/d.json": html})
    await page.wait_for_selector("#c1 .stats-state-error")
    text = await page.locator("#c1 .stats-state-error").inner_text()
    assert "Не удалось загрузить график." in text
    assert await page.locator("#c1 canvas").count() == 0


async def test_a_malformed_answer_is_an_error_not_a_crash(browser: Any) -> None:
    bad = {"x": "nope", "series": 3}
    page, site = await open_site(browser, {"/page": one_chart()}, {"/d.json": bad})
    await page.wait_for_selector("#c1 .stats-state-error")
    assert [p for p in site.problems if p.startswith("pageerror")] == []


# --- period switch, theme, htmx --------------------------------------------------------------


def switch_page() -> str:
    buttons = (
        '<div class="btn-group" data-chart-switch-group>'
        '<button type="button" id="b24" class="btn active" data-chart-switch="#c1" '
        'data-chart-url="/d.json?h=24" aria-pressed="true">24</button>'
        '<button type="button" id="b168" class="btn" data-chart-switch="#c1" '
        'data-chart-url="/d.json?h=168" aria-pressed="false">168</button></div>'
    )
    return page_html(buttons + BOX.format(id="c1", kind="line", url="/d.json?h=24", inside=""))


async def test_a_period_button_points_the_chart_at_another_url(browser: Any) -> None:
    def answer(n: int) -> Any:
        return line_payload()

    page, site = await open_site(browser, {"/page": switch_page()}, {"/d.json": answer})
    await page.wait_for_selector("#c1 canvas")
    await page.locator("#b168").click()
    await page.wait_for_function(
        "document.querySelector('#c1').getAttribute('data-url') === '/d.json?h=168'"
    )
    await page.wait_for_function("document.querySelectorAll('#c1 canvas').length >= 1")
    assert site.count("/d.json") == 2
    assert site.requests[-1].endswith("/d.json?h=168")
    assert await page.locator("#b168").get_attribute("aria-pressed") == "true"
    assert await page.locator("#b24").get_attribute("aria-pressed") == "false"
    assert "active" in (await page.locator("#b168").get_attribute("class") or "")
    assert site.problems == []


async def test_a_fast_double_switch_ends_on_the_last_choice(browser: Any) -> None:
    page, site = await open_site(browser, {"/page": switch_page()}, {"/d.json": line_payload()})
    await page.wait_for_selector("#c1 canvas")
    await page.locator("#b168").click()
    await page.locator("#b24").click()
    await page.wait_for_timeout(400)
    assert await page.locator("#c1").get_attribute("data-url") == "/d.json?h=24"
    assert await page.locator("#c1 canvas").count() >= 1
    assert site.problems == []


async def test_init_twice_does_not_load_or_draw_twice(browser: Any) -> None:
    page, site = await open_site(browser, {"/page": one_chart()}, {"/d.json": line_payload()})
    await page.wait_for_selector("#c1 canvas")
    before = site.count("/d.json")
    await page.evaluate("window.mtpanelCharts.init(document); window.mtpanelCharts.init(document)")
    await page.wait_for_timeout(200)
    assert site.count("/d.json") == before == 1
    assert await page.locator("#c1 .u-wrap").count() == 1


async def test_a_theme_change_redraws_with_the_other_palette(browser: Any) -> None:
    page, site = await open_site(
        browser, {"/page": one_chart()}, {"/d.json": line_payload()}, scheme="light"
    )
    await page.wait_for_selector("#c1 canvas")
    light = await page.evaluate(
        "getComputedStyle(document.documentElement).getPropertyValue('--chart-1').trim()"
    )
    assert light == "#2a78d6"
    await page.evaluate(
        "window.__draws = 0; var O = window.uPlot; "
        "var W = function (o, d, t) { window.__draws += 1; return new O(o, d, t); }; "
        "Object.assign(W, O); window.uPlot = W; true;"
    )
    await page.evaluate("document.documentElement.setAttribute('data-bs-theme', 'dark')")
    await page.wait_for_function("window.__draws >= 1")
    dark = await page.evaluate(
        "getComputedStyle(document.documentElement).getPropertyValue('--chart-1').trim()"
    )
    assert dark == "#3987e5"
    assert await page.locator("#c1 .u-wrap").count() == 1  # the old drawing was destroyed
    assert site.problems == []


async def test_the_dark_scheme_is_selected_from_the_os_setting(browser: Any) -> None:
    page, _ = await open_site(
        browser, {"/page": one_chart()}, {"/d.json": line_payload()}, scheme="dark"
    )
    await page.wait_for_selector("#c1 canvas")
    assert await page.evaluate("document.documentElement.getAttribute('data-bs-theme')") == "dark"
    colour = await page.evaluate(
        "getComputedStyle(document.documentElement).getPropertyValue('--chart-surface').trim()"
    )
    assert colour == "#212529"


async def test_an_htmx_swap_initialises_new_charts_and_destroys_the_removed_ones(
    browser: Any,
) -> None:
    holder = (
        '<div id="holder" hx-get="/frag" hx-trigger="load" hx-swap="innerHTML"></div>'
        '<button id="again" hx-get="/frag" hx-target="#holder" hx-swap="innerHTML">again</button>'
    )
    frag = BOX.format(id="c1", kind="line", url="/d.json", inside="")
    html = page_html("", htmx=True, extra=holder)
    page, site = await open_site(
        browser,
        {"/page": html},
        {"/d.json": line_payload(), "/frag": (200, "text/html", frag)},
    )
    await page.wait_for_selector("#holder canvas")
    assert site.count("/d.json") == 1
    await page.locator("#again").click()  # the old chart is swapped out for a new identical one
    await page.wait_for_timeout(500)
    assert site.count("/d.json") == 2
    assert await page.locator("#holder .u-wrap").count() == 1  # not two drawings
    assert [p for p in site.problems if "pageerror" in p] == []


async def test_a_lazy_section_that_fails_to_load_says_so(browser: Any) -> None:
    holder = (
        '<div id="lazy" data-lazy-section hx-get="/missing" hx-trigger="load" '
        'hx-swap="innerHTML">Загрузка…</div>'
    )
    page, _ = await open_site(browser, {"/page": page_html("", htmx=True, extra=holder)}, {})
    await page.wait_for_function(
        "document.querySelector('#lazy').textContent.indexOf('Не удалось загрузить раздел') === 0"
    )


# --- hostile data and layout -----------------------------------------------------------------


async def test_series_labels_are_text_never_markup(browser: Any) -> None:
    evil = '<img src=x onerror="window.__xss=1"><script>window.__xss=2</script>'
    payload = line_payload()
    payload["series"][0]["label"] = evil
    page, site = await open_site(browser, {"/page": one_chart()}, {"/d.json": payload})
    await page.wait_for_selector("#c1 canvas")
    assert await page.evaluate("window.__xss === undefined")
    assert await page.locator("#c1 img").count() == 0
    assert evil in await page.locator("#c1 .stats-legend").inner_text()
    assert evil in await page.locator("details thead").inner_text()
    assert [p for p in site.problems if "Refused" in p] == []


async def test_the_chart_fits_a_phone_and_follows_a_resize(browser: Any) -> None:
    page, site = await open_site(
        browser, {"/page": one_chart("stack", "/s.json")}, {"/s.json": stack_payload()}, width=390
    )
    await page.wait_for_selector("#c1 canvas")
    assert not await page.evaluate(
        "document.documentElement.scrollWidth > document.documentElement.clientWidth + 1"
    )
    narrow = await page.evaluate(
        "document.querySelector('#c1 .uplot').getBoundingClientRect().width"
    )
    await page.set_viewport_size({"width": 900, "height": 800})
    await page.wait_for_function(
        "n => document.querySelector('#c1 .uplot').getBoundingClientRect().width > n + 200",
        arg=narrow,
    )
    assert site.problems == []


async def test_formatting_helpers_match_the_server(browser: Any) -> None:
    page, _ = await open_site(browser, {"/page": one_chart()}, {"/d.json": line_payload()})
    await page.wait_for_selector("#c1 canvas")
    cases = {0: "0 Б", 1023: "1023 Б", 1536: "1,5 КБ", 3 * 1024**3: "3 ГБ", 1024**4 * 5: "5 ТБ"}
    for value, expected in cases.items():
        got = await page.evaluate("v => window.mtpanelCharts.formatBytes(v)", value)
        assert got.replace("\xa0", " ") == expected
        from mtpanel.i18n.ru import format_bytes_ru

        assert got == format_bytes_ru(value)  # the same text as the server prints
