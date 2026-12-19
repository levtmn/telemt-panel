# ruff: noqa: PT018  (``assert x and y`` on one object is clearer than two asserts here)
"""The static files of the statistics screens: rules the CSP and the design impose on them."""

from __future__ import annotations

import re

import pytest

from mtpanel.web.templating import STATIC_DIR, TEMPLATES_DIR
from tests.integration.ui_stats.conftest import Ui, scan_html
from tests.integration.ui_stats.seed import World

CHARTS_JS = (STATIC_DIR / "charts.js").read_text(encoding="utf-8")
# the header comment names the forbidden things ("no innerHTML"): look at the code only
CHARTS_CODE = re.sub(r"/\*.*?\*/", "", CHARTS_JS, flags=re.S)
STATS_CSS = (STATIC_DIR / "stats.css").read_text(encoding="utf-8")


def test_charts_js_has_no_string_evaluation_no_html_injection_and_no_other_origin() -> None:
    assert not re.search(r"\beval\s*\(|new\s+Function\b|document\.write", CHARTS_CODE)
    assert "innerHTML" not in CHARTS_CODE and "outerHTML" not in CHARTS_CODE
    assert "insertAdjacentHTML" not in CHARTS_CODE
    assert not re.search(r"https?://", CHARTS_JS), "charts.js must not reference other origins"
    assert 'setAttribute("style"' not in CHARTS_CODE  # the CSP blocks style attributes


def test_charts_js_documents_its_contract_in_the_header() -> None:
    header = CHARTS_JS.split("(function", 1)[0]
    for needle in (
        '"x": [epoch seconds',
        '"series"',
        '"unit": "bytes" | "count"',
        "data-chart",
        "line",
        "bars",
        "stack",
        "data-url",
        "htmx",
        "--chart-1..8",
    ):
        assert needle in header, needle


def test_charts_js_listens_for_the_htmx_events_it_needs() -> None:
    for event in ("htmx:afterSwap", "htmx:beforeCleanupElement", "ResizeObserver", "data-bs-theme"):
        assert event in CHARTS_JS


def test_charts_js_reads_its_colours_from_css_variables() -> None:
    for name in ("--chart-", "--chart-grid", "--chart-axis", "--chart-surface", "--chart-warn"):
        assert name in CHARTS_JS


def test_stats_css_defines_the_palette_for_light_dark_and_the_os_setting() -> None:
    root = re.search(r":root \{(.*?)\}", STATS_CSS, re.S)
    assert root is not None
    for i in range(1, 9):
        assert f"--chart-{i}:" in root.group(1)
    assert "@media (prefers-color-scheme: dark)" in STATS_CSS
    assert ':root:not([data-bs-theme="light"])' in STATS_CSS
    assert '[data-bs-theme="dark"]' in STATS_CSS
    dark = STATS_CSS.split('[data-bs-theme="dark"] {', 1)[1].split("}", 1)[0]
    for i in range(1, 9):
        assert f"--chart-{i}:" in dark
    # the dark steps are their own values, not a copy of the light ones
    light = {
        m.group(1): m.group(2) for m in re.finditer(r"--chart-([1-5]):\s*(#\w+)", root.group(1))
    }
    darks = {m.group(1): m.group(2) for m in re.finditer(r"--chart-([1-5]):\s*(#\w+)", dark)}
    assert all(light[k] != darks[k] for k in light)


def test_stats_css_is_self_contained_and_responsive() -> None:
    assert not re.search(r"https?://|@import|url\(", STATS_CSS)
    assert re.search(r"@media \(max-width: *\d", STATS_CSS), "needs a phone-width layout"
    assert "!important" not in STATS_CSS


def test_the_statistics_templates_have_no_active_content() -> None:
    for folder in ("devices", "traffic", "user_stats"):
        for path in (TEMPLATES_DIR / folder).glob("*.html"):
            text = path.read_text(encoding="utf-8")
            assert "|safe" not in text, path.name
            assert "<style" not in text and "style=" not in text, path.name


@pytest.mark.parametrize("path", ["/static/charts.js", "/static/stats.css"])
async def test_the_assets_are_served_to_a_logged_in_admin(ui: Ui, world: World, path: str) -> None:
    response = await ui.get(path)
    assert response.status_code == 200
    assert len(response.content) > 1000


async def test_the_pages_load_the_assets_in_the_right_order(ui: Ui, world: World) -> None:
    page = (await ui.get("/traffic")).text
    assert page.index("/static/vendor/uPlot.iife.min.js") < page.index("/static/charts.js")
    sheets = [v for tag, name, v in scan_html(page).attrs if tag == "link" and name == "href"]
    assert "/static/stats.css" in sheets and "/static/vendor/uPlot.min.css" in sheets
