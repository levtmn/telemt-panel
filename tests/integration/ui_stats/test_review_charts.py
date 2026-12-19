# ruff: noqa: F811  (the imported ``browser`` fixture is used as a parameter)
"""Review regressions of ``static/charts.js`` in a real browser: limits and edge cases.

Found by mutation checks on the script (see ``test_browser.py`` for the harness): the table cut,
the byte rollover, the session/forbidden answers, the plot height clamp, the legend and total
rules and the dropping of a series of the wrong length were not pinned.
"""

from __future__ import annotations

from typing import Any

import pytest

from mtpanel.i18n.ru import format_bytes_ru
from tests.integration.ui_stats.test_browser import (
    BOX,
    CHROMIUM,
    NOW,
    browser,  # noqa: F401  (fixture)
    line_payload,
    one_chart,
    open_site,
    page_html,
    stack_payload,
)

pytestmark = [pytest.mark.slow, pytest.mark.skipif(CHROMIUM is None, reason="no Chromium")]


def bars_payload(points: int) -> dict[str, Any]:
    day = 86400
    return {
        "x": [NOW - (points - 1 - i) * day for i in range(points)],
        "series": [{"label": "t", "values": [1 + i for i in range(points)], "slot": 1}],
        "unit": "count",
        "partial": [],
    }


@pytest.mark.parametrize(("points", "rows", "cut"), [(400, 400, False), (401, 400, True)])
async def test_the_text_table_has_at_most_four_hundred_rows(
    browser: Any, points: int, rows: int, cut: bool
) -> None:
    page, site = await open_site(
        browser, {"/page": one_chart("bars", "/b.json")}, {"/b.json": bars_payload(points)}
    )
    await page.wait_for_selector("#c1 canvas")
    assert await page.locator("details tbody tr").count() == rows
    note = await page.locator("details .stats-table-wrap").inner_text()
    assert ("Показаны первые строки" in note) is cut
    assert site.problems == []


async def test_the_byte_formatter_agrees_with_the_server_at_every_unit_edge(browser: Any) -> None:
    page, _ = await open_site(browser, {"/page": one_chart()}, {"/d.json": line_payload()})
    await page.wait_for_selector("#c1 canvas")
    edges = [
        1023,
        1024,
        1025,
        1024**2 - 1,
        1048524,  # rounds to 1024,0 KiB: must print as 1 МБ
        1048523,
        1024**2,
        1024**3 - 1,
        1073689600,  # 1023,95 MiB
        1073689599,
        1024**3,
        1024**4 - 1,
        1024**4,
        1024**5,
        10 * 1024**4,
    ]
    for value in edges:
        got = await page.evaluate("v => window.mtpanelCharts.formatBytes(v)", value)
        assert got == format_bytes_ru(value), value


@pytest.mark.parametrize(
    ("status", "session"), [(401, True), (403, True), (500, False), (404, False)]
)
async def test_an_expired_or_forbidden_session_is_told_apart_from_a_failure(
    browser: Any, status: int, session: bool
) -> None:
    answer = (status, "text/plain", "no")
    page, _ = await open_site(browser, {"/page": one_chart()}, {"/d.json": answer})
    await page.wait_for_selector("#c1 .stats-state-error")
    text = await page.locator("#c1 .stats-state-error").inner_text()
    assert ("Сессия истекла" in text) is session
    assert (await page.locator("#c1 .stats-retry").count() == 0) is session


def box_with_height(height: str) -> str:
    return page_html(
        BOX.format(id="c1", kind="line", url="/d.json", inside="").replace(
            'data-height="200"', f'data-height="{height}"'
        )
    )


@pytest.mark.parametrize(
    ("declared", "drawn"), [("80", 260), ("81", 81), ("899", 899), ("900", 260), ("x", 260)]
)
async def test_the_plot_height_is_clamped_to_a_sane_range(
    browser: Any, declared: str, drawn: int
) -> None:
    page, _ = await open_site(
        browser, {"/page": box_with_height(declared)}, {"/d.json": line_payload()}
    )
    await page.wait_for_selector("#c1 canvas")
    height = await page.evaluate(
        "document.querySelector('#c1 .uplot').getBoundingClientRect().height"
    )
    assert abs(height - drawn) < 4, (declared, height)


async def test_a_single_series_needs_no_legend_and_two_do(browser: Any) -> None:
    one = {
        "x": [NOW + 60 * i for i in range(5)],
        "series": [{"label": "only", "values": [1, 2, 3, 2, 1], "slot": 1}],
        "unit": "count",
        "partial": [],
    }
    page, _ = await open_site(browser, {"/page": one_chart()}, {"/d.json": one})
    await page.wait_for_selector("#c1 canvas")
    assert await page.locator("#c1 .stats-legend").is_hidden()
    two = dict(
        one, series=[*one["series"], {"label": "second", "values": [2, 2, 2, 2, 2], "slot": 2}]
    )
    page, _ = await open_site(browser, {"/page": one_chart()}, {"/d.json": two})
    await page.wait_for_selector("#c1 canvas")
    assert await page.locator("#c1 .stats-legend").is_visible()


async def test_a_stack_of_one_series_has_no_total_column(browser: Any) -> None:
    single = dict(stack_payload(), series=stack_payload()["series"][:1], partial=[])
    page, _ = await open_site(
        browser, {"/page": one_chart("stack", "/s.json")}, {"/s.json": single}
    )
    await page.wait_for_selector("#c1 canvas")
    assert await page.locator("details thead th").all_inner_texts() == ["День", "node-1"]


async def test_a_series_of_the_wrong_length_is_dropped_not_drawn(browser: Any) -> None:
    payload = stack_payload()
    payload["series"].append({"label": "short", "values": [1, 2], "slot": 3})
    page, site = await open_site(
        browser, {"/page": one_chart("stack", "/s.json")}, {"/s.json": payload}
    )
    await page.wait_for_selector("#c1 canvas")
    assert await page.locator("details thead th").all_inner_texts() == [
        "День",
        "node-1",
        "node-2",
        "Всего",
    ]
    assert "short" not in await page.locator("#c1 .stats-legend").inner_text()
    assert site.problems == []


async def hover(page: Any, fraction: float) -> Any:
    over = page.locator("#c1 .u-over")
    await over.wait_for()
    box = await over.bounding_box()
    assert box is not None
    await page.mouse.move(box["x"] + box["width"] * fraction, box["y"] + box["height"] * 0.5)
    return page.locator("#c1 .stats-tip")


async def test_the_tooltip_of_a_single_series_has_no_total(browser: Any) -> None:
    single = dict(stack_payload(), series=stack_payload()["series"][:1], partial=[])
    page, _ = await open_site(
        browser, {"/page": one_chart("stack", "/s.json")}, {"/s.json": single}
    )
    tip = await hover(page, 0.75)
    await tip.wait_for(state="visible")
    text = await tip.inner_text()
    assert "node-1" in text
    assert "Всего" not in text


async def test_the_tooltip_goes_away_when_the_pointer_leaves_the_plot(browser: Any) -> None:
    page, _ = await open_site(
        browser, {"/page": one_chart("stack", "/s.json")}, {"/s.json": stack_payload()}
    )
    tip = await hover(page, 0.5)
    await tip.wait_for(state="visible")
    await page.mouse.move(2, 2)
    await tip.wait_for(state="hidden")


async def test_the_tooltip_stays_inside_the_chart_at_the_right_edge(browser: Any) -> None:
    page, _ = await open_site(
        browser, {"/page": one_chart("stack", "/s.json")}, {"/s.json": stack_payload()}
    )
    tip = await hover(page, 0.97)
    await tip.wait_for(state="visible")
    tip_box = await tip.bounding_box()
    chart = await page.locator("#c1").bounding_box()
    assert tip_box is not None
    assert chart is not None
    assert tip_box["x"] + tip_box["width"] <= chart["x"] + chart["width"] + 1
    left = await hover(page, 0.03)
    await left.wait_for(state="visible")
    near = await left.bounding_box()
    assert near is not None
    assert near["x"] >= chart["x"] - 1
