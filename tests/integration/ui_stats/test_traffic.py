# ruff: noqa: PT018  (``assert x and y`` on one object is clearer than two asserts here)
"""The Traffic screen: GET /traffic and GET /traffic/data/daily."""

from __future__ import annotations

import re
from typing import Any

import pytest
from sqlalchemy import delete

from mtpanel.db.engine import write_tx
from mtpanel.db.models import NodeDaily, UserDaily
from mtpanel.i18n.ru import format_bytes_ru
from tests.integration.ui_stats.conftest import (
    Ui,
    assert_no_active_content,
    scan_html,
    text_of,
)
from tests.integration.ui_stats.seed import (
    ALL_SECRETS,
    GIB,
    MIB,
    XSS_MARKERS,
    World,
    new_user,
)

# nine days have rows (back = 0..9 without 5); node-1: 12 GiB a day, node-2: 8 GiB + 612 MiB
DAYS_WITH_DATA = 9
NODE1_TOTAL = DAYS_WITH_DATA * 12 * GIB
NODE2_TOTAL = DAYS_WITH_DATA * (8 * GIB + 612 * MIB)
TOTAL = NODE1_TOTAL + NODE2_TOTAL
MIDNIGHT_TODAY = 1767225600 - 3 * 3600  # 2026-01-01 00:00 MSK
LOGIN_RE = re.compile(r'<div class="mono text-body-secondary stats-person-login">([^<]*)</div>')


def fmt(n: int) -> str:
    """``format_bytes_ru`` as ``text_of`` shows it (no-break spaces folded)."""
    return re.sub(r"\s+", " ", format_bytes_ru(n))


def section(page: str, ident: str) -> str:
    match = re.search(
        rf'<section[^>]*aria-labelledby="{ident}".*?</section>', page, flags=re.DOTALL
    )
    assert match is not None, f"no section {ident}"
    return match.group(0)


async def daily(ui: Ui, query: str = "") -> dict[str, Any]:
    response = await ui.get(f"/traffic/data/daily{query}")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/json")
    assert response.headers["cache-control"] == "no-store"
    body: dict[str, Any] = response.json()
    return body


async def drop_recent_node_days(ui: Ui, world: World) -> None:
    """Keep only rows older than a week (days back 8 and 9; day 5 was a gap anyway)."""
    async with write_tx(ui.env.sm) as s:
        await s.execute(delete(NodeDaily).where(NodeDaily.day > world.day(7)))


# --- the JSON ---------------------------------------------------------------------------------


async def test_the_daily_json_has_one_series_per_node_and_gaps_for_missing_days(
    ui: Ui, world: World
) -> None:
    body = await daily(ui)
    assert body["unit"] == "bytes"
    assert len(body["x"]) == 30
    assert body["x"][-1] == MIDNIGHT_TODAY
    assert all(b - a == 86400 for a, b in zip(body["x"], body["x"][1:], strict=False))
    assert [s["label"] for s in body["series"]] == ["node-1", "node-2"]
    assert [s["slot"] for s in body["series"]] == [1, 2]
    node1, node2 = (s["values"] for s in body["series"])
    assert len(node1) == len(node2) == 30
    # today is the last element; five days back (index -6) is a gap, not a zero
    assert node1[-1] == 12 * GIB and node2[-1] == 8 * GIB + 612 * MIB
    assert node1[-6] is None and node2[-6] is None
    assert node1[-7] == 12 * GIB
    assert node1[0] is None  # a month ago nothing was recorded
    assert sum(v for v in node1 if v is not None) == NODE1_TOTAL
    assert sum(v for v in node2 if v is not None) == NODE2_TOTAL
    assert all(s["role"] == "main" for s in body["series"])


async def test_a_day_with_a_failed_poll_is_marked_partial(ui: Ui, world: World) -> None:
    assert (await daily(ui))["partial"] == [MIDNIGHT_TODAY - 3 * 86400]


@pytest.mark.parametrize(
    ("query", "points"), [("?days=7", 7), ("?days=90", 90), ("?days=365", 365)]
)
async def test_the_period_allowlist(ui: Ui, world: World, query: str, points: int) -> None:
    assert len((await daily(ui, query))["x"]) == points


@pytest.mark.parametrize(
    "query",
    [
        "",
        "?days=",
        "?days=abc",
        "?days=0",
        "?days=-7",
        "?days=31",
        "?days=7.0",
        "?days=%207",
        "?days=99999999999999999999",
        "?days=٧",
        "?days=7&days=90",
        "?days=1e1",
        "?days=%00",
    ],
)
async def test_anything_else_falls_back_to_thirty_days(ui: Ui, world: World, query: str) -> None:
    body = await daily(ui, query)
    assert len(body["x"]) == (90 if query == "?days=7&days=90" else 30)  # the last value wins


async def test_with_no_data_the_json_is_empty_not_a_list_of_nulls(
    ui: Ui, empty_world: World
) -> None:
    assert await daily(ui, "?days=365") == {"x": [], "series": [], "unit": "bytes", "partial": []}


async def test_a_period_before_the_first_row_is_empty(ui: Ui, world: World) -> None:
    await drop_recent_node_days(ui, world)
    assert (await daily(ui, "?days=7"))["series"] == []
    older = await daily(ui, "?days=30")
    assert [s["label"] for s in older["series"]] == ["node-1", "node-2"]


# --- the page ---------------------------------------------------------------------------------


async def test_the_page_shows_totals_chart_node_table_and_top_users(ui: Ui, world: World) -> None:
    response = await ui.get("/traffic")
    assert response.status_code == 200
    page = response.text
    text = text_of(page)
    assert f"{fmt(TOTAL)} всего за 30 дн." in text
    assert "2 ноды с данными" in text
    assert "1 день с неполными данными" in text
    assert "03.12.2025 — 01.01.2026 (МСК)" in text
    assert 'data-chart="stack"' in page
    assert 'data-url="/traffic/data/daily?days=30"' in page
    assert 'id="chart-traffic"' in page
    assert "Данные от 02:59 МСК, 1 мин назад" in text
    assert "Трафик собирается раз в 5 минут, последний сбор: 01.01.2026 02:58 МСК" in text


async def test_the_period_links_mark_the_current_one(ui: Ui, world: World) -> None:
    page = (await ui.get("/traffic?days=90")).text
    nav = re.search(r'<nav class="stats-periods-nav".*?</nav>', page, re.S)
    assert nav is not None
    links = re.findall(r'<a class="([^"]*)" href="([^"]*)"([^>]*)>([^<]*)</a>', nav.group(0))
    assert [href for _, href, _, _ in links] == [
        "/traffic?days=7",
        "/traffic?days=30",
        "/traffic?days=90",
        "/traffic?days=365",
    ]
    assert [label for _, _, attrs, label in links if "aria-current" in attrs] == ["90 дн."]
    assert 'data-url="/traffic/data/daily?days=90"' in page


async def test_the_per_node_table(ui: Ui, world: World) -> None:
    block = text_of(section((await ui.get("/traffic")).text, "h-nodes"))
    assert f"node-1 {fmt(NODE1_TOTAL)}" in block
    assert f"node-2 {fmt(NODE2_TOTAL)}" in block
    assert f"{NODE1_TOTAL * 100 / TOTAL:.1f}".replace(".", ",") in block
    assert "(1 неполных)" in block  # node-2 had a day with failed polls


async def test_the_top_users_exclude_the_system_user_and_do_not_link_deleted_ones(
    ui: Ui, world: World
) -> None:
    block = section((await ui.get("/traffic")).text, "h-top")
    assert LOGIN_RE.findall(block) == ["frank", "bob", "carol", "alice", "dave", "mallory"]
    assert "_probe" not in block
    assert f'href="/users/{world.user_ids["bob"]}"' in block
    assert f'/users/{world.user_ids["frank"]}"' not in block
    text = text_of(block)
    assert "удалён" in text
    frank_bytes = 4 * GIB * DAYS_WITH_DATA
    assert fmt(frank_bytes) in text
    assert f"{frank_bytes * 100 / TOTAL:.1f}".replace(".", ",") in text
    assert "Служебный пользователь проверок в список не входит" in text


async def test_the_top_list_is_limited_to_twenty_users(ui: Ui, world: World) -> None:
    async with write_tx(ui.env.sm) as s:
        for i in range(25):
            user = new_user(f"heavy{i:02d}", plan_id=world.plan_ids["m1d2"], now=world.now)
            s.add(user)
            await s.flush()
            s.add(UserDaily(user_id=user.id, day=world.today, bytes=(100 + i) * GIB))
    block = section((await ui.get("/traffic")).text, "h-top")
    logins = LOGIN_RE.findall(block)
    assert len(logins) == 20
    assert logins[0] == "heavy24" and logins[-1] == "heavy05"
    assert "Топ-20" in text_of(block)


async def test_a_long_period_ranks_the_same_users_as_a_short_one(ui: Ui, world: World) -> None:
    """The ranking switches its read strategy at 90 days; the answer must not change."""
    for days in (7, 30, 90, 365):
        block = section((await ui.get(f"/traffic?days={days}")).text, "h-top")
        assert LOGIN_RE.findall(block) == ["frank", "bob", "carol", "alice", "dave", "mallory"]


async def test_the_text_alternative_is_a_server_rendered_table_newest_day_first(
    ui: Ui, world: World
) -> None:
    page = (await ui.get("/traffic")).text
    assert "<table" in page and "data-static" in page
    table = re.search(
        r'<table class="table table-sm stats-table" data-static>.*?</table>', page, re.S
    )
    assert table is not None
    rows = re.findall(r"<tr>.*?</tr>", table.group(0), re.S)
    assert len(rows) == 31  # the header and one row per day
    rows = rows[1:]
    first = text_of(rows[0])
    assert first.startswith("01.01.2026")
    assert "день не закончен" in first
    assert fmt(12 * GIB) in first and fmt(20 * GIB + 612 * MIB) in first
    assert "— — —" in text_of(rows[5])  # five days back: no value for either node, no total
    assert "неполные данные" in text_of(rows[3])
    assert "неполные данные" not in text_of(rows[4])
    assert re.sub(r"\s", "", text_of(rows[-1])).endswith("———")  # 30 days ago: no data


async def test_without_any_data_the_page_says_so_honestly(ui: Ui, empty_world: World) -> None:
    page = (await ui.get("/traffic")).text
    text = text_of(page)
    assert "Данных пока нет" in text
    assert "статистика трафика появится после первых сборов с нод" in text
    assert 'data-chart="stack"' not in page
    assert "<table" not in page
    assert "последний сбор" not in text


async def test_a_period_without_data_says_so(ui: Ui, world: World) -> None:
    await drop_recent_node_days(ui, world)
    text = text_of((await ui.get("/traffic?days=7")).text)
    assert "За выбранный период данных о трафике нет." in text
    assert "Данных пока нет" not in text  # the worker works, only this period is empty


async def test_every_allowed_period_renders(ui: Ui, world: World) -> None:
    for days in (7, 30, 90, 365):
        response = await ui.get(f"/traffic?days={days}")
        assert response.status_code == 200
        assert f'data-url="/traffic/data/daily?days={days}"' in response.text
    assert 'data-url="/traffic/data/daily?days=30"' in (await ui.get("/traffic?days=junk")).text


async def test_hostile_texts_and_secrets_stay_out(ui: Ui, world: World) -> None:
    for url in ("/traffic", "/traffic?days=7", "/traffic?days=365"):
        page = (await ui.get(url)).text
        assert not any(marker in page for marker in XSS_MARKERS)
        assert_no_active_content(page)
        assert not any(secret in page.lower() for secret in ALL_SECRETS)
    page = (await ui.get("/traffic")).text
    assert "&lt;script&gt;alert(1)" in page  # mallory's name, escaped
    assert not [1 for _tag, name, _value in scan_html(page).attrs if name == "style"]


async def test_traffic_needs_a_session(ui: Ui, world: World) -> None:
    async with ui.env.client() as anonymous:
        page = await anonymous.get("/traffic")
        data = await anonymous.get("/traffic/data/daily")
    assert page.status_code == 303 and page.headers["location"] == "/login?next=%2Ftraffic"
    assert data.status_code == 303


async def test_the_sidebar_links_the_page(ui: Ui, world: World) -> None:
    page = (await ui.get("/traffic")).text
    assert re.search(r'<a class="nav-link active" href="/traffic"', page)
