# ruff: noqa: PT018  (``assert x and y`` on one object is clearer than two asserts here)
"""The statistics section of the user card: the fragment and the two JSON endpoints."""

from __future__ import annotations

import re
from typing import Any

import pytest

from mtpanel.db.engine import write_tx
from mtpanel.db.models import DeviceRun
from mtpanel.domain import users
from tests.integration.ui_stats.conftest import (
    Ui,
    assert_no_active_content,
    flash_texts,
    text_of,
)
from tests.integration.ui_stats.seed import (
    ALL_SECRETS,
    GIB,
    XSS_MARKERS,
    World,
    put_setting,
)

HTMX = {"HX-Request": "true"}
MIDNIGHT_TODAY = 1767225600 - 3 * 3600


async def fragment(ui: Ui, world: World, name: str, **kwargs: Any) -> str:
    response = await ui.get(f"/users/{world.user_ids[name]}/stats", headers=HTMX, **kwargs)
    assert response.status_code == 200, response.text[:300]
    return response.text


def block(page: str, title: str) -> str:
    """The ``<section>`` of the fragment whose heading is ``title``."""
    for match in re.finditer(r"<section.*?</section>", page, re.S):
        if f">{title}<" in match.group(0):
            return match.group(0)
    raise AssertionError(f"no section {title!r}")


# --- the fragment --------------------------------------------------------------------------------


async def test_the_fragment_is_a_bare_fragment_with_the_data_age(ui: Ui, world: World) -> None:
    page = await fragment(ui, world, "alice")
    assert "<html" not in page and "<body" not in page and "<script" not in page
    assert page.lstrip().startswith('<div class="stats-fragment">')
    assert "Данные от 02:59 МСК, 1 мин назад" in text_of(page)
    assert_no_active_content(page)
    ids = re.findall(r'id="([^"]+)"', page)
    assert len(ids) == len(set(ids))


async def test_the_live_block_shows_sustained_against_allowed_and_the_addresses_per_node(
    ui: Ui, world: World
) -> None:
    live = text_of(block(await fragment(ui, world, "alice"), "Сейчас"))
    assert "Сейчас в сети. Превышает" in live
    assert "Устройств (≥ 10 мин) / лимит 3 из 2" in live
    assert "IP сейчас 3" in live
    assert "По нодам node-1: 2 · node-2: 1" in live
    assert "Замечено 02:59 МСК, 1 мин назад" in live
    assert "198.51.100.1 (node-1)" in live
    assert "198.51.100.3 (node-2)" in live


async def test_a_user_who_is_fine_and_a_user_whose_window_is_still_filling(
    ui: Ui, world: World
) -> None:
    bob = text_of(block(await fragment(ui, world, "bob"), "Сейчас"))
    assert "В норме" in bob and "1 из 2" in bob
    carol = text_of(block(await fragment(ui, world, "carol"), "Сейчас"))
    assert "Считается" in carol and "ещё считается, лимит 5" in carol
    dave = text_of(block(await fragment(ui, world, "dave"), "Сейчас"))
    assert "Без лимита" in dave and "4, лимита нет" in dave


async def test_todays_numbers(ui: Ui, world: World) -> None:
    text = text_of(block(await fragment(ui, world, "alice"), "Сегодня, 01.01.2026"))
    assert "Пик IP одновременно 3" in text
    assert "Макс. устойчиво 3 при лимите 2" in text
    assert "Выше лимита 36 мин" in text
    assert "В сети 2 ч 46 мин" in text
    assert "Трафик 4,8 МБ" in text
    assert "1 мин с неполным опросом: цифры могут быть занижены." in text
    assert "node-1 2,9 МБ 2" in text and "node-2 1,9 МБ 1" in text


async def test_the_episode_list_marks_the_open_one(ui: Ui, world: World) -> None:
    page = await fragment(ui, world, "alice")
    episodes = block(page, "Превышения лимита устройств")
    found = re.search(
        rf'<tr id="episode-{world.episode_ids["alice_open"]}">.*?</tr>', episodes, re.S
    )
    assert found is not None
    row = text_of(found.group(0))
    assert "01.01.2026 02:00 МСК" in row and "идёт" in row and "1 ч" in row
    assert "не принято" in row
    assert f'action="/devices/episodes/{world.episode_ids["alice_open"]}/ack"' in episodes
    assert f'value="/users/{world.user_ids["alice"]}#stats"' in episodes  # comes back to the card


async def test_the_ip_evidence_is_grouped_by_node_and_lists_who_else_used_the_address(
    ui: Ui, world: World
) -> None:
    evidence = block(await fragment(ui, world, "alice"), "Адреса за 30 дн. по нодам")
    text = text_of(evidence)
    assert text.index("node-1") < text.index("node-2")
    assert "203.0.113.9" not in text  # seen 40 days ago: outside the window
    node1 = text_of(evidence.split("node-2")[0])
    # the address that was seen in two stretches: 100 + 11 minutes
    assert re.search(r"198\.51\.100\.1 .*? 1 ч 51 мин \(2 захода\)", node1)
    node2 = text_of(evidence.split("node-2")[1])
    assert "2001:db8:0:1:aaaa::1" in node2 and "сеть 2001:db8:0:1::/64" in node2
    address_cell = re.compile(
        r'<td data-label="Адрес"><span[^>]*><span[^>]*>([^<]+)</span>.*?</tr>', re.S
    )
    rows = {m.group(1): m.group(0) for m in address_cell.finditer(evidence)}
    shared = rows["198.51.100.1"]
    assert f'href="/users/{world.user_ids["bob"]}"' in shared
    assert f'href="/users/{world.user_ids["dave"]}"' in shared
    assert f'/users/{world.user_ids["frank"]}"' not in shared
    assert "frank</span> <span" in shared and "(удалён)" in shared
    assert "_probe" not in shared
    assert f'/users/{world.user_ids["alice"]}"' not in shared  # not "also" the same user
    assert f'href="/users/{world.user_ids["carol"]}"' in rows["198.51.100.2"]
    assert "—" in text_of(rows["198.51.100.3"])


async def test_charts_are_wired_to_their_json_with_period_switches(ui: Ui, world: World) -> None:
    page = await fragment(ui, world, "alice")
    uid = world.user_ids["alice"]
    assert f'data-chart="line" data-url="/users/{uid}/stats/devices.json?hours=24"' in page
    assert f'data-chart="bars" data-url="/users/{uid}/stats/traffic.json?days=30"' in page
    for url in (
        f"/users/{uid}/stats/devices.json?hours=24",
        f"/users/{uid}/stats/devices.json?hours=168",
        f"/users/{uid}/stats/traffic.json?days=30",
        f"/users/{uid}/stats/traffic.json?days=365",
    ):
        assert f'data-chart-url="{url}"' in page
    assert page.count("data-chart-details") == 2  # a text alternative for each chart
    assert 'data-chart-switch="#chart-devices"' in page
    assert 'data-chart-switch="#chart-user-traffic"' in page


async def test_a_user_with_no_statistics_gets_honest_empty_states(ui: Ui, world: World) -> None:
    text = text_of(await fragment(ui, world, "erin"))
    assert "Сейчас не в сети." in text
    assert "Сегодня данных по пользователю нет" in text
    assert "Превышений лимита у пользователя не было." in text
    assert "За 30 дн. адресов этого пользователя в статистике нет." in text
    assert "Лимит устройств: 2." in text


async def test_without_a_worker_nothing_is_claimed(ui: Ui, empty_world: World) -> None:
    text = text_of(await fragment(ui, empty_world, "alice"))
    assert "Данных пока нет: воркер ещё не записал ни одного опроса." in text
    assert "Данных о подключениях пока нет." in text
    assert "Сейчас не в сети" not in text


async def test_old_data_is_called_old(ui: Ui, world: World) -> None:
    ui.env.clock.advance(3 * 3600)
    async with write_tx(ui.env.sm) as s:
        await put_setting(s, "worker.heartbeat", ui.env.clock.now() - 5, ui.env.clock.now())
    alice = text_of(await fragment(ui, world, "alice"))
    assert "Последнее наблюдение (данные устарели)" in alice
    assert "Новые опросы не записываются уже 3 ч" in alice
    erin = text_of(await fragment(ui, world, "erin"))
    assert "Свежих данных нет. В последнем записанном опросе (02:59 МСК)" in erin
    assert "Сейчас не в сети." not in erin


async def test_a_silent_worker_warns_on_the_card(ui: Ui, world: World) -> None:
    async with write_tx(ui.env.sm) as s:
        await put_setting(s, "worker.heartbeat", world.now - 900, world.now)
    assert "Воркер не отвечает: данные могут быть устаревшими." in text_of(
        await fragment(ui, world, "alice")
    )


async def test_hostile_notes_and_secrets_stay_out_of_the_fragment(ui: Ui, world: World) -> None:
    page = await fragment(ui, world, "mallory")
    assert not any(marker in page for marker in XSS_MARKERS)
    assert "&lt;script&gt;alert(1)" in page  # the stored note of the open episode, escaped
    assert_no_active_content(page)
    for name in ("alice", "bob", "carol", "dave", "erin", "mallory"):
        page = await fragment(ui, world, name)
        assert not any(secret in page.lower() for secret in ALL_SECRETS)


@pytest.mark.parametrize("target", ["frank", "_probe"])
async def test_deleted_and_system_users_are_404_like_the_card(
    ui: Ui, world: World, target: str
) -> None:
    uid = world.user_ids[target]
    for suffix in ("", "/devices.json", "/traffic.json"):
        assert (await ui.get(f"/users/{uid}/stats{suffix}")).status_code == 404
    assert (await ui.get(f"/users/{uid}")).status_code == 404  # the card itself


@pytest.mark.parametrize("uid", ["999999", "0", "abc", "-1", "1.5", "99999999999999999999"])
async def test_unknown_users_are_404(ui: Ui, world: World, uid: str) -> None:
    for suffix in ("", "/devices.json", "/traffic.json"):
        assert (await ui.get(f"/users/{uid}/stats{suffix}")).status_code == 404


async def test_the_fragment_does_not_pop_flash_messages(ui: Ui, world: World) -> None:
    ep_id = world.episode_ids["alice_open"]
    posted = await ui.post(f"/devices/episodes/{ep_id}/ack", {"note": "x"})
    assert posted.status_code == 303
    await fragment(ui, world, "alice")  # a lazy load right after the redirect
    page = (await ui.get("/devices")).text
    assert "Превышение пользователя alice принято к сведению." in flash_texts(page)


async def test_a_background_load_does_not_extend_the_session(ui: Ui, world: World) -> None:
    before = (await ui.env.sessions())[0].last_seen_at
    ui.env.clock.advance(300)
    await fragment(ui, world, "alice")
    assert (await ui.env.sessions())[0].last_seen_at == before
    await ui.get(f"/users/{world.user_ids['alice']}/stats")  # not an htmx request: real activity
    assert (await ui.env.sessions())[0].last_seen_at == before + 300


async def test_the_card_holds_the_lazy_section_and_loads_the_chart_assets(
    ui: Ui, world: World
) -> None:
    uid = world.user_ids["alice"]
    page = (await ui.get(f"/users/{uid}")).text
    assert f'hx-get="/users/{uid}/stats"' in page
    assert 'hx-trigger="load"' in page and "data-lazy-section" in page
    assert "Устройства и трафик" in page
    for asset in ("/static/charts.js", "/static/vendor/uPlot.iife.min.js"):
        assert f'<script src="{asset}" defer></script>' in page
    for sheet in ("/static/stats.css", "/static/vendor/uPlot.min.css"):
        assert f'<link rel="stylesheet" href="{sheet}">' in page
    assert_no_active_content(page)
    # the statistics are not part of the card's own response: none of their numbers is in it
    assert "Пик IP одновременно" not in page


async def test_the_fragment_and_the_json_need_a_session(ui: Ui, world: World) -> None:
    uid = world.user_ids["alice"]
    async with ui.env.client() as anonymous:
        for suffix in ("", "/devices.json", "/traffic.json"):
            plain = await anonymous.get(f"/users/{uid}/stats{suffix}")
            assert plain.status_code == 303
            assert plain.headers["location"].startswith("/login")
            lazy = await anonymous.get(f"/users/{uid}/stats{suffix}", headers=HTMX)
            assert lazy.status_code == 401
            assert lazy.headers["hx-redirect"].startswith("/login")


# --- the device chart JSON -----------------------------------------------------------------------


async def devices_json(ui: Ui, world: World, name: str, query: str = "") -> dict[str, Any]:
    response = await ui.get(f"/users/{world.user_ids[name]}/stats/devices.json{query}")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/json")
    assert response.headers["cache-control"] == "no-store"
    body: dict[str, Any] = response.json()
    return body


async def test_the_device_chart_of_24_hours(ui: Ui, world: World) -> None:
    body = await devices_json(ui, world, "alice", "?hours=24")
    assert body["unit"] == "count"
    now = world.now
    assert body["x"][0] == now - 86400 and body["x"][-1] == now
    assert len(body["x"]) == 1441
    main, partial, limit = body["series"]
    assert [s["role"] for s in body["series"]] == ["main", "partial", "limit"]
    assert [s["slot"] for s in body["series"]] == [1, 2, 8]
    values = main["values"]
    assert values[0] == 1 and values[60] == 1  # the run that began before the window
    assert values[61] == 0  # no run, no device (or no data)
    assert values[1320] == 2 and values[1379] == 2
    assert values[1380] == 3 and values[1438] == 3
    assert values[1439] == 0
    assert values[1440] is None  # after the last applied tick nothing was measured
    assert partial["values"][1380] == 3 and partial["values"][1438] == 3
    assert partial["values"][1379] is None and partial["values"][0] is None
    assert limit["values"][0] == 2 and limit["values"][1439] == 2 and limit["values"][1440] is None
    assert limit["label"] == "Лимит по тарифу сейчас"


async def test_the_device_chart_of_seven_days_is_coarser(ui: Ui, world: World) -> None:
    body = await devices_json(ui, world, "alice", "?hours=168")
    assert len(body["x"]) == 1009
    assert body["x"][1] - body["x"][0] == 600
    values = body["series"][0]["values"]
    assert max(v for v in values if v is not None) == 3
    assert values[-1] is None  # the bucket after the last tick


@pytest.mark.parametrize(
    "query",
    [
        "",
        "?hours=",
        "?hours=abc",
        "?hours=0",
        "?hours=25",
        "?hours=-24",
        "?hours=168x",
        "?hours=%00",
    ],
)
async def test_the_period_falls_back_to_24_hours(ui: Ui, world: World, query: str) -> None:
    assert len((await devices_json(ui, world, "alice", query))["x"]) == 1441


async def test_a_user_without_runs_gets_an_empty_chart(ui: Ui, world: World) -> None:
    assert await devices_json(ui, world, "erin") == {
        "x": [],
        "series": [],
        "unit": "count",
        "partial": [],
    }


async def test_no_limit_means_no_limit_line(ui: Ui, world: World) -> None:
    async with write_tx(ui.env.sm) as s:
        s.add(
            DeviceRun(
                user_id=world.user_ids["dave"],
                start_ts=world.now - 600,
                end_ts=world.now - 120,
                count=4,
                partial=False,
            )
        )
    body = await devices_json(ui, world, "dave")
    assert [s["role"] for s in body["series"]] == ["main"]  # no limit line, no partial overlay


async def test_the_device_chart_stops_at_the_last_tick_when_the_worker_stopped(
    ui: Ui, world: World
) -> None:
    ui.env.clock.advance(2 * 3600)
    body = await devices_json(ui, world, "alice")
    values = body["series"][0]["values"]
    last_measured = max(i for i, v in enumerate(values) if v is not None)
    assert body["x"][last_measured] == world.last_tick  # the later minutes are unknown, not zero
    assert values[last_measured + 1] is None


# --- the traffic chart JSON ----------------------------------------------------------------------


async def traffic_json(ui: Ui, world: World, name: str, query: str = "") -> dict[str, Any]:
    response = await ui.get(f"/users/{world.user_ids[name]}/stats/traffic.json{query}")
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    body: dict[str, Any] = response.json()
    return body


async def test_the_traffic_chart_of_30_days(ui: Ui, world: World) -> None:
    body = await traffic_json(ui, world, "alice", "?days=30")
    assert body["unit"] == "bytes"
    assert len(body["x"]) == 30 and body["x"][-1] == MIDNIGHT_TODAY
    (series,) = body["series"]
    assert series["label"] == "Трафик за сутки" and series["slot"] == 1
    values = series["values"]
    assert values[-1] == 5_000_000  # today
    assert values[-6] is None  # a day without a row is a gap
    assert values[-2] == GIB
    assert values[0] is None
    assert body["partial"] == [MIDNIGHT_TODAY - 3 * 86400, MIDNIGHT_TODAY]


async def test_the_traffic_chart_of_a_year(ui: Ui, world: World) -> None:
    body = await traffic_json(ui, world, "alice", "?days=365")
    assert len(body["x"]) == 365
    assert sum(v for v in body["series"][0]["values"] if v is not None) == 8 * GIB + 5_000_000


@pytest.mark.parametrize(
    "query", ["", "?days=", "?days=7", "?days=abc", "?days=-30", "?days=31", "?days=30.0"]
)
async def test_the_traffic_period_falls_back_to_30_days(ui: Ui, world: World, query: str) -> None:
    assert len((await traffic_json(ui, world, "alice", query))["x"]) == 30


async def test_a_user_without_traffic_gets_an_empty_chart(ui: Ui, world: World) -> None:
    assert await traffic_json(ui, world, "erin") == {
        "x": [],
        "series": [],
        "unit": "bytes",
        "partial": [],
    }


async def test_the_json_never_contains_a_secret(ui: Ui, world: World) -> None:
    for name in ("alice", "bob", "mallory"):
        for kind in ("devices", "traffic"):
            body = (await ui.get(f"/users/{world.user_ids[name]}/stats/{kind}.json")).text
            assert not any(secret in body.lower() for secret in ALL_SECRETS)


async def test_a_deleted_users_status_is_checked_on_every_endpoint(ui: Ui, world: World) -> None:
    async with write_tx(ui.env.sm) as s:
        await users.soft_delete_user(s, world.user_ids["bob"], actor="cli", clock=ui.env.clock)
    for suffix in ("", "/devices.json", "/traffic.json"):
        assert (await ui.get(f"/users/{world.user_ids['bob']}/stats{suffix}")).status_code == 404
