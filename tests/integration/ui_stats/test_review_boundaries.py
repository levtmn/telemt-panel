"""Review regressions of the statistics screens: thresholds at their exact edge, caps, counts.

Found by mutation checks: the first tests pinned the values on both sides of a limit but not the
limit itself, and several optional blocks (footers, notes, badges) were never asserted absent.
"""

from __future__ import annotations

import re

import pytest

from mtpanel.db.engine import write_tx
from mtpanel.db.models import DeviceOverage, IpPresence, UserLive
from mtpanel.domain.stats_query import EpisodeRow
from mtpanel.web.routes.devices import (
    EpisodeView,
    age_ru,
    duration_ru,
    episode_view,
    parse_query,
)
from mtpanel.web.routes.traffic import parse_days
from tests.integration.ui_stats.conftest import Ui, text_of
from tests.integration.ui_stats.seed import World, new_user, put_setting
from tests.integration.ui_stats.test_devices import section

# --- durations and ages ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("seconds", "text"),
    [
        (-9, "меньше минуты"),
        (59, "меньше минуты"),
        (60, "1 мин"),
        (3599, "59 мин"),
        (3600, "1 ч"),
        (3660, "1 ч 1 мин"),
        (86399, "23 ч 59 мин"),
        (86400, "1 дн"),
        (90000, "1 дн 1 ч"),
        (2 * 86400 + 59, "2 дн"),
    ],
)
def test_durations_change_unit_exactly_at_the_unit(seconds: int, text: str) -> None:
    assert duration_ru(seconds) == text


@pytest.mark.parametrize(
    ("seconds", "text"),
    [
        (0, "только что"),
        (44, "только что"),
        (45, "1 мин назад"),
        (90, "2 мин назад"),
        (3599, "60 мин назад"),
        (3600, "1 ч назад"),
        (86399, "23 ч назад"),
        (86400, "1 дн назад"),
        (3 * 86400 + 5, "3 дн назад"),
    ],
)
def test_ages_change_unit_exactly_at_the_unit(seconds: int, text: str) -> None:
    assert age_ru(seconds) == text


# --- query strings -----------------------------------------------------------------------------


def test_the_text_filter_is_cut_to_a_hundred_characters() -> None:
    assert len(parse_query({"q": "я" * 150}).q) == 100
    assert len(parse_query({"q": "я" * 100}).q) == 100
    assert len(parse_query({"category": "я" * 100}).category) == 64


@pytest.mark.parametrize(
    ("raw", "days"), [("7", 7), ("0007", 7), ("00007", 30), ("0", 30), ("٧", 30), ("8", 30)]
)
def test_the_traffic_period_is_read_from_at_most_four_digits(raw: str, days: int) -> None:
    assert parse_days({"days": raw}) == days


async def test_a_chart_period_may_have_at_most_five_digits(ui: Ui, world: World) -> None:
    user = world.user_ids["alice"]
    week = (await ui.get(f"/users/{user}/stats/devices.json?hours=00168")).json()
    assert week["x"][1] - week["x"][0] == 600  # 168 hours: ten-minute buckets
    other = (await ui.get(f"/users/{user}/stats/devices.json?hours=000168")).json()
    assert other["x"][1] - other["x"][0] == 60  # six digits are not a period: 24 hours
    year = (await ui.get(f"/users/{user}/stats/traffic.json?days=00365")).json()
    assert len(year["x"]) == 365
    other = (await ui.get(f"/users/{user}/stats/traffic.json?days=000365")).json()
    assert len(other["x"]) == 30


# --- the episode view --------------------------------------------------------------------------


def open_row(*, allowed: int, sustained: int | None, live_ts: int | None = 100) -> EpisodeRow:
    return EpisodeRow(
        id=1,
        user_id=1,
        username="u",
        display_name="U",
        user_deleted=False,
        allowed=allowed,
        max_sustained=5,
        started_at=0,
        ended_at=None,
        acknowledged_at=None,
        note=None,
        sustained_now=sustained,
        ip_count_now=3,
        live_ts=live_ts,
    )


@pytest.mark.parametrize(("sustained", "over"), [(1, False), (2, False), (3, True)])
def test_a_user_is_over_now_only_above_the_allowance(sustained: int, over: bool) -> None:
    view: EpisodeView = episode_view(open_row(allowed=2, sustained=sustained), now=200, fresh=True)
    assert view.over_now is over
    assert view.sustained_now_text == str(sustained)


def test_a_user_whose_window_is_still_filling_is_neither_over_nor_ok() -> None:
    view = episode_view(open_row(allowed=2, sustained=None), now=200, fresh=True)
    assert (view.over_now, view.sustained_now_text) == (False, "считается")


@pytest.mark.parametrize(
    ("fresh", "sustained", "ips"), [(True, "не в сети", "0"), (False, "—", "—")]
)
def test_an_open_episode_of_a_user_who_is_not_listed_is_offline_only_on_fresh_data(
    fresh: bool, sustained: str, ips: str
) -> None:
    row = open_row(allowed=2, sustained=None, live_ts=None)
    view = episode_view(row, now=200, fresh=fresh)
    assert (view.sustained_now_text, view.ip_now_text) == (sustained, ips)


async def test_the_devices_page_says_offline_only_when_the_data_is_fresh(
    ui: Ui, world: World
) -> None:
    async with write_tx(ui.env.sm) as s:
        s.add(
            DeviceOverage(
                user_id=world.user_ids["erin"],
                started_at=ui.env.clock.now() - 600,
                allowed=2,
                max_sustained=3,
            )
        )
    fresh = section((await ui.get("/devices")).text, "open")
    assert "не в сети" in text_of(fresh)
    ui.env.clock.advance(3 * 3600)
    async with write_tx(ui.env.sm) as s:
        await put_setting(s, "worker.heartbeat", ui.env.clock.now() - 5, ui.env.clock.now())
    stale = section((await ui.get("/devices")).text, "open")
    assert "не в сети" not in text_of(stale)


# --- the Devices page: footers, notes, filters -------------------------------------------------


async def test_the_online_heading_follows_the_age_of_the_data(ui: Ui, world: World) -> None:
    assert "Все онлайн сейчас" in text_of((await ui.get("/devices")).text)
    ui.env.clock.advance(3 * 3600)
    async with write_tx(ui.env.sm) as s:
        await put_setting(s, "worker.heartbeat", ui.env.clock.now() - 5, ui.env.clock.now())
    stale = text_of((await ui.get("/devices")).text)
    assert "Были онлайн в последнем опросе" in stale
    assert "Все онлайн сейчас" not in stale


async def test_a_single_page_has_no_pager_and_a_filter_marks_itself(ui: Ui, world: World) -> None:
    page = (await ui.get("/devices")).text
    online = section(page, "online")
    assert online.count('class="card-footer') == 1  # the note, no pager
    assert "(по фильтру)" not in online
    assert "Сбросить" not in online
    filtered = section((await ui.get("/devices?q=alice")).text, "online")
    assert "(по фильтру)" in filtered
    assert "Сбросить" in filtered


async def test_more_than_a_page_adds_the_pager(ui: Ui, world: World) -> None:
    plan = world.plan_ids["m1d2"]
    async with write_tx(ui.env.sm) as s:
        users = [new_user(f"bulk{i:03d}", plan_id=plan, now=world.now) for i in range(100)]
        s.add_all(users)
        await s.flush()
        s.add_all(
            UserLive(
                user_id=u.id,
                ts=world.last_tick,
                ip_count=1,
                sustained=1,
                ips_json='{"192.0.2.1": [1]}',
                per_node_json='{"1": 1}',
            )
            for u in users
        )
    online = section((await ui.get("/devices")).text, "online")
    assert online.count('class="card-footer') == 2
    assert 'aria-label="Страницы"' in online


async def test_the_closed_list_is_cut_at_two_hundred_and_says_so(ui: Ui, world: World) -> None:
    now = ui.env.clock.now()
    async with write_tx(ui.env.sm) as s:
        s.add_all(
            DeviceOverage(
                user_id=world.user_ids["erin"],
                started_at=now - 7200 - i,
                ended_at=now - 3600 - i,
                allowed=2,
                max_sustained=3,
            )
            for i in range(201)
        )
    closed = section((await ui.get("/devices")).text, "closed")
    assert len(re.findall(r'<tr id="episode-', closed)) == 200
    assert "Показаны последние 200 из 203" in text_of(closed)


async def test_the_closed_list_has_no_cut_note_when_everything_is_shown(
    ui: Ui, world: World
) -> None:
    closed = section((await ui.get("/devices")).text, "closed")
    assert "Показаны последние" not in text_of(closed)


async def test_only_the_rejected_form_is_reopened(ui: Ui, world: World) -> None:
    ep_id = world.episode_ids["alice_open"]
    response = await ui.post(f"/devices/episodes/{ep_id}/ack", {"note": "ж" * 501})
    assert response.status_code == 422
    assert response.text.count("is-invalid") == 1
    assert response.text.count('<details class="stats-ack" open>') == 1


async def test_a_note_is_shown_only_where_there_is_one(ui: Ui, world: World) -> None:
    page = (await ui.get("/devices")).text

    def row(name: str) -> str:
        found = re.search(rf'<tr id="episode-{world.episode_ids[name]}">.*?</tr>', page, re.S)
        assert found is not None, name
        return found.group(0)

    assert 'class="stats-note-text"' in row("mallory_open")
    assert 'class="stats-note-text"' in row("bob_closed")
    assert 'class="stats-note-text"' not in row("alice_open")
    assert 'class="stats-note-text"' not in row("frank_closed")


async def test_the_traffic_period_buttons_mark_only_the_current_one(ui: Ui, world: World) -> None:
    page = (await ui.get("/traffic?days=7")).text
    buttons = re.findall(
        r'<a class="btn btn-sm stats-btn-quiet( active)?" href="/traffic\?days=(\d+)"', page
    )
    assert {days: bool(flag) for flag, days in buttons} == {
        "7": True,
        "30": False,
        "90": False,
        "365": False,
    }


# --- the statistics of the user card -----------------------------------------------------------


async def fragment(ui: Ui, user_id: int) -> str:
    response = await ui.get(f"/users/{user_id}/stats")
    assert response.status_code == 200
    return response.text


async def add_episodes(ui: Ui, user_id: int, count: int) -> None:
    now = ui.env.clock.now()
    async with write_tx(ui.env.sm) as s:
        s.add_all(
            DeviceOverage(
                user_id=user_id,
                started_at=now - 90_000 - 3600 * i,
                ended_at=now - 86_400 - 3600 * i,
                allowed=2,
                max_sustained=3,
            )
            for i in range(count)
        )


@pytest.mark.parametrize(
    ("extra", "listed", "footer"), [(18, 19, False), (19, 20, True), (22, 20, True)]
)
async def test_the_card_lists_twenty_episodes_and_points_to_the_rest(
    ui: Ui, world: World, extra: int, listed: int, footer: bool
) -> None:
    bob = world.user_ids["bob"]  # has one closed episode already
    await add_episodes(ui, bob, extra)
    page = await fragment(ui, bob)
    assert len(re.findall(r'<tr id="episode-', page)) == listed
    assert ("Показаны последние 20 эпизодов" in text_of(page)) is footer


@pytest.mark.parametrize(("count", "more"), [(20, 0), (21, 1), (25, 5)])
async def test_the_card_lists_twenty_live_addresses(
    ui: Ui, world: World, count: int, more: int
) -> None:
    erin = world.user_ids["erin"]
    keys = ",".join(f'"198.18.0.{i + 1}": [1]' for i in range(count))
    async with write_tx(ui.env.sm) as s:
        s.add(
            UserLive(
                user_id=erin,
                ts=world.last_tick,
                ip_count=count,
                sustained=1,
                ips_json="{" + keys + "}",
                per_node_json=f'{{"1": {count}}}',
            )
        )
    page = await fragment(ui, erin)
    ips = re.findall(r'<span class="mono">198\.18\.0\.\d+</span>', page)
    assert len(ips) == 20
    assert (f"и ещё {more}" in text_of(page)) is bool(more)


async def test_connections_are_shown_only_when_known(ui: Ui, world: World) -> None:
    alice = world.user_ids["alice"]
    assert "Соединений" not in text_of(await fragment(ui, alice))
    async with write_tx(ui.env.sm) as s:
        live = await s.get(UserLive, alice)
        assert live is not None
        live.connections = 7
    assert "Соединений 7" in text_of(await fragment(ui, alice))


async def test_minutes_over_and_partial_minutes_are_shown_only_when_there_are_some(
    ui: Ui, world: World
) -> None:
    quiet = text_of(await fragment(ui, world.user_ids["bob"]))
    assert "Выше лимита" not in quiet
    assert "неполным опросом" not in quiet
    noisy = text_of(await fragment(ui, world.user_ids["alice"]))
    assert "Выше лимита 36 мин" in noisy
    assert "1 мин с неполным опросом" in noisy


async def test_stale_data_still_lists_the_last_observation_with_its_numbers(
    ui: Ui, world: World
) -> None:
    ui.env.clock.advance(3 * 3600)
    async with write_tx(ui.env.sm) as s:
        await put_setting(s, "worker.heartbeat", ui.env.clock.now() - 5, ui.env.clock.now())
    text = text_of(await fragment(ui, world.user_ids["alice"]))
    assert "Последнее наблюдение (данные устарели)" in text
    assert "Устройств (≥ 10 мин) / лимит 3 из 2" in text
    assert "Превышает" in text  # the badge


async def test_an_offline_user_has_a_badge_on_fresh_and_on_stale_data(ui: Ui, world: World) -> None:
    erin = world.user_ids["erin"]
    block = re.search(
        r'<section class="stats-block h-100" aria-labelledby="h-live">.*?</section>',
        await fragment(ui, erin),
        re.S,
    )
    assert block is not None
    assert '<span class="badge text-bg-secondary">Не в сети</span>' in block.group(0)
    ui.env.clock.advance(3 * 3600)
    async with write_tx(ui.env.sm) as s:
        await put_setting(s, "worker.heartbeat", ui.env.clock.now() - 5, ui.env.clock.now())
    stale = re.search(
        r'<section class="stats-block h-100" aria-labelledby="h-live">.*?</section>',
        await fragment(ui, erin),
        re.S,
    )
    assert stale is not None
    assert "Нет свежих данных" in stale.group(0)
    assert '<span class="badge text-bg-secondary">Нет свежих данных</span>' in stale.group(0)


async def add_presence(ui: Ui, user_id: int, ip: str, *, intervals: int, node: int = 1) -> None:
    now = ui.env.clock.now()
    async with write_tx(ui.env.sm) as s:
        s.add_all(
            IpPresence(
                user_id=user_id,
                node_id=node,
                ip=ip,
                ip_key=ip,
                first_seen=now - 5000 * (i + 1),
                last_seen=now - 5000 * (i + 1) + 600,
                ticks=11,
            )
            for i in range(intervals)
        )


async def test_the_number_of_visits_is_shown_only_for_a_repeat_visitor(
    ui: Ui, world: World
) -> None:
    erin = world.user_ids["erin"]
    await add_presence(ui, erin, "203.0.113.50", intervals=1)
    await add_presence(ui, erin, "203.0.113.51", intervals=2)
    page = await fragment(ui, erin)
    once = re.search(r"<tr>(?:(?!</tr>).)*203\.0\.113\.50.*?</tr>", page, re.S)
    twice = re.search(r"<tr>(?:(?!</tr>).)*203\.0\.113\.51.*?</tr>", page, re.S)
    assert once is not None
    assert twice is not None
    assert "заход" not in text_of(once.group(0))
    assert "(2 захода)" in text_of(twice.group(0))


async def test_the_address_list_says_when_it_is_cut_and_not_otherwise(ui: Ui, world: World) -> None:
    erin = world.user_ids["erin"]
    await add_presence(ui, erin, "203.0.113.50", intervals=1)
    assert "адресов из" not in text_of(await fragment(ui, erin))
    now = ui.env.clock.now()
    async with write_tx(ui.env.sm) as s:
        s.add_all(
            IpPresence(
                user_id=erin,
                node_id=1,
                ip=f"10.8.{i // 250}.{i % 250 + 1}",
                ip_key=f"10.8.{i // 250}.{i % 250 + 1}",
                first_seen=now - 1000 - i,
                last_seen=now - i,
                ticks=1,
            )
            for i in range(200)
        )
    assert "Показаны 200 адресов из 201" in text_of(await fragment(ui, erin))


async def test_who_else_used_an_address_is_listed_to_five_and_counted_beyond(
    ui: Ui, world: World
) -> None:
    plan = world.plan_ids["m1d2"]
    async with write_tx(ui.env.sm) as s:
        others = [new_user(f"shared{i}", plan_id=plan, now=world.now) for i in range(6)]
        s.add_all(others)
        await s.flush()
        ids = [u.id for u in others]
    for user_id in ids:
        await add_presence(ui, user_id, "198.51.100.3", intervals=1, node=2)
    text = text_of(await fragment(ui, world.user_ids["alice"]))
    assert (
        "shared0 , shared1 , shared2 , shared3 , shared4 и ещё 1" in text
    )  # as the page spaces it
    assert "shared5" not in text
