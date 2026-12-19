"""Review regressions of the statistics screens: found by an independent reviewer."""

from __future__ import annotations

import re

import pytest
from sqlalchemy import update

from mtpanel.db.engine import write_tx
from mtpanel.db.models import DeviceOverage, UserLive
from mtpanel.domain.stats_query import EpisodeRow
from mtpanel.i18n.ru import format_dt_msk
from mtpanel.web.routes.devices import episode_view, over_limit_end
from mtpanel.web.routes.traffic import share_of
from tests.integration.ui_stats.conftest import Ui, text_of
from tests.integration.ui_stats.seed import ALL_SECRETS, SECRETS, World, put_setting

WORKER_DOWN = "Воркер не отвечает"


async def test_a_refused_note_on_an_episode_that_is_not_listed_still_says_why(
    ui: Ui, world: World
) -> None:
    """The user card lists old episodes; the Devices page lists only the last 30 days.

    A refused note re-opens the form of its row, but the row is not on the page: without a banner
    the admin got a bare 422 page and no explanation.
    """
    old = world.episode_ids["carol_old"]
    assert f'id="episode-{old}"' not in (await ui.get("/devices")).text  # not listed there
    response = await ui.post(f"/devices/episodes/{old}/ack", {"note": "ж" * 501})
    assert response.status_code == 422
    assert 'id="ack-failure"' in response.text
    assert "Заметка не сохранена. Заметка: не более 500 символов." in text_of(response.text)


async def test_a_refused_note_does_not_echo_a_pasted_secret(ui: Ui, world: World) -> None:
    ep_id = world.episode_ids["alice_open"]
    secret = SECRETS["alice"]
    response = await ui.post(
        f"/devices/episodes/{ep_id}/ack", {"note": f"secret={secret} " + "я" * 500}
    )
    assert response.status_code == 422
    assert not any(value in response.text for value in ALL_SECRETS)
    assert "я" * 100 in response.text  # the rest of what was typed is kept


async def test_a_successful_ack_has_no_failure_banner(ui: Ui, world: World) -> None:
    ep_id = world.episode_ids["alice_open"]
    accepted = await ui.post(f"/devices/episodes/{ep_id}/ack", {"note": "ok"})
    assert 'id="ack-failure"' not in (await ui.follow(accepted)).text


async def test_the_distinct_address_count_ignores_a_damaged_row_but_keeps_its_lower_bound(
    ui: Ui, world: World
) -> None:
    """Alice's ``ips_json`` is unreadable: her three addresses still count, as a lower bound.

    Without her, the others have 7 distinct keys (bob and carol share keys with alice).
    """
    async with write_tx(ui.env.sm) as s:
        await s.execute(
            update(UserLive).where(UserLive.user_id == world.user_ids["alice"]).values(ips_json="{")
        )
    text = text_of((await ui.get("/devices")).text)
    # carol .2 .9 / bob .1 / dave / frank / mallory .1 .2 = 7 distinct, plus alice's 3 unreadable
    assert "6 пользователей онлайн, 10 IP" in text


async def test_a_heartbeat_from_the_future_is_not_a_live_worker_on_the_devices_page(
    ui: Ui, world: World
) -> None:
    now = ui.env.clock.now()
    async with write_tx(ui.env.sm) as s:
        await put_setting(s, "worker.heartbeat", now + 3600, now)
    assert WORKER_DOWN in text_of((await ui.get("/devices")).text)
    async with write_tx(ui.env.sm) as s:
        await put_setting(s, "worker.heartbeat", now + 60, now)
    assert WORKER_DOWN not in text_of((await ui.get("/devices")).text)


@pytest.mark.parametrize(
    ("part", "total", "text", "bar"),
    [
        (0, 100, "0,0 %", "progress-w-0"),
        (-5, 100, "0,0 %", "progress-w-0"),  # a negative part never draws a bar
        (1, 1000, "0,1 %", "progress-w-10"),  # a positive share draws at least the first step
        (4, 100, "4,0 %", "progress-w-10"),
        (5, 100, "5,0 %", "progress-w-10"),
        (14, 100, "14,0 %", "progress-w-10"),
        (15, 100, "15,0 %", "progress-w-20"),  # rounded to the nearest ten, not down
        (66, 100, "66,0 %", "progress-w-70"),
        (94, 100, "94,0 %", "progress-w-90"),
        (95, 100, "95,0 %", "progress-w-100"),
        (100, 100, "100,0 %", "progress-w-100"),
        (250, 100, "100,0 %", "progress-w-100"),  # more than the total is clamped
        (50, 0, "—", "progress-w-0"),
        (50, -1, "—", "progress-w-0"),
    ],
)
def test_the_share_bar_is_rounded_to_the_nearest_step(
    part: int, total: int, text: str, bar: str
) -> None:
    assert share_of(part, total) == (text, bar)


# --- hostile paths and query strings on every new route: a 4xx or the page, never a 500 ---------

GET_PATHS = (
    "/devices",
    "/traffic",
    "/traffic/data/daily",
    "/overview",
    "/overview/live",
    "/alerts",
    "/observe",
    "/servers/1",
    "/users/{u}/stats",
    "/users/{u}/stats/devices.json",
    "/users/{u}/stats/traffic.json",
)
HOSTILE_QUERIES = (
    "",
    "days=0",
    "days=-1",
    "days=99999999999999999999999",
    "days=%00",
    "days=٣٠",  # Arabic-Indic digits
    "days=30&days=7",
    "days[]=7",
    "days=7.0",
    "days=+7",
    "days=%EF%BC%97",  # a full-width 7
    "hours=24&hours=168",
    "hours=%FF",
    "page=0",
    "page=-1",
    "page=999999999999999999",
    "page=%E0%A5%A7",  # a Devanagari 1
    "limit=99999999",
    "sort=%27%3B--",
    "q=%00",
    "q=" + "я" * 5000,
    "category=" + "%25" * 400,
    "plan=99999999999999999999",
    "plan=-5",
    "severity=critical&severity=info",
    "state=%FF",
    "rule=%00",
    "rule=" + "a" * 70,
    "next=//evil.com",
    "a=" + "b" * 8000,
)
ODD_IDS = (
    "/users/0/stats",
    "/users/-1/stats",
    "/users/99999999999999999999/stats",
    "/users/%00/stats",
    "/users/٣/stats",
    "/users/1.5/stats",
    "/users/%201/stats",
    "/devices/episodes/٣/ack",
    "/alerts/٣/ack",
    "/servers/٣",
    "/servers/0",
)


async def test_every_new_page_survives_hostile_query_strings(ui: Ui, world: World) -> None:
    user = world.user_ids["alice"]
    bad: list[tuple[str, int]] = []
    for path in GET_PATHS:
        for query in HOSTILE_QUERIES:
            url = path.format(u=user) + (f"?{query}" if query else "")
            status = (await ui.get(url)).status_code
            if status not in (200, 400, 404, 422):
                bad.append((url[:80], status))
    for url in ODD_IDS:
        status = (await ui.get(url)).status_code
        if status >= 500:
            bad.append((url, status))
    assert bad == []


async def test_every_action_survives_hostile_forms(ui: Ui, world: World) -> None:
    bad: list[tuple[str, int]] = []
    for path in (
        "/devices/episodes/1/ack",
        "/devices/episodes/0/ack",
        "/devices/episodes/99999999999999999999/ack",
        "/alerts/1/ack",
        "/alerts/0/mute",
        "/alerts/99999999999999999999/unmute",
    ):
        for data in (
            {},
            {"note": "x" * 600},
            {"duration": "1h"},
            {"next": "//evil.com", "note": "\x00\x01"},
            {"note": "я" * 501},
        ):
            status = (await ui.post(path, data)).status_code
            if status >= 500:
                bad.append((path, status))
    assert bad == []


# --- a closed episode ends when the user came back within the limit, not an hour later ---------


def episode_row(**fields: int | None) -> EpisodeRow:
    return EpisodeRow(
        id=1,
        user_id=1,
        username="u",
        display_name="U",
        user_deleted=False,
        allowed=2,
        max_sustained=3,
        started_at=1000,
        acknowledged_at=None,
        note=None,
        **fields,  # type: ignore[arg-type]
    )


@pytest.mark.parametrize(
    ("below", "ended", "end", "duration"),
    [
        (1300, 4900, 1300, "5 мин"),  # over for five minutes, closed after the hour below
        (None, 4900, 4900, "1 ч 5 мин"),  # the allowance was raised: no earlier moment
        (999, 4900, 4900, "1 ч 5 мин"),  # before the start: damaged, ignored
        (5000, 4900, 4900, "1 ч 5 мин"),  # after the closing: damaged, ignored
        (1000, 4900, 1000, "меньше минуты"),  # exactly at the start
        (4900, 4900, 4900, "1 ч 5 мин"),  # exactly at the closing
        (1059, 4900, 1059, "меньше минуты"),  # 59 s
        (1060, 4900, 1060, "1 мин"),  # 60 s
    ],
)
def test_a_closed_episode_ends_when_the_count_came_back_within_the_limit(
    below: int | None, ended: int, end: int, duration: str
) -> None:
    row = episode_row(ended_at=ended, below_since=below)
    assert over_limit_end(row) == end
    view = episode_view(row, now=10_000, fresh=True)
    assert (view.ended_at, view.closed_at, view.duration_text) == (end, ended, duration)
    assert view.is_open is False


def test_an_open_episode_has_no_end_and_counts_to_now() -> None:
    row = episode_row(ended_at=None, below_since=1300)  # a streak below the limit is not an end
    assert over_limit_end(row) is None
    view = episode_view(row, now=1000 + 7500, fresh=True)
    assert (view.ended_at, view.closed_at, view.duration_text) == (None, None, "2 ч 5 мин")


async def closed_episode(ui: Ui, world: World, *, below: int | None) -> int:
    """An episode of bob that was over for 10 minutes and closed an hour after that."""
    now = ui.env.clock.now()
    started = now - 7200
    async with write_tx(ui.env.sm) as s:
        row = DeviceOverage(
            user_id=world.user_ids["bob"],
            started_at=started,
            ended_at=started + 600 + 3600,
            below_since=below if below is not None else None,
            allowed=2,
            max_sustained=3,
        )
        s.add(row)
        await s.flush()
        return row.id


async def test_the_devices_page_shows_the_end_and_the_closing_of_a_closed_episode(
    ui: Ui, world: World
) -> None:
    now = ui.env.clock.now()
    episode = await closed_episode(ui, world, below=now - 7200 + 600)
    page = (await ui.get("/devices")).text
    row = re.search(rf'<tr id="episode-{episode}">.*?</tr>', page, flags=re.DOTALL)
    assert row is not None
    text = text_of(row.group(0))
    assert "10 мин" in text  # the duration stops when the user came back within the limit
    assert "1 ч 10 мин" not in text
    assert format_dt_msk(now - 7200 + 600) in text  # the end
    assert f"закрыт {format_dt_msk(now - 7200 + 600 + 3600)}" in text  # the closing, below it


async def test_an_episode_without_below_since_shows_no_separate_closing(
    ui: Ui, world: World
) -> None:
    episode = await closed_episode(ui, world, below=None)
    page = (await ui.get("/devices")).text
    row = re.search(rf'<tr id="episode-{episode}">.*?</tr>', page, flags=re.DOTALL)
    assert row is not None
    assert "закрыт " not in text_of(row.group(0))
    assert "1 ч 10 мин" in text_of(row.group(0))


async def test_the_user_card_shows_the_same_end(ui: Ui, world: World) -> None:
    now = ui.env.clock.now()
    episode = await closed_episode(ui, world, below=now - 7200 + 600)
    fragment = (await ui.get(f"/users/{world.user_ids['bob']}/stats")).text
    row = re.search(rf'<tr id="episode-{episode}">.*?</tr>', fragment, flags=re.DOTALL)
    assert row is not None
    text = text_of(row.group(0))
    assert "10 мин" in text
    assert f"закрыт {format_dt_msk(now - 7200 + 600 + 3600)}" in text


async def test_the_closed_table_explains_end_and_closing(ui: Ui, world: World) -> None:
    text = text_of((await ui.get("/devices")).text)
    assert "вернулось в пределы лимита" in text
