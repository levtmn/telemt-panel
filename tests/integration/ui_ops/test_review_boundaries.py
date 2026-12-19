# ruff: noqa: F811  (imported fixtures are used as parameters)
"""Review regressions of the operations screens: every threshold of the design at its exact edge.

Found by mutation checks: the first tests pinned the values on both sides of a limit but not the
limit itself, so ``>`` and ``>=`` (or 3 and 4) were interchangeable.
"""

from __future__ import annotations

import re

import pytest

from mtpanel.domain.ops_query import AlertRow, NodeDayRow
from mtpanel.web.routes import alerts as alerts_routes
from mtpanel.web.routes.overview import MAX_ERROR_CODE, describe_poll_error
from mtpanel.web.routes.servers import build_availability
from tests.integration.ui_ops.conftest import (
    Ui,
    World,
    add_alert,
    add_live,
    add_resolved_alerts,
    fast_argon2,  # noqa: F401  (autouse fixture)
    flash_texts,
    poll_ok,
    set_heartbeat,
    set_last_tick,
    set_summary,
    summary,
    text_of,
    ui,  # noqa: F401  (fixture)
    web_env,  # noqa: F401  (fixture)
    world,  # noqa: F401  (fixture)
)
from tests.integration.ui_ops.test_overview_live import live, node_card

NOW = 1_767_225_600


async def fresh_worker(ui: Ui) -> None:
    await set_heartbeat(ui.env)
    await set_last_tick(ui.env)


def poll_tone(card: str) -> str:
    """The tone class of the "Последний опрос" value (``""`` when it has none)."""
    match = re.search(r'<dt>Последний опрос</dt>\s*<dd>\s*<span(?: class="ops-tone-(\w+)")?>', card)
    assert match is not None
    return match.group(1) or ""


# --- the node cards of the Overview -----------------------------------------------------------


@pytest.mark.parametrize(
    ("streak", "tone"), [(1, "warning"), (2, "warning"), (3, "danger"), (4, "danger")]
)
async def test_three_failed_polls_in_a_row_are_an_error_two_are_a_warning(
    ui: Ui, world: World, streak: int, tone: str
) -> None:
    n1 = world.node_ids["node-1"]
    await poll_ok(ui.env, n1, fast_fail_streak=streak, last_poll_error="timeout")
    card = node_card(await live(ui), "node-1")
    assert f'<span class="ops-tone-{tone}">{streak}</span>' in card


@pytest.mark.parametrize(
    ("age", "tone"),
    [(0, ""), (180, ""), (181, "warning"), (600, "warning"), (601, "danger")],
)
async def test_the_age_of_the_last_poll_changes_colour_just_after_three_and_ten_minutes(
    ui: Ui, world: World, age: int, tone: str
) -> None:
    await poll_ok(ui.env, world.node_ids["node-1"], fast_age=age)
    assert poll_tone(node_card(await live(ui), "node-1")) == tone


@pytest.mark.parametrize(("age", "noted"), [(180, False), (181, True)])
async def test_a_poll_older_than_three_minutes_makes_the_numbers_a_lower_bound(
    ui: Ui, world: World, age: int, noted: bool
) -> None:
    await fresh_worker(ui)
    for node_id in world.node_ids.values():
        await poll_ok(ui.env, node_id, fast_age=age)
    await add_live(ui.env, world.user_ids["alice"])
    page = text_of(await live(ui))
    assert ("Часть серверов не ответила" in page) is noted


@pytest.mark.parametrize(("ahead", "shown"), [(-1, True), (0, True), (1, False)])
async def test_a_node_that_started_in_the_future_has_no_uptime(
    ui: Ui, world: World, ahead: int, shown: bool
) -> None:
    now = ui.env.clock.now()
    await poll_ok(ui.env, world.node_ids["node-1"], process_started_at=now + ahead)
    text = text_of(node_card(await live(ui), "node-1"))
    assert ("Работает 0 с" in text or "Работает 1 с" in text) is shown
    assert ("Работает —" in text) is (not shown)


@pytest.mark.parametrize(("ahead", "marked"), [(-1, False), (0, False), (1, True)])
async def test_maintenance_ends_at_its_deadline(
    ui: Ui, world: World, ahead: int, marked: bool
) -> None:
    now = ui.env.clock.now()
    await poll_ok(ui.env, world.node_ids["node-1"], maintenance_until=now + ahead)
    assert ("обслуживание" in node_card(await live(ui), "node-1")) is marked


def test_an_error_token_is_cut_to_its_limit_after_redaction() -> None:
    label, token = describe_poll_error("x" * 200)
    assert token == "x" * MAX_ERROR_CODE == "x" * 64
    assert label == "неизвестная ошибка опроса"
    _, short = describe_poll_error("x" * 64)
    assert short == "x" * 64


# --- the availability table of the server card -------------------------------------------------


def day(ok: int, failed: int) -> dict[str, NodeDayRow]:
    row = NodeDayRow(
        day="2026-01-01",
        bytes=1,
        max_users_online=None,
        max_ips_online=None,
        max_connections=None,
        polls_ok=ok,
        polls_failed=failed,
        restarts=0,
    )
    return {"2026-01-01": row}


@pytest.mark.parametrize(
    ("ok", "failed", "tone"),
    [
        (1000, 0, "ok"),
        (995, 5, "ok"),
        (994, 6, "warning"),
        (950, 50, "warning"),
        (949, 51, "danger"),
    ],
)
async def test_availability_is_green_from_99_5_and_red_below_95(
    ok: int, failed: int, tone: str
) -> None:
    table = build_availability(["2026-01-01"], day(ok, failed), str)
    assert table.rows[0].avail_tone == tone
    assert table.total_tone == tone


# --- alerts ------------------------------------------------------------------------------------


def alert_row(**fields: object) -> AlertRow:
    values: dict[str, object] = {
        "id": 1,
        "rule": "node_clock_skew",
        "subject_key": "node:1",
        "severity": "warning",
        "state": "firing",
        "title": "t",
        "details_json": None,
        "first_at": NOW - 600,
        "last_at": NOW - 60,
        "fired_at": NOW - 600,
        "resolved_at": None,
        "transitions": 0,
        "acked_at": None,
        "muted_until": None,
    } | fields
    return AlertRow(**values)  # type: ignore[arg-type]


def view_of(**fields: object) -> alerts_routes.AlertView:
    return alerts_routes.build_alert_views([alert_row(**fields)], {}, NOW)[0]


@pytest.mark.parametrize(("size", "cut"), [(3999, False), (4000, False), (4001, True)])
def test_details_are_cut_after_exactly_four_thousand_characters(size: int, cut: bool) -> None:
    view = view_of(details_json=("ab cd " * 1000)[:size])  # not JSON: shown as text
    assert view.details_cut is cut
    assert view.details_text is not None
    assert len(view.details_text) == min(size, 4000)


@pytest.mark.parametrize(("size", "shown"), [(299, 299), (300, 300), (301, 300), (900, 300)])
def test_a_title_is_cut_after_exactly_three_hundred_characters(size: int, shown: int) -> None:
    assert len(view_of(title="я" * size).title) == shown


def test_an_expired_mute_is_not_a_mute() -> None:
    expired = view_of(muted_until=NOW)  # exactly now: over
    assert (expired.muted, expired.muted_until) == (False, None)
    running = view_of(muted_until=NOW + 1)
    assert (running.muted, running.muted_until) == (True, NOW + 1)


async def test_the_acknowledge_message_quotes_at_most_120_characters_of_the_title(
    ui: Ui, world: World
) -> None:
    alert_id = await add_alert(ui.env, title="ж" * 121)
    response = await ui.post(f"/alerts/{alert_id}/ack", {})
    page = (await ui.get(response.headers["location"])).text
    (message,) = flash_texts(page)
    assert "«" + "ж" * 120 + "»" in message
    assert "ж" * 121 not in message


async def test_a_page_number_of_seven_digits_is_not_a_page_number(ui: Ui, world: World) -> None:
    ids = await add_resolved_alerts(ui.env, 250)  # three pages
    page = (await ui.get("/alerts?page=1000000")).text
    assert f'id="alert-{ids[0]}"' in page  # the newest: page 1, not the last page
    last = (await ui.get("/alerts?page=99999")).text
    assert f'id="alert-{ids[-1]}"' in last


async def test_the_open_list_is_cut_at_three_hundred_and_says_so(ui: Ui, world: World) -> None:
    for i in range(301):
        await add_alert(ui.env, rule="device_over", subject_key=f"user:{i + 1}", title=f"t{i}")
    over = text_of((await ui.get("/alerts")).text)
    assert "Показаны первые 300 открытых оповещений" in over


async def test_exactly_three_hundred_open_alerts_are_not_a_cut(ui: Ui, world: World) -> None:
    for i in range(300):
        await add_alert(ui.env, rule="device_over", subject_key=f"user:{i + 1}", title=f"t{i}")
    assert "Показаны первые" not in text_of((await ui.get("/alerts")).text)


async def test_pending_alerts_are_counted_in_the_summary_only_when_there_are_some(
    ui: Ui, world: World
) -> None:
    assert "Ожидают:" not in text_of((await ui.get("/alerts")).text)
    await add_alert(ui.env, state="pending", fired_at=None)
    assert "Ожидают: 1" in text_of((await ui.get("/alerts")).text)


async def test_the_overview_says_how_many_more_alerts_there_are_only_when_there_are(
    ui: Ui, world: World
) -> None:
    for i in range(5):
        await add_alert(ui.env, rule="device_over", subject_key=f"user:{i + 1}", title=f"t{i}")
    assert (
        "и ещё" not in text_of(await live(ui)).split("Оповещения", 1)[1]
    )  # five shown, five exist
    await add_alert(ui.env, rule="device_over", subject_key="user:6", title="t5")
    assert "и ещё 1" in text_of(await live(ui))


# --- the observe report and the server card -------------------------------------------------------


async def test_a_summary_without_a_time_is_stale_not_ready(ui: Ui, world: World) -> None:
    n1 = world.node_ids["node-1"]
    await poll_ok(ui.env, n1)
    value = summary(ui.env)
    del value["at"]
    await set_summary(ui.env, n1, value)
    text = text_of((await ui.get("/observe")).text)
    assert "Не готов: сводка устарела (от —)" in text


async def test_one_expected_change_is_counted_in_the_verdict(ui: Ui, world: World) -> None:
    n1 = world.node_ids["node-1"]
    await poll_ok(ui.env, n1)
    await set_summary(ui.env, n1, summary(ui.env, counts={"limits_clear": 1}))
    text = text_of((await ui.get("/observe")).text)
    assert "ожидаемых изменений: 1" in text
    assert "Готов к управлению: неожиданных расхождений нет" in text


async def test_a_fresh_summary_has_no_stale_note_and_an_old_one_has(ui: Ui, world: World) -> None:
    n1 = world.node_ids["node-1"]
    await poll_ok(ui.env, n1)
    await set_summary(ui.env, n1, summary(ui.env, age=30 * 60))  # exactly at the limit: fresh
    page = text_of((await ui.get("/observe")).text)
    assert "Сводка устарела" not in page
    assert "Она устарела" not in text_of((await ui.get(f"/servers/{n1}")).text)
    await set_summary(ui.env, n1, summary(ui.env, age=30 * 60 + 1))
    assert "Сводка устарела" in text_of((await ui.get("/observe")).text)
    assert "Она устарела" in text_of((await ui.get(f"/servers/{n1}")).text)


async def test_a_class_with_a_count_but_no_names_says_so_and_an_empty_one_does_not(
    ui: Ui, world: World
) -> None:
    n1 = world.node_ids["node-1"]
    await poll_ok(ui.env, n1)
    await set_summary(ui.env, n1, summary(ui.env, counts={"limits_clear": 3}))
    text = text_of((await ui.get("/observe")).text)
    assert text.count("имена не переданы") == 1  # only the class that has a count
