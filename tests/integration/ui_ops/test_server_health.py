# ruff: noqa: F811  (imported fixtures are used as parameters)
"""The health, availability and observation sections of the server card (/servers/{id})."""

from __future__ import annotations

import re

from tests.integration.ui_ops.conftest import (
    XSS,
    Ui,
    World,
    add_live,
    add_node_day,
    assert_escaped,
    assert_no_active_content,
    audit_count,
    fast_argon2,  # noqa: F401  (autouse fixture)
    poll_ok,
    section,
    set_heartbeat,
    set_last_tick,
    set_node,
    set_summary,
    summary,
    text_of,
    ui,  # noqa: F401  (fixture)
    web_env,  # noqa: F401  (fixture)
    world,  # noqa: F401  (fixture)
)


async def card(ui: Ui, node_id: int) -> str:
    response = await ui.get(f"/servers/{node_id}")
    assert response.status_code == 200
    return response.text


def day_rows(page: str) -> list[str]:
    """The ``<tr>`` rows of the availability table (header excluded)."""
    body = section(page, "availability-title").split("<tbody>")[1]
    return re.findall(r"<tr[ >].*?</tr>", body, flags=re.DOTALL)


# --- health --------------------------------------------------------------------------------------


async def test_the_card_keeps_its_facts_and_gains_the_health_sections(ui: Ui, world: World) -> None:
    page = await card(ui, world.node_ids["node-1"])
    text = text_of(page)
    assert "Данные сервера" in text
    assert "Версия telemt —" in text  # the old facts stay and stay honest
    assert "Последний опрос —" in text
    for heading in ("health-title", "availability-title", "observe-title"):
        section(page, heading)
    assert 'href="/observe"' in page
    assert '<link rel="stylesheet" href="/static/ops.css">' in page
    assert_no_active_content(page)


async def test_a_node_that_was_never_polled_says_so(ui: Ui, world: World) -> None:
    n1 = world.node_ids["node-1"]
    await set_node(ui.env, n1, status="active")
    body = text_of(section(await card(ui, n1), "health-title"))
    assert "Нет данных: воркер ещё ни разу не опрашивал этот сервер" in body
    assert "Быстрый опрос —" in body
    assert not re.search(r"Работает без перезапуска \d", body)


async def test_a_new_node_is_not_polled_and_the_card_says_why(ui: Ui, world: World) -> None:
    body = text_of(section(await card(ui, world.node_ids["node-1"]), "health-title"))
    assert "Сервер не опрашивается (статус «Новый»)" in body
    assert "Нет данных: воркер ещё ни разу" not in body


async def test_a_polled_node_shows_its_health(ui: Ui, world: World) -> None:
    n1 = world.node_ids["node-1"]
    await poll_ok(ui.env, n1, fast_age=45, fast_fail_streak=0, last_poll_error="full:timeout")
    await set_heartbeat(ui.env)
    await set_last_tick(ui.env)
    await add_live(
        ui.env, world.user_ids["alice"], per_node={str(n1): 1}, ips={"198.51.100.1": [n1]}
    )
    page = await card(ui, n1)
    body = text_of(section(page, "health-title"))
    for needle in (
        "последний опрос только что",
        "Активен",
        "Наблюдение",
        "3.5.11",
        "Работает без перезапуска 3 д 2 ч",
        "Расхождение часов +0,4 с",
        "Быстрый опрос только что (01.01.2026 02:59:15 МСК)",
        "Полный опрос 2 минуты назад (01.01.2026 02:57:40 МСК)",
        "Сбоев подряд 0",
        "Последняя ошибка полный опрос: сервер не ответил вовремя full:timeout",
        "Онлайн сейчас 1 пользователь · 1 IP",
    ):
        assert needle in body, needle
    assert "Воркер не отвечает" not in body


async def test_the_clock_skew_on_the_card_is_flagged_in_words_and_colour(
    ui: Ui, world: World
) -> None:
    n1 = world.node_ids["node-1"]
    await poll_ok(ui.env, n1, clock_skew_s=14.2)
    body = section(await card(ui, n1), "health-title")
    cell = body.partition("Расхождение часов")[2].split("</dd>")[0]
    assert "ops-tone-warning" in cell
    assert "+14,2 с" in text_of(cell)
    assert "больше допустимого (10 с)" in text_of(cell)


async def test_a_dead_worker_is_announced_on_the_card(ui: Ui, world: World) -> None:
    n1 = world.node_ids["node-1"]
    await poll_ok(ui.env, n1)
    await set_heartbeat(ui.env, 500)
    body = text_of(section(await card(ui, n1), "health-title"))
    assert "Воркер не отвечает: данные могут быть устаревшими" in body


async def test_online_numbers_are_dashes_without_fresh_data(ui: Ui, world: World) -> None:
    n1 = world.node_ids["node-1"]
    await poll_ok(ui.env, n1)
    await set_heartbeat(ui.env)
    await add_live(ui.env, world.user_ids["alice"], age=900)
    body = text_of(section(await card(ui, n1), "health-title"))
    assert "Онлайн сейчас — нет свежих данных" in body


async def test_removed_nodes_still_open_with_their_history(ui: Ui, world: World) -> None:
    n2 = world.node_ids["node-2"]
    await add_node_day(ui.env, n2, 1)
    await set_node(ui.env, n2, status="removed")
    page = await card(ui, n2)
    assert "Выведена из эксплуатации" in text_of(page)
    assert len(day_rows(page)) == 2  # today (still a gap) and yesterday
    assert f'href="/servers/{n2}/edit"' not in page


# --- availability --------------------------------------------------------------------------------


async def test_no_history_is_an_honest_empty_state(ui: Ui, world: World) -> None:
    body = text_of(section(await card(ui, world.node_ids["node-1"]), "availability-title"))
    assert "Нет данных за последние 14 дней" in body
    assert not re.search(r"\d+,\d %", body)


async def test_the_availability_table_lists_the_days_with_a_bar_each(ui: Ui, world: World) -> None:
    env = ui.env
    n1 = world.node_ids["node-1"]
    await add_node_day(env, n1, 0, polls_ok=700, polls_failed=0, bytes=2 * 1024**3)
    await add_node_day(env, n1, 1, polls_ok=1428, polls_failed=12, restarts=1, bytes=4 * 1024**3)
    await add_node_day(env, n1, 2, polls_ok=1000, polls_failed=440, bytes=1024**3)
    # day 3 has no row at all: a gap
    await add_node_day(
        env,
        n1,
        4,
        polls_ok=1440,
        polls_failed=0,
        max_users_online=None,
        max_connections=None,
        bytes=1024**3,
    )
    await add_node_day(env, n1, 20, polls_ok=1, polls_failed=1)  # outside the window: ignored
    page = await card(ui, n1)
    rows = day_rows(page)
    assert len(rows) == 5  # today .. 4 days ago; nothing before the first row
    texts = [text_of(r) for r in rows]
    assert texts[0].startswith("01.01 чт (сегодня) 100,0 % 700 / 0 0")
    assert texts[1].startswith("31.12 ср 99,1 % 1 428 / 12 1")  # 99,16 rounds down
    assert texts[2].startswith("30.12 вт 69,4 % 1 000 / 440")
    assert texts[3].startswith("29.12 пн нет данных")
    assert texts[4].startswith("28.12 вс 100,0 % 1 440 / 0 0 — ")  # no max users / connections
    assert "ops-row-today" in rows[0]
    assert "ops-row-quiet" in rows[3]
    # one bar per day for availability and one for traffic, widths as SVG attributes
    assert rows[0].count('<svg class="ops-bar"') == 2
    assert 'class="ops-bar-ok" x="0" y="0" width="100.0"' in rows[0]
    assert 'class="ops-bar-warning" x="0" y="0" width="99.1"' in rows[1]
    assert 'class="ops-bar-danger" x="0" y="0" width="69.4"' in rows[2]
    assert 'class="ops-bar-neutral" x="0" y="0" width="100.0"' in rows[1]  # the busiest day
    assert 'class="ops-bar-neutral" x="0" y="0" width="25.0"' in rows[2]  # 1 of 4 GiB
    assert "style=" not in page
    body = text_of(section(page, "availability-title"))
    assert "всего" in body
    assert "перезапусков: 1" in body
    assert "Сегодняшний день ещё не закончен" in body
    assert "Числа во время сбоя опроса — нижняя граница" in body


async def test_availability_is_rounded_down_so_100_means_no_failure(ui: Ui, world: World) -> None:
    n1 = world.node_ids["node-1"]
    await add_node_day(ui.env, n1, 0, polls_ok=99999, polls_failed=1)
    await add_node_day(ui.env, n1, 1, polls_ok=0, polls_failed=0)
    rows = [text_of(r) for r in day_rows(await card(ui, n1))]
    assert " 99,9 % " in rows[0]
    assert "100,0 %" not in rows[0]
    assert rows[1].startswith("31.12 ср — ")  # no polls at all: no percentage


async def test_a_node_with_a_full_window_shows_fourteen_days(ui: Ui, world: World) -> None:
    n1 = world.node_ids["node-1"]
    for back in range(14):
        await add_node_day(ui.env, n1, back)
    assert len(day_rows(await card(ui, n1))) == 14


# --- observe summary on the card -----------------------------------------------------------------


async def test_the_card_shows_the_latest_observe_classification(ui: Ui, world: World) -> None:
    n1 = world.node_ids["node-1"]
    await set_summary(
        ui.env,
        n1,
        summary(
            ui.env,
            counts={
                "expire_disable": 2,
                "limits_clear": 1,
                "unknown_user": 1,
                "secret_mismatch": 0,
            },
            samples={
                "expire_disable": ["alice", "bob"],
                "limits_clear": ["carol"],
                "unknown_user": ["legacy-test"],
            },
        ),
    )
    page = await card(ui, n1)
    body = section(page, "observe-title")
    text = text_of(body)
    assert "Не готов: 1 неожиданное расхождение" in text
    assert "Срок истёк, а на сервере доступ открыт ожидаемое 2 alice bob" in text
    assert "На сервере есть пользователь, которого нет в панели неожиданное 1 legacy-test" in text
    assert "Секрет на сервере отличается от панели неожиданное 0 —" in text
    assert 'class="mono">legacy-test</li>' in body


async def test_a_node_without_a_summary_says_so(ui: Ui, world: World) -> None:
    text = text_of(section(await card(ui, world.node_ids["node-1"]), "observe-title"))
    assert "Нет данных: воркер ещё не прислал сводку по этому серверу" in text
    assert "Сводки ещё нет" in text


# --- the other card routes keep working ----------------------------------------------------------


async def test_a_failed_key_save_still_renders_the_health_sections(ui: Ui, world: World) -> None:
    n1 = world.node_ids["node-1"]
    await poll_ok(ui.env, n1)
    response = await ui.post(f"/servers/{n1}/api-auth", {"api_auth": ""})
    assert response.status_code == 422
    text = text_of(response.text)
    assert "Ключ API не сохранён" in text
    assert "Состояние" in text
    assert "Доступность за 14 дней" in text


async def test_unknown_and_malformed_ids_are_404(ui: Ui, world: World) -> None:
    for path in ("/servers/999", "/servers/abc", "/servers/99999999999999999999"):
        assert (await ui.get(path)).status_code == 404


async def test_the_card_never_writes(ui: Ui, world: World) -> None:
    before = await audit_count(ui.env)
    for _ in range(2):
        await card(ui, world.node_ids["node-1"])
    assert await audit_count(ui.env) == before


async def test_node_names_errors_and_user_names_are_escaped_on_the_card(
    ui: Ui, world: World
) -> None:
    n1 = world.node_ids["node-1"]
    await poll_ok(ui.env, n1, last_poll_error=XSS)
    await set_node(ui.env, n1, name=XSS, telemt_version=XSS)
    await set_summary(
        ui.env,
        n1,
        summary(ui.env, counts={"unknown_user": 1}, samples={"unknown_user": [XSS]}),
    )
    page = await card(ui, n1)
    assert_escaped(page)
    assert_no_active_content(page)
