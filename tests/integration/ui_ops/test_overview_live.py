# ruff: noqa: F811  (imported fixtures are used as parameters)
"""The live blocks of the Overview: online now, node cards, devices, alerts, the worker banner."""

from __future__ import annotations

import re
from typing import Any

import pytest
from sqlalchemy import select, update

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import Plan, User
from tests.integration.ui_ops.conftest import (
    ALL_SECRETS,
    XSS,
    Ui,
    World,
    add_alert,
    add_live,
    add_overage,
    add_user,
    assert_escaped,
    assert_no_active_content,
    audit_count,
    fast_argon2,  # noqa: F401  (autouse fixture)
    poll_ok,
    section,
    set_heartbeat,
    set_last_tick,
    set_node,
    set_setting,
    text_of,
    ui,  # noqa: F401  (fixture)
    web_env,  # noqa: F401  (fixture)
    world,  # noqa: F401  (fixture)
)

STALE_BANNER = "Воркер не отвечает: данные могут быть устаревшими"


def tiles(page: str) -> list[str]:
    """The three numbers of "Сейчас онлайн": users, IPs, connections."""
    body = section(page, "h-online")
    return re.findall(r'<span class="ops-tile-num">([^<]*)</span>', body)


def node_card(page: str, name: str) -> str:
    match = re.search(
        rf'<article class="ops-node [^"]*" aria-label="Сервер {re.escape(name)}">.*?</article>',
        page,
        flags=re.DOTALL,
    )
    assert match is not None, name
    return match.group(0)


async def live(ui: Ui) -> str:
    response = await ui.get("/overview/live")
    assert response.status_code == 200
    return response.text


async def plan_ids(env: Any) -> dict[str, int]:
    async with read_session(env.sm) as s:
        return {p.code: p.id for p in (await s.scalars(select(Plan))).all()}


# --- the fragment and the page -------------------------------------------------------------------


async def test_the_page_embeds_the_polled_block(ui: Ui, world: World) -> None:
    page = (await ui.get("/overview")).text
    assert 'id="ops-live"' in page
    assert 'hx-get="/overview/live"' in page
    assert 'hx-trigger="every 30s, ops:refresh"' in page
    assert 'hx-swap="outerHTML"' in page
    assert '<link rel="stylesheet" href="/static/ops.css">' in page
    assert '<script src="/static/ops.js" defer></script>' in page
    assert_no_active_content(page)


async def test_the_fragment_is_the_same_block_without_the_page(ui: Ui, world: World) -> None:
    await set_heartbeat(ui.env)
    await set_last_tick(ui.env)
    page = (await ui.get("/overview")).text
    fragment = await live(ui)
    assert "<html" not in fragment
    assert "<main" not in fragment
    for heading in ("h-online", "h-devices", "h-alerts", "h-servers"):
        assert text_of(section(fragment, heading)) == text_of(section(page, heading))
    assert fragment.lstrip().startswith('<div id="ops-live"')


async def test_the_fragment_is_get_only_and_never_writes(ui: Ui, world: World) -> None:
    before = await audit_count(ui.env)
    for _ in range(3):
        assert (await ui.get("/overview/live")).status_code == 200
    assert await audit_count(ui.env) == before
    assert (await ui.post("/overview/live")).status_code == 405
    assert (await ui.post("/overview/live", csrf=False)).status_code in (403, 405)


@pytest.mark.parametrize("query", ["?x=1", "?page=-1", "?x=" + "a" * 5000, "?status=%00"])
async def test_query_strings_do_not_matter(ui: Ui, world: World, query: str) -> None:
    assert (await ui.get("/overview/live" + query)).status_code == 200


async def test_the_fragment_needs_a_session(ui: Ui) -> None:
    async with ui.env.client() as anonymous:
        plain = await anonymous.get("/overview/live")
        assert plain.status_code == 303
        assert plain.headers["location"].startswith("/login")
        htmx = await anonymous.get("/overview/live", headers={"HX-Request": "true"})
        assert htmx.status_code == 401
        assert htmx.headers["HX-Redirect"].startswith("/login")


async def test_the_fragment_is_not_cached(ui: Ui) -> None:
    response = await ui.get("/overview/live")
    assert "no-store" in response.headers["cache-control"]
    assert "script-src 'self'" in response.headers["content-security-policy"]


async def test_a_background_poll_neither_extends_the_session_nor_pops_flashes(
    ui: Ui, world: World
) -> None:
    alert_id = await add_alert(ui.env, subject_key=f"node:{world.node_ids['node-1']}")
    assert (await ui.post(f"/alerts/{alert_id}/ack")).status_code == 303  # queues a flash
    session = (await ui.env.sessions())[0]
    ui.env.clock.advance(600)

    poll = await ui.get("/overview/live", headers={"HX-Request": "true"})
    assert poll.status_code == 200
    assert (await ui.env.sessions())[0].last_seen_at == session.last_seen_at  # not extended

    page = (await ui.get("/overview")).text  # the flash is still waiting for the next real page
    assert "подтверждено" in text_of(page)
    assert (await ui.env.sessions())[0].last_seen_at > session.last_seen_at


# --- the worker banner ---------------------------------------------------------------------------


async def test_a_missing_heartbeat_shows_the_banner(ui: Ui, world: World) -> None:
    page = await live(ui)
    assert STALE_BANNER in text_of(page)
    assert "Сигналов от воркера ещё не было" in text_of(page)
    assert 'id="worker-banner"' in page


@pytest.mark.parametrize(("age", "banner"), [(5, False), (120, False), (121, True), (3600, True)])
async def test_the_heartbeat_is_alive_for_two_minutes(
    ui: Ui, world: World, age: int, banner: bool
) -> None:
    await set_heartbeat(ui.env, age)
    page = await live(ui)
    assert (STALE_BANNER in text_of(page)) is banner
    if banner:
        assert "Последний сигнал:" in text_of(page)


async def test_a_heartbeat_from_the_future_is_a_clock_fault_not_a_live_worker(
    ui: Ui, world: World
) -> None:
    await set_heartbeat(ui.env, -3600)
    assert STALE_BANNER in text_of(await live(ui))


async def test_a_damaged_heartbeat_value_falls_back_to_the_row_timestamp(
    ui: Ui, world: World
) -> None:
    await set_setting(ui.env, "worker.heartbeat", "garbage")
    assert STALE_BANNER not in text_of(await live(ui))


async def test_a_failed_refresh_has_a_hidden_notice_for_the_script(ui: Ui, world: World) -> None:
    page = await live(ui)
    assert re.search(r'<div class="alert alert-warning[^"]*"[^>]* data-ops-error hidden>', page)


# --- online now ----------------------------------------------------------------------------------


async def test_a_fresh_install_shows_honest_empty_states(ui: Ui, world: World) -> None:
    page = await live(ui)
    online = text_of(section(page, "h-online"))
    assert "Данных пока нет" in online
    assert not re.search(r"\d", online)  # no number of any kind
    assert tiles(page) == []
    assert "Открытых превышений числа устройств нет" in text_of(section(page, "h-devices"))
    assert "Активных оповещений нет" in text_of(section(page, "h-alerts"))
    servers = text_of(section(page, "h-servers"))
    assert "node-1" in servers
    assert "не опрашивается" in servers  # a new node is not polled yet


async def test_online_users_ips_and_connections_with_the_age_of_the_data(
    ui: Ui, world: World
) -> None:
    env = ui.env
    n1, n2 = world.node_ids["node-1"], world.node_ids["node-2"]
    await poll_ok(env, n1)
    await poll_ok(env, n2)
    await set_heartbeat(env)
    await set_last_tick(env, 130)
    a, b = world.user_ids["alice"], world.user_ids["bob"]
    # 198.51.100.2 is used by both users on node-2: one IP, not two
    await add_live(
        env,
        a,
        age=130,
        ips={"198.51.100.1": [n1], "198.51.100.2": [n1, n2]},
        per_node={str(n1): 2, str(n2): 1},
        connections=5,
    )
    await add_live(
        env, b, age=130, ips={"198.51.100.2": [n2]}, per_node={str(n2): 1}, connections=3
    )
    page = await live(ui)
    assert tiles(page) == ["2", "2", "8"]
    online = text_of(section(page, "h-online"))
    assert "данные от 02:57, 2 минуты назад" in online  # 130 s old, shown in Moscow time
    assert "данные устарели" not in online
    assert "node-1 1 пользователь · 2 IP" in online
    assert "node-2 2 пользователя · 1 IP" in online
    assert "раз в 5 минут" in online


async def test_connections_are_a_dash_until_a_full_poll_filled_them(ui: Ui, world: World) -> None:
    await poll_ok(ui.env, world.node_ids["node-1"])
    await set_heartbeat(ui.env)
    await add_live(ui.env, world.user_ids["alice"], connections=None)
    assert tiles(await live(ui)) == ["1", "1", "—"]


async def test_a_fresh_tick_with_nobody_online_is_a_real_zero(ui: Ui, world: World) -> None:
    await poll_ok(ui.env, world.node_ids["node-1"])
    await set_heartbeat(ui.env)
    await set_last_tick(ui.env, 30)
    page = await live(ui)
    assert tiles(page) == ["0", "0", "—"]
    assert "данные устарели" not in text_of(page)
    assert "данные от 02:59" in text_of(section(page, "h-online"))


@pytest.mark.parametrize(("age", "fresh"), [(179, True), (180, True), (181, False), (3000, False)])
async def test_rows_older_than_three_minutes_are_not_now(
    ui: Ui, world: World, age: int, fresh: bool
) -> None:
    await poll_ok(ui.env, world.node_ids["node-1"])
    await set_heartbeat(ui.env)
    await add_live(ui.env, world.user_ids["alice"], age=age)
    page = await live(ui)
    online = text_of(section(page, "h-online"))
    assert ("данные устарели" not in online) is fresh
    assert tiles(page) == (["1", "1", "—"] if fresh else ["—", "—", "—"])
    if not fresh:
        assert "«сейчас» не показывается" in online  # the last known time is still stated
        assert "node-1" not in online  # no per-node numbers either


async def test_a_dead_worker_marks_even_recent_numbers_as_stale(ui: Ui, world: World) -> None:
    await poll_ok(ui.env, world.node_ids["node-1"])
    await set_heartbeat(ui.env, 900)
    await add_live(ui.env, world.user_ids["alice"], age=20)
    page = await live(ui)
    assert STALE_BANNER in text_of(page)
    online = text_of(section(page, "h-online"))
    assert "Внимание: данные устарели" in online
    assert tiles(page) == ["1", "1", "—"]


async def test_a_failing_node_makes_the_numbers_a_lower_bound(ui: Ui, world: World) -> None:
    n1, n2 = world.node_ids["node-1"], world.node_ids["node-2"]
    await poll_ok(ui.env, n1)
    await poll_ok(ui.env, n2, fast_fail_streak=2, last_poll_error="timeout")
    await set_heartbeat(ui.env)
    await add_live(ui.env, world.user_ids["alice"])
    assert "числа могут быть занижены" in text_of(await live(ui))
    await set_node(ui.env, n2, fast_fail_streak=0, last_poll_error=None)
    assert "числа могут быть занижены" not in text_of(await live(ui))


async def test_damaged_live_rows_do_not_break_the_page(ui: Ui, world: World) -> None:
    await poll_ok(ui.env, world.node_ids["node-1"])
    await set_heartbeat(ui.env)
    await add_live(ui.env, world.user_ids["alice"], raw=("not json", "[]"))
    await add_live(ui.env, world.user_ids["bob"], raw=('{"a": "x"}', '{"1": "many"}'))
    response = await ui.get("/overview/live")
    assert response.status_code == 200
    assert tiles(response.text)[0] == "2"


# --- node cards ----------------------------------------------------------------------------------


async def test_a_polled_node_card_shows_its_health(ui: Ui, world: World) -> None:
    n1 = world.node_ids["node-1"]
    await poll_ok(ui.env, n1, fast_age=20, last_poll_error="timeout")
    await set_heartbeat(ui.env)
    page = await live(ui)
    card = node_card(page, "node-1")
    assert "ops-node-ok" in card
    text = text_of(card)
    for needle in (
        "Активен",
        "Наблюдение",
        "3.5.11",
        "3 д 2 ч",  # uptime from process_started_at
        "+0,4 с",
        "только что",
        "01.01.2026 02:59:40 МСК",
        "сервер не ответил вовремя timeout",
        "Сбоев подряд 0",
    ):
        assert needle in text, needle
    assert "ops-tone-" not in card.split("Последняя ошибка")[0]


@pytest.mark.parametrize(
    ("skew", "tone"),
    [
        (0.0, None),
        (10.0, None),
        (-10.0, None),
        (10.5, "warning"),
        (-12.9, "warning"),
        (60.0, "warning"),
        (60.5, "danger"),
        (-400.0, "danger"),
    ],
)
async def test_the_clock_skew_has_a_warning_colour_above_ten_seconds(
    ui: Ui, world: World, skew: float, tone: str | None
) -> None:
    await poll_ok(ui.env, world.node_ids["node-1"], clock_skew_s=skew)
    card = node_card(await live(ui), "node-1")
    head, _, tail = card.partition("<dt>Часы</dt>")
    cell = tail.split("</dd>")[0]
    if tone is None:
        assert "ops-tone-" not in cell
        assert "ops-node-ok" in head
    else:
        assert f"ops-tone-{tone}" in cell
        assert f"ops-node-{tone}" in head
        assert "расхождение" in cell  # the colour is not the only signal


async def test_the_sign_and_decimal_comma_of_the_skew(ui: Ui, world: World) -> None:
    await poll_ok(ui.env, world.node_ids["node-1"], clock_skew_s=-12.94)
    assert "−12,9 с" in text_of(node_card(await live(ui), "node-1"))


@pytest.mark.parametrize(
    ("age", "tone", "ago"),
    [
        (60, None, "1 минуту назад"),
        (180, None, "3 минуты назад"),
        (181, "warning", "3 минуты назад"),
        (601, "danger", "10 минут назад"),
    ],
)
async def test_an_old_poll_is_coloured_and_hides_the_uptime_and_skew(
    ui: Ui, world: World, age: int, tone: str | None, ago: str
) -> None:
    await poll_ok(ui.env, world.node_ids["node-1"], fast_age=age)
    card = node_card(await live(ui), "node-1")
    poll = card.partition("<dt>Последний опрос</dt>")[2].split("</dd>")[0]
    assert ago in text_of(poll)
    assert (f"ops-tone-{tone}" in poll) if tone else ("ops-tone-" not in poll)
    if tone:  # the numbers of a node that stopped answering are not "now"
        assert "Работает —" in text_of(card)
        assert "Часы —" in text_of(card)
    else:
        assert "3 д 2 ч" in text_of(card)


async def test_the_fail_streak_and_the_error_class(ui: Ui, world: World) -> None:
    n1, n2 = world.node_ids["node-1"], world.node_ids["node-2"]
    await poll_ok(ui.env, n1, fast_fail_streak=1, last_poll_error="transport")
    await poll_ok(ui.env, n2, fast_fail_streak=4, last_poll_error="full:http_503", status="error")
    page = await live(ui)
    first = node_card(page, "node-1")
    assert "ops-node-warning" in first
    assert "нет соединения с сервером" in text_of(first)
    second = node_card(page, "node-2")
    assert "ops-node-danger" in second
    assert "полный опрос: сервер ответил ошибкой HTTP 503" in text_of(second)
    assert re.search(r'<span class="ops-tone-danger">4</span>', second)


@pytest.mark.parametrize(
    ("token", "label"),
    [
        ("auth", "сервер отклонил ключ API"),
        ("read_only", "API сервера работает только на чтение"),
        ("bad_response", "сервер вернул неожиданный ответ"),
        ("credential", "ключ API не задан или не читается"),
        ("internal", "внутренняя ошибка панели при опросе"),
        ("http_404", "сервер ответил ошибкой HTTP 404"),
        ("something-new", "неизвестная ошибка опроса"),
    ],
)
async def test_every_error_class_has_words(ui: Ui, world: World, token: str, label: str) -> None:
    await poll_ok(ui.env, world.node_ids["node-1"], last_poll_error=token)
    assert label in text_of(node_card(await live(ui), "node-1"))


async def test_a_paused_node_says_it_is_not_polled(ui: Ui, world: World) -> None:
    n1 = world.node_ids["node-1"]
    await poll_ok(ui.env, n1, status="paused", fast_age=4000)
    await set_heartbeat(ui.env)
    await set_last_tick(ui.env)
    page = await live(ui)
    card = node_card(page, "node-1")
    assert "ops-node-idle" in card
    assert "Сервер не опрашивается" in text_of(card)
    assert "Онлайн —" in text_of(card)
    assert "node-1" not in text_of(section(page, "h-online"))  # no per-node numbers


async def test_removed_nodes_are_not_listed(ui: Ui, world: World) -> None:
    await set_node(ui.env, world.node_ids["node-2"], status="removed")
    servers = text_of(section(await live(ui), "h-servers"))
    assert "node-1" in servers
    assert "node-2" not in servers


async def test_a_node_in_maintenance_is_marked(ui: Ui, world: World) -> None:
    n1 = world.node_ids["node-1"]
    await poll_ok(ui.env, n1, maintenance_until=ui.env.clock.now() + 600)
    assert "обслуживание" in text_of(node_card(await live(ui), "node-1"))
    await set_node(ui.env, n1, maintenance_until=ui.env.clock.now() - 1)
    assert "обслуживание" not in text_of(node_card(await live(ui), "node-1"))


async def test_the_node_card_shows_who_is_online_on_it(ui: Ui, world: World) -> None:
    n1, n2 = world.node_ids["node-1"], world.node_ids["node-2"]
    await poll_ok(ui.env, n1)
    await poll_ok(ui.env, n2)
    await add_live(
        ui.env, world.user_ids["alice"], ips={"198.51.100.1": [n1]}, per_node={str(n1): 1}
    )
    page = await live(ui)
    assert "Онлайн 1 пользователь · 1 IP" in text_of(node_card(page, "node-1"))
    assert "Онлайн 0 пользователей · 0 IP" in text_of(node_card(page, "node-2"))


async def test_node_cards_link_to_the_server_card(ui: Ui, world: World) -> None:
    page = await live(ui)
    for name, node_id in world.node_ids.items():
        assert f'href="/servers/{node_id}"' in node_card(page, name)


# --- devices -------------------------------------------------------------------------------------


async def test_the_devices_block_counts_open_episodes_and_lists_the_worst(
    ui: Ui, world: World
) -> None:
    env = ui.env
    a, b, c = (world.user_ids[n] for n in ("alice", "bob", "carol"))
    await add_overage(env, a, allowed=2, max_sustained=4, started_ago=7200)
    await add_overage(env, b, allowed=2, max_sustained=3, started_ago=600)
    await add_overage(env, c, allowed=2, max_sustained=9, closed=True)  # closed: not counted
    await add_live(env, a, sustained=4)
    page = await live(ui)
    body = section(page, "h-devices")
    text = text_of(body)
    assert "Открыто превышений: 2" in text
    assert 'href="/devices"' in body
    assert f'href="/users/{a}"' in body
    assert f'href="/users/{b}"' in body
    assert f'href="/users/{c}"' not in body
    rows = re.findall(r"<tr>(.*?)</tr>", body.split("<tbody>")[1], flags=re.DOTALL)
    assert len(rows) == 2
    first, second = (text_of(r) for r in rows)
    assert first.startswith("Алиса Иванова alice · 2 часа назад 2 4")  # allowed 2, sustained now 4
    assert second.startswith("Боб Петров bob · 10 минут назад 2 —")  # offline: no "now" value


async def test_only_the_top_five_episodes_are_listed(ui: Ui, world: World) -> None:
    env = ui.env
    plan = (await plan_ids(env))["m1d2"]
    ids = [world.user_ids["alice"], world.user_ids["bob"], world.user_ids["carol"]]
    for i in range(5):
        ids.append(await add_user(env, plan, f"extra{i}", display_name=f"Доп {i}"))
    for index, user_id in enumerate(ids):  # excess 1..8: the biggest come first
        await add_overage(env, user_id, allowed=2, max_sustained=3 + index)
    body = section(await live(ui), "h-devices")
    assert "Открыто превышений: 8" in text_of(body)
    rows = re.findall(r"<tr>(.*?)</tr>", body.split("<tbody>")[1], flags=re.DOTALL)
    assert len(rows) == 5
    assert "extra4" in text_of(rows[0])  # the largest excess (10 sustained)
    assert "и ещё 3" in text_of(body)


async def test_a_deleted_user_in_an_episode_has_no_link(ui: Ui, world: World) -> None:
    a = world.user_ids["alice"]
    await add_overage(ui.env, a)
    async with write_tx(ui.env.sm) as s:
        await s.execute(update(User).where(User.id == a).values(status="deleted"))
    body = section(await live(ui), "h-devices")
    assert f'href="/users/{a}"' not in body
    assert "(удалён)" in text_of(body)


async def test_the_system_user_never_appears_among_devices(ui: Ui, world: World) -> None:
    a = world.user_ids["alice"]
    await add_overage(ui.env, a)
    async with write_tx(ui.env.sm) as s:
        await s.execute(update(User).where(User.id == a).values(is_system=True))
    text = text_of(section(await live(ui), "h-devices"))
    assert "Открытых превышений числа устройств нет" in text
    assert "alice" not in text


# --- alerts --------------------------------------------------------------------------------------


async def test_the_alerts_block_counts_firing_alerts_by_severity(ui: Ui, world: World) -> None:
    env = ui.env
    n1 = world.node_ids["node-1"]
    now = env.clock.now()
    subject = f"node:{n1}"
    await add_alert(env, rule="node_api_down", subject_key=subject, severity="critical",
                    title="API не отвечает", fired_at=now - 300)  # fmt: skip
    await add_alert(env, rule="node_clock_skew", subject_key=subject, severity="warning",
                    title="Часы расходятся", fired_at=now - 100)  # fmt: skip
    await add_alert(env, rule="version_drift", subject_key=subject, severity="info",
                    title="Версия", fired_at=now - 200)  # fmt: skip
    await add_alert(env, rule="node_not_ready", subject_key=subject, severity="warning",
                    state="pending", title="Ещё не готов", fired_at=None)  # fmt: skip
    await add_alert(env, rule="backup_stale", subject_key="host", severity="critical",
                    state="resolved", title="Закрыто", resolved_at=now - 10)  # fmt: skip
    page = await live(ui)
    body = section(page, "h-alerts")
    text = text_of(body)
    assert "Критичные: 1" in text
    assert "Предупреждения: 1" in text  # the pending warning is not "firing"
    assert "Информация: 1" in text
    assert "Ещё 1: условие выполняется" in text
    assert "Закрыто" not in text
    assert 'href="/alerts"' in body
    # the newest first: by the time it fired
    assert text.index("Часы расходятся") < text.index("Версия") < text.index("API не отвечает")
    assert re.search(r'href="/alerts#alert-\d+">Часы расходятся</a>', body)


async def test_only_the_five_newest_alerts_are_listed(ui: Ui, world: World) -> None:
    now = ui.env.clock.now()
    for i in range(7):
        await add_alert(
            ui.env,
            rule="node_clock_skew",
            subject_key=f"node:{50 + i}",
            title=f"Оповещение {i}",
            fired_at=now - 1000 + i,
        )
    text = text_of(section(await live(ui), "h-alerts"))
    assert "Предупреждения: 7" in text
    assert "Оповещение 6" in text
    assert "Оповещение 2" in text
    assert "Оповещение 1 " not in text + " "
    assert "и ещё 2" in text


async def test_acknowledged_and_muted_alerts_are_marked(ui: Ui, world: World) -> None:
    now = ui.env.clock.now()
    await add_alert(ui.env, title="Подтверждённое", acked_at=now - 5)
    await add_alert(ui.env, rule="node_not_ready", title="Заглушённое", muted_until=now + 600)
    await add_alert(ui.env, rule="version_drift", title="Заглушка вышла", muted_until=now - 1)
    text = text_of(section(await live(ui), "h-alerts"))
    assert re.search(r"Подтверждённое подтверждено", text)
    assert re.search(r"Заглушённое заглушено", text)
    assert "Заглушка вышла заглушено" not in text


# --- escaping, secrets ---------------------------------------------------------------------------


async def test_everything_user_controlled_is_escaped(ui: Ui, world: World) -> None:
    env = ui.env
    n1 = world.node_ids["node-1"]
    await poll_ok(env, n1, last_poll_error=XSS)
    await set_node(env, n1, name=XSS)
    await add_alert(env, title=XSS)
    await add_overage(env, world.user_ids["alice"])
    async with write_tx(env.sm) as s:
        await s.execute(
            update(User).where(User.id == world.user_ids["alice"]).values(display_name=XSS)
        )
    await set_heartbeat(env)
    page = await live(ui)
    assert_escaped(page)
    assert_no_active_content(page)
    assert_escaped((await ui.get("/overview")).text)


async def test_no_user_secret_or_link_is_in_the_live_blocks(ui: Ui, world: World) -> None:
    await poll_ok(ui.env, world.node_ids["node-1"])
    await add_live(ui.env, world.user_ids["alice"])
    await add_overage(ui.env, world.user_ids["alice"])
    await add_alert(ui.env, title="Секрет 00112233445566778899aabbccddeeff в названии")
    for page in (await live(ui), (await ui.get("/overview")).text):
        for secret in ALL_SECRETS:
            assert secret not in page
        assert "tg://proxy" not in page
        assert "t.me/proxy" not in page
        assert not re.search(r"\bee[0-9a-f]{32}", page)


async def test_no_state_leaks_from_one_call_to_the_next(ui: Ui, world: World) -> None:
    first = await live(ui)
    second = await live(ui)
    assert first == second
