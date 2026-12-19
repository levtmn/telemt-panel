# ruff: noqa: F811  (imported fixtures are used as parameters)
"""The Alerts screen: the list, the filters, the history and the three admin actions."""

from __future__ import annotations

import json
import re

import pytest
from sqlalchemy import update

from mtpanel.db.engine import write_tx
from mtpanel.db.models import EntryPoint, User
from tests.integration.ui_ops.conftest import (
    XSS,
    Ui,
    World,
    add_alert,
    add_resolved_alerts,
    alert_row,
    assert_escaped,
    assert_no_active_content,
    audit_count,
    audit_rows,
    fast_argon2,  # noqa: F401  (autouse fixture)
    flash_texts,
    forms_of,
    set_heartbeat,
    text_of,
    ui,  # noqa: F401  (fixture)
    web_env,  # noqa: F401  (fixture)
    world,  # noqa: F401  (fixture)
)

SECRET = "00112233445566778899aabbccddeeff"


async def page_of(ui: Ui, query: str = "") -> str:
    response = await ui.get("/alerts" + query)
    assert response.status_code == 200, response.text[:300]
    return response.text


def cards(page: str) -> list[str]:
    """The open-alert cards in the order shown."""
    return re.findall(r'<article class="card ops-alert-card.*?</article>', page, flags=re.DOTALL)


def history_rows(page: str) -> list[str]:
    if "<tbody>" not in page:
        return []
    body = page.split("<tbody>")[1].split("</tbody>")[0]
    return re.findall(r"<tr id=.*?</tr>", body, flags=re.DOTALL)


def titles(blocks: list[str]) -> list[str]:
    found = [re.search(r"<h3[^>]*>(.*?)</h3>", b, re.S) for b in blocks]
    return [text_of(m.group(1)) for m in found if m is not None]


# --- the list ------------------------------------------------------------------------------------


async def test_an_empty_panel_has_honest_empty_states(ui: Ui, world: World) -> None:
    text = text_of(await page_of(ui))
    assert "Открытых оповещений нет" in text
    assert "История пока пуста" in text
    assert "Воркер не отвечает: данные могут быть устаревшими" in text


async def test_the_worker_banner_goes_away_with_a_heartbeat(ui: Ui, world: World) -> None:
    await set_heartbeat(ui.env)
    text = text_of(await page_of(ui))
    assert "Воркер не отвечает" not in text
    assert "Открытых оповещений нет." in text


async def test_open_alerts_are_ordered_by_severity_then_state_then_age(
    ui: Ui, world: World
) -> None:
    now = ui.env.clock.now()
    env = ui.env
    await add_alert(env, rule="version_drift", severity="info", title="Инфо", first_at=now - 50)
    await add_alert(env, rule="node_not_ready", state="pending", title="Ожидает",
                    first_at=now - 10)  # fmt: skip
    await add_alert(env, rule="node_clock_skew", title="Предупреждение старое",
                    first_at=now - 900)  # fmt: skip
    await add_alert(env, rule="node_conn_capacity", title="Предупреждение новое",
                    first_at=now - 100)  # fmt: skip
    await add_alert(env, rule="node_api_down", severity="critical", title="Критичное",
                    first_at=now - 5)  # fmt: skip
    page = await page_of(ui)
    assert titles(cards(page)) == [
        "Критичное",
        "Предупреждение новое",
        "Предупреждение старое",
        "Ожидает",
        "Инфо",
    ]


async def test_an_open_alert_shows_everything_the_admin_needs(ui: Ui, world: World) -> None:
    n1 = world.node_ids["node-1"]
    now = ui.env.clock.now()
    alert_id = await add_alert(
        ui.env,
        rule="node_clock_skew",
        subject_key=f"node:{n1}",
        severity="critical",
        title="Сервер node-1: часы расходятся на 90 с",
        first_at=now - 7300,
        fired_at=now - 7200,
        last_at=now - 120,
        transitions=2,
    )
    page = await page_of(ui)
    (card,) = cards(page)
    text = text_of(card)
    assert f'id="alert-{alert_id}"' in card
    assert "ops-sev-critical" in card
    for needle in (
        "Критичное",
        "Активно",
        "Расхождение часов сервера",
        "Сервер node-1: часы расходятся на 90 с",
        "Объект: node-1",
        "С 01.01.2026 01:00 МСК",
        "2 часа назад",
        "Последний раз видели: 2 минуты назад",
        "Возвращалось: 2",
    ):
        assert needle in text, needle
    assert f'href="/servers/{n1}"' in card


async def test_pending_alerts_are_marked_pending(ui: Ui, world: World) -> None:
    await add_alert(ui.env, state="pending", fired_at=None, title="Ещё не объявлено")
    text = text_of(cards(await page_of(ui))[0])
    assert "Ожидает" in text
    assert "С 01.01.2026 02:50 МСК" in text  # no fire time yet: the first observation


async def test_subjects_link_only_to_objects_that_have_a_screen(ui: Ui, world: World) -> None:
    n1, alice = world.node_ids["node-1"], world.user_ids["alice"]
    entry = world.entry_ids["node-1"]
    keys = (
        f"node:{n1}",
        f"user:{alice}",
        f"entry:{entry}",
        "host",
        "node:999",
        "user:999",
        "weird",
    )
    for index, key in enumerate(keys):
        await add_alert(ui.env, rule=f"rule_{index}", subject_key=key, title=f"Про {key}")
    page = await page_of(ui)
    by_title = dict(zip(titles(cards(page)), cards(page), strict=True))
    assert f'href="/servers/{n1}"' in by_title[f"Про node:{n1}"]
    user_card = by_title[f"Про user:{alice}"]
    assert f'href="/users/{alice}"' in user_card
    assert "Алиса Иванова" in text_of(user_card)
    assert f'href="/entry-points/{entry}/edit"' in by_title[f"Про entry:{entry}"]
    assert "Сервер управления" in text_of(by_title["Про host"])
    assert "<a href" not in by_title["Про host"].split("Объект:")[1].split("</span>")[0]
    assert "№999 (удалён)" in text_of(by_title["Про node:999"])
    assert 'href="/servers/999"' not in page
    assert 'href="/users/999"' not in page
    assert "weird" in text_of(by_title["Про weird"])


async def test_a_deleted_user_and_a_retired_entry_point_have_no_link(ui: Ui, world: World) -> None:
    alice, entry = world.user_ids["alice"], world.entry_ids["node-1"]
    async with write_tx(ui.env.sm) as s:
        await s.execute(update(User).where(User.id == alice).values(status="deleted"))
        await s.execute(update(EntryPoint).where(EntryPoint.id == entry).values(retired_at=1))
    await add_alert(ui.env, rule="device_over", subject_key=f"user:{alice}", title="А")
    await add_alert(ui.env, rule="entry_sni_missing", subject_key=f"entry:{entry}", title="Б")
    page = await page_of(ui)
    assert f'href="/users/{alice}"' not in page
    assert f"/entry-points/{entry}/edit" not in page


async def test_rules_are_named_in_russian_and_an_unknown_one_by_its_code(
    ui: Ui, world: World
) -> None:
    await add_alert(ui.env, rule="device_over", subject_key="node:1", title="Первое")
    await add_alert(ui.env, rule="brand_new_rule", subject_key="node:2", title="Второе")
    page = await page_of(ui)
    blocks = dict(zip(titles(cards(page)), cards(page), strict=True))
    assert "Превышено число устройств" in text_of(blocks["Первое"])
    assert "<code>brand_new_rule</code>" in blocks["Второе"]


async def test_acknowledged_and_muted_state_and_the_buttons_that_fit(ui: Ui, world: World) -> None:
    env = ui.env
    now = env.clock.now()
    await add_alert(env, rule="node_not_ready", title="Обычное")
    await add_alert(env, rule="node_clock_skew", title="Подтверждённое", acked_at=now - 5)
    await add_alert(env, rule="version_drift", title="Заглушённое", muted_until=now + 3600)
    await add_alert(env, rule="node_api_down", title="Срок заглушки вышел", muted_until=now - 5)
    page = await page_of(ui)
    blocks = dict(zip(titles(cards(page)), cards(page), strict=True))

    def buttons(title: str) -> list[str]:
        return re.findall(r'type="submit">([^<]*)</button>', blocks[title])

    assert buttons("Обычное") == ["Подтвердить", "Заглушить на 1 ч", "Заглушить на 24 ч"]
    assert buttons("Подтверждённое") == ["Заглушить на 1 ч", "Заглушить на 24 ч"]
    assert "подтверждено" in text_of(blocks["Подтверждённое"])
    assert buttons("Заглушённое") == [
        "Подтвердить",
        "Заглушить на 1 ч",
        "Заглушить на 24 ч",
        "Снять заглушку",
    ]
    assert "заглушено до 01.01.2026 04:00 МСК" in text_of(blocks["Заглушённое"])
    assert "ops-alert-muted" in blocks["Заглушённое"]
    assert "заглушено" not in text_of(blocks["Срок заглушки вышел"])  # an expired mute is no mute
    assert "Снять заглушку" not in blocks["Срок заглушки вышел"]


async def test_every_button_is_a_post_form_with_csrf_and_a_way_back(ui: Ui, world: World) -> None:
    alert_id = await add_alert(ui.env, severity="critical")
    page = await page_of(ui, "?severity=critical")
    forms = [f for f in forms_of(page) if f[0].startswith("/alerts/")]
    assert [a for a, _ in forms] == [
        f"/alerts/{alert_id}/ack",
        f"/alerts/{alert_id}/mute",
        f"/alerts/{alert_id}/mute",
    ]
    for _, fields in forms:
        assert fields["csrf_token"] == ui.csrf
        assert fields["next"] == "/alerts?severity=critical"
    assert [f["duration"] for _, f in forms if "duration" in f] == ["1h", "24h"]


# --- details -------------------------------------------------------------------------------------


async def test_details_are_pretty_escaped_and_redacted(ui: Ui, world: World) -> None:
    details = {
        "узел": "node-1",
        "значение": 14.2,
        "список": [1, 2],
        "api_auth": "hunter2",
        "заметка": f"секрет {SECRET}",
    }
    await add_alert(ui.env, details_json=json.dumps(details, ensure_ascii=False))
    page = await page_of(ui)
    body = re.search(r'<pre class="ops-json">(.*?)</pre>', page, re.S)
    assert body is not None
    assert "<details" in page.split('<pre class="ops-json">')[0].rsplit("<article", 1)[1]
    assert '"узел": "node-1"' in body.group(1).replace("&#34;", '"')
    assert "\n  " in body.group(1)  # indented, not one line
    assert "hunter2" not in page
    assert SECRET not in page
    assert "[REDACTED]" in page


async def test_details_that_are_not_json_are_shown_as_redacted_text(ui: Ui, world: World) -> None:
    await add_alert(ui.env, details_json=f"просто текст <b>{SECRET}</b>")
    page = await page_of(ui)
    assert SECRET not in page
    assert "&lt;b&gt;" in page


@pytest.mark.parametrize("empty", [None, "", "  ", "{}", "[]", "null"])
async def test_alerts_without_details_have_no_details_block(
    ui: Ui, world: World, empty: str | None
) -> None:
    await add_alert(ui.env, details_json=empty)
    assert 'class="ops-json"' not in await page_of(ui)


async def test_long_details_are_cut(ui: Ui, world: World) -> None:
    await add_alert(ui.env, details_json=json.dumps({"x": "я" * 9000}))
    page = await page_of(ui)
    body = re.search(r'<pre class="ops-json">(.*?)</pre>', page, re.S)
    assert body is not None
    assert len(body.group(1)) < 4300
    assert "Показаны первые 4000 символов" in text_of(page)


# --- history -------------------------------------------------------------------------------------


async def test_resolved_alerts_are_listed_newest_first_with_duration_and_transitions(
    ui: Ui, world: World
) -> None:
    n1 = world.node_ids["node-1"]
    now = ui.env.clock.now()
    await add_alert(
        ui.env, state="resolved", rule="node_api_down", subject_key=f"node:{n1}",
        severity="critical", title="Старое", first_at=now - 90000,
        fired_at=now - 86400 - 3600 * 5, resolved_at=now - 86400, transitions=3,
    )  # fmt: skip
    await add_alert(
        ui.env, state="resolved", rule="node_clock_skew", subject_key=f"node:{n1}",
        title="Свежее", first_at=now - 1000, fired_at=now - 900, resolved_at=now - 100,
    )  # fmt: skip
    await add_alert(
        ui.env, state="resolved", rule="backup_stale", subject_key="host", title="Без показа",
        first_at=now - 500, fired_at=None, resolved_at=now - 300,
    )  # fmt: skip
    page = await page_of(ui)
    rows = history_rows(page)
    texts = [text_of(r) for r in rows]
    assert len(texts) == 3
    assert "Свежее" in texts[0]
    assert "13 мин" in texts[0]  # fired 900 s, resolved 100 s ago: 800 s
    assert "Без показа" in texts[1]
    assert "Старое" in texts[2]
    assert "5 ч" in texts[2]
    assert texts[2].endswith(" 3")  # transitions
    assert "Всего: 3" in text_of(page)
    assert "Открытых оповещений нет" in text_of(page)
    assert f'href="/servers/{n1}"' in rows[0]


async def test_the_duration_counts_from_the_first_sighting_when_it_never_fired(
    ui: Ui, world: World
) -> None:
    now = ui.env.clock.now()
    await add_alert(
        ui.env, state="resolved", fired_at=None, first_at=now - 2000, resolved_at=now - 200,
        title="Тихое",
    )  # fmt: skip
    assert "30 мин" in text_of(history_rows(await page_of(ui))[0])


async def test_the_history_is_paginated_in_hundreds(ui: Ui, world: World) -> None:
    ids = await add_resolved_alerts(ui.env, 105)
    first = await page_of(ui)
    rows = history_rows(first)
    assert len(rows) == 100
    assert f'id="alert-{ids[0]}"' in rows[0]  # i=0 was resolved most recently
    assert "Всего: 105" in text_of(first)
    assert 'href="/alerts?page=2"' in first
    second = history_rows(await page_of(ui, "?page=2"))
    assert len(second) == 5
    assert f'id="alert-{ids[104]}"' in second[-1]


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        ("?page=999", 5),
        ("?page=0", 100),
        ("?page=-3", 100),
        ("?page=abc", 100),
        ("?page=" + "9" * 40, 100),  # not a plausible number: the first page
    ],
)
async def test_the_page_number_is_clamped_not_trusted(
    ui: Ui, world: World, query: str, expected: int
) -> None:
    await add_resolved_alerts(ui.env, 105)
    assert len(history_rows(await page_of(ui, query))) == expected


async def test_open_alerts_are_not_in_the_history_and_vice_versa(ui: Ui, world: World) -> None:
    await add_alert(ui.env, title="Открытое")
    await add_resolved_alerts(ui.env, 2)
    page = await page_of(ui)
    assert titles(cards(page)) == ["Открытое"]
    assert len(history_rows(page)) == 2
    assert "Открытое" not in "".join(history_rows(page))


# --- filters -------------------------------------------------------------------------------------


async def seed_mixed(ui: Ui) -> None:
    now = ui.env.clock.now()
    env = ui.env
    await add_alert(env, rule="node_api_down", severity="critical", title="Крит активный")
    await add_alert(env, rule="node_clock_skew", title="Предупр активное")
    await add_alert(env, rule="node_not_ready", state="pending", fired_at=None,
                    title="Предупр ожидает")  # fmt: skip
    await add_alert(env, rule="version_drift", severity="info", title="Инфо активное")
    for rule, severity, title in (
        ("node_api_down", "critical", "Крит закрытый"),
        ("node_clock_skew", "warning", "Предупр закрытое"),
    ):
        await add_alert(env, rule=rule, subject_key="node:2", severity=severity,
                        state="resolved", title=title, resolved_at=now - 50)  # fmt: skip


OPEN_ALL = ["Крит активный", "Предупр активное", "Предупр ожидает", "Инфо активное"]


@pytest.mark.parametrize(
    ("query", "open_titles", "history_words"),
    [
        ("", OPEN_ALL, ["Крит закрытый", "Предупр закрытое"]),
        ("?severity=critical", ["Крит активный"], ["Крит закрытый"]),
        ("?severity=warning", ["Предупр активное", "Предупр ожидает"], ["Предупр закрытое"]),
        ("?severity=info", ["Инфо активное"], []),
        ("?state=open", OPEN_ALL, None),
        ("?state=firing", ["Крит активный", "Предупр активное", "Инфо активное"], None),
        ("?state=pending", ["Предупр ожидает"], None),
        ("?state=resolved", None, ["Крит закрытый", "Предупр закрытое"]),
        ("?state=firing&severity=warning", ["Предупр активное"], None),
        ("?state=resolved&severity=warning", None, ["Предупр закрытое"]),
        ("?rule=node_api_down", ["Крит активный"], ["Крит закрытый"]),
        ("?rule=node_clock_skew&state=firing", ["Предупр активное"], None),
        ("?rule=device_over", [], []),
    ],
)
async def test_filters(
    ui: Ui,
    world: World,
    query: str,
    open_titles: list[str] | None,
    history_words: list[str] | None,
) -> None:
    await seed_mixed(ui)
    page = await page_of(ui, query)
    if open_titles is None:
        assert "h-open" not in page  # the open section is not asked for
    else:
        assert sorted(titles(cards(page))) == sorted(open_titles)
    if history_words is None:
        assert "h-history" not in page
    else:
        rows = [text_of(r) for r in history_rows(page)]
        assert len(rows) == len(history_words)
        for word in history_words:
            assert any(word in r for r in rows), word


async def test_the_filter_form_keeps_the_choice_and_offers_a_reset(ui: Ui, world: World) -> None:
    await seed_mixed(ui)
    page = await page_of(ui, "?severity=warning&state=firing&rule=node_clock_skew")
    assert re.search(r'<option value="warning" selected>', page)
    assert re.search(r'<option value="firing" selected>', page)
    assert re.search(r'<option value="node_clock_skew" selected>', page)
    assert 'href="/alerts">Сбросить</a>' in page
    assert 'href="/alerts">Сбросить</a>' not in await page_of(ui)


def rule_options(page: str) -> dict[str, str]:
    select = page.split('id="flt-rule"')[1].split("</select>")[0]
    return dict(re.findall(r'<option value="([^"]*)"[^>]*>([^<]*)</option>', select))


async def test_the_rule_filter_offers_the_known_rules_and_those_in_the_table(
    ui: Ui, world: World
) -> None:
    await add_alert(ui.env, rule="homegrown_rule", subject_key="host", title="Своё")
    options = rule_options(await page_of(ui))
    assert options["node_api_down"] == "API сервера не отвечает"
    assert options["homegrown_rule"] == "homegrown_rule"
    assert len(options) > 30
    assert (await ui.get("/alerts?rule=homegrown_rule")).status_code == 200


@pytest.mark.parametrize(
    ("query", "field"),
    [
        ("?severity=bogus", "severity"),
        ("?severity=CRITICAL", "severity"),
        ("?state=bogus", "state"),
        ("?state=muted", "state"),
        ("?rule=not_a_rule", "rule"),
        ("?rule=" + "x" * 5000, "rule"),
        ("?rule=%27%3B%20DROP%20TABLE%20alerts", "rule"),
        ("?severity=%00", "severity"),
    ],
)
async def test_a_bad_filter_is_an_error_not_a_silent_everything(
    ui: Ui, world: World, query: str, field: str
) -> None:
    await seed_mixed(ui)
    response = await ui.get("/alerts" + query)
    assert response.status_code == 422
    text = text_of(response.text)
    assert "Фильтры заданы неверно, оповещения не показаны" in text
    assert cards(response.text) == []
    assert history_rows(response.text) == []
    assert "Крит активный" not in text
    assert f'id="flt-{field}"' in response.text
    assert "is-invalid" in response.text
    assert "x" * 100 not in response.text  # a rejected value is not echoed back


# --- the actions ---------------------------------------------------------------------------------


async def test_acknowledge(ui: Ui, world: World) -> None:
    alert_id = await add_alert(ui.env, title="Подтверди меня", severity="critical")
    response = await ui.post(f"/alerts/{alert_id}/ack", {"next": "/alerts?severity=critical"})
    assert response.status_code == 303
    assert response.headers["location"] == f"/alerts?severity=critical#alert-{alert_id}"
    row = await alert_row(ui.env, alert_id)
    assert row.acked_at == ui.env.clock.now()
    assert row.state == "firing"
    (audit,) = await audit_rows(ui.env, "alert.ack")
    assert audit.entity_type == "alert"
    assert audit.entity_id == alert_id
    assert audit.actor.startswith("admin:")
    assert json.loads(audit.diff_json or "{}")["rule"] == "node_clock_skew"
    page = await page_of(ui)
    assert flash_texts(page) == ["Оповещение «Подтверди меня» подтверждено: повторы остановлены."]
    assert "подтверждено" in text_of(cards(page)[0])
    assert "Подтвердить" not in cards(page)[0]


async def test_a_second_acknowledge_changes_nothing(ui: Ui, world: World) -> None:
    alert_id = await add_alert(ui.env)
    await ui.post(f"/alerts/{alert_id}/ack")
    ui.env.clock.advance(60)
    first = (await alert_row(ui.env, alert_id)).acked_at
    await ui.post(f"/alerts/{alert_id}/ack")
    assert (await alert_row(ui.env, alert_id)).acked_at == first  # the first time is kept
    assert len(await audit_rows(ui.env, "alert.ack")) == 1
    assert "уже было подтверждено" in " ".join(flash_texts(await page_of(ui)))


@pytest.mark.parametrize(("duration", "seconds"), [("1h", 3600), ("24h", 86400)])
async def test_mute(ui: Ui, world: World, duration: str, seconds: int) -> None:
    alert_id = await add_alert(ui.env, title="Заглуши")
    response = await ui.post(f"/alerts/{alert_id}/mute", {"duration": duration})
    assert response.status_code == 303
    assert response.headers["location"] == f"/alerts#alert-{alert_id}"
    assert (await alert_row(ui.env, alert_id)).muted_until == ui.env.clock.now() + seconds
    (audit,) = await audit_rows(ui.env, "alert.mute")
    assert audit.entity_id == alert_id
    assert json.loads(audit.diff_json or "{}")["duration_s"] == seconds
    page = await page_of(ui)
    label = "1 час" if duration == "1h" else "24 часа"
    assert flash_texts(page) == [f"Оповещение «Заглуши» заглушено на {label}."]
    assert "Снять заглушку" in cards(page)[0]


async def test_a_new_mute_replaces_the_old_one(ui: Ui, world: World) -> None:
    alert_id = await add_alert(ui.env)
    await ui.post(f"/alerts/{alert_id}/mute", {"duration": "24h"})
    await ui.post(f"/alerts/{alert_id}/mute", {"duration": "1h"})
    assert (await alert_row(ui.env, alert_id)).muted_until == ui.env.clock.now() + 3600
    assert len(await audit_rows(ui.env, "alert.mute")) == 2


@pytest.mark.parametrize("bad", [None, "", "7d", "3600", "1H", "0", "-1", "1h,24h", "<script>"])
async def test_mute_durations_are_an_allowlist(ui: Ui, world: World, bad: str | None) -> None:
    alert_id = await add_alert(ui.env)
    before = await audit_count(ui.env)
    data = {} if bad is None else {"duration": bad}
    response = await ui.post(f"/alerts/{alert_id}/mute", data)
    assert response.status_code == 422
    assert "Выберите срок заглушки" in text_of(response.text)
    assert (await alert_row(ui.env, alert_id)).muted_until is None
    assert await audit_count(ui.env) == before


async def test_unmute(ui: Ui, world: World) -> None:
    alert_id = await add_alert(ui.env, title="Верни звук", muted_until=ui.env.clock.now() + 3000)
    response = await ui.post(f"/alerts/{alert_id}/unmute")
    assert response.status_code == 303
    assert (await alert_row(ui.env, alert_id)).muted_until is None
    (audit,) = await audit_rows(ui.env, "alert.unmute")
    assert audit.entity_id == alert_id
    assert flash_texts(await page_of(ui)) == ["Заглушка оповещения «Верни звук» снята."]


async def test_unmuting_an_alert_that_is_not_muted_says_so_and_writes_nothing(
    ui: Ui, world: World
) -> None:
    alert_id = await add_alert(ui.env, title="Тихое")
    assert (await ui.post(f"/alerts/{alert_id}/unmute")).status_code == 303
    assert await audit_rows(ui.env, "alert.unmute") == []
    assert flash_texts(await page_of(ui)) == ["Оповещение «Тихое» не было заглушено."]


@pytest.mark.parametrize(
    ("action", "data"), [("ack", {}), ("mute", {"duration": "1h"}), ("unmute", {})]
)
async def test_a_closed_alert_gets_a_friendly_message_and_is_untouched(
    ui: Ui, world: World, action: str, data: dict[str, str]
) -> None:
    now = ui.env.clock.now()
    alert_id = await add_alert(ui.env, state="resolved", resolved_at=now - 10)
    before = await audit_count(ui.env)
    response = await ui.post(f"/alerts/{alert_id}/{action}", data)
    assert response.status_code == 303
    row = await alert_row(ui.env, alert_id)
    assert (row.acked_at, row.muted_until) == (None, None)
    assert await audit_count(ui.env) == before
    texts = flash_texts(await page_of(ui))
    assert texts == ["Оповещение уже закрыто: подтверждать и заглушать нечего. Список обновлён."]


@pytest.mark.parametrize("action", ["ack", "mute", "unmute"])
@pytest.mark.parametrize("alert_id", ["999", "0", "abc", "-1", "1.5", "99999999999999999999"])
async def test_an_unknown_alert_is_a_404(ui: Ui, world: World, action: str, alert_id: str) -> None:
    before = await audit_count(ui.env)
    response = await ui.post(f"/alerts/{alert_id}/{action}", {"duration": "1h"})
    assert response.status_code == 404
    assert await audit_count(ui.env) == before


async def test_the_404_page_is_friendly(ui: Ui, world: World) -> None:
    response = await ui.post("/alerts/999/ack")
    assert response.status_code == 404
    assert "Оповещение не найдено: возможно, его уже убрали." in text_of(response.text)


@pytest.mark.parametrize("action", ["ack", "mute", "unmute"])
async def test_every_action_needs_the_csrf_token(ui: Ui, world: World, action: str) -> None:
    alert_id = await add_alert(ui.env)
    before = await audit_count(ui.env)
    response = await ui.post(f"/alerts/{alert_id}/{action}", {"duration": "1h"}, csrf=False)
    assert response.status_code == 403
    row = await alert_row(ui.env, alert_id)
    assert (row.acked_at, row.muted_until) == (None, None)
    assert await audit_count(ui.env) == before
    wrong = await ui.client.post(
        f"/alerts/{alert_id}/{action}", data={"csrf_token": "x" * 43, "duration": "1h"}
    )
    assert wrong.status_code == 403


@pytest.mark.parametrize("action", ["ack", "mute", "unmute"])
async def test_the_actions_need_a_session(ui: Ui, world: World, action: str) -> None:
    alert_id = await add_alert(ui.env)
    async with ui.env.client() as anonymous:
        response = await anonymous.post(f"/alerts/{alert_id}/{action}", data={"duration": "1h"})
        assert response.status_code in (303, 403)
    row = await alert_row(ui.env, alert_id)
    assert (row.acked_at, row.muted_until) == (None, None)


@pytest.mark.parametrize("action", ["ack", "mute", "unmute"])
async def test_a_get_never_acts(ui: Ui, world: World, action: str) -> None:
    alert_id = await add_alert(ui.env)
    assert (await ui.get(f"/alerts/{alert_id}/{action}")).status_code == 405
    assert (await alert_row(ui.env, alert_id)).acked_at is None


@pytest.mark.parametrize(
    "target",
    [
        "//evil.example/alerts",
        "https://evil.example/alerts",
        "/users",
        "/alertsx",
        "/alerts/../users",
        "/alerts\\@evil.example",
        "javascript:alert(1)",
        "/alerts\r\nSet-Cookie: x=1",
        "",
        "/login",
        "a" * 3000,
    ],
)
async def test_the_way_back_is_never_an_open_redirect(ui: Ui, world: World, target: str) -> None:
    alert_id = await add_alert(ui.env)
    response = await ui.post(f"/alerts/{alert_id}/ack", {"next": target})
    assert response.status_code == 303
    assert response.headers["location"] == f"/alerts#alert-{alert_id}"


async def test_a_filtered_way_back_is_kept(ui: Ui, world: World) -> None:
    alert_id = await add_alert(ui.env)
    target = "/alerts?severity=warning&state=firing&page=2"
    response = await ui.post(f"/alerts/{alert_id}/ack", {"next": target})
    assert response.headers["location"] == f"{target}#alert-{alert_id}"


async def test_the_audit_row_holds_no_secret(ui: Ui, world: World) -> None:
    alert_id = await add_alert(ui.env, title=f"Секрет {SECRET} в названии")
    await ui.post(f"/alerts/{alert_id}/ack")
    for row in await audit_rows(ui.env, "alert.ack"):
        assert SECRET not in (row.summary or "")
        assert SECRET not in (row.diff_json or "")
    assert SECRET not in " ".join(flash_texts(await page_of(ui)))


# --- escaping and read-only ----------------------------------------------------------------------


async def test_everything_user_controlled_is_escaped(ui: Ui, world: World) -> None:
    alert_id = await add_alert(
        ui.env,
        title=XSS,
        rule="x" + "ssrule",
        subject_key="host",
        details_json=json.dumps({"k": XSS}),
    )
    await add_alert(
        ui.env,
        rule="weird_rule",
        title=XSS,
        subject_key="node:1",
        state="resolved",
        resolved_at=ui.env.clock.now() - 5,
    )
    page = await page_of(ui)
    assert_escaped(page)
    assert_no_active_content(page)
    await ui.post(f"/alerts/{alert_id}/ack")
    assert_escaped(await page_of(ui))


async def test_viewing_the_list_never_writes(ui: Ui, world: World) -> None:
    await seed_mixed(ui)
    before = await audit_count(ui.env)
    for query in ("", "?state=resolved", "?severity=critical", "?page=3"):
        assert (await ui.get("/alerts" + query)).status_code == 200
    assert await audit_count(ui.env) == before


async def test_the_page_needs_a_session(ui: Ui) -> None:
    async with ui.env.client() as anonymous:
        response = await anonymous.get("/alerts")
        assert response.status_code == 303
        assert response.headers["location"].startswith("/login")


async def test_the_page_uses_the_ops_stylesheet(ui: Ui, world: World) -> None:
    page = await page_of(ui)
    assert '<link rel="stylesheet" href="/static/ops.css">' in page
    css = await ui.get("/static/ops.css")
    assert css.status_code == 200
    assert css.headers["content-type"].startswith("text/css")
