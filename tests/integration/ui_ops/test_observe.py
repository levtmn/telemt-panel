# ruff: noqa: F811  (imported fixtures are used as parameters)
"""The observe-mode report (/observe): classification, verdicts and the explanations."""

from __future__ import annotations

import re

import pytest

from tests.integration.ui_ops.conftest import (
    XSS,
    Ui,
    World,
    assert_escaped,
    assert_no_active_content,
    audit_count,
    fast_argon2,  # noqa: F401  (autouse fixture)
    poll_ok,
    set_heartbeat,
    set_node,
    set_setting,
    set_summary,
    summary,
    text_of,
    ui,  # noqa: F401  (fixture)
    web_env,  # noqa: F401  (fixture)
    world,  # noqa: F401  (fixture)
)

CLASSES = (
    "expire_disable",
    "probe_create",
    "limits_clear",
    "missing_user",
    "unknown_user",
    "secret_mismatch",
    "expiry_mismatch",
    "enabled_mismatch",
)


async def report(ui: Ui) -> str:
    response = await ui.get("/observe")
    assert response.status_code == 200
    return response.text


def node_section(page: str, node_id: int) -> str:
    match = re.search(
        rf'<section[^>]*id="node-section-{node_id}".*?</section>', page, flags=re.DOTALL
    )
    assert match is not None, node_id
    return match.group(0)


def verdict(page: str, node_id: int) -> str:
    body = node_section(page, node_id)
    match = re.search(r'<div class="ops-verdict [^"]*mb-3" role="status">(.*?)</div>', body, re.S)
    assert match is not None
    return text_of(match.group(1))


def overall(page: str) -> str:
    match = re.search(
        r'<div class="ops-verdict [^"]*" id="overall-verdict"[^>]*>(.*?)</div>', page, re.S
    )
    assert match is not None
    return text_of(match.group(1))


async def both_ready(ui: Ui, world: World) -> None:
    for node_id in world.node_ids.values():
        await poll_ok(ui.env, node_id)
        await set_summary(ui.env, node_id, summary(ui.env, counts=dict.fromkeys(CLASSES, 0)))


# --- verdicts ------------------------------------------------------------------------------------


async def test_no_servers_means_nothing_to_check(ui: Ui) -> None:
    page = await report(ui)
    assert "Серверов пока нет" in text_of(page)
    assert overall(page) == "Серверов нет: проверять нечего"


async def test_a_node_without_a_summary_says_so(ui: Ui, world: World) -> None:
    page = await report(ui)
    n1 = world.node_ids["node-1"]
    assert verdict(page, n1) == "Нет данных: воркер ещё не прислал сводку по этому серверу"
    body = text_of(node_section(page, n1))
    assert "сводки ещё нет" in body
    assert "Сводки по этому серверу ещё нет" in body
    assert overall(page) == "Не готовы к управлению: 2 из 2"


async def test_zero_differences_is_ready_to_be_managed(ui: Ui, world: World) -> None:
    await both_ready(ui, world)
    page = await report(ui)
    for node_id in world.node_ids.values():
        assert verdict(page, node_id) == "Готов к управлению: расхождений нет"
    assert overall(page) == "Все серверы готовы к управлению (2 сервера)"
    assert "ops-verdict-success ops-overall" in page


async def test_one_ready_and_one_not_is_not_ready(ui: Ui, world: World) -> None:
    n1 = world.node_ids["node-1"]
    await set_summary(ui.env, n1, summary(ui.env, counts={"missing_user": 0}))
    page = await report(ui)
    assert verdict(page, n1) == "Готов к управлению: расхождений нет"
    assert overall(page) == "Не готовы к управлению: 1 из 2"
    assert "ops-verdict-danger ops-overall" in page


async def test_expected_differences_do_not_block_but_are_counted(ui: Ui, world: World) -> None:
    n1 = world.node_ids["node-1"]
    await set_summary(
        ui.env,
        n1,
        summary(ui.env, counts={"expire_disable": 3, "probe_create": 1, "limits_clear": 4}),
    )
    page = await report(ui)
    assert verdict(page, n1) == (
        "Готов к управлению: неожиданных расхождений нет, ожидаемых изменений: 8 "
        "(их нужно будет подтвердить при переходе)"
    )


@pytest.mark.parametrize(
    ("count", "words"),
    [
        (1, "1 неожиданное расхождение"),
        (2, "2 неожиданных расхождения"),
        (4, "4 неожиданных расхождения"),
        (5, "5 неожиданных расхождений"),
        (11, "11 неожиданных расхождений"),
        (21, "21 неожиданное расхождение"),
    ],
)
async def test_unexpected_differences_block_with_a_grammatical_count(
    ui: Ui, world: World, count: int, words: str
) -> None:
    n1 = world.node_ids["node-1"]
    await set_summary(
        ui.env, n1, summary(ui.env, counts={"missing_user": count, "limits_clear": 7})
    )
    assert verdict(await report(ui), n1) == f"Не готов: {words}"


async def test_unexpected_classes_add_up(ui: Ui, world: World) -> None:
    n1 = world.node_ids["node-1"]
    counts = {"missing_user": 1, "unknown_user": 2, "secret_mismatch": 3, "expiry_mismatch": 4}
    counts["enabled_mismatch"] = 5
    await set_summary(ui.env, n1, summary(ui.env, counts=counts))
    assert verdict(await report(ui), n1) == "Не готов: 15 неожиданных расхождений"


async def test_a_class_this_panel_does_not_know_counts_as_unexpected(ui: Ui, world: World) -> None:
    n1 = world.node_ids["node-1"]
    await set_summary(ui.env, n1, summary(ui.env, counts={"future_class": 2}))
    page = await report(ui)
    assert verdict(page, n1) == "Не готов: 2 неожиданных расхождения"
    assert "Неизвестный класс «future_class»" in text_of(node_section(page, n1))


async def test_the_unknown_users_figure_is_a_lower_bound_of_unknown_user(
    ui: Ui, world: World
) -> None:
    n1 = world.node_ids["node-1"]
    await set_summary(ui.env, n1, summary(ui.env, counts={"unknown_user": 1}, unknown_users=4))
    assert verdict(await report(ui), n1) == "Не готов: 4 неожиданных расхождения"


@pytest.mark.parametrize(
    ("age", "stale"), [(1799, False), (1800, False), (1801, True), (86400, True)]
)
async def test_an_old_summary_is_never_ready(ui: Ui, world: World, age: int, stale: bool) -> None:
    n1 = world.node_ids["node-1"]
    await set_summary(ui.env, n1, summary(ui.env, age=age, counts=dict.fromkeys(CLASSES, 0)))
    page = await report(ui)
    text = verdict(page, n1)
    if stale:
        assert text.startswith("Не готов: сводка устарела (от ")
        assert "Сводка устарела" in text_of(node_section(page, n1))
    else:
        assert text == "Готов к управлению: расхождений нет"


@pytest.mark.parametrize(
    "stored",
    ["not json", "[]", '{"at": 1}', '{"counts": []}', '{"counts": "x", "samples": {}}', "null"],
)
async def test_a_damaged_summary_is_reported_not_trusted(ui: Ui, world: World, stored: str) -> None:
    n1 = world.node_ids["node-1"]
    await set_setting(ui.env, f"observe.node.{n1}", stored)
    page = await report(ui)
    assert verdict(page, n1) == "Не готов: сводка повреждена, дождитесь нового опроса сервера"
    assert "Сводка по этому серверу повреждена" in text_of(node_section(page, n1))


async def test_nonsense_counts_are_ignored_not_trusted(ui: Ui, world: World) -> None:
    n1 = world.node_ids["node-1"]
    counts = {"missing_user": -5, "unknown_user": True, "secret_mismatch": "3", "Bad Key": 9}
    counts["expiry_mismatch"] = 10**12
    await set_summary(ui.env, n1, summary(ui.env, counts=counts))
    assert verdict(await report(ui), n1) == "Готов к управлению: расхождений нет"


# --- the table -----------------------------------------------------------------------------------


async def test_the_table_lists_all_eight_classes_with_their_type(ui: Ui, world: World) -> None:
    n1 = world.node_ids["node-1"]
    await set_summary(ui.env, n1, summary(ui.env, counts={"expire_disable": 2, "missing_user": 1}))
    body = node_section(await report(ui), n1)
    rows = re.findall(r"<tr[ >].*?</tr>", body.split("<tbody>")[1], flags=re.DOTALL)
    assert len(rows) == 8
    keys = [re.findall(r'class="mono ops-small ops-muted">(\w+)</span>', r)[0] for r in rows]
    assert keys == list(CLASSES)
    types = ["ожидаемое"] * 3 + ["неожиданное"] * 5
    for row, kind in zip(rows, types, strict=True):
        assert kind in text_of(row)
    assert "text-bg-danger" in rows[3]  # missing_user has 1
    assert "text-bg-secondary" in rows[4]  # unknown_user has 0
    assert "ops-row-quiet" in rows[4]
    assert "ops-row-quiet" not in rows[0]
    assert "Срок истёк, а на сервере доступ открыт" in text_of(rows[0])
    assert "Пользователя панели нет на сервере" in text_of(rows[3])


async def test_sample_users_are_shown_with_a_remainder_and_escaped(ui: Ui, world: World) -> None:
    n1 = world.node_ids["node-1"]
    names = [f"user{i:02d}" for i in range(20)]
    await set_summary(
        ui.env,
        n1,
        summary(
            ui.env,
            counts={"limits_clear": 25, "unknown_user": 1},
            samples={"limits_clear": names, "unknown_user": [XSS]},
        ),
    )
    page = await report(ui)
    body = node_section(page, n1)
    assert body.count('<li class="mono">user') == 20
    assert "и ещё 5" in text_of(body)
    assert_escaped(page)
    assert_no_active_content(page)


async def test_more_than_twenty_sample_names_are_cut(ui: Ui, world: World) -> None:
    n1 = world.node_ids["node-1"]
    names = [f"u{i:02d}" for i in range(40)]
    await set_summary(
        ui.env, n1, summary(ui.env, counts={"missing_user": 40}, samples={"missing_user": names})
    )
    body = node_section(await report(ui), n1)
    assert body.count('<li class="mono">u') == 20
    assert "и ещё 20" in text_of(body)


async def test_a_secret_shaped_name_is_not_printed(ui: Ui, world: World) -> None:
    n1 = world.node_ids["node-1"]
    secret = "00112233445566778899aabbccddeeff"
    await set_summary(
        ui.env,
        n1,
        summary(ui.env, counts={"unknown_user": 1}, samples={"unknown_user": [secret]}),
    )
    page = await report(ui)
    assert secret not in page
    assert "[REDACTED]" in page


# --- node facts ----------------------------------------------------------------------------------


async def test_the_node_facts_are_shown(ui: Ui, world: World) -> None:
    n1 = world.node_ids["node-1"]
    await poll_ok(ui.env, n1)
    await set_node(ui.env, n1, layout="legacy", mode="managed")
    await set_summary(ui.env, n1, summary(ui.env, age=140))
    page = await report(ui)
    body = text_of(node_section(page, n1))
    for needle in (
        "Статус Работает",
        "Режим Управление",
        "Установка telemt telemt установлен не панелью",
        "Полный опрос 2 минуты назад (01.01.2026 02:57:40 МСК)",
        "сводка от 01.01.2026 02:57:40 МСК, 2 минуты назад",
    ):
        assert needle in body, needle
    second = text_of(node_section(page, world.node_ids["node-2"]))
    assert "Установка telemt панель ставит telemt" in second
    assert "Полный опрос ещё не было" in second


async def test_a_node_that_is_not_polled_says_so(ui: Ui, world: World) -> None:
    n1 = world.node_ids["node-1"]
    await set_node(ui.env, n1, status="paused")
    await set_summary(ui.env, n1, summary(ui.env))
    body = text_of(node_section(await report(ui), n1))
    assert "Сервер не опрашивается (статус «На паузе»): сводка не обновляется" in body


async def test_removed_nodes_are_not_part_of_the_report(ui: Ui, world: World) -> None:
    await set_node(ui.env, world.node_ids["node-2"], status="removed")
    page = await report(ui)
    assert f'id="node-section-{world.node_ids["node-2"]}"' not in page
    assert page.count('id="node-section-') == 1


# --- the explanations ----------------------------------------------------------------------------


async def test_every_class_is_explained_with_what_to_do(ui: Ui, world: World) -> None:
    page = await report(ui)
    help_block = page.split('aria-labelledby="h-classes"')[1]
    assert help_block.count("<dt>") == 8
    assert help_block.count("Что делать:") == 8
    text = text_of(help_block)
    for key in CLASSES:
        assert key in text
    assert "Ожидаемые различия панель исправит сама" in text
    assert "Неожиданные различия надо разобрать до перехода" in text
    assert "30 мин" in text  # when a summary counts as stale


# --- page-level ----------------------------------------------------------------------------------


async def test_the_page_is_in_the_sidebar_after_alerts(ui: Ui, world: World) -> None:
    page = await report(ui)
    nav = re.search(r'<ul class="nav flex-column app-nav">.*?</ul>', page, flags=re.DOTALL)
    assert nav is not None
    labels = re.findall(r">\s*([^<>\s][^<>]*?)\s*</a>", nav.group(0))
    assert labels.index("Оповещения") + 1 == labels.index("Наблюдение")
    assert 'aria-current="page"' in nav.group(0)


async def test_the_worker_banner_is_shown_when_it_is_silent(ui: Ui, world: World) -> None:
    assert "Воркер не отвечает: данные могут быть устаревшими" in text_of(await report(ui))
    await set_heartbeat(ui.env)
    assert "Воркер не отвечает" not in text_of(await report(ui))


async def test_the_report_is_read_only(ui: Ui, world: World) -> None:
    before = await audit_count(ui.env)
    await report(ui)
    assert await audit_count(ui.env) == before
    assert (await ui.post("/observe")).status_code == 405


async def test_names_are_escaped_in_the_report(ui: Ui, world: World) -> None:
    await set_node(ui.env, world.node_ids["node-1"], name=XSS)
    page = await report(ui)
    assert_escaped(page)
    assert_no_active_content(page)


@pytest.mark.parametrize("query", ["?x=1", "?page=-1", "?x=" + "a" * 5000])
async def test_query_strings_do_not_matter(ui: Ui, world: World, query: str) -> None:
    assert (await ui.get("/observe" + query)).status_code == 200


async def test_the_page_needs_a_session(ui: Ui) -> None:
    async with ui.env.client() as anonymous:
        response = await anonymous.get("/observe")
        assert response.status_code == 303
        assert response.headers["location"].startswith("/login")
