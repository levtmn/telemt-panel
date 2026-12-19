# ruff: noqa: F811  (imported fixtures are used as parameters)
"""The Audit log screen: filters, paging, entity links, masked and escaped diffs."""

from __future__ import annotations

import html
import json
import re
from datetime import datetime
from typing import Any
from urllib.parse import quote

import pytest
from sqlalchemy import update

from mtpanel.db.engine import write_tx
from mtpanel.db.models import Node
from mtpanel.timeutil import MSK
from tests.integration.ui_system.conftest import (
    LEAKY_HEX,
    XSS,
    XSS_ESCAPED_MARKERS,
    Ui,
    World,
    add_audit_rows,
    assert_escaped,
    audit_count,
    audit_row_ids,
    fast_argon2,  # noqa: F401  (autouse fixture)
    main_of,
    text_of,
    ui,  # noqa: F401  (fixture)
    web_env,  # noqa: F401  (fixture)
    world,  # noqa: F401  (fixture)
)

T0 = 1_800_000_000


def msk(year: int, month: int, day: int, hour: int, minute: int = 0) -> int:
    return int(datetime(year, month, day, hour, minute, tzinfo=MSK).timestamp())


def row_of(page: str, row_id: int) -> str:
    match = re.search(rf'<tr id="audit-{row_id}">.*?</tr>', page, flags=re.DOTALL)
    assert match is not None, row_id
    return match.group(0)


async def bulk(ui: Ui, n: int, **fields: Any) -> list[int]:
    rows = [
        {"at": T0 + i, "action": "test.bulk", "summary": f"Запись {i}", **fields} for i in range(n)
    ]
    return await add_audit_rows(ui.env, rows)


# --- the list --------------------------------------------------------------------------------


async def test_the_page_renders_with_the_baseline_rows(ui: Ui) -> None:
    response = await ui.get("/audit")
    assert response.status_code == 200
    page = response.text
    assert "<title>Журнал аудита · Панель MTProto</title>" in page
    text = text_of(main_of(page))
    assert "Найдено:" in text
    assert "auth.login" in text  # the login that created this session
    assert "Время (МСК)" in text
    assert 'action="/audit"' in page
    assert 'method="get"' in page


async def test_rows_are_newest_first_and_ties_break_by_id(ui: Ui) -> None:
    ids = await add_audit_rows(
        ui.env,
        [
            {"at": T0 + 10, "action": "test.order"},
            {"at": T0 + 30, "action": "test.order"},
            {"at": T0 + 30, "action": "test.order"},
            {"at": T0 + 20, "action": "test.order"},
        ],
    )
    shown = audit_row_ids((await ui.get("/audit?action=test.order")).text)
    assert shown == [ids[2], ids[1], ids[3], ids[0]]


async def test_a_row_shows_time_actor_ip_action_and_summary(ui: Ui) -> None:
    (row_id,) = await add_audit_rows(
        ui.env,
        [
            {
                "at": msk(2026, 3, 10, 23, 30),
                "actor": "admin:7",
                "ip": "203.0.113.9",
                "action": "test.shown",
                "summary": "Изменён тариф",
            }
        ],
    )
    row = text_of(row_of((await ui.get("/audit?action=test.shown")).text, row_id))
    assert "10.03.2026 23:30 МСК" in row
    assert "admin:7" in row
    assert "203.0.113.9" in row
    assert "test.shown" in row
    assert "Изменён тариф" in row


async def test_a_row_without_summary_or_entity_shows_dashes(ui: Ui) -> None:
    (row_id,) = await add_audit_rows(ui.env, [{"action": "test.bare"}])
    row = row_of((await ui.get("/audit?action=test.bare")).text, row_id)
    assert text_of(row).count("—") == 2


async def test_pages_have_100_rows_and_cover_everything_once(ui: Ui) -> None:
    ids = await bulk(ui, 250)
    seen: list[int] = []
    for page_no, expected in ((1, 100), (2, 100), (3, 50)):
        page = (await ui.get(f"/audit?action=test.bulk&page={page_no}")).text
        shown = audit_row_ids(page)
        assert len(shown) == expected
        seen.extend(shown)
        start = (page_no - 1) * 100 + 1
        assert f"Найдено: 250. Показаны {start}–{start + expected - 1}." in text_of(page)
    assert seen == list(reversed(ids))


async def test_the_pager_keeps_the_filters(ui: Ui) -> None:
    await bulk(ui, 150)
    page = (await ui.get("/audit?action=test.bulk&q=%D0%97%D0%B0%D0%BF%D0%B8%D1%81%D1%8C")).text
    links = [html.unescape(h) for h in re.findall(r'class="page-link" href="([^"]+)"', page)]
    assert any("page=2" in link and "action=test.bulk" in link for link in links)
    assert all(link.startswith("/audit?") for link in links)


async def test_a_page_beyond_the_end_shows_the_last_page(ui: Ui) -> None:
    await bulk(ui, 130)
    response = await ui.get("/audit?action=test.bulk&page=9999")
    assert response.status_code == 200
    assert len(audit_row_ids(response.text)) == 30
    assert "Показаны 101–130" in text_of(response.text)


@pytest.mark.parametrize(
    "page", ["0", "-1", "abc", "1.5", "", " ", "9" * 40, "١٢٣", "%00", "1;2", "+3"]
)
async def test_a_bad_page_number_is_page_one_or_clamped(ui: Ui, page: str) -> None:
    await bulk(ui, 5)
    response = await ui.get(f"/audit?action=test.bulk&page={page}")
    assert response.status_code == 200
    assert len(audit_row_ids(response.text)) == 5


async def test_the_page_size_cannot_be_chosen_by_the_client(ui: Ui) -> None:
    await bulk(ui, 120)
    for query in ("limit=1000", "size=1", "per_page=5", "offset=50", "limit=-1"):
        page = (await ui.get(f"/audit?action=test.bulk&{query}")).text
        assert len(audit_row_ids(page)) == 100


async def test_an_unfiltered_empty_result_is_the_empty_log(ui: Ui) -> None:
    # nothing matches: the filtered empty state with a way back
    page = (await ui.get("/audit?actor=nobody-at-all")).text
    text = text_of(main_of(page))
    assert "По вашему запросу записей не найдено" in text
    assert 'href="/audit"' in page
    assert "Сбросить" in text


# --- filters ---------------------------------------------------------------------------------


async def test_actor_filter_is_a_substring(ui: Ui) -> None:
    ids = await add_audit_rows(
        ui.env,
        [
            {"actor": "worker", "action": "test.a"},
            {"actor": "admin:5", "action": "test.a"},
            {"actor": "adminbot:99", "action": "test.a"},
        ],
    )
    assert audit_row_ids((await ui.get("/audit?actor=work&action=test.a")).text) == [ids[0]]
    assert audit_row_ids((await ui.get("/audit?actor=admin&action=test.a")).text) == [
        ids[2],
        ids[1],
    ]
    assert audit_row_ids((await ui.get("/audit?actor=ADMIN:5&action=test.a")).text) == [ids[1]]


async def test_action_filter_is_a_prefix(ui: Ui) -> None:
    ids = await add_audit_rows(
        ui.env,
        [{"action": "test.one.sub"}, {"action": "test.two"}, {"action": "other.test.one"}],
    )
    assert audit_row_ids((await ui.get("/audit?action=test.one")).text) == [ids[0]]
    assert audit_row_ids((await ui.get("/audit?action=test.")).text) == [ids[1], ids[0]]
    assert audit_row_ids((await ui.get("/audit?action=one")).text) == []


async def test_entity_filter_needs_type_and_matches_the_id(ui: Ui) -> None:
    ids = await add_audit_rows(
        ui.env,
        [
            {"entity_type": "user", "entity_id": 5, "action": "test.e"},
            {"entity_type": "user", "entity_id": 6, "action": "test.e"},
            {"entity_type": "plan", "entity_id": 5, "action": "test.e"},
        ],
    )
    both = await ui.get("/audit?entity_type=user&entity_id=5&action=test.e")
    assert audit_row_ids(both.text) == [ids[0]]
    only_type = await ui.get("/audit?entity_type=user&action=test.e")
    assert audit_row_ids(only_type.text) == [ids[1], ids[0]]
    assert audit_row_ids((await ui.get("/audit?entity_type=plan&action=test.e")).text) == [ids[2]]


async def test_date_range_uses_moscow_days_inclusive_on_both_ends(ui: Ui) -> None:
    ids = await add_audit_rows(
        ui.env,
        [
            {"at": msk(2026, 3, 9, 23, 59), "action": "test.d"},
            {"at": msk(2026, 3, 10, 0, 0), "action": "test.d"},
            {"at": msk(2026, 3, 10, 23, 59), "action": "test.d"},
            {"at": msk(2026, 3, 11, 0, 0), "action": "test.d"},
            {"at": msk(2026, 3, 12, 12, 0), "action": "test.d"},
        ],
    )

    async def shown(query: str) -> list[int]:
        return audit_row_ids((await ui.get(f"/audit?action=test.d&{query}")).text)

    assert await shown("date_from=2026-03-10&date_to=2026-03-10") == [ids[2], ids[1]]
    assert await shown("date_from=2026-03-11") == [ids[4], ids[3]]
    assert await shown("date_to=2026-03-10") == [ids[2], ids[1], ids[0]]
    assert await shown("date_from=2026-03-10&date_to=2026-03-11") == [
        ids[3],
        ids[2],
        ids[1],
    ]


async def test_text_filter_searches_the_summary_case_insensitively(ui: Ui) -> None:
    ids = await add_audit_rows(
        ui.env,
        [
            {"summary": "Создан пользователь Алиса", "action": "test.t"},
            {"summary": "Изменён тариф", "action": "test.t"},
            {"summary": None, "action": "test.t"},
        ],
    )
    assert audit_row_ids((await ui.get("/audit?action=test.t&q=" + quote("АЛИСА"))).text) == [
        ids[0]
    ]
    assert audit_row_ids((await ui.get("/audit?action=test.t&q=" + quote("тариф"))).text) == [
        ids[1]
    ]


async def test_filters_combine(ui: Ui) -> None:
    ids = await add_audit_rows(
        ui.env,
        [
            {"actor": "cli", "action": "test.c", "summary": "alpha", "entity_type": "user"},
            {"actor": "worker", "action": "test.c", "summary": "alpha", "entity_type": "user"},
            {"actor": "cli", "action": "test.c", "summary": "beta", "entity_type": "user"},
        ],
    )
    page = await ui.get("/audit?actor=cli&action=test.c&entity_type=user&q=alpha")
    assert audit_row_ids(page.text) == [ids[0]]


async def test_the_form_shows_the_entered_values(ui: Ui) -> None:
    page = (
        await ui.get(
            "/audit?actor=cli&action=user&entity_type=node&entity_id=3"
            "&date_from=2026-01-02&date_to=2026-02-03&q=" + quote("слово")
        )
    ).text
    assert 'name="actor" type="text"' in page
    assert re.search(r'name="actor"[^>]*value="cli"', page)
    assert re.search(r'name="action"[^>]*value="user"', page)
    assert re.search(r'<option value="node" selected>Сервер</option>', page)
    assert re.search(r'name="entity_id"[^>]*value="3"', page)
    assert re.search(r'name="date_from"[^>]*value="2026-01-02"', page)
    assert re.search(r'name="date_to"[^>]*value="2026-02-03"', page)
    assert re.search(r'name="q"[^>]*value="слово"', page)
    assert "Сбросить" in page


async def test_the_reset_link_is_shown_only_for_a_filtered_view(ui: Ui) -> None:
    assert "Сбросить" not in (await ui.get("/audit")).text
    assert "Сбросить" in (await ui.get("/audit?q=x")).text


async def test_wildcards_in_filters_are_literal(ui: Ui) -> None:
    ids = await add_audit_rows(
        ui.env,
        [
            {"actor": "my_bot", "action": "test.w", "summary": "100% готово"},
            {"actor": "myxbot", "action": "test.w", "summary": "100 готово"},
        ],
    )
    assert audit_row_ids((await ui.get("/audit?actor=my_&action=test.w")).text) == [ids[0]]
    assert audit_row_ids((await ui.get("/audit?q=" + quote("%") + "&action=test.w")).text) == [
        ids[0]
    ]
    assert audit_row_ids((await ui.get("/audit?q=_&action=test.w")).text) == []
    assert audit_row_ids((await ui.get("/audit?action=%25")).text) == []
    assert audit_row_ids((await ui.get("/audit?actor=%25")).text) == []


@pytest.mark.parametrize("name", ["actor", "action", "q"])
@pytest.mark.parametrize("payload", ["' OR 1=1 --", "x'; DROP TABLE audit_log; --", '" OR ""="'])
async def test_sql_metacharacters_are_plain_text(ui: Ui, name: str, payload: str) -> None:
    before = await audit_count(ui.env)
    response = await ui.get(f"/audit?{name}={quote(payload)}")
    assert response.status_code == 200
    assert audit_row_ids(response.text) == []
    assert await audit_count(ui.env) == before
    assert (await ui.get("/audit")).status_code == 200  # the table is still there


@pytest.mark.parametrize("name", ["actor", "action", "q"])
async def test_filter_values_are_escaped_where_they_are_echoed(ui: Ui, name: str) -> None:
    response = await ui.get(f"/audit?{name}={quote(XSS)}")
    assert response.status_code == 200
    assert_escaped(response.text)


async def test_long_and_control_character_values_are_clamped(ui: Ui) -> None:
    response = await ui.get("/audit?actor=" + "a" * 5000 + "&q=" + quote("x\x00y\x07z\ny"))
    assert response.status_code == 200
    value = re.search(r'name="actor"[^>]*value="([^"]*)"', response.text)
    assert value is not None
    assert value.group(1) == "a" * 100
    assert re.search(r'name="q"[^>]*value="xyzy"', response.text)


async def test_duplicate_and_unknown_parameters_are_harmless(ui: Ui) -> None:
    for query in ("actor=a&actor=b", "nope=1", "entity_type[]=user", "actor%5B0%5D=x"):
        assert (await ui.get(f"/audit?{query}")).status_code == 200


# --- invalid filters -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("query", "field", "message"),
    [
        ("date_from=2026-13-01", "date_from", "дата в формате ГГГГ-ММ-ДД"),
        ("date_from=abc", "date_from", "дата в формате ГГГГ-ММ-ДД"),
        ("date_to=2026-02-30", "date_to", "дата в формате ГГГГ-ММ-ДД"),
        ("date_to=2026-W10-3", "date_to", "дата в формате ГГГГ-ММ-ДД"),
        ("date_from=1999-12-31", "date_from", "год от 2000 до 2100"),
        ("date_to=2101-01-01", "date_to", "год от 2000 до 2100"),
        ("date_from=2026-05-02&date_to=2026-05-01", "date_to", "раньше даты"),
        ("entity_id=5", "entity_id", "вместе с типом"),
        ("entity_type=user&entity_id=abc", "entity_id", "целое число от 1"),
        ("entity_type=user&entity_id=0", "entity_id", "целое число от 1"),
        ("entity_type=user&entity_id=-3", "entity_id", "целое число от 1"),
        ("entity_type=user&entity_id=1.5", "entity_id", "целое число от 1"),
        ("entity_type=user&entity_id=" + "9" * 30, "entity_id", "целое число от 1"),
        ("entity_type=User", "entity_type", "латинские буквы"),
        ("entity_type=a%20b", "entity_type", "латинские буквы"),
        ("entity_type=x%27%3B--", "entity_type", "латинские буквы"),
    ],
)
async def test_invalid_filters_are_a_422_with_the_form_and_no_table(
    ui: Ui, query: str, field: str, message: str
) -> None:
    response = await ui.get(f"/audit?{query}")
    assert response.status_code == 422
    page = response.text
    assert message in text_of(page)
    assert re.search(
        rf'name="{field}"[^>]*class="[^"]*is-invalid|class="[^"]*is-invalid[^"]*"[^>]*name="{field}"',
        page,
    )
    assert "Фильтры заданы неверно, записи не показаны" in text_of(page)
    assert audit_row_ids(page) == []
    assert "<table" not in main_of(page)


async def test_an_invalid_filter_keeps_the_other_entered_values(ui: Ui) -> None:
    response = await ui.get("/audit?actor=cli&q=" + quote("текст") + "&date_from=nope")
    assert response.status_code == 422
    assert re.search(r'name="actor"[^>]*value="cli"', response.text)
    assert re.search(r'name="q"[^>]*value="текст"', response.text)
    # a malformed date is not echoed into the date control (the browser would warn about it)
    assert not re.search(r'name="date_from"[^>]*value="nope"', response.text)
    assert "дата в формате ГГГГ-ММ-ДД" in text_of(response.text)


async def test_an_invalid_entity_type_is_never_echoed_raw(ui: Ui) -> None:
    response = await ui.get(f"/audit?entity_type={quote(XSS)}")
    assert response.status_code == 422
    assert "латинские буквы" in text_of(response.text)
    for marker in XSS_ESCAPED_MARKERS:
        assert marker not in response.text


# --- entity links ----------------------------------------------------------------------------


async def test_entities_link_to_their_cards_only_when_a_card_exists(
    ui: Ui,
    web_env,  # type: ignore[no-untyped-def]
    world: World,
) -> None:
    from mtpanel.domain import users

    async with write_tx(web_env.sm) as s:
        await users.soft_delete_user(s, world.user_ids["bob"], actor="cli", clock=web_env.clock)
    ids = await add_audit_rows(
        ui.env,
        [
            {"entity_type": "user", "entity_id": world.user_ids["alice"], "action": "test.l"},
            {"entity_type": "user", "entity_id": world.user_ids["bob"], "action": "test.l"},
            {"entity_type": "user", "entity_id": 99999, "action": "test.l"},
            {"entity_type": "node", "entity_id": world.node_id, "action": "test.l"},
            {"entity_type": "node", "entity_id": 99999, "action": "test.l"},
            {"entity_type": "plan", "entity_id": world.plan_ids["m1d2"], "action": "test.l"},
            {"entity_type": "backup", "entity_id": 1, "action": "test.l"},
            {"entity_type": "admin", "entity_id": 1, "action": "test.l"},
            {"entity_type": "user", "entity_id": None, "action": "test.l"},
        ],
    )
    page = (await ui.get("/audit?action=test.l")).text
    alice, bob, nobody, node, nonode, plan, backup, admin, bare = (row_of(page, i) for i in ids)
    assert f'href="/users/{world.user_ids["alice"]}"' in alice
    assert "Пользователь №" in text_of(alice)
    for row in (bob, nobody, nonode, plan, backup, admin, bare):
        assert "<a " not in row
    assert f'href="/servers/{world.node_id}"' in node
    assert "Сервер №" in text_of(node)
    assert f"Пользователь №{world.user_ids['bob']}" in text_of(bob)  # still named, not linked
    assert "Тариф №" in text_of(plan)
    assert "Резервная копия №1" in text_of(backup)
    assert "Администратор №1" in text_of(admin)
    assert text_of(bare).count("Пользователь") == 1


async def test_a_removed_server_is_not_linked(
    ui: Ui,
    web_env,  # type: ignore[no-untyped-def]
    world: World,
) -> None:
    async with write_tx(web_env.sm) as s:
        await s.execute(update(Node).where(Node.id == world.node_id).values(status="removed"))
    (row_id,) = await add_audit_rows(
        ui.env, [{"entity_type": "node", "entity_id": world.node_id, "action": "test.rm"}]
    )
    row = row_of((await ui.get("/audit?action=test.rm")).text, row_id)
    assert "<a " not in row
    assert "Сервер №" in text_of(row)


async def test_an_unknown_entity_type_is_shown_escaped_without_a_link(ui: Ui) -> None:
    (row_id,) = await add_audit_rows(
        ui.env, [{"entity_type": XSS, "entity_id": 1, "action": "test.x"}]
    )
    page = (await ui.get("/audit?action=test.x")).text
    assert_escaped(page)
    assert "<a " not in row_of(page, row_id)


async def test_links_are_built_from_the_integer_id_only(ui: Ui, world: World) -> None:
    # a user card exists for this id; the stored text around it must not reach the href
    (row_id,) = await add_audit_rows(
        ui.env,
        [
            {
                "entity_type": "user",
                "entity_id": world.user_ids["alice"],
                "summary": "/users/1?x=<script>",
                "action": "test.href",
            }
        ],
    )
    row = row_of((await ui.get("/audit?action=test.href")).text, row_id)
    assert re.findall(r'href="([^"]*)"', row) == [f"/users/{world.user_ids['alice']}"]


# --- diffs: pretty, masked, escaped ----------------------------------------------------------


async def test_a_diff_is_pretty_printed_json_in_a_details_block(ui: Ui) -> None:
    diff = {"плата": {"to": 30000, "from": 25000}, "display_name": {"from": "A", "to": "Б"}}
    (row_id,) = await add_audit_rows(
        ui.env,
        [
            {
                "diff_json": json.dumps(diff, ensure_ascii=False, separators=(",", ":")),
                "request_id": "0123456789abcdef",
                "action": "test.diff",
            }
        ],
    )
    row = row_of((await ui.get("/audit?action=test.diff")).text, row_id)
    assert "<details" in row
    assert "<summary>Изменения</summary>" in row
    pre = re.search(r'<pre class="sys-diff">(.*?)</pre>', row, flags=re.DOTALL)
    assert pre is not None
    shown = html.unescape(pre.group(1))
    assert json.loads(shown) == diff
    assert '\n  "display_name": {' in shown  # indented
    assert "Б" in shown  # not \u-escaped
    assert shown.index('"display_name"') < shown.index('"плата"')  # sorted keys
    assert "Запрос: 0123456789abcdef" in text_of(row)


async def test_a_row_without_a_diff_has_no_details_block(ui: Ui) -> None:
    (row_id,) = await add_audit_rows(ui.env, [{"action": "test.nodiff", "summary": "x"}])
    assert "<details" not in row_of((await ui.get("/audit?action=test.nodiff")).text, row_id)


async def test_the_diff_is_escaped(ui: Ui) -> None:
    await add_audit_rows(
        ui.env,
        [
            {
                "action": "test.xss",
                "summary": XSS,
                "diff_json": json.dumps({"note": XSS, XSS: "key"}),
                "actor": "cli",
            }
        ],
    )
    page = (await ui.get("/audit?action=test.xss")).text
    assert_escaped(page)
    pre = re.search(r'<pre class="sys-diff">(.*?)</pre>', page, flags=re.DOTALL)
    assert pre is not None
    assert "&lt;script&gt;" in pre.group(1)


async def test_secrets_in_a_stored_row_are_masked_again(ui: Ui) -> None:
    leaky_diff = {
        "notes": f"контакт {LEAKY_HEX}",
        "my_secret_value": "plain-text-value",
        "nested": {"password": "hunter2", "list": [f"ee{LEAKY_HEX}6578616d706c652e636f6d"]},
        "api_auth": "Bearer abcdefghijkl",
    }
    (row_id,) = await add_audit_rows(
        ui.env,
        [
            {
                "action": "test.leak",
                "summary": f"Секрет {LEAKY_HEX} и ссылка ee{LEAKY_HEX}6578616d706c652e636f6d",
                "diff_json": json.dumps(leaky_diff),
                "request_id": LEAKY_HEX,
                "ip": f"bot123456789:{'A' * 35}",
            }
        ],
    )
    page = (await ui.get("/audit?action=test.leak")).text
    row = row_of(page, row_id)
    for needle in (LEAKY_HEX, "hunter2", "plain-text-value", "abcdefghijkl", "A" * 35):
        assert needle not in page
        assert needle not in row
    assert "***" in row


ARGON2_HASH = "$argon2id$v=19$m=65536,t=3,p=2$c29tZXNhbHQ$aGFzaGhhc2hoYXNoaGFzaA"


async def test_a_password_hash_under_an_innocent_key_is_not_shown(ui: Ui) -> None:
    """The audit masker only knows keys and hex; the general redactor runs on top of it."""
    (row_id,) = await add_audit_rows(
        ui.env,
        [
            {
                "action": "test.hash",
                "summary": f"Было {ARGON2_HASH}, пароль=hunter2 password=hunter3",
                "diff_json": json.dumps({"previous": ARGON2_HASH, "list": [ARGON2_HASH]}),
            }
        ],
    )
    page = (await ui.get("/audit?action=test.hash")).text
    row = row_of(page, row_id)
    for needle in ("argon2id", "c29tZXNhbHQ", "hunter3"):
        assert needle not in page
    assert "[REDACTED]" in row
    # the JSON stays valid and keeps its shape
    pre = re.search(r'<pre class="sys-diff">(.*?)</pre>', row, flags=re.DOTALL)
    assert pre is not None
    shown = json.loads(html.unescape(pre.group(1)))
    assert sorted(shown) == ["list", "previous"]
    assert shown["list"] == ["[REDACTED]"]


async def test_the_text_filter_never_makes_the_page_show_a_matched_secret(ui: Ui) -> None:
    """The filter works on the stored text; the page never shows what it matched."""
    await add_audit_rows(ui.env, [{"action": "test.find", "summary": f"x {LEAKY_HEX} y"}])
    page = (await ui.get(f"/audit?action=test.find&q={LEAKY_HEX[:12]}")).text
    assert LEAKY_HEX not in page


async def test_a_huge_diff_is_cut_with_a_note(ui: Ui) -> None:
    from mtpanel.web.routes.audit import MAX_DIFF_CHARS

    big = {"items": [f"значение {i}" for i in range(6000)]}
    (row_id,) = await add_audit_rows(
        ui.env, [{"action": "test.big", "diff_json": json.dumps(big, ensure_ascii=False)}]
    )
    response = await ui.get("/audit?action=test.big")
    row = row_of(response.text, row_id)
    pre = re.search(r'<pre class="sys-diff">(.*?)</pre>', row, flags=re.DOTALL)
    assert pre is not None
    assert len(html.unescape(pre.group(1))) == MAX_DIFF_CHARS
    assert f"Показаны первые {MAX_DIFF_CHARS} символов" in text_of(row)
    assert len(response.text) < 60_000


async def test_a_hundred_big_diffs_keep_the_page_small(ui: Ui) -> None:
    big = json.dumps({"x": "я" * 60_000})
    await add_audit_rows(
        ui.env, [{"action": "test.many", "at": T0 + i, "diff_json": big} for i in range(100)]
    )
    response = await ui.get("/audit?action=test.many")
    assert response.status_code == 200
    assert len(response.content) < 1_500_000


@pytest.mark.parametrize(
    "stored", ["{not json", "plain text", "[1, 2", "null", "[]", "12", '"str"', "{}"]
)
async def test_unusual_diff_text_is_shown_without_breaking_the_page(ui: Ui, stored: str) -> None:
    (row_id,) = await add_audit_rows(ui.env, [{"action": "test.odd", "diff_json": stored}])
    response = await ui.get("/audit?action=test.odd")
    assert response.status_code == 200
    assert "<details" in row_of(response.text, row_id)


async def test_an_invalid_json_diff_is_masked_and_escaped(ui: Ui) -> None:
    await add_audit_rows(
        ui.env, [{"action": "test.raw", "diff_json": f"<b>{LEAKY_HEX}</b> password=hunter2 {XSS}"}]
    )
    page = (await ui.get("/audit?action=test.raw")).text
    assert LEAKY_HEX not in page
    assert "hunter2" not in page
    assert_escaped(page)


# --- read-only, access -----------------------------------------------------------------------


async def test_looking_at_the_log_adds_no_audit_row(ui: Ui) -> None:
    await bulk(ui, 3)
    before = await audit_count(ui.env)
    for query in ("", "?action=test", "?q=x", "?page=3", "?date_from=nope"):
        await ui.get("/audit" + query)
    assert await audit_count(ui.env) == before


async def test_the_audit_page_accepts_only_get(ui: Ui) -> None:
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        response = await ui.client.request(method, "/audit", headers={"X-CSRF-Token": ui.csrf})
        assert response.status_code == 405, method
