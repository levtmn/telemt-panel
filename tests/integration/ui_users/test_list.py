"""``GET /users``: the list, search, filters, sorting, paging, chips and query counts."""

from __future__ import annotations

import html
import re
from datetime import timedelta
from urllib.parse import quote

import pytest
from sqlalchemy.ext.asyncio import AsyncEngine

from mtpanel.db.engine import write_tx
from mtpanel.domain import plans, users
from mtpanel.timeutil import today_msk
from mtpanel.web.routes import users as users_routes
from tests.integration.ui_users.conftest import (
    ALL_SECRETS,
    XSS,
    Ui,
    World,
    list_usernames,
    text_of,
)
from tests.unit.test_domain_support import QueryCounter, bulk_create_users
from tests.unit.test_web_harness import WebEnv

CHIP_RE = re.compile(
    r'<a class="users-chip [^"]*" href="([^"]*)"[^>]*>\s*'
    r'<span class="users-chip-count">(\d+)</span>\s*'
    r'<span class="users-chip-label">([^<]*)</span>'
)


def found_count(page: str) -> int:
    match = re.search(r"Найдено: (\d+)", text_of(page))
    assert match is not None, "no result counter on the page"
    return int(match.group(1))


def chips(page: str) -> dict[str, tuple[str, int]]:
    return {
        label: (html.unescape(href), int(count)) for href, count, label in CHIP_RE.findall(page)
    }


async def names(ui: Ui, query: str = "") -> list[str]:
    response = await ui.get(f"/users{query}")
    assert response.status_code == 200, response.text[:500]
    return list_usernames(response.text)


# --- the basic list -----------------------------------------------------------------------------


async def test_the_list_shows_live_users_sorted_by_login_and_hides_deleted_ones(
    ui: Ui, world: World
) -> None:
    response = await ui.get("/users")
    assert response.status_code == 200
    assert list_usernames(response.text) == ["alice", "bob", "carol", "dave", "erin", "frank"]
    assert "Алиса Иванова" in response.text
    assert "grace" not in response.text  # deleted


async def test_the_nav_has_the_users_entry_and_it_is_active(ui: Ui, world: World) -> None:
    page = (await ui.get("/users")).text
    assert re.search(r'<a class="nav-link active" href="/users"', page)
    items = {item.href: item for item in ui.env.app.state.nav}
    assert items["/users"].label_ru == "Пользователи"
    assert items["/users"].order == 10


async def test_the_columns_and_the_honest_devices_placeholder(ui: Ui, world: World) -> None:
    page = (await ui.get("/users")).text
    text = text_of(page)
    for heading in ("Пользователь", "Тариф", "Срок", "Статус", "Категория", "Устройств сейчас"):
        assert heading in text
    assert 'title="В этом списке колонка не заполняется' in page
    # every row has a dash in the "devices now" cell: no invented numbers
    assert (
        page.count(
            'data-label="Устройств сейчас" class="users-col-extra text-body-secondary">—</td>'
        )
        == 6
    )
    assert "в этом списке колонка не заполняется, числа смотрите в разделе" in text
    assert "следующий этап" not in text
    assert 'href="/devices"' in page


async def test_a_row_shows_plan_devices_expiry_badge_status_and_category(
    ui: Ui, world: World
) -> None:
    page = (await ui.get("/users")).text
    rows = re.findall(r"<tr[^>]*>.*?</tr>", page, flags=re.DOTALL)
    by_name = {re.search(r"users-login mono\">([^<]*)<", r)[1]: text_of(r) for r in rows[1:]}  # type: ignore[index]
    assert "Месяц, 2 устройства" in by_name["alice"]
    assert "31.01.2026" in by_name["alice"]
    assert "осталось 30 дней" in by_name["alice"]
    assert "Активен" in by_name["alice"]
    assert "друзья" in by_name["alice"]
    assert "истёк 12 дней назад" in by_name["bob"]
    assert "Истёк" in by_name["bob"]  # an active user whose term ran out
    assert "сегодня последний день" in by_name["carol"]
    assert "5 устройств, индивидуально" in by_name["carol"]
    assert "осталось 3 дня" in by_name["dave"]
    assert "бессрочно" in by_name["erin"]
    assert "без ограничений" in by_name["erin"]
    assert "Отключён" in by_name["frank"]


async def test_expiry_badges_have_the_documented_colours(ui: Ui, world: World) -> None:
    page = (await ui.get("/users")).text
    assert re.search(r'users-expiry text-bg-danger">истёк 12 дней назад', page)
    assert re.search(r'users-expiry users-expiry-today">сегодня последний день', page)
    assert re.search(r'users-expiry text-bg-warning">осталось 3 дня', page)
    assert re.search(r'users-expiry bg-success-subtle[^"]*">осталось 30 дней', page)
    assert re.search(r'users-expiry bg-secondary-subtle[^"]*">бессрочно', page)


async def test_user_names_link_to_the_card(ui: Ui, world: World) -> None:
    page = (await ui.get("/users")).text
    assert f'href="/users/{world.user_ids["alice"]}"' in page
    assert 'href="/users/new"' in page


async def test_no_secret_is_in_any_list(ui: Ui, world: World) -> None:
    for query in ("", "?status=deleted", "?status=disabled", "?expiry=none", "?q=alice"):
        page = (await ui.get(f"/users{query}")).text
        for secret in ALL_SECRETS:
            assert secret not in page
        assert "tg://" not in page
        assert "t.me/proxy" not in page


async def test_an_empty_installation_shows_the_first_user_prompt(ui: Ui) -> None:
    page = (await ui.get("/users")).text
    assert "Пока нет ни одного пользователя" in page
    assert 'href="/users/new"' in page
    assert list_usernames(page) == []


# --- chips --------------------------------------------------------------------------------------


async def test_chip_counts_come_from_the_domain_summary(ui: Ui, world: World) -> None:
    found = chips((await ui.get("/users")).text)
    assert {label: count for label, (_, count) in found.items()} == {
        "Всего": 6,
        "Действуют": 4,
        "Отключены": 1,
        "Срок истёк": 1,
        "Истекают за 7 дней": 2,
        "Без срока": 1,
    }


async def test_every_chip_leads_to_a_list_with_exactly_its_count(ui: Ui, world: World) -> None:
    found = chips((await ui.get("/users")).text)
    assert len(found) == 6
    for label, (href, count) in found.items():
        page = (await ui.get(href)).text
        if count:
            assert found_count(page) == count, label
            assert len(list_usernames(page)) == count, label
        else:
            assert "никого не найдено" in page, label


ACTIVE_CHIP_RE = re.compile(
    r'<a class="users-chip [^"]*\bactive"[^>]*>\s*<span class="users-chip-count">\d+</span>\s*'
    r'<span class="users-chip-label">([^<]*)</span>'
)


async def test_the_matching_chip_is_marked_active(ui: Ui, world: World) -> None:
    page = (await ui.get("/users?status=disabled")).text
    assert ACTIVE_CHIP_RE.findall(page) == ["Отключены"]
    assert ACTIVE_CHIP_RE.findall((await ui.get("/users")).text) == ["Всего"]
    assert ACTIVE_CHIP_RE.findall((await ui.get("/users?status=active&expiry=7")).text) == [
        "Истекают за 7 дней"
    ]
    # a free-text search is not "the chip's list"
    assert ACTIVE_CHIP_RE.findall((await ui.get("/users?q=a")).text) == []


async def test_chips_keep_the_sort_order(ui: Ui, world: World) -> None:
    found = chips((await ui.get("/users?sort=expiry&dir=desc")).text)
    assert "sort=expiry" in found["Отключены"][0]
    assert "dir=desc" in found["Отключены"][0]
    assert found["Всего"][0] == "/users?sort=expiry&dir=desc"


# --- search -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        ("alice", ["alice"]),
        ("ALICE", ["alice"]),
        ("алиса", ["alice"]),  # Russian, case-insensitive
        ("АЛИСА иванова", ["alice"]),
        ("иванова алиса", []),  # a substring match, not a word match
        ("лиса ива", ["alice"]),
        ("alice@example", ["alice"]),  # e-mail
        ("первая запись", ["alice"]),  # notes
        ("  carol  ", ["carol"]),
        ("%", []),  # LIKE wildcards are literal
        ("_", []),
        ("zzz", []),
    ],
)
async def test_search(ui: Ui, world: World, query: str, expected: list[str]) -> None:
    assert await names(ui, f"?q={quote(query)}") == expected


async def test_search_term_is_echoed_escaped_and_nothing_executes(ui: Ui, world: World) -> None:
    response = await ui.get(f"/users?q={quote(XSS)}")
    assert response.status_code == 200
    assert "<script>alert(1)" not in response.text
    assert "&lt;script&gt;alert(1)" in response.text
    assert "никого не найдено" in response.text


async def test_search_is_clamped_to_100_characters(ui: Ui, world: World) -> None:
    response = await ui.get(f"/users?q={'a' * 5000}")
    assert response.status_code == 200
    value = re.search(r'id="flt-q" name="q"[^>]*value="([^"]*)"', response.text)
    assert value is not None
    assert len(value[1]) == 100


async def test_search_ignores_control_characters(ui: Ui, world: World) -> None:
    assert await names(ui, "?q=al%00ice%0A") == ["alice"]


# --- filters ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        ("?status=active", ["alice", "bob", "carol", "dave", "erin"]),
        ("?status=disabled", ["frank"]),
        ("?status=deleted", ["grace"]),
        ("?status=", ["alice", "bob", "carol", "dave", "erin", "frank"]),
        ("?category=друзья", ["alice", "dave"]),
        ("?category=ДРУЗЬЯ", ["alice", "dave"]),
        ("?category=нет-такой", []),
        ("?expiry=expired", ["bob"]),
        ("?expiry=valid", ["alice", "carol", "dave", "erin", "frank"]),
        ("?expiry=7", ["carol", "dave"]),
        ("?expiry=30", ["alice", "carol", "dave"]),
        ("?expiry=none", ["erin"]),
        ("?status=active&expiry=7", ["carol", "dave"]),
        ("?status=disabled&expiry=none", []),
        ("?category=друзья&expiry=7", ["dave"]),
        ("?q=в&status=active&category=друзья", ["alice", "dave"]),
    ],
)
async def test_filters(ui: Ui, world: World, query: str, expected: list[str]) -> None:
    assert await names(ui, query) == expected


async def test_plan_filter(ui: Ui, world: World) -> None:
    assert await names(ui, f"?plan={world.plan_ids['m3d3']}") == ["carol"]
    assert await names(ui, f"?plan={world.plan_ids['free']}") == ["erin"]
    assert await names(ui, f"?plan={world.plan_ids['m1d2']}") == ["alice", "bob", "dave", "frank"]
    assert await names(ui, "?plan=987654") == []


async def test_deleted_users_are_an_archive_without_cards(ui: Ui, world: World) -> None:
    page = (await ui.get("/users?status=deleted")).text
    assert list_usernames(page) == ["grace"]
    assert "Удалённые пользователи хранятся как архив" in page
    assert f'href="/users/{world.user_ids["grace"]}"' not in page
    assert "Удалён" in text_of(page)


async def test_filter_selects_keep_their_values_and_reset_link_shows(ui: Ui, world: World) -> None:
    page = (await ui.get("/users?status=disabled&expiry=7&category=друзья&sort=plan&dir=desc")).text
    assert re.search(r'<option value="disabled" selected>', page)
    assert re.search(r'<option value="7" selected>', page)
    assert re.search(r'<option value="друзья" selected>', page)
    assert re.search(r'<option value="plan" selected>', page)
    assert re.search(r'<option value="desc" selected>', page)
    assert 'href="/users">Сбросить</a>' in page
    assert 'href="/users">Сбросить</a>' not in (await ui.get("/users")).text


async def test_filter_by_an_unknown_category_still_shows_it_selected(ui: Ui, world: World) -> None:
    page = (await ui.get(f"/users?category={quote('<b>x</b>')}")).text
    assert "<b>x</b>" not in page
    assert '<option value="&lt;b&gt;x&lt;/b&gt;" selected>' in page


async def test_no_match_shows_an_empty_state_with_a_reset_button(ui: Ui, world: World) -> None:
    page = (await ui.get("/users?q=zzz")).text
    assert "По вашему запросу никого не найдено" in page
    assert "Сбросить фильтры" in page
    assert "<table" not in page


# --- sorting ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        ("?sort=username", ["alice", "bob", "carol", "dave", "erin", "frank"]),
        ("?sort=username&dir=desc", ["frank", "erin", "dave", "carol", "bob", "alice"]),
        # display names: Алиса, Боб, Грейс(deleted), Дэйв, Кэрол, Франк, Эрин
        ("?sort=name", ["alice", "bob", "dave", "carol", "frank", "erin"]),
        ("?sort=name&dir=desc", ["erin", "frank", "carol", "dave", "bob", "alice"]),
        # no expiry sorts last when ascending
        ("?sort=expiry", ["bob", "carol", "dave", "alice", "frank", "erin"]),
        ("?sort=expiry&dir=desc", ["erin", "frank", "alice", "dave", "carol", "bob"]),
        ("?sort=created", ["alice", "bob", "carol", "dave", "erin", "frank"]),
        ("?sort=created&dir=desc", ["frank", "erin", "dave", "carol", "bob", "alice"]),
    ],
)
async def test_sorting(ui: Ui, world: World, query: str, expected: list[str]) -> None:
    assert await names(ui, query) == expected


async def test_sort_by_plan_name(ui: Ui, world: World) -> None:
    # "3 месяца, 3 устройства" < "Бесплатный" < "Месяц, 2 устройства"
    asc = await names(ui, "?sort=plan")
    assert asc[0] == "carol"
    assert asc[1] == "erin"
    assert set(asc[2:]) == {"alice", "bob", "dave", "frank"}
    assert (await names(ui, "?sort=plan&dir=desc"))[-1] == "carol"


@pytest.mark.parametrize(
    "query",
    [
        "?sort=password",
        "?sort=username%3BDROP%20TABLE%20users",
        "?sort=",
        "?sort=display_name",  # a domain key, not a URL key
        "?sort=EXPIRY",
        "?dir=sideways",
        "?dir=DESC",
        "?sort[]=expiry",
        "?sort=expiry&sort=username",  # the last value wins
    ],
)
async def test_unknown_sort_values_fall_back_to_the_default(
    ui: Ui, world: World, query: str
) -> None:
    response = await ui.get(f"/users{query}")
    assert response.status_code == 200
    assert list_usernames(response.text) == ["alice", "bob", "carol", "dave", "erin", "frank"]


async def test_header_links_toggle_the_direction_and_keep_filters(ui: Ui, world: World) -> None:
    page = (await ui.get("/users?sort=expiry&status=active&page=1")).text
    expiry_link = re.search(r'<a href="([^"]*)">Срок ▲</a>', page)
    assert expiry_link is not None
    href = html.unescape(expiry_link[1])
    assert "sort=expiry" in href
    assert "dir=desc" in href
    assert "status=active" in href
    assert "page=" not in href  # a new order starts on the first page
    plan_link = re.search(r'<a href="([^"]*)">Тариф</a>', page)
    assert plan_link is not None
    assert "dir=asc" in html.unescape(plan_link[1])
    desc_page = (await ui.get("/users?sort=expiry&dir=desc")).text
    assert "Срок ▼" in desc_page


# --- paging -------------------------------------------------------------------------------------


async def add_bulk(env: WebEnv, count: int) -> None:
    async with write_tx(env.sm) as s:
        plan = await plans.create_plan(
            s,
            actor="cli",
            code="bulk",
            name="Массовый",
            kind="paid",
            devices=2,
            period_unit="month",
            period_count=1,
            clock=env.clock,
        )
        await bulk_create_users(s, count, plan_id=plan.id, now=env.clock.now())


def page_links(page: str) -> list[str]:
    return [html.unescape(h) for h in re.findall(r'<a class="page-link" href="([^"]*)"', page)]


async def test_paging_50_per_page_with_stable_order(ui: Ui) -> None:
    await add_bulk(ui.env, 120)
    seen: list[str] = []
    for number in (1, 2, 3):
        response = await ui.get(f"/users?page={number}")
        got = list_usernames(response.text)
        assert len(got) == (50 if number < 3 else 20)
        seen += got
    assert len(seen) == len(set(seen)) == 120
    assert seen == sorted(seen)
    first = (await ui.get("/users")).text
    assert found_count(first) == 120
    assert "Показаны 1–50" in text_of(first)
    assert "Показаны 101–120" in text_of((await ui.get("/users?page=3")).text)


async def test_pagination_links_keep_the_filters(ui: Ui) -> None:
    await add_bulk(ui.env, 120)
    page = (await ui.get("/users?q=user&sort=username&dir=desc")).text
    links = page_links(page)
    assert links
    assert all("q=user" in link and "dir=desc" in link for link in links)
    assert any("page=2" in link for link in links)


@pytest.mark.parametrize("raw", ["0", "-1", "abc", "1.5", "", "9" * 30, "%00", "1e3"])
async def test_garbage_page_numbers_show_the_first_page(ui: Ui, raw: str) -> None:
    await add_bulk(ui.env, 60)
    response = await ui.get(f"/users?page={raw}")
    assert response.status_code == 200
    assert list_usernames(response.text)[0] == "user00000"


@pytest.mark.parametrize("raw", ["3", "999", "999999", "100000"])
async def test_a_page_beyond_the_end_shows_the_last_page(ui: Ui, raw: str) -> None:
    await add_bulk(ui.env, 60)
    response = await ui.get(f"/users?page={raw}")
    assert response.status_code == 200
    assert list_usernames(response.text)[-1] == "user00059"
    assert 'aria-current="page">2</a>' in response.text


async def test_the_query_string_is_validated_against_hostile_values(ui: Ui, world: World) -> None:
    hostile = [
        "plan=abc",
        "plan=99999999999999999999999",
        "plan=-1",
        "plan=0",
        "plan=1;DROP",
        "status=<script>",
        "status=active&status=deleted",
        "expiry=drop",
        "expiry=-5",
        f"category={'я' * 500}",
        "category=%00%01%02",
        "q[]=1",
        "page=1&page=2",
        "x=1",
    ]
    for query in hostile:
        response = await ui.get(f"/users?{query}")
        assert response.status_code == 200, query
        assert "<script>" not in response.text, query


# --- the "no expiry" filter ---------------------------------------------------------------------


async def seed_no_expiry(env: WebEnv, world: World, count: int) -> None:
    async with write_tx(env.sm) as s:
        for index in range(count):
            await users.create_user(
                s,
                actor="cli",
                username=f"open{index:02d}",
                display_name=f"Бессрочный {chr(ord('Я') - index)}",
                plan_id=world.plan_ids["free"],
                category="клуб" if index % 2 == 0 else None,
                clock=env.clock,
            )


@pytest.mark.parametrize("chunk", [1000, 2, 3])
async def test_no_expiry_filter_paging_sorting_and_search(
    ui: Ui, world: World, monkeypatch: pytest.MonkeyPatch, chunk: int
) -> None:
    monkeypatch.setattr(users_routes, "_SCAN_CHUNK", chunk)
    monkeypatch.setattr(users_routes, "PAGE_SIZE", 4)
    await seed_no_expiry(ui.env, world, 9)
    everyone = ["erin"] + [f"open{i:02d}" for i in range(9)]
    assert await names(ui, "?expiry=none&page=1") == sorted(everyone)[:4]
    assert await names(ui, "?expiry=none&page=3") == sorted(everyone)[8:]
    assert (
        await names(ui, "?expiry=none&sort=username&dir=desc&page=1")
        == sorted(everyone, reverse=True)[:4]
    )
    # by display name: "Бессрочный Я" ... "Бессрочный Р" sort ascending from open08 to open00
    by_name = await names(ui, "?expiry=none&sort=name&page=1")
    assert by_name == ["open08", "open07", "open06", "open05"]
    assert await names(ui, "?expiry=none&category=клуб&sort=username&page=1") == [
        "open00",
        "open02",
        "open04",
        "open06",
    ]
    assert await names(ui, "?expiry=none&q=open03") == ["open03"]
    assert found_count((await ui.get("/users?expiry=none")).text) == 10
    # a page past the end clamps to the last page
    assert await names(ui, "?expiry=none&page=50") == sorted(everyone)[8:]
    # disabled users without expiry are listed too, deleted ones are not
    assert await names(ui, "?expiry=none&status=disabled") == []


async def test_no_expiry_filter_with_zero_matches(ui: Ui, world: World) -> None:
    async with write_tx(ui.env.sm) as s:
        await users.set_expiry(
            s,
            world.user_ids["erin"],
            actor="cli",
            expires_on=today_msk(ui.env.clock) + timedelta(days=5),
            clock=ui.env.clock,
        )
    page = (await ui.get("/users?expiry=none")).text
    assert "никого не найдено" in page


# --- user-controlled text -----------------------------------------------------------------------


async def test_user_controlled_text_is_escaped_in_the_list(ui: Ui, world: World) -> None:
    async with write_tx(ui.env.sm) as s:
        plan = await plans.create_plan(
            s,
            actor="cli",
            code="xss",
            name=f"План {XSS}",
            kind="paid",
            devices=1,
            period_unit="day",
            period_count=5,
            clock=ui.env.clock,
        )
        await users.create_user(
            s,
            actor="cli",
            username="mallory",
            display_name=XSS,
            plan_id=plan.id,
            category=XSS[:60],
            notes=XSS,
            clock=ui.env.clock,
        )
    for query in ("", "?q=mallory", f"?plan={plan.id}"):
        page = (await ui.get(f"/users{query}")).text
        assert "<script>alert(1)" not in page
        assert "<img src=x" not in page
        assert "mallory" in page
        assert "&lt;script&gt;alert(1)" in page


async def test_long_names_do_not_break_the_page(ui: Ui, world: World) -> None:
    long_name = "Очень" + "длинноеимя" * 18
    async with write_tx(ui.env.sm) as s:
        await users.update_user(
            s, world.user_ids["alice"], actor="cli", display_name=long_name, clock=ui.env.clock
        )
    page = (await ui.get("/users")).text
    assert long_name in page


# --- cost ---------------------------------------------------------------------------------------


async def test_the_list_of_1000_users_uses_a_bounded_number_of_queries(
    ui: Ui, engine: AsyncEngine
) -> None:
    await add_bulk(ui.env, 40)
    with QueryCounter(engine) as small:
        assert (await ui.get("/users?sort=expiry")).status_code == 200
    await add_bulk_more(ui.env, 960)
    with QueryCounter(engine) as large:
        response = await ui.get("/users?sort=expiry")
    assert response.status_code == 200
    assert found_count(response.text) == 1000
    assert len(list_usernames(response.text)) == 50
    assert len(large.statements) == len(small.statements)
    assert len(large.selects) <= 12, large.selects


async def add_bulk_more(env: WebEnv, count: int) -> None:
    async with write_tx(env.sm) as s:
        from sqlalchemy import select

        from mtpanel.db.models import Plan

        plan_id = (await s.execute(select(Plan.id).where(Plan.code == "bulk"))).scalar_one()
        await bulk_create_users(s, count, plan_id=plan_id, now=env.clock.now(), start=40)


async def test_search_filters_and_the_no_expiry_scan_are_bounded_too(
    ui: Ui, engine: AsyncEngine
) -> None:
    await add_bulk(ui.env, 1000)
    for query in ("?q=пользователь", "?status=active&expiry=7", "?expiry=none", "?page=7"):
        with QueryCounter(engine) as counter:
            assert (await ui.get(f"/users{query}")).status_code == 200
        assert len(counter.selects) <= 16, (query, counter.selects)
