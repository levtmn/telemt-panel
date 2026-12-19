"""``GET /payments``: the ledger with its filters, paging and escaping."""

from __future__ import annotations

import re
from datetime import timedelta

import pytest

from mtpanel.db.engine import write_tx
from mtpanel.domain import billing
from tests.integration.ui_billing.conftest import (
    XSS,
    XSS_ESCAPED_MARKERS,
    Ui,
    World,
    assert_no_active_content,
    text_of,
)


def rows_of(page: str) -> list[str]:
    """The payment numbers in the order the table lists them."""
    return re.findall(r'<a href="/payments/(\d+)">', page)


async def test_the_ledger_lists_every_payment_newest_first(ui: Ui, world: World) -> None:
    page = (await ui.get("/payments")).text
    ids = [int(i) for i in rows_of(page)]
    assert set(ids) == set(world.payment_ids.values())
    # newest paid_on first: frank (1 day ago), erin (2), alice_new (5), bob (40), alice_old (60)
    assert ids == [
        world.payment_ids["frank"],
        world.payment_ids["voided"],
        world.payment_ids["alice_new"],
        world.payment_ids["bob"],
        world.payment_ids["alice_old"],
    ]
    text = text_of(page)
    assert "1–5 из 5" in text
    assert "Журнал платежей" in text


async def test_the_nav_has_the_payments_entry_in_the_right_place(ui: Ui, world: World) -> None:
    page = (await ui.get("/payments")).text
    nav = re.findall(r'class="nav-link[^"]*" href="([^"]+)"', page)
    assert "/payments" in nav
    assert nav.index("/payments") == nav.index("/traffic") + 1  # order 18, right after Трафик (17)
    assert 'aria-current="page"' in page.split('href="/payments"')[1][:120]


async def test_columns_and_formatting(ui: Ui, world: World) -> None:
    text = text_of((await ui.get("/payments")).text)
    for expected in (
        "Алиса Иванова",
        "alice",
        "800 ₽",
        "300 ₽",
        "5 ₽",
        "Перевод",
        "СБП",
        "Другое",
        "Проведён",
        "Аннулирован",
        "За три месяца",
        "Алиса",
    ):
        assert expected in text, expected
    assert "27.12.2025" in text  # alice_new: today (2026-01-01) minus 5 days


async def test_a_voided_payment_is_struck_through_by_class_not_by_style(
    ui: Ui, world: World
) -> None:
    page = (await ui.get("/payments")).text
    assert page.count('class="billing-voided"') == 1
    assert_no_active_content(page)


async def test_a_deleted_users_payment_has_a_badge_and_no_link(ui: Ui, world: World) -> None:
    page = (await ui.get("/payments")).text
    assert f'href="/users/{world.user_ids["frank"]}"' not in page
    assert "удалён" in text_of(page)
    assert f'href="/users/{world.user_ids["alice"]}"' in page


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        ("status=verified", ["frank", "alice_new", "bob", "alice_old"]),
        ("status=void", ["voided"]),
        ("status=unverified", []),
        ("method=cash", ["alice_old"]),
        ("method=sbp", ["bob"]),
        ("method=card", ["voided"]),
        ("source=admin", ["frank", "voided", "alice_new", "bob", "alice_old"]),
        ("source=bot", []),
        ("q=алиса", ["alice_new", "alice_old"]),
        ("q=ALICE", ["alice_new", "alice_old"]),
        ("q=эрин", ["voided"]),
        ("q=франк", ["frank"]),
        ("from=2025-12-30&to=2025-12-31", ["frank", "voided"]),
        ("from=2025-12-31", ["frank"]),
        ("to=2025-11-10", ["alice_old"]),
        ("to=2025-11-22", ["bob", "alice_old"]),
        ("from=2025-11-22&to=2025-11-22", ["bob"]),
        ("status=verified&method=transfer", ["alice_new"]),
    ],
)
async def test_filters(ui: Ui, world: World, query: str, expected: list[str]) -> None:
    page = (await ui.get(f"/payments?{query}")).text
    assert [int(i) for i in rows_of(page)] == [world.payment_ids[name] for name in expected]


async def test_the_user_filter_and_its_header(ui: Ui, world: World) -> None:
    alice = world.user_ids["alice"]
    page = (await ui.get(f"/payments?user={alice}")).text
    assert [int(i) for i in rows_of(page)] == [
        world.payment_ids["alice_new"],
        world.payment_ids["alice_old"],
    ]
    text = text_of(page)
    assert "Только платежи пользователя: Алиса Иванова (alice)" in text
    assert "показать всех" in text
    assert f'name="user" value="{alice}"' in page  # the filter form keeps the user


async def test_a_user_filter_for_nobody_is_empty_and_named(ui: Ui, world: World) -> None:
    text = text_of((await ui.get("/payments?user=987654")).text)
    assert "пользователь №987654" in text
    assert "По этим условиям платежей нет" in text


async def test_filter_controls_keep_their_values(ui: Ui, world: World) -> None:
    page = (
        await ui.get(
            "/payments?status=void&method=card&source=admin&q=%D1%8D&from=2025-12-01&to=2025-12-31"
        )
    ).text
    assert '<option value="void" selected>' in page
    assert '<option value="card" selected>' in page
    assert '<option value="admin" selected>' in page
    assert 'name="from"' in page
    assert 'value="2025-12-01"' in page
    assert 'value="2025-12-31"' in page
    assert 'value="э"' in page
    assert "Сбросить" in text_of(page)


async def test_the_filter_form_is_a_get_without_a_csrf_token(ui: Ui, world: World) -> None:
    page = (await ui.get("/payments")).text
    form = re.search(r'<form method="get" action="/payments">.*?</form>', page, re.S)
    assert form is not None
    assert "csrf_token" not in form.group(0)


async def test_quick_periods_are_plain_links_for_this_and_the_previous_month(
    ui: Ui, world: World
) -> None:
    page = (await ui.get("/payments")).text
    assert "from=2026-01-01&amp;to=2026-01-01" in page  # this month: 1 Jan .. today
    assert "from=2025-12-01&amp;to=2025-12-31" in page  # the previous month
    assert "from=2025-12-03&amp;to=2026-01-01" in page  # the last 30 days
    this_month = (await ui.get("/payments?from=2026-01-01&to=2026-01-01")).text
    assert rows_of(this_month) == []


@pytest.mark.parametrize(
    "query",
    [
        "status=bogus",
        "method=%00",
        "source=%27+OR+1%3D1",
        "from=garbage",
        "to=2026-99-99",
        "from=0001-01-01",
        "user=abc",
        "user=" + "9" * 40,
        "page=-1",
        "page=abc",
        "page=" + "9" * 30,
        "q=" + "x" * 5000,
        "q=%25",
        "q=_",
        "q=%5C",
    ],
)
async def test_a_hostile_query_string_is_ignored_not_a_500(
    ui: Ui, world: World, query: str
) -> None:
    response = await ui.get(f"/payments?{query}")
    assert response.status_code == 200
    assert_no_active_content(response.text)


async def test_wildcards_in_the_search_are_literal(ui: Ui, world: World) -> None:
    assert rows_of((await ui.get("/payments?q=%25")).text) == []
    assert rows_of((await ui.get("/payments?q=_")).text) == []


async def test_an_inverted_period_is_dropped_with_a_note(ui: Ui, world: World) -> None:
    page = (await ui.get("/payments?from=2026-01-01&to=2025-01-01")).text
    assert "Начало периода позже конца: период не применён." in text_of(page)
    assert len(rows_of(page)) == 5


async def test_an_empty_ledger_says_so(ui: Ui, world: World) -> None:
    text = text_of((await ui.get("/payments?status=rejected")).text)
    assert "По этим условиям платежей нет" in text
    assert "ничего не найдено" in text


async def add_many(ui: Ui, world: World, count: int) -> None:
    async with write_tx(ui.env.sm) as s:
        for i in range(count):
            await billing.record_payment(
                s,
                world.user_ids["alice"],
                amount_minor=100 + i,
                paid_on=world.today - timedelta(days=i % 50),
                actor="admin:1",
                clock=ui.env.clock,
            )


async def test_pagination_walks_every_row_exactly_once(ui: Ui, world: World) -> None:
    await add_many(ui, world, 120)  # 125 payments in total
    seen: list[str] = []
    for page_no in (1, 2, 3):
        page = (await ui.get(f"/payments?page={page_no}")).text
        rows = rows_of(page)
        assert len(rows) == (50 if page_no < 3 else 25)
        seen.extend(rows)
    assert len(seen) == len(set(seen)) == 125
    first = text_of((await ui.get("/payments")).text)
    assert "1–50 из 125" in first
    last = text_of((await ui.get("/payments?page=3")).text)
    assert "101–125 из 125" in last


async def test_a_page_beyond_the_end_shows_the_last_page(ui: Ui, world: World) -> None:
    await add_many(ui, world, 60)
    page = (await ui.get("/payments?page=99")).text
    assert len(rows_of(page)) == 15  # 65 in total: the last page holds 15
    assert 'aria-current="page"' in page


async def test_pager_links_keep_the_filters(ui: Ui, world: World) -> None:
    await add_many(ui, world, 60)
    page = (await ui.get("/payments?status=verified&page=1")).text
    assert "status=verified&amp;page=2" in page


async def test_markup_in_user_names_and_notes_is_escaped(ui: Ui, world: World) -> None:
    from sqlalchemy import select

    from mtpanel.db.models import Payment, User

    async with write_tx(ui.env.sm) as s:
        user = (await s.scalars(select(User).where(User.username == "alice"))).one()
        user.display_name = XSS
        payment = (
            await s.scalars(select(Payment).where(Payment.id == world.payment_ids["alice_new"]))
        ).one()
        payment.payer_note = XSS
        payment.comment = XSS
    page = (await ui.get("/payments")).text
    assert_no_active_content(page)
    for marker in XSS_ESCAPED_MARKERS:
        assert marker not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    search = (await ui.get("/payments?q=%3Cscript%3E")).text
    assert_no_active_content(search)
    assert "&lt;script&gt;" in search  # the search box echoes the query escaped
