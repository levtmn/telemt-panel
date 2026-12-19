"""``domain.users``: listing, search, filters, sorting, paging, counts and query counts."""

from __future__ import annotations

import dataclasses
from datetime import date

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import Plan, User
from mtpanel.domain import users
from mtpanel.domain.errors import ValidationError
from mtpanel.timeutil import expiry_ts
from tests.unit.test_domain_support import (
    ACTOR,
    START,
    QueryCounter,
    bulk_create_users,
    make_plan,
    make_user,
)

SessionMaker = async_sessionmaker[AsyncSession]
NOW = int(START.timestamp())
SECRET_FRAGMENT = "1" * 32  # the system user's secret; no listed value may contain 32 such digits


@dataclasses.dataclass
class Data:
    paid: Plan
    free: Plan
    by_name: dict[str, User]

    def ids(self, *names: str) -> set[int]:
        return {self.by_name[name].id for name in names}


@pytest.fixture
async def data(session: AsyncSession) -> Data:
    paid = await make_plan(session, code="paid", name="Платный", devices=3)
    free = await make_plan(
        session,
        code="free",
        name="Бесплатный",
        kind="free",
        devices=None,
        period_unit=None,
        period_count=None,
        price_minor=0,
    )
    spec: list[tuple[str, dict[str, object], Plan]] = [
        (
            "alice",
            {
                "display_name": "Алиса Иванова",
                "email": "alice@example.com",
                "category": "друзья",
                "expires_on": date(2026, 10, 7),
            },
            paid,
        ),
        (
            "bob",
            {
                "display_name": "Боб",
                "notes": "snake_case",
                "category": "Работа",
                "expires_on": date(2026, 10, 6),
            },
            paid,
        ),
        (
            "carol",
            {"display_name": "Carol Smith", "email": "carol@example.org"},
            free,
        ),
        (
            "dave",
            {
                "display_name": "Дмитрий",
                "notes": "snakeXcase",
                "category": "работа",
                "devices_override": 1,
                "expires_on": date(2026, 10, 14),
            },
            paid,
        ),
        (
            "erin",
            {
                "display_name": "Erin 100% Иван",
                "category": "семья",
                "expires_on": date(2026, 10, 15),
            },
            paid,
        ),
        (
            "frank",
            {
                "display_name": "Frank 1000 Иван",
                "email": "frank@example.com",
                "notes": "C:\\path",
                "expires_on": date(2026, 12, 1),
            },
            paid,
        ),
        ("grace", {"display_name": "Grace", "expires_on": date(2026, 10, 9)}, paid),
        (
            "heidi",
            {"display_name": "Heidi", "category": "друзья", "expires_on": date(2026, 11, 30)},
            paid,
        ),
    ]
    by_name: dict[str, User] = {}
    for name, fields, plan in spec:
        by_name[name] = await make_user(session, plan, name, **fields)
    await users.set_status(session, by_name["frank"].id, actor=ACTOR, status="disabled")
    await users.soft_delete_user(session, by_name["grace"].id, actor=ACTOR)
    # a system user: never listed, never counted
    session.add(
        User(
            username="_probe",
            display_name="probe",
            is_system=True,
            status="active",
            plan_id=None,
            secret="1" * 32,
            rev=1,
            expiry_nonstandard=False,
            notify_email=False,
            notify_telegram=False,
            created_at=1,
            updated_at=1,
        )
    )
    await session.flush()
    return Data(paid=paid, free=free, by_name=by_name)


async def names(session: AsyncSession, **kwargs: object) -> list[str]:
    params: dict[str, object] = {"now": NOW}
    params.update(kwargs)
    page = await users.list_users(session, **params)  # type: ignore[arg-type]
    return [row.username for row in page.items]


# --- the default listing --------------------------------------------------------------------


async def test_default_listing_hides_deleted_and_system_users(
    session: AsyncSession, data: Data
) -> None:
    page = await users.list_users(session, now=NOW)
    assert [row.username for row in page.items] == [
        "alice",
        "bob",
        "carol",
        "dave",
        "erin",
        "frank",
        "heidi",
    ]
    assert page.total == 7
    assert (page.limit, page.offset) == (50, 0)


async def test_rows_carry_plan_data_expiry_info_and_never_the_secret(
    session: AsyncSession, data: Data
) -> None:
    rows = {row.username: row for row in (await users.list_users(session, now=NOW)).items}
    alice, bob, carol, dave = rows["alice"], rows["bob"], rows["carol"], rows["dave"]
    assert (alice.plan_name, alice.plan_kind, alice.plan_code, alice.plan_devices) == (
        "Платный",
        "paid",
        "paid",
        3,
    )
    assert alice.allowed_devices == 3
    assert (alice.days_left, alice.expired) == (0, False)  # expires today at 23:59
    assert (bob.days_left, bob.expired) == (-1, True)
    assert (carol.days_left, carol.expired, carol.expires_at) == (None, False, None)
    assert (carol.plan_kind, carol.plan_devices, carol.allowed_devices) == ("free", None, None)
    assert (dave.devices_override, dave.plan_devices, dave.allowed_devices) == (1, 3, 1)
    assert rows["erin"].days_left == 8
    assert rows["frank"].status == "disabled"
    assert rows["frank"].disabled_reason == "admin"
    assert alice.rev == 1
    assert not any("secret" in field.name for field in dataclasses.fields(users.UserRow))
    for row in rows.values():
        assert not any(SECRET_FRAGMENT in str(value) for value in dataclasses.astuple(row))


async def test_days_left_uses_moscow_calendar_days_not_24h_periods(
    session: AsyncSession, data: Data
) -> None:
    late = expiry_ts(date(2026, 10, 6)) + 1  # 2026-10-06 23:59:01 MSK, one second after bob's cut
    page = await users.list_users(session, now=late)
    rows = {row.username: row for row in page.items}
    assert rows["bob"].expired is True
    assert rows["bob"].days_left == 0  # still "0 days": the Moscow date is still 6 October
    assert rows["alice"].days_left == 1


async def test_listing_status_filters(session: AsyncSession, data: Data) -> None:
    assert await names(session, status="disabled") == ["frank"]
    assert await names(session, status="deleted") == ["grace"]
    assert await names(session, status="active") == [
        "alice",
        "bob",
        "carol",
        "dave",
        "erin",
        "heidi",
    ]
    with pytest.raises(ValidationError) as err:
        await users.list_users(session, status="banned", now=NOW)
    assert err.value.field == "status"


async def test_listing_plan_and_category_filters(session: AsyncSession, data: Data) -> None:
    assert await names(session, plan_id=data.free.id) == ["carol"]
    assert await names(session, plan_id=data.paid.id) == [
        "alice",
        "bob",
        "dave",
        "erin",
        "frank",
        "heidi",
    ]
    assert await names(session, plan_id=9999) == []
    assert await names(session, category="друзья") == ["alice", "heidi"]
    assert await names(session, category="  РАБОТА ") == ["bob", "dave"]  # case-insensitive
    assert await names(session, category="нет такой") == []


async def test_listing_expired_filter(session: AsyncSession, data: Data) -> None:
    assert await names(session, expired=True) == ["bob"]
    assert await names(session, expired=False) == [
        "alice",
        "carol",
        "dave",
        "erin",
        "frank",
        "heidi",
    ]
    # at the cut itself (23:59:00 MSK) the user is expired; one second before, not yet
    cut = expiry_ts(date(2026, 10, 7))
    assert await names(session, expired=True, now=cut) == ["alice", "bob"]
    assert await names(session, expired=True, now=cut - 1) == ["bob"]


async def test_listing_expiring_within_days_filter(session: AsyncSession, data: Data) -> None:
    assert await names(session, expiring_within_days=0) == ["alice"]
    assert await names(session, expiring_within_days=6) == ["alice"]
    assert await names(session, expiring_within_days=7) == ["alice", "dave"]  # 14 Oct is day 7
    assert await names(session, expiring_within_days=8) == ["alice", "dave", "erin"]
    assert await names(session, expiring_within_days=365) == [
        "alice",
        "dave",
        "erin",
        "frank",
        "heidi",
    ]
    # an already expired user is not "expiring"
    assert "bob" not in await names(session, expiring_within_days=365)
    assert await names(session, expiring_within_days=7, status="disabled") == []
    for bad in (-1, 3651):
        with pytest.raises(ValidationError):
            await users.list_users(session, expiring_within_days=bad, now=NOW)


async def test_over_devices_is_accepted_and_ignored(session: AsyncSession, data: Data) -> None:
    baseline = await names(session)
    assert await names(session, over_devices=True) == baseline
    assert await names(session, over_devices=False) == baseline


async def test_filters_combine_with_and(session: AsyncSession, data: Data) -> None:
    assert await names(session, q="иван", plan_id=data.paid.id, status="active") == [
        "alice",
        "erin",
    ]
    assert await names(session, category="друзья", expiring_within_days=30) == ["alice"]
    assert await names(session, category="друзья", expired=False, q="heidi") == ["heidi"]


# --- search ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        ("alice", ["alice"]),  # user name and e-mail both match: still one row
        ("ALICE", ["alice"]),
        ("  alice  ", ["alice"]),
        ("smith", ["carol"]),
        ("SMITH", ["carol"]),
        ("example.org", ["carol"]),
        ("EXAMPLE.ORG", ["carol"]),
        ("example.com", ["alice", "frank"]),
        ("иван", ["alice", "erin", "frank"]),  # Cyrillic, case-insensitive both ways
        ("ИВАН", ["alice", "erin", "frank"]),
        ("Иван", ["alice", "erin", "frank"]),
        ("дмитр", ["dave"]),
        ("ДМИТРИЙ", ["dave"]),
        ("path", ["frank"]),
        ("snake", ["bob", "dave"]),
        ("", ["alice", "bob", "carol", "dave", "erin", "frank", "heidi"]),
        ("   ", ["alice", "bob", "carol", "dave", "erin", "frank", "heidi"]),
        ("nothing like this", []),
        ("' OR 1=1 --", []),
        ('"; DROP TABLE users; --', []),
        ("grace", []),  # deleted users are not listed
        ("_probe", []),  # neither are system users
    ],
)
async def test_search(session: AsyncSession, data: Data, query: str, expected: list[str]) -> None:
    assert await names(session, q=query) == expected


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        ("%", ["erin"]),  # only "100%" contains a literal percent sign
        ("100%", ["erin"]),
        ("_", ["bob"]),  # only "snake_case" has an underscore
        ("snake_case", ["bob"]),  # "_" is not a wildcard: "snakeXcase" must not match
        ("snakeXcase", ["dave"]),
        ("\\", ["frank"]),  # a literal backslash
        ("C:\\path", ["frank"]),
        ("10", ["erin", "frank"]),
        ("1000", ["frank"]),
        ("%%", []),
        ("a%e", []),  # '%' is not "anything"
        ("a_i", []),  # '_' is not "any character"
        ("\\%", []),
    ],
)
async def test_search_treats_like_wildcards_literally(
    session: AsyncSession, data: Data, query: str, expected: list[str]
) -> None:
    assert await names(session, q=query) == expected


async def test_search_counts_each_user_once_in_the_total(session: AsyncSession, data: Data) -> None:
    page = await users.list_users(session, q="alice", now=NOW)
    assert page.total == 1
    page = await users.list_users(session, q="example", now=NOW)
    assert page.total == 3  # alice, carol, frank: never doubled by matching in two columns


async def test_search_query_is_bounded(session: AsyncSession, data: Data) -> None:
    with pytest.raises(ValidationError) as err:
        await users.list_users(session, q="x" * 201, now=NOW)
    assert err.value.field == "q"
    await users.list_users(session, q="x" * 200, now=NOW)


# --- sorting --------------------------------------------------------------------------------


async def test_sort_by_username_both_ways(session: AsyncSession, data: Data) -> None:
    assert await names(session, sort="username") == [
        "alice",
        "bob",
        "carol",
        "dave",
        "erin",
        "frank",
        "heidi",
    ]
    assert await names(session, sort="username", desc=True) == [
        "heidi",
        "frank",
        "erin",
        "dave",
        "carol",
        "bob",
        "alice",
    ]


async def test_username_sort_ignores_case(session: AsyncSession, data: Data) -> None:
    await make_user(session, data.paid, "Bruno")
    listed = await names(session, sort="username")
    assert listed.index("bob") < listed.index("Bruno") < listed.index("carol")


async def test_sort_by_display_name_folds_cyrillic_case(session: AsyncSession, data: Data) -> None:
    await make_user(session, data.paid, "zed", display_name="алла")  # lowercase Cyrillic
    listed = await users.list_users(session, sort="display_name", now=NOW)
    folded = [row.display_name.casefold() for row in listed.items]
    assert folded == sorted(folded)
    assert [row.username for row in listed.items].index("zed") < [
        row.username for row in listed.items
    ].index("bob")


async def test_sort_by_expiry_puts_no_expiry_last_ascending_and_first_descending(
    session: AsyncSession, data: Data
) -> None:
    assert await names(session, sort="expires_at") == [
        "bob",
        "alice",
        "dave",
        "erin",
        "heidi",
        "frank",
        "carol",
    ]
    assert await names(session, sort="expires_at", desc=True) == [
        "carol",
        "frank",
        "heidi",
        "erin",
        "dave",
        "alice",
        "bob",
    ]


async def test_sort_by_devices_treats_no_limit_as_infinite(
    session: AsyncSession, data: Data
) -> None:
    ascending = await names(session, sort="devices")
    assert ascending[0] == "dave"  # override 1
    assert ascending[-1] == "carol"  # no limit
    assert await names(session, sort="devices", desc=True) == [
        "carol",
        "heidi",
        "frank",
        "erin",
        "bob",
        "alice",
        "dave",
    ]


async def test_sort_by_plan_status_category_created_at_and_id(
    session: AsyncSession, data: Data
) -> None:
    by_plan = (await users.list_users(session, sort="plan", now=NOW)).items
    plan_names = [row.plan_name for row in by_plan]
    assert plan_names == ["Бесплатный", *["Платный"] * 6]
    by_status = await names(session, sort="status")
    assert by_status[-1] == "frank"  # 'disabled' sorts after 'active'
    by_category = (await users.list_users(session, sort="category", now=NOW)).items
    keys = [(row.category or "").casefold() for row in by_category]
    assert keys == sorted(keys)
    by_id = await names(session, sort="id")
    assert by_id == ["alice", "bob", "carol", "dave", "erin", "frank", "heidi"]
    # everyone was created at the same instant: the id breaks the tie, in the sort direction
    assert await names(session, sort="created_at") == by_id
    assert await names(session, sort="created_at", desc=True) == by_id[::-1]


async def test_unknown_sort_key_is_refused(session: AsyncSession, data: Data) -> None:
    with pytest.raises(ValidationError) as err:
        await users.list_users(session, sort="password", now=NOW)
    assert err.value.field == "sort"


@pytest.mark.parametrize("key", users.SORT_KEYS)
async def test_every_sort_key_works_in_both_directions(
    session: AsyncSession, data: Data, key: str
) -> None:
    ascending = await names(session, sort=key)
    descending = await names(session, sort=key, desc=True)
    assert sorted(ascending) == sorted(descending) == sorted(await names(session))
    assert len(ascending) == 7


# --- paging ---------------------------------------------------------------------------------


async def test_paging_slices_the_sorted_list_and_keeps_the_total(
    session: AsyncSession, data: Data
) -> None:
    first = await users.list_users(session, limit=3, offset=0, now=NOW)
    second = await users.list_users(session, limit=3, offset=3, now=NOW)
    third = await users.list_users(session, limit=3, offset=6, now=NOW)
    beyond = await users.list_users(session, limit=3, offset=60, now=NOW)
    assert [r.username for r in first.items] == ["alice", "bob", "carol"]
    assert [r.username for r in second.items] == ["dave", "erin", "frank"]
    assert [r.username for r in third.items] == ["heidi"]
    assert beyond.items == []
    assert first.total == second.total == third.total == beyond.total == 7
    assert (second.limit, second.offset) == (3, 3)


@pytest.mark.parametrize(
    ("kwargs", "field"),
    [
        ({"limit": 0}, "limit"),
        ({"limit": -5}, "limit"),
        ({"limit": users.MAX_PAGE_LIMIT + 1}, "limit"),
        ({"offset": -1}, "offset"),
    ],
)
async def test_paging_bounds(
    session: AsyncSession, data: Data, kwargs: dict[str, int], field: str
) -> None:
    with pytest.raises(ValidationError) as err:
        await users.list_users(session, now=NOW, **kwargs)
    assert err.value.field == field
    assert (await users.list_users(session, now=NOW, limit=users.MAX_PAGE_LIMIT)).total == 7


@pytest.mark.parametrize("desc", [False, True])
@pytest.mark.parametrize(
    "sort", ["category", "plan", "status", "created_at", "devices", "expires_at"]
)
async def test_paging_through_a_list_full_of_ties_is_stable_and_complete(
    session: AsyncSession, sort: str, desc: bool
) -> None:
    plan = await make_plan(session)
    await bulk_create_users(session, 120, plan_id=plan.id, now=NOW)  # only 4 categories: many ties
    full = (await users.list_users(session, sort=sort, desc=desc, limit=1000, now=NOW)).items
    seen: list[int] = []
    for offset in range(0, 130, 7):
        page = await users.list_users(
            session, sort=sort, desc=desc, limit=7, offset=offset, now=NOW
        )
        assert page.total == 120
        seen.extend(row.id for row in page.items)
    assert seen == [row.id for row in full]
    assert len(set(seen)) == 120


# --- other readers --------------------------------------------------------------------------


async def test_list_categories(session: AsyncSession, data: Data) -> None:
    found = await users.list_categories(session)
    # distinct (case-sensitive: the admin may want to merge "Работа" and "работа"), no empty
    # value, sorted case-insensitively; the deleted user's and the system user's are not counted
    assert sorted(found) == sorted({"друзья", "Работа", "работа", "семья"})
    assert [c.casefold() for c in found] == sorted(c.casefold() for c in found)
    await users.update_user(session, data.by_name["heidi"].id, actor=ACTOR, category="только-heidi")
    await users.soft_delete_user(session, data.by_name["heidi"].id, actor=ACTOR)
    assert "только-heidi" not in await users.list_categories(session)


async def test_counts_summary(session: AsyncSession, data: Data) -> None:
    counts = await users.counts_summary(session, NOW)
    # alice (today), bob (expired), carol (none), dave, erin, heidi, frank (disabled);
    # grace (deleted) and _probe (system) do not count
    assert counts == {
        "total": 7,
        "active": 5,
        "disabled": 1,
        "expired": 1,
        "expiring_7d": 2,  # alice (today) and dave (14 Oct is day 7)
        "no_expiry": 1,
    }
    assert counts["active"] + counts["disabled"] + counts["expired"] == counts["total"]


async def test_counts_summary_agrees_with_the_list_filters(
    session: AsyncSession, data: Data
) -> None:
    counts = await users.counts_summary(session, NOW)
    assert (
        counts["expiring_7d"]
        == (await users.list_users(session, expiring_within_days=7, status="active", now=NOW)).total
    )
    assert (
        counts["expired"]
        == (await users.list_users(session, expired=True, status="active", now=NOW)).total
    )
    assert counts["disabled"] == (await users.list_users(session, status="disabled", now=NOW)).total
    assert counts["total"] == (await users.list_users(session, now=NOW)).total


async def test_counts_summary_on_an_empty_database(session: AsyncSession) -> None:
    assert await users.counts_summary(session, NOW) == {
        "total": 0,
        "active": 0,
        "disabled": 0,
        "expired": 0,
        "expiring_7d": 0,
        "no_expiry": 0,
    }


async def test_counts_follow_the_clock(session: AsyncSession, data: Data) -> None:
    later = expiry_ts(date(2026, 10, 14)) + 1  # dave's cut has just passed
    counts = await users.counts_summary(session, later)
    assert counts["expired"] == 3  # bob, alice, dave
    assert counts["active"] == 3  # carol, erin, heidi
    assert counts["total"] == 7


# --- efficiency -----------------------------------------------------------------------------


async def test_listing_1000_users_runs_a_bounded_number_of_queries(
    session: AsyncSession, engine: AsyncEngine
) -> None:
    plan = await make_plan(session)
    await bulk_create_users(session, 1000, plan_id=plan.id, now=NOW)

    with QueryCounter(engine) as plain:
        page = await users.list_users(session, now=NOW)
    assert (page.total, len(page.items)) == (1000, 50)
    assert len(plain.selects) == 2  # one for the page, one for the count
    assert plain.writes == []

    with QueryCounter(engine) as everything:
        page = await users.list_users(session, limit=1000, now=NOW)
    assert (page.total, len(page.items)) == (1000, 1000)
    assert len(everything.selects) == 2  # no per-row plan lookups
    assert {row.plan_name for row in page.items} == {plan.name}

    with QueryCounter(engine) as filtered:
        page = await users.list_users(
            session,
            q="пользователь 000",
            status="active",
            plan_id=plan.id,
            category="друзья",
            expiring_within_days=30,
            expired=False,
            sort="plan",
            desc=True,
            limit=200,
            offset=10,
            now=NOW,
        )
    assert len(filtered.selects) == 2
    assert filtered.writes == []

    with QueryCounter(engine) as counted:
        counts = await users.counts_summary(session, NOW)
    assert len(counted.selects) == 1
    assert counts["total"] == 1000


async def test_listing_1000_users_returns_correct_numbers(
    session: AsyncSession, engine: AsyncEngine
) -> None:
    plan = await make_plan(session)
    await bulk_create_users(session, 1000, plan_id=plan.id, now=NOW)
    counts = await users.counts_summary(session, NOW)
    slots = [i % 34 for i in range(1000)]
    assert counts["no_expiry"] == slots.count(0)
    assert counts["expired"] == slots.count(1)
    assert counts["expiring_7d"] == sum(1 for s in slots if 2 <= s <= 9)
    assert counts["active"] == 1000 - slots.count(1)
    assert counts["total"] == 1000
    assert (await users.list_users(session, expired=True, now=NOW)).total == slots.count(1)
    assert (await users.list_users(session, expiring_within_days=7, now=NOW)).total == sum(
        1 for s in slots if 2 <= s <= 9
    )
    assert (await users.list_users(session, q="00123", now=NOW)).total == 1


async def test_listing_works_in_read_only_sessions(sessionmaker: SessionMaker) -> None:
    async with write_tx(sessionmaker) as s:
        plan = await make_plan(s)
        await make_user(s, plan, "alice", display_name="Алиса")
    async with read_session(sessionmaker) as s:
        page = await users.list_users(s, q="АЛИСА", now=NOW)
        assert [row.username for row in page.items] == ["alice"]
        assert (await users.counts_summary(s, NOW))["total"] == 1
    async with write_tx(sessionmaker) as s:
        assert (await users.list_users(s, q="алиса", now=NOW)).total == 1


async def test_listing_does_not_modify_anything(session: AsyncSession, data: Data) -> None:
    before = (
        await session.execute(text("SELECT count(*), sum(rev), max(updated_at) FROM users"))
    ).one()
    await users.list_users(session, q="иван", sort="plan", now=NOW)
    await users.counts_summary(session, NOW)
    after = (
        await session.execute(text("SELECT count(*), sum(rev), max(updated_at) FROM users"))
    ).one()
    assert tuple(before) == tuple(after)
    assert (await session.scalar(select(func.count(User.id)))) == 9  # 8 + the system user


async def test_search_ignores_unicode_normalisation_form_and_case(
    session: AsyncSession, data: Data
) -> None:
    await make_user(session, data.paid, "yan", display_name="Йван Тестов")
    decomposed = "и\u0306ван"  # 'и' + COMBINING BREVE: the same letters as 'йван'
    assert await names(session, q=decomposed) == ["yan"]
    assert await names(session, q="ЙВАН ТЕСТОВ") == ["yan"]
    assert await names(session, category="ДРУЗЬЯ") == ["alice", "heidi"]
