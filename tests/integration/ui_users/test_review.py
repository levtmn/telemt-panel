"""Regression tests for the defects found in the independent review of the Users screens.

* a crafted request could give a user the system "import" plan (the UI only hides that option);
* a wild expiry year was reported only after the "date in the past" confirmation;
* a user could be created already expired by a typed past date, without any warning;
* the error of a failed card action sat below the fold (nothing visible at the top of the page);
* a double click on a submit button created a user and then reported that the login exists;
* the card did not say that the links of a disabled or expired user do not work;
* the explicit "bring to 23:59" action of the design (7.1) existed only as a hint.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, date, datetime

import pytest
from sqlalchemy import select, update

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import Plan, User
from mtpanel.domain import users as users_domain
from mtpanel.timeutil import expiry_ts
from mtpanel.web.routes import users as routes
from tests.integration.ui_users.conftest import Ui, World, db_user, make_world, text_of
from tests.integration.ui_users.test_actions import audit_actions, open_sections, periods, snapshot
from tests.unit.test_web_harness import WebEnv, logged_in, session_csrf


async def import_plan_id(ui: Ui) -> int:
    async with read_session(ui.env.sm) as s:
        return int((await s.execute(select(Plan.id).where(Plan.code == "import"))).scalar_one())


async def users_count(ui: Ui) -> int:
    async with read_session(ui.env.sm) as s:
        return len((await s.scalars(select(User.id))).all())


def banner_of(page: str) -> str:
    match = re.search(
        r'<div class="alert alert-danger" role="alert" id="action-error">(.*?)</div>', page, re.S
    )
    assert match, "no error banner"
    return text_of(match.group(1))


# --- the system "import" plan is never assignable by hand ---------------------------------------


async def test_a_crafted_plan_change_to_the_import_plan_is_refused(ui: Ui, world: World) -> None:
    before = await snapshot(ui, "alice")
    alice = world.user_ids["alice"]
    response = await ui.post(f"/users/{alice}/plan", {"plan_id": str(await import_plan_id(ui))})
    assert response.status_code == 422
    assert "Этот тариф нельзя назначить вручную" in response.text
    assert open_sections(response.text) == ["Сменить тариф"]
    assert await snapshot(ui, "alice") == before
    assert len(await periods(ui, alice)) == 1
    assert "user.plan" not in await audit_actions(ui, alice)


async def test_a_crafted_create_on_the_import_plan_is_refused(ui: Ui, world: World) -> None:
    before = await users_count(ui)
    response = await ui.post(
        "/users",
        {"username": "sneaky", "display_name": "Sneaky", "plan_id": str(await import_plan_id(ui))},
    )
    assert response.status_code == 422
    assert "Этот тариф нельзя назначить вручную" in response.text
    assert await users_count(ui) == before


async def _put_on_import_plan(ui: Ui, username: str) -> int:
    plan_id = await import_plan_id(ui)
    async with write_tx(ui.env.sm) as s:
        await s.execute(update(User).where(User.username == username).values(plan_id=plan_id))
    return plan_id


async def test_an_unassigned_user_must_pick_a_real_plan(ui: Ui, world: World) -> None:
    imported = await _put_on_import_plan(ui, "alice")
    alice = world.user_ids["alice"]
    page = (await ui.get(f"/users/{alice}")).text
    form = page[page.index('id="form-plan"') : page.index('id="form-edit"')]
    # nothing is preselected: the first option is an empty "choose" entry, the system plan is
    # not offered as a choice
    assert re.search(r'<option value="" selected>Выберите тариф</option>', form)
    assert f'value="{imported}"' not in form
    assert "required" in form
    # an empty choice is refused, a real plan is accepted
    refused = await ui.post(f"/users/{alice}/plan", {"plan_id": ""})
    assert refused.status_code == 422
    assert "Поле «Тариф» обязательно." in banner_of(refused.text)
    accepted = await ui.post(f"/users/{alice}/plan", {"plan_id": str(world.plan_ids["m3d3"])})
    assert accepted.status_code == 303
    assert (await db_user(ui.env, "alice")).plan_id == world.plan_ids["m3d3"]


async def test_keeping_a_user_on_the_import_plan_is_a_no_op_not_an_error(
    ui: Ui, world: World
) -> None:
    imported = await _put_on_import_plan(ui, "alice")
    before = await snapshot(ui, "alice")
    response = await ui.post(f"/users/{world.user_ids['alice']}/plan", {"plan_id": str(imported)})
    assert response.status_code == 303
    assert await snapshot(ui, "alice") == before


# --- expiry dates -------------------------------------------------------------------------------


@pytest.mark.parametrize("day", ["0001-01-01", "1999-12-31", "2101-01-01", "9999-12-31"])
async def test_a_wild_year_is_reported_before_the_past_date_confirmation(
    ui: Ui, world: World, day: str
) -> None:
    before = await snapshot(ui, "alice")
    response = await ui.post(f"/users/{world.user_ids['alice']}/expiry", {"expires_on": day})
    assert response.status_code == 422
    assert "год должен быть от 2000 до 2100" in banner_of(response.text)
    assert "Отметьте подтверждение" not in response.text
    assert await snapshot(ui, "alice") == before


def test_the_year_limits_of_the_route_match_the_domain() -> None:
    assert routes.EXPIRY_MIN_YEAR == users_domain._EXPIRY_MIN_YEAR
    assert routes.EXPIRY_MAX_YEAR == users_domain._EXPIRY_MAX_YEAR


async def test_create_refuses_a_date_in_the_past(ui: Ui, world: World) -> None:
    before = await users_count(ui)
    response = await ui.post(
        "/users",
        {
            "username": "late",
            "display_name": "Late",
            "plan_id": str(world.plan_ids["m1d2"]),
            "expires_on": "2025-12-31",
        },
    )
    assert response.status_code == 422
    assert "Эта дата уже прошла" in response.text
    assert 'name="expires_on" type="date" value="2025-12-31"' in response.text  # kept
    assert await users_count(ui) == before


async def test_create_accepts_today_and_no_date(ui: Ui, world: World) -> None:
    for name, day in (("today", "2026-01-01"), ("forever", "")):
        response = await ui.post(
            "/users",
            {
                "username": name,
                "display_name": name,
                "plan_id": str(world.plan_ids["m1d2"]),
                "expires_on": day,
            },
        )
        assert response.status_code == 303, name
    assert (await db_user(ui.env, "today")).expires_at == expiry_ts(date(2026, 1, 1))
    assert (await db_user(ui.env, "forever")).expires_at is None


@pytest.mark.parametrize("day", ["1999-12-31", "2101-01-01"])
async def test_create_reports_a_wild_year(ui: Ui, world: World, day: str) -> None:
    response = await ui.post(
        "/users",
        {
            "username": "wild",
            "display_name": "Wild",
            "plan_id": str(world.plan_ids["m1d2"]),
            "expires_on": day,
        },
    )
    assert response.status_code == 422
    assert "год должен быть от 2000 до 2100" in response.text


# --- the explicit normalisation of an imported expiry (design 7.1) ------------------------------


async def _make_nonstandard(ui: Ui, username: str, day: date, shift_hours: int) -> None:
    async with write_tx(ui.env.sm) as s:
        await s.execute(
            update(User)
            .where(User.username == username)
            .values(expires_at=expiry_ts(day) - shift_hours * 3600, expiry_nonstandard=True)
        )


def normalise_form(page: str) -> str | None:
    match = re.search(
        r'<form class="mt-1" method="post" action="[^"]+/expiry">.*?</form>', page, re.S
    )
    return match.group(0) if match else None


async def test_a_standard_expiry_has_no_normalise_button(ui: Ui, world: World) -> None:
    page = (await ui.get(f"/users/{world.user_ids['alice']}")).text
    assert normalise_form(page) is None
    assert "Привести к 23:59 МСК" not in page


async def test_the_normalise_button_sets_23_59_of_the_same_msk_date(ui: Ui, world: World) -> None:
    alice = world.user_ids["alice"]
    await _make_nonstandard(ui, "alice", date(2026, 3, 3), 5)  # 18:59 MSK
    page = (await ui.get(f"/users/{alice}")).text
    form = normalise_form(page)
    assert form is not None
    assert f'action="/users/{alice}/expiry"' in form
    assert 'name="csrf_token"' in form
    assert 'name="expires_on" value="2026-03-03"' in form
    assert 'data-confirm="' in form  # app.js asks before the form is sent
    # replay exactly what the form sends
    fields = dict(re.findall(r'<input type="hidden" name="(\w+)" value="([^"]*)"', form))
    fields.pop("csrf_token")
    response = await ui.post(f"/users/{alice}/expiry", fields)
    assert response.status_code == 303
    user = await db_user(ui.env, "alice")
    assert user.expires_at == expiry_ts(date(2026, 3, 3))
    assert user.expiry_nonstandard is False
    assert (await periods(ui, alice))[-1].comment == "Нормализация срока до 23:59 МСК"
    assert normalise_form((await ui.get(f"/users/{alice}")).text) is None


async def test_an_expired_nonstandard_expiry_can_be_normalised_too(ui: Ui, world: World) -> None:
    bob = world.user_ids["bob"]  # expired twelve days ago
    await _make_nonstandard(ui, "bob", date(2025, 12, 20), 5)
    form = normalise_form((await ui.get(f"/users/{bob}")).text)
    assert form is not None
    fields = dict(re.findall(r'<input type="hidden" name="(\w+)" value="([^"]*)"', form))
    fields.pop("csrf_token")
    assert (await ui.post(f"/users/{bob}/expiry", fields)).status_code == 303
    assert (await db_user(ui.env, "bob")).expires_at == expiry_ts(date(2025, 12, 20))


# --- errors of a failed action are visible ------------------------------------------------------

BANNER_CASES = [
    ("edit", "edit", {"display_name": ""}, "Редактировать данные", "Поле «Имя» обязательно"),
    ("plan", "plan", {"plan_id": ""}, "Сменить тариф", "Поле «Тариф» обязательно."),
    ("expiry", "expiry", {"expires_on": "bad"}, "Изменить срок", "дата в формате ГГГГ-ММ-ДД"),
    ("status", "status", {"action": "x"}, "Отключить или включить доступ", "Неизвестное действие"),
    ("rotate-secret", "rotate", {}, "Сменить секрет", "Подтвердите, что понимаете"),
    (
        "delete",
        "delete",
        {"confirm_username": "no"},
        "Удалить пользователя",
        "Введите имя пользователя точно",
    ),
]


@pytest.mark.parametrize(("action", "key", "data", "title", "message"), BANNER_CASES)
async def test_a_failed_action_shows_a_banner_at_the_top_that_links_to_the_form(
    ui: Ui, world: World, action: str, key: str, data: dict[str, str], title: str, message: str
) -> None:
    uid = world.user_ids["alice"]
    response = await ui.post(f"/users/{uid}/{action}", data)
    assert response.status_code == 422
    page = response.text
    banner = banner_of(page)
    assert f"Действие «{title}» не выполнено." in banner
    assert message in banner
    assert f'href="#form-{key}"' in page
    assert f'<details class="users-action" id="form-{key}" open data-failed>' in page
    # the banner is above the summary, i.e. in the first screen of the page
    assert page.index('id="action-error"') < page.index('id="h-summary"')


async def test_no_banner_after_a_successful_action_or_on_a_plain_view(ui: Ui, world: World) -> None:
    uid = world.user_ids["alice"]
    assert 'id="action-error"' not in (await ui.get(f"/users/{uid}")).text
    ok = await ui.post(f"/users/{uid}/edit", {"display_name": "Ок"})
    assert 'id="action-error"' not in (await ui.follow(ok)).text


async def test_the_banner_text_is_escaped(ui: Ui, world: World) -> None:
    uid = world.user_ids["alice"]
    xss = '"><script>alert(1)</script>'
    response = await ui.post(f"/users/{uid}/expiry", {"expires_on": xss})
    assert response.status_code == 422
    assert "<script>alert(1)" not in response.text


async def test_the_rotate_checkbox_is_required_in_the_browser_and_on_the_server(
    ui: Ui, world: World
) -> None:
    uid = world.user_ids["alice"]
    page = (await ui.get(f"/users/{uid}")).text
    assert re.search(
        r'<input class="form-check-input" type="checkbox" id="f-confirm_rotate" '
        r'name="confirm_rotate" value="1" required>',
        page,
    )
    before = await snapshot(ui, "alice")
    assert (await ui.post(f"/users/{uid}/rotate-secret", {})).status_code == 422
    assert await snapshot(ui, "alice") == before


async def test_the_failed_checkbox_is_marked_invalid_for_assistive_technology(
    ui: Ui, world: World
) -> None:
    uid = world.user_ids["alice"]
    page = (await ui.post(f"/users/{uid}/rotate-secret", {})).text
    assert 'id="f-confirm_rotate"' in page
    assert re.search(
        r'id="f-confirm_rotate"[^>]*aria-invalid="true"[^>]*aria-describedby="e-confirm_rotate"',
        page,
    )
    assert 'id="e-confirm_rotate"' in page


# --- links of a user without access -------------------------------------------------------------


async def test_the_card_says_when_the_links_do_not_work(ui: Ui, world: World) -> None:
    disabled = (await ui.get(f"/users/{world.user_ids['frank']}")).text
    expired = (await ui.get(f"/users/{world.user_ids['bob']}")).text
    healthy = (await ui.get(f"/users/{world.user_ids['alice']}")).text
    assert "Пользователь отключён: по этим ссылкам доступа нет" in text_of(disabled)
    assert "Срок истёк: по этим ссылкам доступа нет" in text_of(expired)
    assert "по этим ссылкам доступа нет" not in text_of(healthy)
    # the links are still there: the admin may need to send them again
    assert "t.me/proxy" in disabled


# --- the script: scoped to the pages that need it, no unsafe constructs --------------------------


async def test_the_scripts_are_attached_to_the_pages_that_use_them(ui: Ui, world: World) -> None:
    uid = world.user_ids["alice"]
    new = (await ui.get("/users/new")).text
    card = (await ui.get(f"/users/{uid}")).text
    listing = (await ui.get("/users")).text
    assert '<script src="/static/users.js" defer></script>' in new
    assert '<script src="/static/users.js" defer></script>' in card
    assert "/static/users.js" not in listing
    # only the create form's tariff select drives the date; the card's select must not
    assert "data-follows-expiry" in new
    assert "data-follows-expiry" not in card


async def test_the_script_guards_against_double_submit_without_unsafe_constructs(
    ui: Ui, world: World
) -> None:
    js = (await ui.get("/static/users.js")).text
    assert "data-submitting" in js
    assert "pageshow" in js  # a page restored from the back/forward cache is usable again
    assert "defaultPrevented" in js  # a cancelled confirm() does not lock the form
    assert not re.search(r"\beval\s*\(|new\s+Function\b|\binnerHTML\b|document\.write", js)


# --- imported data that already exists ----------------------------------------------------------


async def test_the_devices_section_shows_the_imported_legacy_peak_honestly(
    ui: Ui, world: World
) -> None:
    alice = world.user_ids["alice"]
    plain = text_of((await ui.get(f"/users/{alice}")).text)
    assert "Исторический пик" not in plain
    async with write_tx(ui.env.sm) as s:
        await s.execute(
            update(User)
            .where(User.id == alice)
            .values(legacy_peak_ips=4, legacy_peak_at=ui.env.clock.now())
        )
    text = text_of((await ui.get(f"/users/{alice}")).text)
    assert "Исторический пик из прежней панели: 4 IP, 01.01.2026" in text


# --- calendar edges: month ends, the 23:59 MSK cut and Moscow midnight --------------------------


@asynccontextmanager
async def ui_at(env: WebEnv, when: datetime) -> AsyncIterator[tuple[Ui, World]]:
    """A logged-in client on a world seeded at ``when`` (the session starts at that instant)."""
    env.clock.set(when)
    world = await make_world(env)
    async with logged_in(env) as client:
        yield Ui(env, client, await session_csrf(client)), world


def option_period_ends(page: str) -> dict[int, str]:
    return {
        int(pid): end
        for pid, end in re.findall(r'<option value="(\d+)" data-period-end="([^"]*)"', page)
    }


@pytest.mark.parametrize(
    ("when", "plan", "expected"),
    [
        (datetime(2026, 1, 31, 9, tzinfo=UTC), "m1d2", "2026-02-28"),
        (datetime(2026, 3, 31, 9, tzinfo=UTC), "m3d3", "2026-06-30"),
        (datetime(2026, 8, 31, 9, tzinfo=UTC), "m1d2", "2026-09-30"),
        (datetime(2028, 1, 31, 9, tzinfo=UTC), "m1d2", "2028-02-29"),  # a leap year
        # 20:59 UTC is still 31 December in Moscow, 21:00 UTC is 1 January there
        (datetime(2026, 12, 31, 20, 59, tzinfo=UTC), "m1d2", "2027-01-31"),
        (datetime(2026, 12, 31, 21, 0, tzinfo=UTC), "m1d2", "2027-02-01"),
        (datetime(2026, 1, 31, 9, tzinfo=UTC), "free", ""),  # no period: no date
    ],
)
async def test_the_create_form_adds_the_plan_period_in_moscow_calendar_days(
    web_env: WebEnv, when: datetime, plan: str, expected: str
) -> None:
    async with ui_at(web_env, when) as (ui, world):
        page = (await ui.get("/users/new")).text
    assert option_period_ends(page)[world.plan_ids[plan]] == expected


@pytest.mark.parametrize(
    ("when", "status"),
    [
        (datetime(2026, 2, 10, 20, 58, 59, tzinfo=UTC), 303),  # 23:58:59 MSK: still valid
        (datetime(2026, 2, 10, 20, 59, 0, tzinfo=UTC), 422),  # 23:59:00 MSK: the cut has happened
        (datetime(2026, 2, 10, 21, 0, 0, tzinfo=UTC), 422),  # already the next day in Moscow
    ],
)
async def test_the_past_date_confirmation_follows_the_cut_at_23_59_msk(
    web_env: WebEnv, when: datetime, status: int
) -> None:
    async with ui_at(web_env, when) as (ui, world):
        response = await ui.post(
            f"/users/{world.user_ids['alice']}/expiry", {"expires_on": "2026-02-10"}
        )
    assert response.status_code == status


@pytest.mark.parametrize(
    ("when", "day", "status"),
    [
        # create compares calendar dates: today is allowed even after the cut, yesterday is not
        (datetime(2026, 2, 10, 20, 59, 30, tzinfo=UTC), "2026-02-10", 303),
        (datetime(2026, 2, 10, 20, 58, 0, tzinfo=UTC), "2026-02-09", 422),
        # 21:00 UTC is already the 11th in Moscow: the 10th is yesterday
        (datetime(2026, 2, 10, 21, 0, 0, tzinfo=UTC), "2026-02-10", 422),
        (datetime(2026, 2, 10, 21, 0, 0, tzinfo=UTC), "2026-02-11", 303),
    ],
)
async def test_create_compares_the_date_with_today_in_moscow(
    web_env: WebEnv, when: datetime, day: str, status: int
) -> None:
    async with ui_at(web_env, when) as (ui, world):
        response = await ui.post(
            "/users",
            {
                "username": "edge",
                "display_name": "Edge",
                "plan_id": str(world.plan_ids["m1d2"]),
                "expires_on": day,
            },
        )
    assert response.status_code == status


# --- the list on tablets and small windows ------------------------------------------------------


async def test_secondary_columns_can_be_dropped_on_medium_widths_without_losing_the_category(
    ui: Ui, world: World
) -> None:
    page = (await ui.get("/users")).text
    # the category, created and devices columns carry the class the stylesheet hides
    for title in ("Категория", "Создан", "Устройств сейчас"):
        assert re.search(
            rf'<th scope="col" class="[^"]*users-col-extra[^"]*"[^>]*>(?:\s*<a [^>]*>)?\s*{title}',
            page,
        )
    assert page.count('data-label="Категория" class="users-col-extra"') == 6  # live users
    # the category is repeated under the login for the narrow layout, and only when there is one
    inline = re.findall(r'<div class="users-category-inline [^"]*">([^<]*)</div>', page)
    assert sorted(inline) == sorted(["друзья", "коллеги", "друзья", "семья"])
    css = (await ui.get("/static/users.css")).text
    # below 1280 px (tablets and phones) the secondary columns and their explanation are hidden
    assert re.search(
        r"@media \(max-width: 1279\.98px\)\s*\{\s*\.users-table th\.users-col-extra,"
        r"\s*\.users-table td\.users-col-extra\s*\{\s*display: none;",
        css,
    )
    assert re.search(r"\.users-devices-note\s*\{\s*display: none;", css)
    assert 'class="text-body-secondary small users-devices-note"' in page
    # the login list (and so every sorting test) is not confused by the inline copy
    assert "alice" in page


async def test_the_inline_category_is_escaped(ui: Ui, world: World) -> None:
    async with write_tx(ui.env.sm) as s:
        await users_domain.update_user(
            s,
            world.user_ids["alice"],
            actor="cli",
            category="<b>x</b>",
            clock=ui.env.clock,
        )
    page = (await ui.get("/users")).text
    assert "<b>x</b>" not in page
    # the inline copy, the table cell, and the filter option (value and label)
    assert page.count("&lt;b&gt;x&lt;/b&gt;") >= 4
