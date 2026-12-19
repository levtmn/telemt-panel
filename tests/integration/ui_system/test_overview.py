# ruff: noqa: F811  (imported fixtures are used as parameters)
"""The Overview screen: counts, nearest expiries, servers, audit, backup, banners."""

from __future__ import annotations

import html
import re

import pytest

from mtpanel.db.engine import write_tx
from mtpanel.domain import restore
from tests.integration.ui_system.conftest import (
    ALL_SECRETS,
    XSS,
    Ui,
    World,
    add_audit,
    add_backup,
    add_node,
    add_user,
    assert_escaped,
    audit_count,
    fast_argon2,  # noqa: F401  (autouse fixture)
    main_of,
    text_of,
    ui,  # noqa: F401  (fixture)
    web_env,  # noqa: F401  (fixture)
    world,  # noqa: F401  (fixture)
)

OBSERVE_TEXT = "Режим наблюдения: изменения сохраняются в панели и пока не отправляются на ноды."


def cards(page: str) -> dict[str, tuple[str, str]]:
    """``{label: (count, href)}`` of the user cards."""
    found = re.findall(
        r'<a class="sys-card sys-card-\w+" href="([^"]+)">\s*'
        r'<span class="sys-card-count">([^<]*)</span>\s*'
        r'<span class="sys-card-label">([^<]*)</span>',
        page,
    )
    return {label: (html.unescape(count), html.unescape(href)) for href, count, label in found}


def section(page: str, heading_id: str) -> str:
    """The ``<section>`` that carries ``aria-labelledby="<heading_id>"``."""
    match = re.search(
        rf'<section[^>]*aria-labelledby="{heading_id}".*?</section>', page, flags=re.DOTALL
    )
    assert match is not None, heading_id
    return match.group(0)


async def test_the_root_lands_on_the_overview(ui: Ui) -> None:
    response = await ui.get("/")
    assert response.status_code == 303
    assert response.headers["location"] == "/overview"
    page = await ui.get("/overview")
    assert page.status_code == 200
    assert "<title>Обзор · Панель MTProto</title>" in page.text


async def test_the_sidebar_has_the_system_entries_in_order(ui: Ui) -> None:
    page = (await ui.get("/overview")).text
    sidebar = re.search(r'<nav id="sidebar".*?</nav>', page, flags=re.DOTALL)
    assert sidebar is not None
    links = re.findall(r'<a class="nav-link[^"]*" href="([^"]+)"', sidebar.group(0))
    assert links[0] == "/overview"
    for expected in ("/audit", "/settings", "/backups"):
        assert expected in links
    assert links.index("/audit") < links.index("/settings") < links.index("/backups")
    assert 'aria-current="page"' in sidebar.group(0)


async def test_the_user_cards_count_and_link_to_the_filtered_list(ui: Ui, world: World) -> None:
    found = cards((await ui.get("/overview")).text)
    assert found == {
        "Всего": ("6", "/users"),
        "Действуют": ("4", "/users?status=active&expiry=valid"),
        "Отключены": ("1", "/users?status=disabled"),
        "Срок истёк": ("1", "/users?status=active&expiry=expired"),
        "Истекают за 7 дней": ("2", "/users?status=active&expiry=7"),
        "Без срока": ("1", "/users?expiry=none"),
    }


async def test_every_card_link_opens_a_working_list(ui: Ui, world: World) -> None:
    for _count, href in cards((await ui.get("/overview")).text).values():
        assert (await ui.get(href)).status_code == 200, href


async def test_large_numbers_use_a_no_break_space(ui: Ui, world: World) -> None:
    from mtpanel.web.routes.backups import number_ru

    assert number_ru(1234) == "1 234"
    assert number_ru(7) == "7"
    assert number_ru(1_000_000) == "1 000 000"


async def test_an_empty_panel_shows_zeroes_and_empty_states(ui: Ui) -> None:
    page = (await ui.get("/overview")).text
    assert all(count == "0" for count, _href in cards(page).values())
    text = text_of(main_of(page))
    assert "ни у кого не заканчивается срок" in text
    assert "Серверов пока нет" in text
    assert "Копий нет" in text
    assert "Резервных копий пока нет" in text


# --- nearest expiries ----------------------------------------------------------------------------


async def test_the_nearest_expiries_are_active_users_within_14_days_soonest_first(
    ui: Ui, world: World
) -> None:
    body = section((await ui.get("/overview")).text, "h-upcoming")
    names = re.findall(r'class="sys-name" href="/users/(\d+)"', body)
    assert names == [str(world.user_ids["carol"]), str(world.user_ids["dave"])]
    text = text_of(body)
    assert "в ближайшие 14 дней" in text
    assert "Кэрол Смит" in text
    assert "сегодня последний день" in text  # carol
    assert "осталось 3 дня" in text  # dave
    assert "01.01.2026 (23:59 МСК)" in text
    assert "04.01.2026 (23:59 МСК)" in text
    for absent in ("Алиса", "Боб", "Эрин", "Франк"):  # far, expired, no expiry, disabled
        assert absent not in text


async def test_at_most_ten_expiries_are_listed(ui: Ui, web_env, world: World) -> None:  # type: ignore[no-untyped-def]
    for i in range(12):
        await add_user(web_env, world.plan_ids["m1d2"], f"soon{i:02d}", 1 + i % 13)
    body = section((await ui.get("/overview")).text, "h-upcoming")
    assert len(re.findall(r'class="sys-name" href="/users/', body)) == 10


async def test_the_expiry_window_is_14_days_inclusive_of_the_last_day(
    ui: Ui,
    web_env,
    world: World,  # type: ignore[no-untyped-def]
) -> None:
    last = await add_user(web_env, world.plan_ids["m1d2"], "edge14", 14)
    beyond = await add_user(web_env, world.plan_ids["m1d2"], "edge15", 15)
    body = section((await ui.get("/overview")).text, "h-upcoming")
    assert f'href="/users/{last}"' in body
    assert f'href="/users/{beyond}"' not in body


async def test_an_expired_user_does_not_appear_in_the_nearest_expiries(
    ui: Ui,
    web_env,
    world: World,  # type: ignore[no-untyped-def]
) -> None:
    from sqlalchemy import update

    from mtpanel.db.models import User

    async with write_tx(web_env.sm) as s:  # carol's expiry moment has just passed
        await s.execute(
            update(User)
            .where(User.id == world.user_ids["carol"])
            .values(expires_at=web_env.clock.now() - 60)
        )
    body = section((await ui.get("/overview")).text, "h-upcoming")
    assert f'href="/users/{world.user_ids["carol"]}"' not in body
    assert f'href="/users/{world.user_ids["dave"]}"' in body


# --- servers -------------------------------------------------------------------------------------


async def test_the_server_cards_have_honest_placeholders(ui: Ui, world: World) -> None:
    body = section((await ui.get("/overview")).text, "h-servers")
    assert f'href="/servers/{world.node_id}"' in body
    text = text_of(body)
    assert "node-1" in text
    assert "Новый" in text
    assert "Наблюдение" in text
    # never polled and no telemt version yet: dashes, not numbers
    assert "Версия telemt —" in text
    assert "Работает —" in text
    assert "Последний опрос —" in text
    assert "Сервер не опрашивается" in text
    assert 'href="/servers"' in body


async def test_removed_servers_are_not_listed(ui: Ui, web_env, world: World) -> None:  # type: ignore[no-untyped-def]
    from sqlalchemy import update

    from mtpanel.db.models import Node

    second = await add_node(web_env, "node-2", "1.1.1.1", 12)
    async with write_tx(web_env.sm) as s:
        await s.execute(update(Node).where(Node.id == second).values(status="removed"))
    body = section((await ui.get("/overview")).text, "h-servers")
    assert "node-2" not in body
    assert "node-1" in body


async def test_a_polled_server_shows_its_last_poll_and_version(
    ui: Ui,
    web_env,
    world: World,  # type: ignore[no-untyped-def]
) -> None:
    from sqlalchemy import update

    from mtpanel.db.models import Node

    async with write_tx(web_env.sm) as s:
        await s.execute(
            update(Node)
            .where(Node.id == world.node_id)
            .values(
                status="active",
                last_fast_poll_ok_at=web_env.clock.now() - 60,
                telemt_version="3.5.11",
            )
        )
    text = text_of(section((await ui.get("/overview")).text, "h-servers"))
    assert "Активен" in text
    assert "3.5.11" in text
    assert "01.01.2026 02:59 МСК" in text


# --- audit widget --------------------------------------------------------------------------------


async def test_the_last_five_audit_entries_are_listed_newest_first(
    ui: Ui,
    web_env,
    world: World,  # type: ignore[no-untyped-def]
) -> None:
    for i in range(8):
        await add_audit(
            web_env, summary=f"Событие номер {i}", at=web_env.clock.now() + i, action=f"test.e{i}"
        )
    body = section((await ui.get("/overview")).text, "h-audit")
    summaries = re.findall(r"Событие номер (\d)", body)
    assert summaries == ["7", "6", "5", "4", "3"]
    assert 'href="/audit"' in body


async def test_an_audit_entry_without_a_summary_shows_its_action(
    ui: Ui,
    web_env,
    world: World,  # type: ignore[no-untyped-def]
) -> None:
    await add_audit(web_env, action="test.silent", at=web_env.clock.now() + 5)
    assert "test.silent" in text_of(section((await ui.get("/overview")).text, "h-audit"))


# --- backup card ---------------------------------------------------------------------------------


async def test_the_backup_card_shows_status_age_and_size(ui: Ui, world: World) -> None:
    body = section((await ui.get("/overview")).text, "h-backup")
    text = text_of(body)
    assert "Успешно" in text
    assert "2 часа назад" in text
    assert "Ежечасная" in text
    assert "2,4 МБ" in text
    assert "Давно нет успешной" not in text
    assert 'href="/backups"' in body


async def test_a_failed_newest_backup_shows_the_last_good_one(
    ui: Ui,
    web_env,
    world: World,  # type: ignore[no-untyped-def]
) -> None:
    await add_backup(
        web_env,
        started_at=web_env.clock.now() - 600,
        status="failed",
        error="boom",
        size_bytes=None,
        integrity_ok=None,
        uploaded_at=None,
    )
    text = text_of(section((await ui.get("/overview")).text, "h-backup"))
    assert "Ошибка" in text
    assert "10 минут назад" in text
    assert "Последняя успешная: 2 часа назад" in text


async def test_only_failed_backups_say_there_was_no_success(
    ui: Ui,
    web_env,  # type: ignore[no-untyped-def]
) -> None:
    await add_backup(web_env, status="failed", error="boom", size_bytes=None)
    text = text_of(section((await ui.get("/overview")).text, "h-backup"))
    assert "Успешных копий ещё не было" in text
    assert "Давно нет успешной" in text


async def test_a_stale_backup_is_a_warning(ui: Ui, web_env) -> None:  # type: ignore[no-untyped-def]
    await add_backup(web_env, started_at=web_env.clock.now() - 5 * 3600)
    body = section((await ui.get("/overview")).text, "h-backup")
    assert "Давно нет успешной резервной копии" in text_of(body)
    assert "5 часов назад" in text_of(body)


async def test_the_backup_threshold_is_three_hours(ui: Ui, web_env) -> None:  # type: ignore[no-untyped-def]
    await add_backup(web_env, started_at=web_env.clock.now() - 3 * 3600)
    assert "Давно нет" not in (await ui.get("/overview")).text
    web_env.clock.advance(2)
    assert "Давно нет" in (await ui.get("/overview")).text


async def test_a_running_backup_is_not_a_failure(ui: Ui, web_env) -> None:  # type: ignore[no-untyped-def]
    await add_backup(
        web_env, started_at=web_env.clock.now() - 30, status="running", size_bytes=None
    )
    await add_backup(web_env, started_at=web_env.clock.now() - 3600)
    text = text_of(section((await ui.get("/overview")).text, "h-backup"))
    assert "Выполняется" in text
    assert "Последняя успешная: 1 час назад" in text
    assert "Давно нет" not in text


# --- banners -------------------------------------------------------------------------------------


async def test_the_observation_banner_is_shown_while_a_node_observes(ui: Ui, world: World) -> None:
    assert OBSERVE_TEXT in text_of(main_of((await ui.get("/overview")).text))


async def test_the_observation_banner_is_absent_without_nodes(ui: Ui) -> None:
    assert OBSERVE_TEXT not in text_of(main_of((await ui.get("/overview")).text))


async def test_no_safe_mode_banner_by_default(ui: Ui, world: World) -> None:
    assert "безопасный режим" not in (await ui.get("/overview")).text.lower()


async def test_safe_mode_shows_a_prominent_banner_with_details(
    ui: Ui,
    web_env,
    world: World,  # type: ignore[no-untyped-def]
) -> None:
    taken = web_env.clock.now() - 5 * 3600
    async with write_tx(web_env.sm) as s:
        await restore.enter_safe_mode(
            s,
            actor="cli",
            source="backup:hourly-20251231T190000Z.sqlite.zst.age",
            backup_taken_at=taken,
            now=web_env.clock.now() - 60,
        )
    page = (await ui.get("/overview")).text
    banner = re.search(
        r'<div class="alert alert-danger"[^>]*id="safe-mode-banner".*?</div>', page, re.S
    )
    assert banner is not None
    text = text_of(banner.group(0))
    assert "Включён безопасный режим после восстановления" in text
    assert "не отправляет изменения на ноды" in text
    assert "backup:hourly-20251231T190000Z.sqlite.zst.age" in text
    assert "01.01.2026 02:59 МСК" in text  # when it was entered
    assert "31.12.2025 22:00 МСК" in text  # when the backup was taken
    assert 'href="/settings#safe-mode"' in banner.group(0)
    assert OBSERVE_TEXT in text_of(page)  # both banners


async def test_a_damaged_safe_mode_flag_still_shows_the_banner(
    ui: Ui,
    web_env,  # type: ignore[no-untyped-def]
) -> None:
    from mtpanel.db.models import Setting

    async with write_tx(web_env.sm) as s:
        s.add(
            Setting(
                key=restore.SAFE_MODE_KEY,
                value_json="{not json",
                value_enc=None,
                updated_at=1,
                updated_by="cli",
            )
        )
    page = (await ui.get("/overview")).text
    assert 'id="safe-mode-banner"' in page
    text = text_of(page)
    assert "unknown" in text  # the placeholder source
    assert "01.01.1970" not in text  # no pretend date for an unknown time


async def test_the_safe_mode_source_is_escaped(ui: Ui, web_env) -> None:  # type: ignore[no-untyped-def]
    async with write_tx(web_env.sm) as s:
        await restore.enter_safe_mode(
            s, actor="cli", source=XSS, backup_taken_at=None, now=web_env.clock.now()
        )
    assert_escaped((await ui.get("/overview")).text)


# --- statistics placeholders ---------------------------------------------------------------------


async def test_the_live_blocks_are_an_honest_empty_state(ui: Ui, world: World) -> None:
    page = (await ui.get("/overview")).text
    online = text_of(section(page, "h-online"))
    assert "Данных пока нет" in online
    assert not re.search(r"\d", online)  # no number of any kind
    assert "Открытых превышений числа устройств нет" in text_of(section(page, "h-devices"))
    assert "Активных оповещений нет" in text_of(section(page, "h-alerts"))
    assert "Воркер не отвечает: данные могут быть устаревшими" in text_of(page)


# --- escaping, secrets, read-only ---------------------------------------------------------------


async def test_user_plan_and_server_names_are_escaped(
    ui: Ui,
    web_env,
    world: World,  # type: ignore[no-untyped-def]
) -> None:
    from sqlalchemy import update

    from mtpanel.db.models import Node, Plan, User

    async with write_tx(web_env.sm) as s:
        await s.execute(
            update(User).where(User.id == world.user_ids["dave"]).values(display_name=XSS)
        )
        await s.execute(
            update(Plan).where(Plan.id == world.plan_ids["m1d2"]).values(name=f"План {XSS}")
        )
        await s.execute(update(Node).where(Node.id == world.node_id).values(name=XSS))
        await s.execute(update(User).where(User.id == world.user_ids["carol"]).values(username=XSS))
    assert_escaped((await ui.get("/overview")).text)


async def test_no_user_secret_or_link_is_on_the_overview(ui: Ui, world: World) -> None:
    page = (await ui.get("/overview")).text
    for secret in ALL_SECRETS:
        assert secret not in page
    assert "tg://proxy" not in page
    assert "t.me/proxy" not in page
    assert not re.search(r"\bee[0-9a-f]{32}", page)


async def test_the_overview_never_writes(ui: Ui, world: World) -> None:
    before = await audit_count(ui.env)
    for _ in range(3):
        assert (await ui.get("/overview")).status_code == 200
    assert await audit_count(ui.env) == before


@pytest.mark.parametrize("query", ["?page=-1", "?page=abc", "?x=" + "a" * 5000, "?status=%00"])
async def test_query_strings_do_not_matter(ui: Ui, query: str) -> None:
    assert (await ui.get("/overview" + query)).status_code == 200


async def test_the_page_uses_the_system_stylesheet(ui: Ui) -> None:
    page = (await ui.get("/overview")).text
    assert '<link rel="stylesheet" href="/static/system.css">' in page
    css = await ui.get("/static/system.css")
    assert css.status_code == 200
    assert css.headers["content-type"].startswith("text/css")


async def test_the_expiring_card_and_the_users_list_agree(ui: Ui, world: World) -> None:
    """The "истекают за 7 дней" number is what its link then shows."""
    page = (await ui.get("/overview")).text
    count, href = cards(page)["Истекают за 7 дней"]
    listing = (await ui.get(href)).text
    assert count == "2"
    assert len(re.findall(r'<div class="users-login mono">', listing)) == int(count)
