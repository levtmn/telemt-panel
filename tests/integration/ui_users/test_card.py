"""``GET /users/{id}``: the user card, its links and QR codes, audit and 404s."""

from __future__ import annotations

import base64
import html
import re
from datetime import date, timedelta
from xml.etree import ElementTree as ET

import pytest
from sqlalchemy import select, update

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import AuditLog, User
from mtpanel.domain import audit as audit_domain
from mtpanel.domain import entry_points, users
from mtpanel.timeutil import expiry_ts
from tests.integration.ui_users.conftest import (
    ALL_SECRETS,
    SECRETS,
    XSS,
    Ui,
    World,
    assert_no_active_content,
    flash_texts,
    text_of,
)

TLS_HEX = b"a.example.com".hex()


def expected_links(username: str) -> list[tuple[str, str]]:
    secret = SECRETS[username]
    out = []
    for host in ("proxy1.example.com", "proxy2.example.com"):
        query = f"server={host}&port=443&secret=ee{secret}{TLS_HEX}"
        out.append((f"tg://proxy?{query}", f"https://t.me/proxy?{query}"))
    return out


async def card(ui: Ui, world: World, username: str) -> str:
    response = await ui.get(f"/users/{world.user_ids[username]}")
    assert response.status_code == 200, response.text[:500]
    return response.text


# --- header and summary -------------------------------------------------------------------------


async def test_the_card_header_and_summary(ui: Ui, world: World) -> None:
    page = await card(ui, world, "alice")
    text = text_of(page)
    assert "<title>Алиса Иванова · Панель MTProto</title>" in page
    assert re.search(r"<h1[^>]*>Алиса Иванова</h1>", page)
    assert re.search(r'class="mono text-body-secondary">alice</div>', page)
    assert '<span class="badge text-bg-success">Активен</span>' in page
    assert "Месяц, 2 устройства (платный)" in text
    assert "Лимит устройств 2 устройства" in text
    assert "31.01.2026 (23:59 МСК) осталось 30 дней" in text
    assert "Категория друзья" in text
    assert "E-mail alice@example.com" in text
    assert "E-mail: да; Telegram: да" in text
    assert "Секрет не менялся" in text
    assert "Создан 01.01.2026 03:00 МСК" in text
    assert "Изменён 01.01.2026 03:00 МСК" in text
    assert "Заметки Первая запись" in text


async def test_the_card_shows_the_observe_mode_banner(ui: Ui, world: World) -> None:
    text = text_of(await card(ui, world, "alice"))
    assert (
        "Режим наблюдения: изменения сохраняются в панели и пока не отправляются на ноды." in text
    )


@pytest.mark.parametrize(
    ("username", "expected"),
    [
        ("bob", "20.12.2025 (23:59 МСК) истёк 12 дней назад"),
        ("carol", "01.01.2026 (23:59 МСК) сегодня последний день"),
        ("dave", "04.01.2026 (23:59 МСК) осталось 3 дня"),
        ("erin", "Срок бессрочно"),
    ],
)
async def test_the_card_expiry_variants(ui: Ui, world: World, username: str, expected: str) -> None:
    assert expected in text_of(await card(ui, world, username))


async def test_the_status_badge_of_an_expired_active_user(ui: Ui, world: World) -> None:
    page = await card(ui, world, "bob")
    assert '<span class="badge text-bg-danger">Истёк</span>' in page


async def test_a_disabled_user_shows_the_reason_and_the_enable_form(ui: Ui, world: World) -> None:
    page = await card(ui, world, "frank")
    text = text_of(page)
    assert "Отключён" in text
    assert "Причина: нарушение правил" in text
    assert "Включить доступ" in text
    assert 'name="action" value="enable"' in page
    assert 'name="action" value="disable"' not in page


async def test_an_active_user_shows_the_disable_form_with_reasons(ui: Ui, world: World) -> None:
    page = await card(ui, world, "alice")
    assert 'name="action" value="disable"' in page
    for label in ("по решению администратора", "платёж отклонён", "нарушение правил"):
        assert label in page


async def test_a_nonstandard_expiry_shows_its_time_and_the_normalise_hint(
    ui: Ui, world: World
) -> None:
    async with write_tx(ui.env.sm) as s:
        await s.execute(
            update(User)
            .where(User.id == world.user_ids["alice"])
            .values(expires_at=expiry_ts(date(2026, 3, 3)) - 3600 * 5, expiry_nonstandard=True)
        )
    text = text_of(await card(ui, world, "alice"))
    assert "03.03.2026 (18:59 МСК)" in text
    assert "приведения к 23:59" in text or "привести к 23:59" in text


async def test_the_user_notes_are_shown_with_their_line_breaks_preserved(
    ui: Ui, world: World
) -> None:
    async with write_tx(ui.env.sm) as s:
        await users.update_user(
            s, world.user_ids["alice"], actor="cli", notes="строка 1\nстрока 2", clock=ui.env.clock
        )
    page = await card(ui, world, "alice")
    assert 'class="users-notes">строка 1\nстрока 2</dd>' in page


async def test_a_plan_that_was_deactivated_stays_selectable_for_its_users(
    ui: Ui, world: World
) -> None:
    async with write_tx(ui.env.sm) as s:
        await s.execute(
            update(User)
            .where(User.id == world.user_ids["dave"])
            .values(plan_id=world.plan_ids["old"])
        )
    page = await card(ui, world, "dave")
    assert re.search(
        rf'<option value="{world.plan_ids["old"]}" selected>Старый тариф \(текущий\)</option>', page
    )


# --- links and QR codes -------------------------------------------------------------------------


async def test_one_link_row_per_entry_point_with_both_forms_and_copy_buttons(
    ui: Ui, world: World
) -> None:
    page = await card(ui, world, "alice")
    for label, (tg, web) in zip(world.entry_labels, expected_links("alice"), strict=True):
        assert label in page
        assert f'href="{html.escape(tg)}"' in page  # the tg:// link as a button
        assert f'<a class="users-link-url break-all" href="{html.escape(web)}">' in page
        assert f'data-copy="{html.escape(web)}"' in page
        assert f'data-copy="{html.escape(tg)}"' in page
    assert page.count("Открыть в Telegram") == 2
    assert page.count("Копировать ссылку") == 2
    assert re.search(r'<a class="btn btn-primary btn-sm" href="tg://proxy\?', page)


async def test_the_secret_is_in_the_links_of_the_card_and_only_of_that_user(
    ui: Ui, world: World
) -> None:
    page = await card(ui, world, "alice")
    assert SECRETS["alice"] in page
    for other in ("bob", "carol", "dave", "erin", "frank", "grace"):
        assert SECRETS[other] not in page


async def test_qr_codes_are_inline_svg_images_of_the_https_links(ui: Ui, world: World) -> None:
    page = await card(ui, world, "alice")
    sources = re.findall(
        r'<img class="qr-image" src="(data:image/svg\+xml;base64,[A-Za-z0-9+/=]+)"', page
    )
    assert len(sources) == 2
    assert len(set(sources)) == 2  # different links, different codes
    for source in sources:
        svg = base64.b64decode(source.split(",", 1)[1]).decode()
        root = ET.fromstring(svg)  # noqa: S314
        assert root.tag.endswith("svg")
        assert "<script" not in svg
    assert 'alt="QR-код ссылки: Основной"' in page
    assert re.search(r'width="256" height="256"', page)


async def test_no_script_style_or_handler_is_rendered_on_the_card(ui: Ui, world: World) -> None:
    assert_no_active_content(await card(ui, world, "alice"))


async def test_without_entry_points_the_card_says_so_and_audits_nothing(
    ui: Ui, world: World
) -> None:
    async with write_tx(ui.env.sm) as s:
        for row in await entry_points.list_entry_points(s):
            await entry_points.retire_entry_point(s, row.id, actor="cli", clock=ui.env.clock)
    page = await card(ui, world, "alice")
    assert "Нет точек входа для ссылок" in page
    assert 'href="/entry-points"' in page
    assert "tg://" not in page
    assert "qr-image" not in page
    assert SECRETS["alice"] not in page
    assert await ui.env.audit("user.links_viewed") == []


async def test_an_entry_point_not_in_links_is_not_shown(ui: Ui, world: World) -> None:
    async with write_tx(ui.env.sm) as s:
        first = (await entry_points.list_entry_points(s))[0]
        await entry_points.update_entry_point(
            s, first.id, actor="cli", in_links=False, clock=ui.env.clock
        )
    page = await card(ui, world, "alice")
    assert page.count("Открыть в Telegram") == 1
    assert "proxy1.example.com" not in page


async def test_a_broken_entry_point_does_not_break_the_card(
    ui: Ui, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def broken(session: object, user: object) -> list[object]:
        raise ValueError("entry point 'x' has an invalid port: 0")

    monkeypatch.setattr(users, "links_for_user", broken)
    page = await card(ui, world, "alice")
    assert "Не удалось построить ссылки" in page
    assert "invalid port" not in page  # internals are not shown
    assert await ui.env.audit("user.links_viewed") == []


# --- audit of link views ------------------------------------------------------------------------


async def test_every_card_view_with_links_writes_a_links_viewed_audit_row(
    ui: Ui, world: World
) -> None:
    admin = await ui.env.admin()
    assert await ui.env.audit("user.links_viewed") == []
    await card(ui, world, "alice")
    await card(ui, world, "alice")
    await card(ui, world, "bob")
    rows = await ui.env.audit("user.links_viewed")
    assert [r.entity_id for r in rows] == [
        world.user_ids["alice"],
        world.user_ids["alice"],
        world.user_ids["bob"],
    ]
    for row in rows:
        assert row.actor == f"admin:{admin.id}"
        assert row.entity_type == "user"
        assert row.ip == "203.0.113.10"
        assert row.request_id
        assert row.diff_json == '{"links":2}'
    assert rows[0].summary == "Просмотр ссылок пользователя alice"


async def test_pages_other_than_the_card_do_not_audit_link_views(ui: Ui, world: World) -> None:
    await ui.get("/users")
    await ui.get("/users?status=deleted")
    await ui.get("/users/new")
    assert await ui.env.audit("user.links_viewed") == []


async def test_a_404_card_writes_no_audit_row(ui: Ui, world: World) -> None:
    await ui.get(f"/users/{world.user_ids['grace']}")
    await ui.get("/users/99999")
    assert await ui.env.audit("user.links_viewed") == []


async def test_no_audit_row_ever_holds_a_secret_or_a_link(ui: Ui, world: World) -> None:
    await card(ui, world, "alice")
    await card(ui, world, "carol")
    async with read_session(ui.env.sm) as s:
        rows = (await s.scalars(select(AuditLog))).all()
    blob = "\n".join(f"{r.action}|{r.summary}|{r.diff_json}" for r in rows)
    for secret in ALL_SECRETS:
        assert secret not in blob
    assert "tg://" not in blob
    assert "t.me/proxy" not in blob


async def test_when_the_audit_write_fails_no_link_is_shown(
    ui: Ui, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def failing(*args: object, **kwargs: object) -> None:
        raise RuntimeError("audit store down")

    monkeypatch.setattr(audit_domain, "record", failing)
    response = await ui.get(f"/users/{world.user_ids['alice']}")
    assert response.status_code == 500
    assert SECRETS["alice"] not in response.text
    assert "tg://" not in response.text
    assert "audit store down" not in response.text


# --- history, audit, empty states ---------------------------------------------------------------


async def test_the_history_shows_the_creation_and_later_changes(ui: Ui, world: World) -> None:
    async with write_tx(ui.env.sm) as s:
        await users.set_expiry(
            s,
            world.user_ids["alice"],
            actor="admin:1",
            expires_on=date(2026, 6, 6),
            comment="по просьбе <b>друга</b>",
            clock=ui.env.clock,
        )
        await users.set_plan(
            s,
            world.user_ids["alice"],
            actor="admin:1",
            plan_id=world.plan_ids["m3d3"],
            clock=ui.env.clock,
        )
    page = await card(ui, world, "alice")
    text = text_of(page)
    assert "История подписки" in text
    assert "Администратор" in text  # creation
    assert "Правка администратора" in text
    assert "31.01.2026 → 06.06.2026" in text
    assert "тариф: Месяц, 2 устройства → 3 месяца, 3 устройства" in text
    assert "по просьбе <b>друга</b>" in text  # escaped in the HTML, shown as text
    assert "по просьбе <b>друга</b>" not in page
    assert "Создание пользователя" in text
    assert "— → 31.01.2026" in text


async def test_the_history_of_a_user_without_expiry(ui: Ui, world: World) -> None:
    text = text_of(await card(ui, world, "erin"))
    assert "— → бессрочно" in text


async def test_the_audit_section_lists_recent_entries_for_this_user_only(
    ui: Ui, world: World
) -> None:
    async with write_tx(ui.env.sm) as s:
        await users.update_user(
            s, world.user_ids["alice"], actor="cli", category="новая", clock=ui.env.clock
        )
    text = text_of(await card(ui, world, "alice"))
    assert "Журнал действий" in text
    assert "Создан пользователь alice" in text
    assert "Изменён пользователь alice: категория" in text
    assert "Создан пользователь bob" not in text
    assert "консоль" in text  # actor "cli"


async def test_the_audit_section_summarises_link_views_instead_of_listing_them(
    ui: Ui, world: World
) -> None:
    for _ in range(3):
        await card(ui, world, "alice")
    page = await card(ui, world, "alice")
    text = text_of(page)
    assert "Ссылки просматривались 3 раза" in text
    assert "Просмотр ссылок" not in text  # not a row of the list
    assert "последний раз 01.01.2026 03:00 МСК" in text


async def test_the_audit_list_is_limited_to_20_entries(ui: Ui, world: World) -> None:
    async with write_tx(ui.env.sm) as s:
        for i in range(30):
            await users.update_user(
                s, world.user_ids["alice"], actor="cli", notes=f"v{i}", clock=ui.env.clock
            )
    page = await card(ui, world, "alice")
    assert len(re.findall(r"Изменён пользователь alice", page)) == 20


async def test_the_history_is_limited_to_50_rows(ui: Ui, world: World) -> None:
    async with write_tx(ui.env.sm) as s:
        for i in range(55):
            await users.set_expiry(
                s,
                world.user_ids["alice"],
                actor="cli",
                expires_on=date(2027, 1, 1) + timedelta(days=i),
                clock=ui.env.clock,
            )
    text = text_of(await card(ui, world, "alice"))
    assert "Показаны последние 50 записей." in text


async def test_the_sections_for_data_that_arrives_later_are_honest_empty_states(
    ui: Ui, world: World
) -> None:
    text = text_of(await card(ui, world, "alice"))
    for title in ("Платежи", "Уведомления"):
        assert title in text
    # the payments block is live since M3 (a lazy fragment); only the notifications one waits
    assert text.count("Нет данных:") == 1
    assert "Нет данных: центр уведомлений включится на следующем этапе." in text
    assert "учёт платежей включится" not in text
    # the statistics section is live now: it loads from its own fragment
    assert "Устройства и трафик" in text


# --- 404 ----------------------------------------------------------------------------------------


async def make_system_user(ui: Ui) -> int:
    async with write_tx(ui.env.sm) as s:
        user = User(
            username="_probe",
            display_name="probe",
            is_system=True,
            status="active",
            plan_id=None,
            secret="9" * 32,
            rev=1,
            created_at=ui.env.clock.now(),
            updated_at=ui.env.clock.now(),
        )
        s.add(user)
        await s.flush()
        return int(user.id)


@pytest.mark.parametrize(
    "path", ["/users/99999", "/users/0", "/users/abc", "/users/-1", "/users/1.5"]
)
async def test_unknown_ids_are_a_404_page(ui: Ui, world: World, path: str) -> None:
    response = await ui.get(path)
    assert response.status_code == 404
    text = text_of(response.text)
    assert "Страница не найдена" in text or "Пользователь не найден" in text
    assert not re.search(r"[0-9a-f]{32}", response.text)


async def test_a_huge_id_is_a_404_not_a_crash(ui: Ui, world: World) -> None:
    for raw in ("9" * 30, "9" * 5000):
        assert (await ui.get(f"/users/{raw}")).status_code == 404


async def test_a_deleted_user_has_no_card(ui: Ui, world: World) -> None:
    response = await ui.get(f"/users/{world.user_ids['grace']}")
    assert response.status_code == 404
    assert "Пользователь не найден" in response.text
    assert SECRETS["grace"] not in response.text
    assert "Грейс" not in response.text


async def test_the_system_user_has_no_card(ui: Ui, world: World) -> None:
    probe_id = await make_system_user(ui)
    response = await ui.get(f"/users/{probe_id}")
    assert response.status_code == 404
    assert "9" * 32 not in response.text
    for action in ("edit", "plan", "expiry", "status", "rotate-secret", "delete"):
        assert (await ui.post(f"/users/{probe_id}/{action}", {})).status_code == 404
    async with read_session(ui.env.sm) as s:
        assert (await s.get(User, probe_id)).status == "active"  # type: ignore[union-attr]


async def test_the_404_page_keeps_the_layout_for_the_logged_in_admin(ui: Ui, world: World) -> None:
    response = await ui.get("/users/99999")
    assert 'class="app-shell"' in response.text
    assert 'href="/users"' in response.text


async def test_users_new_is_not_taken_for_an_id(ui: Ui, world: World) -> None:
    assert (await ui.get("/users/new")).status_code == 200


# --- XSS and headers ----------------------------------------------------------------------------


async def test_user_controlled_text_is_escaped_on_the_card(ui: Ui, world: World) -> None:
    async with write_tx(ui.env.sm) as s:
        await users.update_user(
            s,
            world.user_ids["alice"],
            actor="cli",
            display_name=XSS,
            category=XSS[:60],
            notes=XSS,
            clock=ui.env.clock,
        )
        first = (await entry_points.list_entry_points(s))[0]
        await entry_points.update_entry_point(
            s, first.id, actor="cli", label=XSS[:60], clock=ui.env.clock
        )
    page = await card(ui, world, "alice")
    assert "<script>alert(1)" not in page
    assert "<img src=x" not in page
    assert "&lt;script&gt;alert(1)" in page
    assert_no_active_content(page)


async def test_the_card_is_never_cached_and_keeps_the_security_headers(
    ui: Ui, world: World
) -> None:
    response = await ui.get(f"/users/{world.user_ids['alice']}")
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert "script-src 'self'" in response.headers["content-security-policy"]
    assert "img-src 'self' data:" in response.headers["content-security-policy"]


async def test_the_flash_after_an_action_is_shown_on_the_card_once(ui: Ui, world: World) -> None:
    response = await ui.post(
        f"/users/{world.user_ids['alice']}/edit", {"display_name": "Алиса Новая"}
    )
    page = (await ui.follow(response)).text
    assert flash_texts(page) == ["Данные пользователя сохранены."]
    assert flash_texts((await ui.get(response.headers["location"])).text) == []
