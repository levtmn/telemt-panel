# ruff: noqa: PT018  (``assert x and y`` on one object is clearer than two asserts here)
"""The Devices screen: GET /devices and POST /devices/episodes/{id}/ack."""

from __future__ import annotations

import json
import re

import pytest
from sqlalchemy import func, select

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import AuditLog, DeviceOverage, UserLive
from tests.integration.ui_stats.conftest import (
    Ui,
    assert_no_active_content,
    flash_texts,
    text_of,
)
from tests.integration.ui_stats.seed import (
    ALL_SECRETS,
    SECRETS,
    XSS,
    XSS_MARKERS,
    World,
    new_user,
    put_setting,
)

LOGIN_RE = re.compile(r'<div class="mono text-body-secondary stats-person-login">([^<]*)</div>')


def section(page: str, ident: str) -> str:
    match = re.search(rf'<section[^>]*id="{ident}".*?</section>', page, flags=re.DOTALL)
    assert match is not None, f"no section {ident}"
    return match.group(0)


def logins(block: str) -> list[str]:
    return LOGIN_RE.findall(block)


async def episode(ui: Ui, episode_id: int) -> DeviceOverage:
    async with read_session(ui.env.sm) as s:
        found = await s.get(DeviceOverage, episode_id)
        assert found is not None
        return found


async def audit_rows(ui: Ui, action: str = "device.ack") -> list[AuditLog]:
    return await ui.env.audit(action)


# --- the page -----------------------------------------------------------------------------------


async def test_the_page_explains_what_a_device_is_and_shows_the_data_age(
    ui: Ui, world: World
) -> None:
    response = await ui.get("/devices")
    assert response.status_code == 200
    text = text_of(response.text)
    assert "Как считаются устройства" in text
    assert "не менее 10 минут подряд" in text
    assert "никогда не ограничиваются" in text
    assert "неудачный опрос может скрыть устройство" in text
    assert "Данные от 02:59 МСК, 1 мин назад" in text
    assert "Воркер не отвечает" not in text


async def test_the_sidebar_links_the_page(ui: Ui, world: World) -> None:
    page = (await ui.get("/devices")).text
    assert 'href="/devices"' in page
    assert re.search(r'<a class="nav-link active" href="/devices"', page)


async def test_open_episodes_list_who_is_over_with_numbers(ui: Ui, world: World) -> None:
    block = section((await ui.get("/devices")).text, "open")
    assert logins(block) == ["alice", "mallory"]  # oldest episode first
    alice = re.search(rf'<tr id="episode-{world.episode_ids["alice_open"]}">.*?</tr>', block, re.S)
    assert alice is not None
    row = text_of(alice.group(0))
    assert "Алиса Иванова" in row
    assert f'href="/users/{world.user_ids["alice"]}"' in alice.group(0)
    assert "01.01.2026 02:00 МСК" in row  # started an hour ago, Moscow time
    assert "1 ч" in row
    cells = re.findall(r"<td[^>]*>(.*?)</td>", alice.group(0), flags=re.S)
    numbers = [text_of(c) for c in cells]
    assert numbers[1] == "2"  # allowed
    assert numbers[2] == "3"  # sustained now
    assert numbers[3] == "3"  # maximum in the episode
    assert numbers[6] == "3"  # IPs now
    assert "не принято" in row


async def test_an_acknowledged_open_episode_shows_the_mark_and_the_note_escaped(
    ui: Ui, world: World
) -> None:
    page = (await ui.get("/devices")).text
    block = section(page, "open")
    mallory = re.search(
        rf'<tr id="episode-{world.episode_ids["mallory_open"]}">.*?</tr>', block, re.S
    )
    assert mallory is not None
    assert "принято" in text_of(mallory.group(0))
    assert "&lt;script&gt;alert(1)" in mallory.group(0)
    assert not any(marker in page for marker in XSS_MARKERS)


async def test_everyone_online_is_sorted_by_sustained_and_badged(ui: Ui, world: World) -> None:
    block = section((await ui.get("/devices")).text, "online")
    assert logins(block) == ["dave", "alice", "mallory", "bob", "frank", "carol"]
    assert "_probe" not in block  # the system user is never listed
    rows = {
        login: text_of(row)
        for login, row in zip(
            logins(block), re.findall(r"<tr(?: [^>]*)?>.*?</tr>", block, re.S)[1:], strict=True
        )
    }
    assert "Без лимита" in rows["dave"]
    assert "Превышает" in rows["alice"]
    assert "Превышает" in rows["mallory"]
    assert "В норме" in rows["bob"]
    assert "Считается" in rows["carol"]
    assert "node-1: 2 · node-2: 1" in rows["alice"]
    assert "Показаны 1–6 из 6" in text_of(block)


async def test_a_deleted_user_is_shown_without_a_link(ui: Ui, world: World) -> None:
    block = section((await ui.get("/devices")).text, "online")
    assert f'/users/{world.user_ids["frank"]}"' not in block
    frank = re.search(r"<tr[^>]*>(?:(?!</tr>).)*frank.*?</tr>", block, re.S)
    assert frank is not None
    assert "удалён" in text_of(frank.group(0))


async def test_summary_chips_count_what_the_tables_show(ui: Ui, world: World) -> None:
    text = text_of((await ui.get("/devices")).text)
    # 10 addresses are listed per user, but bob and carol share one with alice: 8 distinct ones
    assert "6 пользователей онлайн, 8 IP" in text
    assert "2 сейчас выше лимита" in text
    assert "2 открытых превышения" in text
    assert "2 закрыто за 30 дн." in text


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        ("q=АЛИС", ["alice"]),
        ("q=петров", ["bob"]),
        ("q=ALICE", ["alice"]),
        ("q=%D1%8D%D1%80", ["carol"]),  # "эр" is in "Кэрол"
        ("q=%D1%8D%D1%80%D0%B8%D0%BD", []),  # "эрин": erin is not online
        ("category=друзья", ["alice", "carol"]),
        ("category=семья", []),
        ("q=a&category=друзья", ["alice", "carol"]),
    ],
)
async def test_the_text_and_category_filters(
    ui: Ui, world: World, query: str, expected: list[str]
) -> None:
    block = section((await ui.get(f"/devices?{query}")).text, "online")
    assert logins(block) == expected


async def test_the_plan_filter(ui: Ui, world: World) -> None:
    plan = world.plan_ids["m1d2"]
    block = section((await ui.get(f"/devices?plan={plan}")).text, "online")
    assert logins(block) == ["alice", "bob", "frank"]
    free = world.plan_ids["free"]
    assert logins(section((await ui.get(f"/devices?plan={free}")).text, "online")) == ["dave"]


async def test_an_empty_filter_result_says_so(ui: Ui, world: World) -> None:
    page = (await ui.get("/devices?q=никого")).text
    assert "По этому фильтру сейчас никого нет онлайн" in text_of(page)
    assert 'value="никого"' in page  # the entered value stays in the form


@pytest.mark.parametrize(
    "query",
    [
        "page=0",
        "page=-3",
        "page=abc",
        "page=99999999999999999999",
        "page=%00",
        "plan=abc",
        "plan=0",
        "plan=-1",
        "plan=99999999999999999999",
        "q=" + "x" * 5000,
        "q=%00%01%02" + "я" * 200,
        "category=" + "я" * 500,
        "q=%25&category=_",
        "q=a&q=b&page=2&page=3",
    ],
)
async def test_hostile_query_strings_never_fail(ui: Ui, world: World, query: str) -> None:
    response = await ui.get(f"/devices?{query}")
    assert response.status_code == 200


async def test_the_page_number_is_clamped_to_the_last_page(ui: Ui, world: World) -> None:
    page = (await ui.get("/devices?page=500")).text
    assert logins(section(page, "online")) == ["dave", "alice", "mallory", "bob", "frank", "carol"]


async def test_more_than_a_hundred_online_users_are_paged(ui: Ui, world: World) -> None:
    now = world.now
    async with write_tx(ui.env.sm) as s:
        for i in range(130):
            user = new_user(f"bulk{i:03d}", plan_id=world.plan_ids["m1d2"], now=now)
            s.add(user)
            await s.flush()
            s.add(
                UserLive(
                    user_id=user.id,
                    ts=world.last_tick,
                    ip_count=1,
                    sustained=0,
                    ips_json="{}",
                    per_node_json="{}",
                    connections=None,
                )
            )
    first = (await ui.get("/devices")).text
    assert len(logins(section(first, "online"))) == 100
    assert "Показаны 1–100 из 136" in text_of(first)
    assert 'aria-label="Страницы"' in first
    second = (await ui.get("/devices?page=2")).text
    assert len(logins(section(second, "online"))) == 36
    assert "Показаны 101–136 из 136" in text_of(second)
    beyond = (await ui.get("/devices?page=9")).text
    assert "Показаны 101–136 из 136" in text_of(beyond)
    filtered = (await ui.get("/devices?q=bulk01")).text
    assert len(logins(section(filtered, "online"))) == 10  # bulk010..bulk019


async def test_closed_episodes_of_the_last_thirty_days_only(ui: Ui, world: World) -> None:
    block = section((await ui.get("/devices")).text, "closed")
    assert logins(block) == ["bob", "frank"]  # newest end first; carol's ended 40 days ago
    bob = re.search(rf'<tr id="episode-{world.episode_ids["bob_closed"]}">.*?</tr>', block, re.S)
    assert bob is not None
    row = text_of(bob.group(0))
    assert "принято" in row and "проверено" in row
    assert f'/users/{world.user_ids["frank"]}"' not in block


async def test_no_data_at_all_shows_honest_empty_states(ui: Ui, empty_world: World) -> None:
    page = (await ui.get("/devices")).text
    text = text_of(page)
    assert "Данных пока нет: воркер ещё не записал ни одного опроса." in text
    assert "Пока нет данных: превышения появятся после первых опросов нод." in text
    assert "Пока нет данных: список появится после первых опросов нод." in text
    assert "<table" not in section(page, "open")
    assert "0 пользователей онлайн" in text


async def test_a_silent_worker_is_announced(ui: Ui, world: World) -> None:
    async with write_tx(ui.env.sm) as s:
        await put_setting(s, "worker.heartbeat", world.now - 600, world.now)
    text = text_of((await ui.get("/devices")).text)
    assert "Воркер не отвечает: данные могут быть устаревшими." in text
    assert "Были онлайн в последнем опросе" in text


async def test_old_ticks_make_the_numbers_provisional(ui: Ui, world: World) -> None:
    ui.env.clock.advance(3 * 3600)
    async with write_tx(ui.env.sm) as s:
        await put_setting(s, "worker.heartbeat", ui.env.clock.now() - 5, ui.env.clock.now())
    page = (await ui.get("/devices")).text
    text = text_of(page)
    assert "Новые опросы не записываются уже 3 ч" in text
    assert "Данные от 02:59 МСК, 3 ч назад" in text
    assert "Были онлайн в последнем опросе" in text
    # live numbers of an open episode are not claimed as "now" when they are old
    assert "не в сети" not in section(page, "open")


async def test_hostile_texts_are_escaped_everywhere(ui: Ui, world: World) -> None:
    page = (await ui.get("/devices")).text
    assert not any(marker in page for marker in XSS_MARKERS)
    assert "&lt;script&gt;alert(1)" in page
    assert_no_active_content(page)
    filtered = (await ui.get("/devices", params={"q": XSS, "category": XSS})).text
    assert not any(marker in filtered for marker in XSS_MARKERS)
    assert_no_active_content(filtered)


async def test_no_secret_is_on_the_page(ui: Ui, world: World) -> None:
    for url in ("/devices", "/devices?q=a", "/devices?page=2"):
        page = (await ui.get(url)).text
        assert not any(secret in page.lower() for secret in ALL_SECRETS)
        assert "ee" + SECRETS["alice"] not in page


async def test_the_page_needs_a_session(ui: Ui, world: World) -> None:
    async with ui.env.client() as anonymous:
        response = await anonymous.get("/devices")
    assert response.status_code == 303
    assert response.headers["location"] == "/login?next=%2Fdevices"


# --- acknowledging ------------------------------------------------------------------------------


async def test_acknowledging_an_open_episode(ui: Ui, world: World) -> None:
    ep_id = world.episode_ids["alice_open"]
    response = await ui.post(
        f"/devices/episodes/{ep_id}/ack", {"note": "Согласовано с владельцем", "next": "/devices"}
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/devices"
    page = await ui.follow(response)
    assert "Превышение пользователя alice принято к сведению." in flash_texts(page.text)
    row = await episode(ui, ep_id)
    assert row.acknowledged_at == world.now
    assert row.note == "Согласовано с владельцем"
    assert row.ended_at is None  # the life cycle belongs to the worker
    assert row.max_sustained == 3 and row.allowed == 2
    assert "Согласовано с владельцем" in text_of(section(page.text, "open"))
    entries = await audit_rows(ui)
    assert len(entries) == 1
    entry = entries[0]
    assert entry.entity_type == "user" and entry.entity_id == world.user_ids["alice"]
    assert "alice" in (entry.summary or "")
    diff = json.loads(entry.diff_json or "{}")
    assert diff["episode_id"] == ep_id and diff["first_ack"] is True
    assert diff["note"] == "Согласовано с владельцем"


async def test_a_second_acknowledgement_keeps_the_time_and_replaces_the_note(
    ui: Ui, world: World
) -> None:
    ep_id = world.episode_ids["alice_open"]
    await ui.post(f"/devices/episodes/{ep_id}/ack", {"note": "первая"})
    ui.env.clock.advance(120)
    response = await ui.post(f"/devices/episodes/{ep_id}/ack", {"note": "вторая"})
    assert "Заметка к превышению пользователя alice сохранена." in flash_texts(
        (await ui.follow(response)).text
    )
    row = await episode(ui, ep_id)
    assert row.acknowledged_at == world.now  # the first time
    assert row.note == "вторая"
    entries = await audit_rows(ui)
    assert [json.loads(e.diff_json or "{}")["first_ack"] for e in entries] == [True, False]


async def test_an_empty_note_clears_the_note_and_keeps_the_mark(ui: Ui, world: World) -> None:
    ep_id = world.episode_ids["bob_closed"]
    before = await episode(ui, ep_id)
    assert before.note == "проверено"
    response = await ui.post(f"/devices/episodes/{ep_id}/ack", {"note": "  \n "})
    assert response.status_code == 303
    row = await episode(ui, ep_id)
    assert row.note is None
    assert row.acknowledged_at == before.acknowledged_at


async def test_a_closed_episode_can_be_annotated(ui: Ui, world: World) -> None:
    ep_id = world.episode_ids["carol_old"]
    response = await ui.post(f"/devices/episodes/{ep_id}/ack", {"note": "давно"})
    assert response.status_code == 303
    row = await episode(ui, ep_id)
    assert row.note == "давно" and row.acknowledged_at == world.now and row.ended_at is not None


async def test_the_note_may_have_exactly_500_characters_and_control_characters_go(
    ui: Ui, world: World
) -> None:
    ep_id = world.episode_ids["alice_open"]
    response = await ui.post(f"/devices/episodes/{ep_id}/ack", {"note": "я" * 500})
    assert response.status_code == 303
    assert (await episode(ui, ep_id)).note == "я" * 500
    response = await ui.post(f"/devices/episodes/{ep_id}/ack", {"note": "a\x00b\x07c\r\nd\re"})
    assert response.status_code == 303
    assert (await episode(ui, ep_id)).note == "abc\nd\ne"


async def test_a_note_over_500_characters_is_refused_and_kept_in_the_form(
    ui: Ui, world: World
) -> None:
    ep_id = world.episode_ids["alice_open"]
    long_note = "ж" * 501
    response = await ui.post(f"/devices/episodes/{ep_id}/ack", {"note": long_note})
    assert response.status_code == 422
    assert "Заметка: не более 500 символов." in text_of(response.text)
    assert long_note in response.text  # what was typed is still there
    assert f'id="ack-note-{ep_id}"' in response.text
    row = await episode(ui, ep_id)
    assert row.acknowledged_at is None and row.note is None
    assert await audit_rows(ui) == []


async def test_a_hostile_note_is_escaped_where_it_is_shown_again(ui: Ui, world: World) -> None:
    ep_id = world.episode_ids["alice_open"]
    refused = await ui.post(f"/devices/episodes/{ep_id}/ack", {"note": XSS + "я" * 500})
    assert refused.status_code == 422
    assert not any(marker in refused.text for marker in XSS_MARKERS)
    assert_no_active_content(refused.text)
    accepted = await ui.post(f"/devices/episodes/{ep_id}/ack", {"note": XSS})
    assert accepted.status_code == 303
    page = (await ui.follow(accepted)).text
    assert not any(marker in page for marker in XSS_MARKERS)
    assert "&lt;script&gt;alert(1)" in page


async def test_a_secret_typed_into_a_note_is_masked_before_it_is_stored(
    ui: Ui, world: World
) -> None:
    ep_id = world.episode_ids["alice_open"]
    secret = SECRETS["alice"]
    await ui.post(f"/devices/episodes/{ep_id}/ack", {"note": f"ссылка ee{secret}"})
    stored = (await episode(ui, ep_id)).note or ""
    assert secret not in stored
    assert secret not in (await ui.get("/devices")).text.lower()
    entry = (await audit_rows(ui))[0]
    assert secret not in (entry.diff_json or "")
    assert secret not in (entry.summary or "")


@pytest.mark.parametrize("episode_id", ["999999", "0", "abc", "-1", "1.5", "99999999999999999999"])
async def test_an_unknown_episode_is_a_friendly_404(ui: Ui, world: World, episode_id: str) -> None:
    response = await ui.post(f"/devices/episodes/{episode_id}/ack", {"note": "x"})
    assert response.status_code == 404
    assert "Превышение не найдено." in text_of(response.text)
    assert "<html" in response.text  # the error page of the panel, not a bare body
    assert await audit_rows(ui) == []


async def test_an_acknowledgement_without_a_valid_token_changes_nothing(
    ui: Ui, world: World
) -> None:
    ep_id = world.episode_ids["alice_open"]
    for data in ({"note": "x"}, {"note": "x", "csrf_token": "nope"}):
        response = await ui.client.post(f"/devices/episodes/{ep_id}/ack", data=data)
        assert response.status_code == 403
    response = await ui.post(f"/devices/episodes/{ep_id}/ack", {"note": "x"}, csrf=False)
    assert response.status_code == 403
    row = await episode(ui, ep_id)
    assert row.acknowledged_at is None and row.note is None
    assert await audit_rows(ui) == []


async def test_get_is_not_allowed_on_the_ack_route(ui: Ui, world: World) -> None:
    response = await ui.get(f"/devices/episodes/{world.episode_ids['alice_open']}/ack")
    assert response.status_code == 405


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("/devices", "/devices"),
        ("/devices?q=a&page=2", "/devices?q=a&page=2"),
        ("/devices#open", "/devices#open"),
        ("/users/5#stats", "/users/5#stats"),
        ("/users/5", "/users/5"),
        ("https://evil.example/", "/devices"),
        ("//evil.example/x", "/devices"),
        ("/\\evil.example", "/devices"),
        ("/login", "/devices"),
        ("/overview", "/devices"),
        ("/devicesX", "/devices"),
        ("javascript:alert(1)", "/devices"),
        ("", "/devices"),
    ],
)
async def test_only_devices_and_card_addresses_are_followed(
    ui: Ui, world: World, target: str, expected: str
) -> None:
    ep_id = world.episode_ids["alice_open"]
    response = await ui.post(f"/devices/episodes/{ep_id}/ack", {"note": "n", "next": target})
    assert response.status_code == 303
    assert response.headers["location"] == expected


async def test_the_ack_form_of_every_row_carries_its_own_ids(ui: Ui, world: World) -> None:
    page = (await ui.get("/devices")).text
    for name in ("alice_open", "mallory_open", "bob_closed", "frank_closed"):
        ep_id = world.episode_ids[name]
        assert f'action="/devices/episodes/{ep_id}/ack"' in page
        assert f'id="ack-note-{ep_id}"' in page
    assert page.count('name="csrf_token"') >= 4
    ids = re.findall(r'id="([^"]+)"', page)
    assert len(ids) == len(set(ids))  # no duplicate element ids


async def test_the_acknowledgement_does_not_count_as_a_new_episode(ui: Ui, world: World) -> None:
    async with read_session(ui.env.sm) as s:
        before = (await s.execute(select(func.count()).select_from(DeviceOverage))).scalar_one()
    await ui.post(f"/devices/episodes/{world.episode_ids['alice_open']}/ack", {"note": "n"})
    async with read_session(ui.env.sm) as s:
        after = (await s.execute(select(func.count()).select_from(DeviceOverage))).scalar_one()
    assert before == after == 5
