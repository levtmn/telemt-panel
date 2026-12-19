# ruff: noqa: F811  (imported fixtures are used as parameters)
"""The Backups screen: a paginated, read-only journal of the ``backups`` table."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

import pytest

from mtpanel.db.models import Backup
from mtpanel.web.routes.backups import MAX_ERROR_CHARS, PAGE_SIZE, age_ru, describe_backup
from tests.integration.ui_system.conftest import (
    LEAKY_HEX,
    XSS,
    Ui,
    World,
    add_backup,
    assert_escaped,
    audit_count,
    backup_row_ids,
    fast_argon2,  # noqa: F401  (autouse fixture)
    form_action_paths,
    main_of,
    text_of,
    ui,  # noqa: F401  (fixture)
    web_env,  # noqa: F401  (fixture)
    world,  # noqa: F401  (fixture)
)
from tests.unit.test_web_harness import make_settings


def row_of(page: str, row_id: int) -> str:
    match = re.search(rf'<tbody id="backup-{row_id}">.*?</tbody>', page, flags=re.DOTALL)
    assert match is not None, row_id
    return match.group(0)


def cells(row: str) -> list[str]:
    """Texts of the seven cells of the main row (the note row is read with :func:`note`)."""
    main = re.search(r'<tr class="sys-row-main">.*?</tr>', row, flags=re.DOTALL)
    assert main is not None
    return [text_of(c) for c in re.findall(r"<td[^>]*>(.*?)</td>", main.group(0), flags=re.DOTALL)]


def note(row: str) -> str:
    """Text of the note row (file name, error), or an empty string."""
    found = re.search(r'<tr class="sys-row-note">.*?</tr>', row, flags=re.DOTALL)
    return text_of(found.group(0)) if found else ""


# --- the table -------------------------------------------------------------------------------


async def test_an_empty_journal_has_a_helpful_empty_state(ui: Ui) -> None:
    response = await ui.get("/backups")
    assert response.status_code == 200
    assert "<title>Резервные копии · Панель MTProto</title>" in response.text
    text = text_of(main_of(response.text))
    assert "Резервных копий пока нет" in text
    assert "mtpanel backup create" in text
    assert backup_row_ids(response.text) == []
    assert "<table" not in response.text


async def test_rows_are_newest_first(ui: Ui, world: World) -> None:
    now = ui.env.clock.now()
    newest = await add_backup(ui.env, started_at=now - 60)
    middle = await add_backup(ui.env, started_at=now - 5000, kind="hostconf")
    shown = backup_row_ids((await ui.get("/backups")).text)
    assert shown == [newest, middle, world.backup_ids[1], world.backup_ids[0]]


async def test_equal_start_times_are_ordered_by_id(ui: Ui) -> None:
    now = ui.env.clock.now()
    ids = [await add_backup(ui.env, started_at=now - 100) for _ in range(3)]
    assert backup_row_ids((await ui.get("/backups")).text) == list(reversed(ids))


async def test_a_successful_row_shows_every_column(ui: Ui, world: World) -> None:
    page = (await ui.get("/backups")).text
    row = row_of(page, world.backup_ids[1])
    kind, started, finished, size, status, integrity, uploaded = cells(row)
    assert kind == "Ежечасная"
    assert note(row) == "hourly-20251231T210000Z.sqlite.zst.age"
    assert started == "01.01.2026 01:00 МСК 2 часа назад"  # the fake clock is 03:00 MSK
    assert finished == "01.01.2026 01:00:12 МСК"
    assert size == "2,4 МБ"
    assert status == "Успешно"
    assert integrity == "да"
    assert uploaded == "да"
    assert 'title="01.01.2026 01:01 МСК"' in row  # the upload time is the tooltip


async def test_the_three_kinds_and_hostconf_have_russian_names(ui: Ui) -> None:
    now = ui.env.clock.now()
    ids = {
        kind: await add_backup(ui.env, kind=kind, started_at=now - i * 100)
        for i, kind in enumerate(("hourly", "daily", "pre_upgrade", "hostconf"))
    }
    page = (await ui.get("/backups")).text
    names = {kind: cells(row_of(page, row_id))[0] for kind, row_id in ids.items()}
    assert names["hourly"].startswith("Ежечасная")
    assert names["daily"].startswith("Ежедневная")
    assert names["pre_upgrade"].startswith("Перед обновлением")
    assert names["hostconf"].startswith("Конфигурация сервера")


async def test_a_failed_row_shows_the_error_and_dashes(ui: Ui) -> None:
    row_id = await add_backup(
        ui.env,
        status="failed",
        error="OSError: disk full",
        size_bytes=None,
        integrity_ok=None,
        uploaded_at=None,
        local_path=None,
    )
    row = row_of((await ui.get("/backups")).text, row_id)
    kind, _started, _finished, size, status, integrity, uploaded = cells(row)
    assert kind == "Ежечасная"
    assert note(row) == "OSError: disk full"
    assert size == "—"
    assert status == "Ошибка"
    assert integrity == "—"
    assert uploaded == "—"
    assert 'class="badge text-bg-danger">Ошибка' in row


async def test_integrity_false_is_a_red_no(ui: Ui) -> None:
    row_id = await add_backup(ui.env, status="failed", integrity_ok=False, error="bad copy")
    row = row_of((await ui.get("/backups")).text, row_id)
    assert '<span class="badge text-bg-danger">нет</span>' in row


async def test_a_running_row_is_not_an_error(ui: Ui) -> None:
    row_id = await add_backup(
        ui.env,
        status="running",
        finished_at=None,
        size_bytes=None,
        integrity_ok=None,
        uploaded_at=None,
        local_path=None,
    )
    kind, _started, finished, size, status, integrity, uploaded = cells(
        row_of((await ui.get("/backups")).text, row_id)
    )
    assert (finished, size, integrity, uploaded) == ("—", "—", "—", "—")
    assert status == "Выполняется"
    assert "Ежечасная" in kind


async def test_only_the_file_name_is_shown_never_the_directory(ui: Ui, world: World) -> None:
    page = (await ui.get("/backups")).text
    assert "hourly-20251231T210000Z.sqlite.zst.age" in page
    assert "/var/lib/mtpanel" not in page
    assert "backups/hourly" not in page


async def test_a_path_without_a_file_name_shows_nothing(ui: Ui) -> None:
    row_id = await add_backup(ui.env, local_path="/")
    row = row_of((await ui.get("/backups")).text, row_id)
    assert "sys-sub mono" not in row


# --- error texts: redacted and escaped -------------------------------------------------------


async def test_error_text_is_redacted_again_and_escaped(ui: Ui) -> None:
    row_id = await add_backup(
        ui.env,
        status="failed",
        error=(
            f"upload failed: secret={LEAKY_HEX} ee{LEAKY_HEX}6578616d70 "
            "Authorization: Bearer abcdefghijklmnop password=hunter2 "
            f"bot123456789:{'A' * 35} {XSS}"
        ),
    )
    page = (await ui.get("/backups")).text
    row = row_of(page, row_id)
    for needle in (LEAKY_HEX, "abcdefghijklmnop", "hunter2", "A" * 35):
        assert needle not in page
    assert "upload failed" in row
    assert_escaped(page)


async def test_a_long_error_is_cut(ui: Ui) -> None:
    row_id = await add_backup(ui.env, status="failed", error="x" * 5000)
    row = row_of((await ui.get("/backups")).text, row_id)
    assert "x" * MAX_ERROR_CHARS in row
    assert "x" * (MAX_ERROR_CHARS + 1) not in row


async def test_the_file_name_is_escaped(ui: Ui) -> None:
    # the name is what follows the last "/", so the payload must not contain one
    await add_backup(ui.env, local_path='/var/lib/"><img src=x onerror=alert(2)>')
    page = (await ui.get("/backups")).text
    assert "<img src=x onerror" not in page
    assert "&lt;img src=x onerror=alert(2)&gt;" in page


# --- paging ----------------------------------------------------------------------------------


async def seed_many(ui: Ui, n: int) -> list[int]:
    now = ui.env.clock.now()
    return [await add_backup(ui.env, started_at=now - 60 * (i + 1)) for i in range(n)]


async def test_pages_have_fifty_rows(ui: Ui) -> None:
    ids = await seed_many(ui, 120)
    seen: list[int] = []
    for page_no, expected in ((1, PAGE_SIZE), (2, PAGE_SIZE), (3, 20)):
        page = (await ui.get(f"/backups?page={page_no}")).text
        shown = backup_row_ids(page)
        assert len(shown) == expected
        seen.extend(shown)
        start = (page_no - 1) * PAGE_SIZE + 1
        assert f"Найдено: 120. Показаны {start}–{start + expected - 1}." in text_of(page)
    assert seen == ids  # newest first == the order they were seeded in


async def test_a_page_beyond_the_end_shows_the_last_page(ui: Ui) -> None:
    await seed_many(ui, 60)
    response = await ui.get("/backups?page=99999")
    assert response.status_code == 200
    assert len(backup_row_ids(response.text)) == 10


@pytest.mark.parametrize("page", ["0", "-1", "abc", "1.5", "", "9" * 40, "%00", "١"])
async def test_a_bad_page_number_is_page_one(ui: Ui, page: str) -> None:
    await seed_many(ui, 3)
    response = await ui.get(f"/backups?page={page}")
    assert response.status_code == 200
    assert len(backup_row_ids(response.text)) == 3


async def test_the_pager_links_stay_on_the_page(ui: Ui) -> None:
    await seed_many(ui, 60)
    links = re.findall(r'class="page-link" href="([^"]+)"', (await ui.get("/backups")).text)
    assert "/backups?page=2" in links
    assert all(link.startswith("/backups") for link in links)


# --- the note, no actions --------------------------------------------------------------------


async def test_the_note_explains_how_backups_are_made(ui: Ui) -> None:
    text = text_of(main_of((await ui.get("/backups")).text))
    assert "mtpanel-backup.timer" in text
    assert "каждый час" in text
    assert "mtpanel backup create" in text
    assert "mtpanel backup verify" in text
    assert "mtpanel backup restore" in text
    assert "безопасный режим" in text
    assert "кнопок здесь нет" in text


async def test_the_note_uses_the_configured_retention(ui_for: Callable[..., Any]) -> None:
    settings = make_settings(
        backup={"keep_local_days": 7, "hourly_keep": 24, "gcs_bucket": "b", "age_recipients": ["k"]}
    )
    async with ui_for(settings) as ui:
        text = text_of(main_of((await ui.get("/backups")).text))
    assert "последние 24 почасовых и ежедневные за 7 дней" in text
    assert "отдельная служба выгружает её в облачное хранилище" in text
    assert "не задан" not in text


async def test_the_note_warns_when_no_age_recipient_is_configured(ui: Ui) -> None:
    text = text_of(main_of((await ui.get("/backups")).text))
    assert "Ключ шифрования age не задан в настройках: копии не создаются" in text
    assert "облачное хранилище" not in text


async def test_there_are_no_actions_on_the_page(ui: Ui, world: World) -> None:
    main = main_of((await ui.get("/backups")).text)
    assert form_action_paths(main) == []
    assert "<button" not in main
    assert "<input" not in main


async def test_the_backups_page_accepts_only_get_and_never_writes(ui: Ui, world: World) -> None:
    before = await audit_count(ui.env)
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        response = await ui.client.request(method, "/backups", headers={"X-CSRF-Token": ui.csrf})
        assert response.status_code == 405, method
    for _ in range(2):
        await ui.get("/backups")
    assert await audit_count(ui.env) == before


# --- helpers (unit) --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("seconds", "expected"),
    [
        (-500, "только что"),
        (0, "только что"),
        (59, "только что"),
        (60, "1 минуту назад"),
        (120, "2 минуты назад"),
        (5 * 60, "5 минут назад"),
        (21 * 60, "21 минуту назад"),
        (59 * 60 + 59, "59 минут назад"),
        (3600, "1 час назад"),
        (2 * 3600, "2 часа назад"),
        (5 * 3600, "5 часов назад"),
        (11 * 3600, "11 часов назад"),
        (21 * 3600, "21 час назад"),
        (86399, "23 часа назад"),
        (86400, "1 день назад"),
        (3 * 86400, "3 дня назад"),
        (14 * 86400, "14 дней назад"),
        (365 * 86400, "365 дней назад"),
    ],
)
def test_age_ru(seconds: int, expected: str) -> None:
    assert age_ru(seconds) == expected


def test_describe_backup_handles_every_field() -> None:
    row = Backup(
        id=7,
        kind="daily",
        started_at=1000,
        finished_at=1010,
        local_path="/a/b/daily-1.sqlite.zst.age",
        size_bytes=10,
        sha256=None,
        integrity_ok=True,
        row_counts_json=None,
        uploaded_at=None,
        gcs_uri=None,
        status="failed",
        error=f"password=hunter2 {LEAKY_HEX}",
    )
    view = describe_backup(row, 1000 + 7200)
    assert view.kind_label == "Ежедневная"
    assert view.file_name == "daily-1.sqlite.zst.age"
    assert view.status_label == "Ошибка"
    assert view.status_tone == "danger"
    assert view.integrity_ok is True
    assert view.age == "2 часа назад"
    assert view.error is not None
    assert "hunter2" not in view.error
    assert LEAKY_HEX not in view.error
