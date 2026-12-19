# ruff: noqa: F811  (imported fixtures are used as parameters)
"""Defects found by the independent review of the system screens, one test per defect."""

from __future__ import annotations

import json
import re

import pytest
from sqlalchemy import update

from mtpanel.db.engine import write_tx
from mtpanel.db.models import Admin, Node
from mtpanel.web.routes.backups import MAX_SHOWN_EPOCH, number_ru, safe_epoch
from tests.integration.ui_system.conftest import (
    Ui,
    World,
    add_audit_rows,
    add_backup,
    fast_argon2,  # noqa: F401  (autouse fixture)
    main_of,
    text_of,
    ui,  # noqa: F401  (fixture)
    web_env,  # noqa: F401  (fixture)
    world,  # noqa: F401  (fixture)
)
from tests.integration.ui_system.test_backups import cells, row_of

#: A time no ``datetime`` can print (year 33658): a damaged row, not a real one.
ABSURD = 10**12


# --- a damaged time in one row must not take the whole page down ------------------------------


def test_safe_epoch_clamps_into_the_printable_range() -> None:
    assert safe_epoch(None) is None
    assert safe_epoch(-5) == 0
    assert safe_epoch(1_800_000_000) == 1_800_000_000
    assert safe_epoch(ABSURD) == MAX_SHOWN_EPOCH
    assert safe_epoch(2**62) == MAX_SHOWN_EPOCH


async def test_an_audit_row_with_an_absurd_time_does_not_break_the_log(ui: Ui) -> None:
    await add_audit_rows(ui.env, [{"at": ABSURD, "action": "test.absurd", "summary": "Странная"}])
    response = await ui.get("/audit")
    assert response.status_code == 200
    assert "Странная" in response.text
    overview = await ui.get("/overview")
    assert overview.status_code == 200


async def test_a_backup_row_with_absurd_times_does_not_break_the_journal(ui: Ui) -> None:
    await add_backup(ui.env, started_at=ABSURD, finished_at=ABSURD + 5, uploaded_at=ABSURD)
    for path in ("/backups", "/overview"):
        assert (await ui.get(path)).status_code == 200, path


async def test_an_absurd_server_poll_time_does_not_break_the_overview(ui: Ui, world: World) -> None:
    async with write_tx(ui.env.sm) as s:
        await s.execute(
            update(Node).where(Node.id == world.node_id).values(last_fast_poll_ok_at=ABSURD)
        )
    assert (await ui.get("/overview")).status_code == 200


async def test_an_absurd_login_time_does_not_break_the_settings(ui: Ui) -> None:
    async with write_tx(ui.env.sm) as s:
        await s.execute(update(Admin).values(last_login_at=ABSURD, password_changed_at=ABSURD))
    assert (await ui.get("/settings")).status_code == 200


# --- numbers --------------------------------------------------------------------------------


def test_number_ru_groups_thousands_with_a_no_break_space() -> None:
    assert number_ru(0) == "0"
    assert number_ru(999) == "999"
    assert number_ru(1234) == "1\u00a0234"
    assert number_ru(1_234_567) == "1\u00a0234\u00a0567"


async def test_the_audit_counters_use_russian_digit_grouping(ui: Ui) -> None:
    await add_audit_rows(ui.env, [{"action": "test.many"} for _ in range(1234)])
    page = (await ui.get("/audit?action=test.many&page=2")).text
    assert "Найдено: 1\u00a0234. Показаны 101–200." in main_of(page)  # text_of folds NBSP


# --- audit filter vocabulary ----------------------------------------------------------------


async def test_the_action_hints_cover_the_importer(ui: Ui) -> None:
    page = (await ui.get("/audit")).text
    assert '<option value="import">' in page  # `import.legacy` is a real action


# --- the backups table must not claim what the panel does not know ---------------------------


async def test_the_uploaded_column_is_empty_not_a_claim_that_nothing_was_uploaded(
    ui: Ui, world: World
) -> None:
    """``backups.uploaded_at`` is not filled by anything yet (the uploader keeps its own file)."""
    row_id = await add_backup(ui.env, uploaded_at=None)
    page = (await ui.get("/backups")).text
    assert cells(row_of(page, row_id))[-1] == "—"
    assert "Столбец «Выгружена» заполняется, когда панель начнёт учитывать" in text_of(
        main_of(page)
    )
    uploaded = cells(row_of(page, world.backup_ids[1]))[-1]  # a row that has the mark
    assert uploaded == "да"


@pytest.mark.parametrize("payload", ['{"previous": "x"}', json.dumps({"a": [1, {"b": None}]})])
async def test_a_diff_keeps_valid_json_after_redaction(ui: Ui, payload: str) -> None:
    import html
    import re

    (row_id,) = await add_audit_rows(ui.env, [{"action": "test.json", "diff_json": payload}])
    page = (await ui.get("/audit?action=test.json")).text
    shown = re.search(
        rf'<tr id="audit-{row_id}">.*?<pre class="sys-diff">(.*?)</pre>', page, flags=re.DOTALL
    )
    assert shown is not None
    assert json.loads(html.unescape(shown.group(1))) == json.loads(payload)


async def test_the_logout_checkbox_is_required_in_the_browser_too(ui: Ui) -> None:
    """Without ``required`` an unchecked submit lands on a 422 page at the POST address."""
    page = (await ui.get("/settings")).text
    box = re.search(r'<input[^>]*name="confirm"[^>]*>', page)
    assert box is not None
    assert " required" in box.group(0)
    # the server still refuses an unconfirmed request (a client that ignores the attribute)
    assert (await ui.post("/settings/logout-all", {})).status_code == 422
