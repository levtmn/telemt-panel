"""Regression tests for the defects found in the visual and UX review of the Users screens.

The layout fixes themselves (phone list, flash overflow, QR size, filter row) are tested in a real
browser in ``test_browser.py``; this file holds what needs no browser:

* the card repeated the plan kind next to a plan of the same name ("Бесплатный (бесплатный)");
* the card is long and on a phone its links are far down: it has jump links to its sections;
* element ids must be unique on every page (labels, ``aria-describedby``, the ``#form-*`` anchors).
"""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

from mtpanel.db.engine import write_tx
from mtpanel.domain import audit as audit_domain
from mtpanel.domain import outbox, user_notices
from mtpanel.domain import users as users_domain
from mtpanel.web.routes import users as routes
from tests.integration.ui_users.conftest import Ui, World, text_of

SRC = Path(__file__).resolve().parents[3] / "src" / "mtpanel"


def ids_of(page: str) -> list[str]:
    return re.findall(r'\sid="([^"]+)"', page)


async def test_the_plan_kind_is_not_repeated_when_the_plan_has_the_same_name(
    ui: Ui, world: World
) -> None:
    free = text_of((await ui.get(f"/users/{world.user_ids['erin']}")).text)
    assert "Тариф Бесплатный Лимит устройств" in free
    assert "(бесплатный)" not in free
    paid = text_of((await ui.get(f"/users/{world.user_ids['alice']}")).text)
    assert "Месяц, 2 устройства (платный)" in paid


async def test_the_card_jump_links_lead_to_existing_sections(ui: Ui, world: World) -> None:
    page = (await ui.get(f"/users/{world.user_ids['alice']}")).text
    navs = re.findall(r'<nav class="users-jump"[^>]*>(.*?)</nav>', page, re.S)
    assert len(navs) == 1
    anchors = re.findall(r'href="#([a-z-]+)"', navs[0])
    assert anchors == ["links", "actions", "history", "audit", "danger"]
    for anchor in anchors:
        assert page.count(f'id="{anchor}"') == 1


async def test_the_jump_links_are_hidden_on_wide_screens_only(ui: Ui, world: World) -> None:
    css = (await ui.get("/static/users.css")).text
    assert re.search(r"@media \(min-width: 992px\)\s*\{\s*\.users-jump\s*\{\s*display: none;", css)


async def test_element_ids_are_unique_on_every_page(ui: Ui, world: World) -> None:
    uid = world.user_ids["alice"]
    pages = {
        "list": (await ui.get("/users")).text,
        "list filtered": (await ui.get("/users?q=a&status=active&sort=expiry&dir=desc")).text,
        "new": (await ui.get("/users/new")).text,
        "card": (await ui.get(f"/users/{uid}")).text,
        "card disabled": (await ui.get(f"/users/{world.user_ids['frank']}")).text,
        "card without expiry": (await ui.get(f"/users/{world.user_ids['erin']}")).text,
    }
    failed = await ui.post(f"/users/{uid}/expiry", {"expires_on": "2020-01-01"})
    assert failed.status_code == 422
    pages["card after a failed action"] = failed.text
    failed_new = await ui.post("/users", {"username": "", "plan_id": ""})
    assert failed_new.status_code == 422
    pages["new after a failed create"] = failed_new.text
    for name, page in pages.items():
        duplicates = [i for i, n in Counter(ids_of(page)).items() if n > 1]
        assert duplicates == [], (name, duplicates)


async def test_a_card_with_every_optional_section_has_unique_ids_for_each_disabled_state(
    ui: Ui, world: World
) -> None:
    # the enable form (disabled user) and the disable form (active user) share one id scheme
    async with write_tx(ui.env.sm) as s:
        await users_domain.set_status(
            s, world.user_ids["alice"], actor="cli", status="disabled", clock=ui.env.clock
        )
    page = (await ui.get(f"/users/{world.user_ids['alice']}")).text
    assert [i for i, n in Counter(ids_of(page)).items() if n > 1] == []
    assert 'name="action" value="enable"' in page


# --- the audit section speaks Russian ------------------------------------------------------------


async def test_the_audit_names_the_changed_fields_in_russian(ui: Ui, world: World) -> None:
    uid = world.user_ids["alice"]
    response = await ui.post(
        f"/users/{uid}/edit",
        {
            "display_name": "Алиса Новая",
            "email": "new@example.com",
            "category": "семья",
            "notes": "заметка",
            "devices_override": "4",
            "notify_telegram": "1",  # notify_email unchecked: changed from "on" to "off"
        },
    )
    assert response.status_code == 303
    page = text_of((await ui.get(f"/users/{uid}")).text)
    # (the domain lists the changed fields in alphabetical order of their names)
    assert (
        "Изменён пользователь alice: категория, лимит устройств, имя, e-mail, заметки, "
        "уведомления по e-mail" in page
    )
    for raw in ("display_name", "notify_email", "devices_override"):
        assert raw not in page


def test_the_field_labels_cover_every_editable_field() -> None:
    assert set(routes.FIELD_LABELS) == set(routes.EDIT_FIELDS)


def test_an_unrecognised_update_summary_is_shown_as_it_is() -> None:
    assert routes._audit_summary("user.update", "Изменён пользователь a: strange") == (
        "Изменён пользователь a: strange"
    )
    assert routes._audit_summary("user.update", None) == ""
    # a mixture of known and unknown names is not half-translated
    assert routes._audit_summary("user.update", "Изменён пользователь a: email, strange") == (
        "Изменён пользователь a: email, strange"
    )
    # other actions are never rewritten
    assert routes._audit_summary("user.plan", "Тариф: email") == "Тариф: email"


async def test_imported_users_show_russian_action_names(ui: Ui, world: World) -> None:
    uid = world.user_ids["alice"]
    async with write_tx(ui.env.sm) as s:
        for action, summary in (
            ("user.import", "Импортирован пользователь alice"),
            ("user.import_update", "Обновлён из legacy пользователь alice: plan"),
        ):
            await audit_domain.record(
                s,
                actor="cli",
                action=action,
                entity_type="user",
                entity_id=uid,
                summary=summary,
                now=ui.env.clock.now(),
            )
    page = text_of((await ui.get(f"/users/{uid}")).text)
    assert "Импорт из прежней панели" in page
    assert "Обновление при импорте" in page
    assert "user.import" not in page


def test_every_user_audit_action_the_code_base_writes_has_a_russian_label() -> None:
    found: set[str] = set()
    for path in SRC.rglob("*.py"):
        if "web" in path.parts:
            continue
        found.update(re.findall(r'"(user\.[a-z_]+)"', path.read_text(encoding="utf-8")))
    assert found, "the scan found no user audit actions: the pattern is out of date"
    # Notification template keys share the "user." prefix but are not audit actions.
    found -= {v for k, v in vars(outbox).items() if k.startswith("TPL_")}
    found -= {v for k, v in vars(user_notices).items() if k.startswith("TPL_")}
    assert found, "the scan found no user audit actions: the pattern is out of date"
    assert found <= set(routes.ACTION_LABELS), sorted(found - set(routes.ACTION_LABELS))


# --- wording: no mechanical "1–1", no "last 20" for a single entry --------------------------------


async def test_the_list_gives_the_range_only_when_there_is_more_than_one_page(
    ui: Ui, world: World
) -> None:
    one_page = text_of((await ui.get("/users")).text)
    assert "Найдено: 6." in one_page  # six live users
    assert "Показаны" not in one_page
    single = text_of((await ui.get("/users?q=alice")).text)
    assert "Найдено: 1." in single
    assert "Показаны" not in single


async def test_the_audit_footer_mentions_the_limit_only_when_it_applies(
    ui: Ui, world: World
) -> None:
    uid = world.user_ids["alice"]
    few = text_of((await ui.get(f"/users/{uid}")).text)
    assert "Показаны последние 20 записей" not in few
    async with write_tx(ui.env.sm) as s:
        for i in range(25):
            await users_domain.update_user(s, uid, actor="cli", notes=f"v{i}", clock=ui.env.clock)
    many = text_of((await ui.get(f"/users/{uid}")).text)
    assert "Показаны последние 20 записей." in many
