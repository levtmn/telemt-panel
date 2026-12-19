"""Regression tests for the defects the independent review of the catalog screens found.

Each test would have failed on the code as first delivered:

* creating a plan reported a bad ``code`` only after every other problem was fixed (the domain
  stops at its first error), so one submit now shows all of them;
* an IPv6 entry point was shown as ``2001:db8::1:443``, which cannot be told from an address and
  a port;
* a browser submits a textarea with CRLF line breaks, so saving an *unedited* server form
  "changed" the notes and wrote an audit row;
* the refusal banners read "Тариф не удалён: Тариф используется" (a capital after a colon).
"""

from __future__ import annotations

import re

import pytest
from sqlalchemy import select, update

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import Node
from tests.integration.ui_catalog.conftest import (
    ALL_SECRETS,
    Ui,
    World,
    assert_field_error,
    audit_rows,
    text_of,
)
from tests.integration.ui_catalog.test_entry_points import ep_form
from tests.integration.ui_catalog.test_plans import plan_form
from tests.integration.ui_catalog.test_servers import edit_form, node_form

IPV6 = "2001:db8::1"


# --- plans: one submit reports every problem ----------------------------------------------------


async def test_a_bad_plan_code_is_reported_together_with_the_other_problems(
    ui: Ui, world: World
) -> None:
    response = await ui.post("/plans", plan_form(code="Bad Code", name="", price="abc"))
    assert response.status_code == 422
    for name in ("code", "name", "price"):
        assert_field_error(response.text, name)
    assert "строчные латинские буквы" in text_of(response.text)


@pytest.mark.parametrize("code", ["BAD", "with space", "-dash", "ж", "a" * 33, "x.y"])
async def test_every_malformed_plan_code_is_refused_before_the_domain_is_asked(
    ui: Ui, world: World, code: str
) -> None:
    response = await ui.post("/plans", plan_form(code=code, name="Ok", price="10"))
    assert response.status_code == 422
    assert_field_error(response.text, "code")
    assert await audit_rows(ui.env, "plan.create") == []


async def test_a_well_formed_code_that_is_taken_still_reports_the_conflict(
    ui: Ui, world: World
) -> None:
    """The shape check is only a front: the domain still owns uniqueness and the reserved code."""
    for code in ("m1d2", "import"):
        response = await ui.post("/plans", plan_form(code=code, name="Другое имя", price="10"))
        assert response.status_code == 422
        assert_field_error(response.text, "code")


# --- IPv6 hosts are shown with brackets ---------------------------------------------------------


async def _add_ipv6_entry(ui: Ui, world: World) -> int:
    response = await ui.post(
        "/entry-points",
        ep_form(world, node_id=str(world.node_ids["node-1"]), label="Шестой", host=IPV6),
    )
    assert response.status_code == 303, response.text[:300]
    match = re.search(r"#ep-(\d+)", response.headers["location"])
    assert match is not None
    return int(match.group(1))


async def test_an_ipv6_entry_point_is_shown_as_bracketed_host_and_port_everywhere(
    ui: Ui, world: World
) -> None:
    entry_id = await _add_ipv6_entry(ui, world)
    pages = {
        "list": await ui.get("/entry-points"),
        "edit": await ui.get(f"/entry-points/{entry_id}/edit"),
        "card": await ui.get(f"/servers/{world.node_ids['node-1']}"),
    }
    for name, response in pages.items():
        assert response.status_code == 200, name
        text = text_of(response.text)
        assert f"[{IPV6}]:443" in text, name
        assert f"{IPV6}:443" not in text.replace(f"[{IPV6}]:443", ""), name
    preview = text_of(pages["list"].text)
    assert f"([{IPV6}]:443)" in preview  # the link preview caption


async def test_ipv4_and_hostnames_stay_without_brackets(ui: Ui, world: World) -> None:
    text = text_of((await ui.get("/entry-points")).text)
    assert "proxy1.example.com:443" in text
    assert "[proxy1.example.com]" not in text


# --- server notes: line breaks are normalised ---------------------------------------------------


async def _node_notes(ui: Ui, name: str) -> str | None:
    async with read_session(ui.env.sm) as s:
        notes: str | None = (
            await s.execute(select(Node.notes).where(Node.name == name))
        ).scalar_one()
        return notes


async def test_notes_are_stored_with_lf_line_breaks(ui: Ui, world: World) -> None:
    created = await ui.post("/servers", node_form(notes="первая\r\nвторая\rтретья"))
    assert created.status_code == 303
    assert await _node_notes(ui, "node-3") == "первая\nвторая\nтретья"


async def test_saving_an_unedited_form_with_crlf_notes_changes_nothing(
    ui: Ui, world: World
) -> None:
    """Notes written by the importer or a script use LF; the browser posts them back with CRLF."""
    node_id = world.node_ids["node-1"]
    async with write_tx(ui.env.sm) as s:
        await s.execute(update(Node).where(Node.id == node_id).values(notes="a\nb"))
    before = len(await audit_rows(ui.env, "node.update"))
    again = await ui.post(f"/servers/{node_id}", edit_form(notes="a\r\nb"))
    assert again.status_code == 303
    assert await _node_notes(ui, "node-1") == "a\nb"
    assert len(await audit_rows(ui.env, "node.update")) == before


async def test_notes_limit_counts_a_line_break_once(ui: Ui, world: World) -> None:
    """2000 characters of two-character breaks would be 3000 raw characters."""
    notes = "\r\n".join(["x"] * 1000)  # 1000 + 999 = 1999 characters once normalised
    assert (await ui.post("/servers", node_form(notes=notes))).status_code == 303


# --- wording of the refusal banners -------------------------------------------------------------


async def test_refusal_banners_read_as_two_sentences(ui: Ui, world: World) -> None:
    plan_id = world.plan_ids["unused"]
    plan_page = (await ui.post(f"/plans/{plan_id}/delete", {})).text
    assert "Тариф не удалён. Отметьте подтверждение" in text_of(plan_page)
    entry_id = world.entry_ids["main"]
    entry_page = (await ui.post(f"/entry-points/{entry_id}/retire", {})).text
    assert "Точка входа не выведена из работы. Отметьте подтверждение" in text_of(entry_page)
    node_id = world.node_ids["node-1"]
    card = (await ui.post(f"/servers/{node_id}/api-auth", {"api_auth": ""})).text
    assert "Ключ API не сохранён. Введите ключ API." in text_of(card)
    for page in (plan_page, entry_page, card):
        assert ": Отметьте" not in text_of(page)
        assert ": Введите" not in text_of(page)


# --- no user secret on any page touched above ---------------------------------------------------


async def test_the_new_pages_still_carry_no_user_secret(ui: Ui, world: World) -> None:
    entry_id = await _add_ipv6_entry(ui, world)
    for path in ("/entry-points", f"/entry-points/{entry_id}/edit", "/servers", "/plans"):
        page = (await ui.get(path)).text
        for secret in ALL_SECRETS:
            assert secret not in page, path
