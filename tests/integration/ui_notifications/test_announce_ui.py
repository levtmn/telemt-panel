"""The «Рассылка» screen: dry run, confirm, double submit, CSRF, observe gate."""

# ruff: noqa: PT018

from __future__ import annotations

import re

import pytest
from sqlalchemy import func, select, update

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import Announcement, AuditLog, Node, Notification, User
from tests.integration.ui_catalog.conftest import SECRETS, World, make_world, text_of
from tests.integration.ui_notifications.conftest import Ui

SUBJECT = "Новые адреса"
BODY = "Здравствуйте, {{ name }}!\n{% for l in links %}{{ l.https_url }}\n{% endfor %}"


@pytest.fixture
async def world(ui: Ui) -> World:
    """Three users with e-mail, all nodes managed (messages to users are allowed)."""
    seeded = await make_world(ui.env)
    async with write_tx(ui.env.sm) as s:
        await s.execute(update(Node).values(mode="managed"))
        for name in ("alice", "bob", "carol"):
            await s.execute(
                update(User)
                .where(User.username == name)
                .values(email=f"{name}@example.com", expires_at=None)
            )
        await s.execute(
            update(User)
            .where(User.username == "bob")
            .values(telegram_user_id=4242, telegram_state="started")
        )
    return seeded


def form(**overrides: str) -> dict[str, str]:
    data = {"subject": SUBJECT, "body": BODY}
    data.update(overrides)
    return data


async def count(ui: Ui, model: type) -> int:
    async with read_session(ui.env.sm) as s:
        return int(await s.scalar(select(func.count()).select_from(model)) or 0)


def token_of(page: str) -> str:
    match = re.search(r'name="token" value="([0-9a-f]{32})"', page)
    assert match, "no confirm form"
    return match.group(1)


async def test_the_form_is_prefilled_with_the_template_default(ui: Ui, world: World) -> None:
    page = (await ui.get("/notifications/announce")).text
    assert "Новые адреса прокси для Telegram" in page
    assert "Автопереключение прокси" in page and "попробуйте другую" not in page
    assert "Рассылка" in (await ui.get("/notifications")).text


async def test_the_dry_run_shows_counts_and_a_masked_preview_and_queues_nothing(
    ui: Ui, world: World
) -> None:
    response = await ui.post("/notifications/announce/preview", form(include_telegram="1"))
    assert response.status_code == 200
    page = response.text
    text = text_of(page)
    assert "Писем: 3" in text and "В Telegram: 1" in text and "Всего сообщений: 4" in text
    assert "secret=***" in page or "…***" in page
    for secret in SECRETS.values():
        assert secret not in page
    assert token_of(page)
    assert await count(ui, Notification) == 0 and await count(ui, Announcement) == 0


async def test_the_send_needs_the_typed_count_and_queues_the_rows(ui: Ui, world: World) -> None:
    page = (await ui.post("/notifications/announce/preview", form(include_telegram="1"))).text
    token = token_of(page)
    wrong = await ui.post(
        "/notifications/announce/send",
        form(include_telegram="1", token=token, confirm_total="3"),
    )
    assert wrong.status_code == 409
    assert "сейчас 4" in text_of(wrong.text)
    assert await count(ui, Notification) == 0
    blank = await ui.post(
        "/notifications/announce/send", form(include_telegram="1", token=token, confirm_total="")
    )
    assert blank.status_code == 409 and await count(ui, Notification) == 0
    ok = await ui.post(
        "/notifications/announce/send",
        form(include_telegram="1", token=token, confirm_total="4"),
    )
    assert ok.status_code == 303 and ok.headers["location"].startswith("/notifications")
    assert await count(ui, Notification) == 4
    async with read_session(ui.env.sm) as s:
        channels = sorted((await s.scalars(select(Notification.channel))).all())
        audit = (
            await s.scalars(select(AuditLog).where(AuditLog.action == "announcement.send"))
        ).one()
        for row in (await s.scalars(select(Notification))).all():
            assert all(secret not in row.body for secret in SECRETS.values())
    assert channels == ["email_user"] * 3 + ["tg_user"]
    assert audit.summary == "Рассылка: 3 писем, 1 в Telegram"
    assert audit.actor.startswith("admin:")
    flash = text_of((await ui.get(ok.headers["location"])).text)
    assert "Рассылка: 3 писем, 1 в Telegram." in flash


async def test_a_double_submit_sends_once(ui: Ui, world: World) -> None:
    token = token_of((await ui.post("/notifications/announce/preview", form())).text)
    data = form(token=token, confirm_total="3")
    first = await ui.post("/notifications/announce/send", data)
    second = await ui.post("/notifications/announce/send", data)
    assert first.status_code == 303 and second.status_code == 303
    assert await count(ui, Notification) == 3 and await count(ui, Announcement) == 1
    page = text_of((await ui.get(second.headers["location"])).text)
    assert "уже была отправлена" in page


async def test_a_stale_form_cannot_send_to_a_different_set(ui: Ui, world: World) -> None:
    token = token_of((await ui.post("/notifications/announce/preview", form())).text)
    async with write_tx(ui.env.sm) as s:
        await s.execute(update(User).where(User.username == "carol").values(status="disabled"))
    stale = await ui.post("/notifications/announce/send", form(token=token, confirm_total="3"))
    assert stale.status_code == 409 and "сейчас 2" in text_of(stale.text)
    assert await count(ui, Notification) == 0


async def test_a_bad_text_is_refused_on_both_steps(ui: Ui, world: World) -> None:
    for path in ("preview", "send"):
        response = await ui.post(
            f"/notifications/announce/{path}",
            form(body="{{ nope }}", token="0" * 32, confirm_total="3"),
        )
        assert response.status_code == 422
        assert "Текст не принят" in response.text
    assert await count(ui, Notification) == 0


async def test_expired_users_are_included_only_on_request(ui: Ui, world: World) -> None:
    async with write_tx(ui.env.sm) as s:
        await s.execute(update(User).where(User.username == "carol").values(expires_at=100))
    plain = text_of((await ui.post("/notifications/announce/preview", form())).text)
    wide = text_of(
        (await ui.post("/notifications/announce/preview", form(include_expired="1"))).text
    )
    assert "Писем: 2" in plain and "Писем: 3" in wide


async def test_observe_mode_blocks_the_send(ui: Ui, world: World) -> None:
    async with write_tx(ui.env.sm) as s:
        await s.execute(update(Node).values(mode="observe"))
    page = (await ui.post("/notifications/announce/preview", form())).text
    assert "announce-observe" in page and 'id="send-form"' not in page
    response = await ui.post(
        "/notifications/announce/send", form(token="a" * 32, confirm_total="3")
    )
    assert response.status_code == 409
    assert await count(ui, Notification) == 0


@pytest.mark.parametrize("path", ["preview", "send"])
async def test_posts_need_the_csrf_token(ui: Ui, world: World, path: str) -> None:
    response = await ui.post(
        f"/notifications/announce/{path}", form(token="a" * 32, confirm_total="3"), csrf=False
    )
    assert response.status_code == 403
    assert await count(ui, Notification) == 0
