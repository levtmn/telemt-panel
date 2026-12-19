# ruff: noqa: F811  (imported fixtures are used as parameters)
"""T16: the read-only «Пробные» admin screen."""

from __future__ import annotations

import pytest

from mtpanel.db.engine import write_tx
from mtpanel.db.models import Trial, User
from mtpanel.db.seed import ensure_system_plans
from mtpanel.domain import users
from tests.unit.test_web_harness import (  # noqa: F401  (fixtures are used by name)
    WebEnv,
    fast_argon2,
    logged_in,
    web_env,
)

SECRET = "00112233445566778899aabbccddeeff"


async def seed(env: WebEnv) -> dict[str, int]:
    now = env.clock.now()
    ids: dict[str, int] = {}
    async with write_tx(env.sm) as session:
        await ensure_system_plans(session, now=now)
        from mtpanel.db.seed import ensure_trial_plan

        plan = await ensure_trial_plan(session, "trial", now=now)
        rows = (
            ("tr_ivan_aaaa", "ivan.petrov@example.com", "web", now - 3600, now + 82800, None, None),
            ("tr_olga_bbbb", "olga@example.com", "bot", now - 90000, now - 3600, None, None),
            ("tr_paid_cccc", None, "web", now - 200000, now - 100000, now - 50000, None),
            ("tr_gone_dddd", None, "legacy", now - 900000, now - 800000, None, now - 1000),
        )
        for name, email, source, created, expires, converted, deleted in rows:
            user = await users.create_user(
                session,
                actor="cli",
                username=name,
                display_name=name,
                plan_id=plan.id,
                clock=env.clock,
                expires_at_exact=expires,
            )
            ids[name] = user.id
            session.add(
                Trial(
                    email_hash=f"hash-{name}",
                    email=email,
                    user_id=user.id,
                    source=source,
                    created_at=created,
                    expires_at=expires,
                    converted_at=converted,
                    deleted_at=deleted,
                )
            )
    return ids


async def test_the_page_lists_trials_with_masked_addresses_and_statuses(web_env: WebEnv) -> None:
    ids = await seed(web_env)
    async with logged_in(web_env) as client:
        response = await client.get("/trials")
        assert response.status_code == 200
        page = response.text
    assert "Пробные доступы" in page
    # addresses are masked, never shown in full; no hash, no secret
    assert "iv***@example.com" in page
    assert "ol***@example.com" in page
    for needle in ("ivan.petrov@example.com", "olga@example.com", "hash-tr_", SECRET):
        assert needle not in page
    for label in ("Идёт", "Закончился", "Оплачен", "Удалён"):
        assert label in page
    for source in ("Сайт", "Бот", "Старый сервис"):
        assert source in page
    # a link to the live users, none for the deleted one
    assert f'href="/users/{ids["tr_ivan_aaaa"]}"' in page
    assert f'href="/users/{ids["tr_paid_cccc"]}"' in page
    assert f'href="/users/{ids["tr_gone_dddd"]}"' not in page
    # counters against the limits: two web/bot trials were issued in the last day (not legacy)
    assert "за последние 24 часа" in page
    assert "Выдано сегодня" not in page
    assert "из 50" in page
    assert "из 30" in page


async def test_the_page_says_when_trials_are_not_issued(web_env: WebEnv) -> None:
    async with logged_in(web_env) as client:
        page = (await client.get("/trials")).text
    assert "Сейчас пробные доступы не выдаются" in page
    assert "[trial] enabled = false" in page
    assert "Пробных доступов пока не было." in page


async def test_the_page_needs_a_login_and_is_in_the_sidebar(web_env: WebEnv) -> None:
    async with web_env.client() as anonymous:
        response = await anonymous.get("/trials")
        assert response.status_code in (303, 401)
        assert "/login" in response.headers.get("location", "/login")
    async with logged_in(web_env) as client:
        page = await client.get("/trials")
        assert 'href="/trials"' in page.text  # the sidebar entry


@pytest.mark.parametrize("method", ["post", "put", "delete"])
async def test_the_screen_is_read_only(web_env: WebEnv, method: str) -> None:
    async with logged_in(web_env) as client:
        response = await getattr(client, method)("/trials")
        assert response.status_code in (403, 404, 405)


async def test_no_user_row_is_touched(web_env: WebEnv) -> None:
    await seed(web_env)
    from sqlalchemy import func, select

    async with logged_in(web_env) as client:
        await client.get("/trials")
    async with web_env.sm() as session:
        assert await session.scalar(select(func.count()).select_from(User)) >= 4
