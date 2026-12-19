"""Auth, CSRF and the optional notifier of the billing routes."""

from __future__ import annotations

import sys
import types
from datetime import timedelta

import pytest

from mtpanel.db.engine import write_tx
from mtpanel.web.routes import billing as routes
from tests.integration.ui_billing.conftest import Ui, World, counts, db_user

GETS = [
    "/users/{u}/renew",
    "/users/{u}/expiry",
    "/users/{u}/payments/new",
    "/users/{u}/billing",
    "/payments",
    "/payments/{p}",
]
POSTS = [
    "/users/{u}/renew",
    "/users/{u}/expiry/change",
    "/users/{u}/expiry/normalize",
    "/users/{u}/payments/new",
    "/payments/{p}/void",
]


def fill(path: str, world: World) -> str:
    return path.format(u=world.user_ids["alice"], p=world.payment_ids["alice_new"])


@pytest.mark.parametrize("path", GETS)
async def test_pages_need_a_login(web_env, world: World, path: str) -> None:  # type: ignore[no-untyped-def]
    async with web_env.client() as anonymous:
        response = await anonymous.get(fill(path, world))
    assert response.status_code == 303
    assert response.headers["location"].startswith("/login")


@pytest.mark.parametrize("path", POSTS)
async def test_posts_need_a_login(web_env, world: World, path: str) -> None:  # type: ignore[no-untyped-def]
    async with web_env.client() as anonymous:
        response = await anonymous.post(fill(path, world), data={"comment": "x"})
    assert response.status_code in (303, 403)
    assert response.status_code != 303 or response.headers["location"].startswith("/login")


@pytest.mark.parametrize("path", POSTS)
async def test_posts_without_a_csrf_token_are_refused_and_change_nothing(
    ui: Ui, world: World, path: str
) -> None:
    before = await counts(ui.env)
    user = await db_user(ui.env, "alice")
    data = {
        "plan_id": str(world.plan_ids["m1"]),
        "expires_on": "2027-01-01",
        "amount": "300",
        "method": "cash",
        "comment": "x",
    }
    for token in (None, "wrong"):
        payload = dict(data) if token is None else {**data, "csrf_token": token}
        response = await ui.client.post(fill(path, world), data=payload)
        assert response.status_code == 403
    assert await counts(ui.env) == before
    assert (await db_user(ui.env, "alice")).rev == user.rev


@pytest.mark.parametrize("path", GETS)
async def test_get_pages_do_not_mutate(ui: Ui, world: World, path: str) -> None:
    before = await counts(ui.env)
    assert (await ui.get(fill(path, world))).status_code == 200
    assert await counts(ui.env) == before


def test_every_billing_post_route_is_covered() -> None:
    posted = {r.path for r in routes.router.routes if "POST" in getattr(r, "methods", set())}
    assert posted == {
        "/users/{user_id}/renew",
        "/users/{user_id}/expiry/change",
        "/users/{user_id}/expiry/normalize",
        "/users/{user_id}/payments/new",
        "/payments/{payment_id}/void",
    }


# --- the optional notifier ----------------------------------------------------------------


class Recorder:
    def __init__(self) -> None:
        self.calls: list[tuple[int, int | None]] = []

    async def renewed(self, session, user, new_expires_at, now) -> None:  # type: ignore[no-untyped-def]
        self.calls.append((user.id, new_expires_at))


def test_without_the_module_there_is_no_notifier(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "mtpanel.domain.user_notices", None)
    assert routes.notifier_or_none() is None


def test_an_instance_or_a_factory_is_accepted(monkeypatch: pytest.MonkeyPatch) -> None:
    recorder = Recorder()
    module = types.ModuleType("mtpanel.domain.user_notices")
    module.default_notifier = recorder  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "mtpanel.domain.user_notices", module)
    assert routes.notifier_or_none() is recorder
    module.default_notifier = lambda: recorder  # type: ignore[attr-defined]
    assert routes.notifier_or_none() is recorder
    module.default_notifier = 5  # type: ignore[attr-defined]
    assert routes.notifier_or_none() is None


async def test_the_renewal_calls_the_notifier_when_the_module_exists(
    ui: Ui, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    recorder = Recorder()
    module = types.ModuleType("mtpanel.domain.user_notices")
    module.default_notifier = recorder  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "mtpanel.domain.user_notices", module)
    alice = world.user_ids["alice"]
    response = await ui.post(
        f"/users/{alice}/renew",
        {
            "plan_id": str(world.plan_ids["m1"]),
            "expires_on": (world.today + timedelta(days=60)).isoformat(),
            "amount": "300",
            "method": "cash",
            "currency": "RUB",
        },
    )
    assert response.status_code == 303
    assert [c[0] for c in recorder.calls] == [alice]


async def test_a_failing_notifier_aborts_the_renewal(
    ui: Ui, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Broken(Recorder):
        async def renewed(self, session, user, new_expires_at, now) -> None:  # type: ignore[no-untyped-def]
            raise RuntimeError("down")

    module = types.ModuleType("mtpanel.domain.user_notices")
    module.default_notifier = Broken()  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "mtpanel.domain.user_notices", module)
    before = await counts(ui.env)
    response = await ui.post(
        f"/users/{world.user_ids['alice']}/renew",
        {
            "plan_id": str(world.plan_ids["m1"]),
            "expires_on": (world.today + timedelta(days=60)).isoformat(),
            "amount": "300",
            "method": "cash",
            "currency": "RUB",
        },
    )
    assert response.status_code == 500
    assert await counts(ui.env) == before


async def test_system_user_screens_are_404(ui: Ui, world: World) -> None:
    from mtpanel.db.models import User

    async with write_tx(ui.env.sm) as s:
        system = User(
            username="_probe",
            display_name="p",
            is_system=True,
            status="active",
            plan_id=None,
            secret="0123456789abcdef0123456789abcdef",
            rev=1,
            expiry_nonstandard=False,
            notify_email=False,
            notify_telegram=False,
            created_at=1,
            updated_at=1,
        )
        s.add(system)
        await s.flush()
        uid = system.id
    for suffix in ("renew", "expiry", "payments/new", "billing"):
        assert (await ui.get(f"/users/{uid}/{suffix}")).status_code == 404
