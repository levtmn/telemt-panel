# ruff: noqa: F811  (imported fixtures are used as parameters)
"""Fixtures and helpers of the billing UI tests.

``ui`` is a logged-in browser-like client on an app with the production settings shape (https base
URL, ``__Host-`` cookies) and a ``FakeClock`` (2026-01-01 03:00 Moscow time). ``world`` seeds plans
and users whose situations cover the renewal form (valid, lapsed, disabled for each reason, free,
nonstandard import expiry, not-assigned import plan, deleted) plus a small ledger. Secrets are fixed
fake values so a test can assert that one never appears in a page.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from datetime import date, timedelta
from html.parser import HTMLParser
from typing import Any

import httpx
import pytest_asyncio
from sqlalchemy import func, select

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import AuditLog, Notification, Payment, SubscriptionPeriod, User
from mtpanel.db.seed import ensure_system_plans
from mtpanel.domain import billing, plans, users
from mtpanel.timeutil import MSK, today_msk
from tests.integration.ui_users.conftest import (  # noqa: F401  (re-exported for the tests)
    XSS,
    XSS_ESCAPED_MARKERS,
    assert_no_active_content,
    flash_texts,
    form_action_paths,
    scan_html,
    text_of,
)
from tests.unit.test_web_harness import (  # noqa: F401  (fixtures are used by name)
    WebEnv,
    fast_argon2,
    logged_in,
    session_csrf,
    web_env,
)

SECRETS = {
    "alice": "00112233445566778899aabbccddeeff",
    "bob": "ffeeddccbbaa99887766554433221100",
    "carol": "0123456789abcdef0123456789abcdef",
    "dave": "fedcba9876543210fedcba9876543210",
    "erin": "a1b2c3d4e5f60718293a4b5c6d7e8f90",
    "frank": "1f2e3d4c5b6a79880918273645546372",
    "grace": "5a5a5a5a6b6b6b6b7c7c7c7c8d8d8d8d",
    "hank": "9988776655443322119988776655aabb",
}
ALL_SECRETS = tuple(SECRETS.values())


@dataclass
class World:
    """Ids of the seeded objects."""

    today: date
    plan_ids: dict[str, int]
    user_ids: dict[str, int]
    payment_ids: dict[str, int] = field(default_factory=dict)
    period_ids: dict[str, int] = field(default_factory=dict)


class Ui:
    """A logged-in client that adds the CSRF token to every POST."""

    def __init__(self, env: WebEnv, client: httpx.AsyncClient, csrf: str) -> None:
        self.env = env
        self.client = client
        self.csrf = csrf

    async def get(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self.client.get(url, **kwargs)

    async def post(
        self, url: str, data: dict[str, str] | None = None, *, csrf: bool = True
    ) -> httpx.Response:
        payload = dict(data or {})
        if csrf:
            payload["csrf_token"] = self.csrf
        return await self.client.post(url, data=payload)

    async def follow(self, response: httpx.Response) -> httpx.Response:
        """GET the redirect target of a 303 (flash messages are shown on that page)."""
        assert response.status_code == 303, (response.status_code, response.text[:300])
        return await self.client.get(response.headers["location"])


@pytest_asyncio.fixture
async def ui(web_env: WebEnv) -> AsyncIterator[Ui]:
    async with logged_in(web_env) as client:
        yield Ui(web_env, client, await session_csrf(client))


def msk_moment(day: date, hour: int, minute: int = 0) -> int:
    from datetime import datetime

    return int(datetime(day.year, day.month, day.day, hour, minute, tzinfo=MSK).timestamp())


async def make_world(env: WebEnv) -> World:
    clock = env.clock
    today = today_msk(clock)
    ids: dict[str, int] = {}
    payments: dict[str, int] = {}
    async with write_tx(env.sm) as s:
        imported = (await ensure_system_plans(s, now=clock.now()))["import"]
        made = {}
        for code, name, kind, devices, unit, count, price in (
            ("m1", "Месяц", "paid", 2, "month", 1, 30000),
            ("m3", "3 месяца", "paid", 3, "month", 3, 80000),
            ("d10", "10 дней", "paid", 1, "day", 10, 10000),
            ("free", "Бесплатный", "free", None, None, None, 0),
        ):
            made[code] = await plans.create_plan(
                s,
                actor="cli",
                code=code,
                name=name,
                kind=kind,
                devices=devices,
                period_unit=unit,
                period_count=count,
                price_minor=price,
                clock=clock,
            )
        spec: list[tuple[str, str, str, int | None]] = [
            ("alice", "Алиса Иванова", "m1", 30),
            ("bob", "Боб Петров", "m1", -12),
            ("carol", "Кэрол Смит", "m1", 10),
            ("dave", "Дэйв Дымов", "m1", 5),
            ("erin", "Эрин", "free", None),
            ("frank", "Франк", "m1", 40),
            ("grace", "Грейс", "m1", 9),
            ("hank", "Хэнк", "m1", 20),
        ]
        for username, display, plan_code, offset in spec:
            user = await users.create_user(
                s,
                actor="cli",
                username=username,
                display_name=display,
                plan_id=made[plan_code].id,
                expires_on=None if offset is None else today + timedelta(days=offset),
                secret=SECRETS[username],
                clock=clock,
            )
            ids[username] = user.id
        await users.set_status(
            s, ids["carol"], actor="cli", status="disabled", reason="payment_rejected", clock=clock
        )
        await users.set_status(
            s, ids["dave"], actor="cli", status="disabled", reason="admin", clock=clock
        )
        # grace: an imported, nonstandard expiry (20:59 MSK instead of 23:59)
        grace = await s.get(User, ids["grace"])
        assert grace is not None
        grace.expires_at = msk_moment(today + timedelta(days=9), 20, 59)
        grace.expiry_nonstandard = True
        # hank: imported without a tariff
        hank = await s.get(User, ids["hank"])
        assert hank is not None
        hank.plan_id = imported.id
        await s.flush()
        # a payment of frank, who is deleted right after: it stays in the ledger
        gone = await billing.record_payment(
            s,
            ids["frank"],
            amount_minor=500,
            method="other",
            paid_on=today - timedelta(days=1),
            actor="admin:1",
            clock=clock,
        )
        await users.soft_delete_user(s, ids["frank"], actor="cli", clock=clock)
        # a small ledger: alice paid twice, bob once, erin got a prepayment, one payment was voided
        first = await billing.record_payment(
            s,
            ids["alice"],
            amount_minor=30000,
            method="cash",
            paid_on=today - timedelta(days=60),
            plan_id=made["m1"].id,
            payer_note="Алиса",
            actor="admin:1",
            clock=clock,
        )
        second = await billing.record_payment(
            s,
            ids["alice"],
            amount_minor=80000,
            method="transfer",
            paid_on=today - timedelta(days=5),
            plan_id=made["m3"].id,
            comment="За три месяца",
            actor="admin:1",
            clock=clock,
        )
        third = await billing.record_payment(
            s,
            ids["bob"],
            amount_minor=30000,
            method="sbp",
            paid_on=today - timedelta(days=40),
            actor="admin:1",
            clock=clock,
        )
        voided = await billing.record_payment(
            s,
            ids["erin"],
            amount_minor=10000,
            method="card",
            paid_on=today - timedelta(days=2),
            actor="admin:1",
            clock=clock,
        )
        await billing.void_payment(
            s, voided.id, comment="Деньги вернули", actor="admin:1", clock=clock
        )
        payments.update(
            alice_old=first.id,
            alice_new=second.id,
            bob=third.id,
            voided=voided.id,
            frank=gone.id,
        )
    return World(
        today=today,
        plan_ids={code: plan.id for code, plan in made.items()} | {"import": imported.id},
        user_ids=ids,
        payment_ids=payments,
    )


@pytest_asyncio.fixture
async def world(web_env: WebEnv) -> World:
    return await make_world(web_env)


async def db_user(env: WebEnv, username: str) -> User:
    async with read_session(env.sm) as s:
        return (await s.execute(select(User).where(User.username == username))).scalar_one()


async def counts(env: WebEnv) -> dict[str, int]:
    """Row counts of the tables a billing action may touch (to assert "nothing was written")."""
    async with read_session(env.sm) as s:
        return {
            "payments": int(await s.scalar(select(func.count()).select_from(Payment)) or 0),
            "periods": int(
                await s.scalar(select(func.count()).select_from(SubscriptionPeriod)) or 0
            ),
            "audit": int(await s.scalar(select(func.count()).select_from(AuditLog)) or 0),
            "notifications": int(
                await s.scalar(select(func.count()).select_from(Notification)) or 0
            ),
        }


# --- reading forms the way a browser does ----------------------------------------------------


@dataclass
class FormData:
    """One ``<form>`` of a page: its action and what a browser would submit by default."""

    action: str
    method: str
    inputs: dict[str, str] = field(default_factory=dict)  # name -> value (checked boxes only)
    present: set[str] = field(default_factory=set)  # every named control, checked or not
    options: dict[str, list[tuple[str, bool]]] = field(default_factory=dict)  # select -> options
    submitters: list[tuple[str, str]] = field(default_factory=list)  # (name, value) of buttons

    def has(self, name: str) -> bool:
        return name in self.present

    def value(self, name: str) -> str:
        return self.inputs.get(name, "")

    def checked(self, name: str) -> bool:
        return name in self.inputs

    def option_values(self, name: str) -> list[str]:
        return [value for value, _ in self.options.get(name, [])]

    def payload(self, **overrides: str | None) -> dict[str, str]:
        """The default submission with ``overrides`` applied (``None`` removes a control)."""
        data = dict(self.inputs)
        for key, value in overrides.items():
            if value is None:
                data.pop(key, None)
            else:
                data[key] = value
        return data


class _Forms(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[FormData] = []
        self._form: FormData | None = None
        self._select: str | None = None
        self._textarea: str | None = None
        self._text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {name: value or "" for name, value in attrs}
        if tag == "form":
            self._form = FormData(a.get("action", ""), a.get("method", "get").lower())
            self.forms.append(self._form)
            return
        form = self._form
        if form is None:
            return
        name = a.get("name", "")
        if tag == "input" and name:
            kind = a.get("type", "text").lower()
            form.present.add(name)
            if kind in ("checkbox", "radio"):
                if "checked" in a:
                    form.inputs[name] = a.get("value", "on")
            elif kind not in ("submit", "button", "file"):
                form.inputs[name] = a.get("value", "")
        elif tag == "select" and name:
            self._select = name
            form.present.add(name)
            form.options[name] = []
        elif tag == "option" and self._select is not None:
            value = a.get("value", "")
            selected = "selected" in a
            form.options[self._select].append((value, selected))
            if selected:
                form.inputs[self._select] = value
        elif tag == "textarea" and name:
            self._textarea = name
            self._text = []
            form.present.add(name)
        elif tag == "button" and a.get("type", "submit") == "submit" and name:
            form.submitters.append((name, a.get("value", "")))

    def handle_data(self, data: str) -> None:
        if self._textarea is not None:
            self._text.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._form = None
        elif tag == "select":
            if self._form is not None and self._select is not None:
                chosen = self._form.options[self._select]
                if self._select not in self._form.inputs and chosen:
                    self._form.inputs[self._select] = chosen[0][0]  # a browser picks the first
            self._select = None
        elif tag == "textarea" and self._form is not None and self._textarea is not None:
            self._form.inputs[self._textarea] = "".join(self._text).lstrip("\n")
            self._textarea = None


def forms_of(page: str) -> list[FormData]:
    parser = _Forms()
    parser.feed(page)
    parser.close()
    return parser.forms


def form_with_action(page: str, suffix: str) -> FormData:
    """The first form whose action ends with ``suffix``."""
    found = [form for form in forms_of(page) if form.action.endswith(suffix)]
    assert found, f"no form posting to ...{suffix}; forms: {[f.action for f in forms_of(page)]}"
    return found[0]
