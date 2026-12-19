"""Shared helpers of the trial tests (T16); not a test module."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.config import Settings, Smtp, Trial
from mtpanel.db.enums import NodeMode
from mtpanel.db.models import Node, Notification
from mtpanel.domain import trials
from tests.unit.test_domain_support import make_box, make_entry, make_node

NOW = 1_790_000_000  # a fixed "now" (2026-09-21 ~14:13 UTC)
BOX = make_box()
FAKE_SECRET = "00112233445566778899aabbccddeeff"
EMAIL = "Ivan.Petrov@Example.com"
CANON = "ivan.petrov@example.com"


def trial_settings(tmp_path: Path, **trial: Any) -> Settings:
    """Settings with the trial feature on, a disposable list file and an SMTP host."""
    listing = tmp_path / "disposable.txt"
    if not listing.exists():
        listing.write_text("# temporary mailboxes\nmailinator.com\nTrash.example\n\n", "utf-8")
    values: dict[str, Any] = {
        "enabled": True,
        "disposable_domains_file": listing,
        "allowed_sources": ["10.99.0.222/32"],
    }
    values.update(trial)
    return Settings(
        env="dev",
        trial=Trial(**values),
        smtp=Smtp(host="smtp.example.com", from_addr="panel@example.com"),
    )


async def managed_node(session: AsyncSession, *, managed: bool = True) -> int:
    """A node with one user-facing entry point, in managed (default) or observe mode."""
    node = await make_node(session)
    await make_entry(session, node.id)
    if managed:
        await session.execute(
            update(Node).where(Node.id == node.id).values(mode=NodeMode.MANAGED.value)
        )
        await session.flush()
    return node.id


async def code_mails(session: AsyncSession) -> list[Notification]:
    return list(
        (
            await session.scalars(
                select(Notification)
                .where(Notification.template_key == "user.trial_code")
                .order_by(Notification.id)
            )
        ).all()
    )


def code_of(mail: Notification) -> str:
    """The code, opened from the sealed context (the stored body only shows a mask)."""
    sealed = json.loads(mail.context_json)["code_enc"]
    return trials.open_trial_code(BOX, sealed, int(mail.dedup_key.split(":")[1]))


async def ask(
    session: AsyncSession, settings: Settings, now: int, email: object = EMAIL, **kw: Any
) -> trials.RequestResult:
    kw.setdefault("source", "web")
    kw.setdefault("consent", True)
    return await trials.request_code(session, email, now=now, box=BOX, settings=settings, **kw)


async def verify(
    session: AsyncSession,
    settings: Settings,
    now: int,
    code: object,
    email: object = EMAIL,
    **kw: Any,
) -> trials.VerifyResult:
    kw.setdefault("source", "web")
    return await trials.verify_code(session, email, code, now=now, box=BOX, settings=settings, **kw)
