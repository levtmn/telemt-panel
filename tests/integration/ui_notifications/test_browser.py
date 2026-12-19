# ruff: noqa: F811  (imported fixtures are used as parameters)
"""The Notifications screens in headless Chromium: phone width, themes, contrast, console.

Pages are rendered by the real app (ASGI test client) and displayed by Chromium; Playwright's
request routing serves the page, the real static files and the htmx fragment. Skipped without
Playwright or Chromium (``MTPANEL_CHROMIUM`` names another binary).
"""

from __future__ import annotations

from typing import Any

import pytest

from tests.integration.ui_notifications.conftest import (
    EMAIL,
    EMAIL_USER,
    FAKE_TOKEN,
    TG,
    Ui,
    add_notification,
    fast_argon2,  # noqa: F401  (autouse fixture)
    ui,  # noqa: F401  (fixture)
    web_env,  # noqa: F401  (fixture)
)
from tests.integration.ui_ops.test_review_layout import (  # noqa: F401  (fixture and helpers)
    CHROMIUM,
    browser,
    min_contrast,
    page_of,
)

pytestmark = [
    pytest.mark.slow,
    pytest.mark.skipif(CHROMIUM is None, reason="Chromium is not installed"),
]

LONG = "Константинопольский" * 6
OVERFLOW = "document.documentElement.scrollWidth > document.documentElement.clientWidth + 1"


async def seed(ui: Ui) -> int:
    """One row of every status/channel and a few long values."""
    now = ui.env.clock.now()
    rows = [
        {"status": "failed", "attempts": 6, "last_error": LONG * 2, "channel": TG},
        {"status": "unknown", "channel": EMAIL_USER, "recipient": "long.address@example.com"},
        {
            "status": "pending",
            "not_before": now - 900,
            "channel": EMAIL,
            "recipient": "boss@example.com",
        },
        {"status": "sent", "sent_at": now - 5, "template_key": "admin.digest"},
        {"status": "cancelled"},
        {"status": "suppressed", "channel": EMAIL_USER, "recipient": ""},
        {"status": "sending"},
    ]
    first = 0
    for i, fields in enumerate(rows):
        n = await add_notification(ui.env, dedup_key=f"b{i}", **fields)
        first = first or n
    return first


@pytest.mark.parametrize("scheme", ["light", "dark"])
@pytest.mark.parametrize("width", [390, 1280])
async def test_pages_fit_the_screen_and_the_console_is_clean(
    browser: Any, ui: Ui, scheme: str, width: int
) -> None:
    first = await seed(ui)
    for path in ("/notifications", f"/notifications/{first}", "/notifications/channels"):
        async with page_of(browser, ui, path, width=width, scheme=scheme) as (page, problems):
            assert not await page.evaluate(OVERFLOW), f"{path} is wider than {width}px"
        assert problems == [], path


@pytest.mark.parametrize("scheme", ["light", "dark"])
async def test_text_has_aa_contrast(browser: Any, ui: Ui, scheme: str) -> None:
    await seed(ui)
    async with page_of(browser, ui, "/notifications", width=1280, scheme=scheme) as (page, _):
        for selector in (
            ".badge",
            ".ntf-error",
            ".ntf-count",
            ".ntf-label",
            ".ops-table td",
            ".ops-table th",
            ".alert",
        ):
            ratio = await min_contrast(page, selector)
            assert ratio is None or ratio >= 4.5, (selector, ratio)


async def test_the_phone_table_collapses_to_cards(browser: Any, ui: Ui) -> None:
    await seed(ui)
    async with page_of(browser, ui, "/notifications", width=390) as (page, _):
        display = await page.evaluate(
            "getComputedStyle(document.querySelector('.ops-table tbody tr td')).display"
        )
        assert display == "flex"
        small = await page.evaluate(
            "Array.from(document.querySelectorAll('.ops-table button'))"
            ".filter(b => b.getBoundingClientRect().height < 24).length"
        )
        assert small == 0


async def test_secret_fields_are_empty_in_the_browser(browser: Any, ui: Ui) -> None:
    await ui.post(
        "/notifications/channels",
        {"bot_token": FAKE_TOKEN, "smtp_password": "", "admin_contact": ""},
    )
    async with page_of(browser, ui, "/notifications/channels", width=390) as (page, _):
        values = await page.evaluate(
            "['f-bot_token','f-smtp_password'].map(id => document.getElementById(id).value)"
        )
        assert values == ["", ""]
        assert FAKE_TOKEN not in await page.content()


async def test_the_summary_fragment_loads_through_htmx(browser: Any, ui: Ui) -> None:
    await seed(ui)
    async with page_of(browser, ui, "/notifications", width=1280) as (page, problems):
        await page.evaluate("htmx.trigger(document.getElementById('ntf-summary'), 'ops:refresh')")
        await page.wait_for_load_state("networkidle")
        assert await page.locator("#ntf-summary .ntf-tile").count() == 7
    assert problems == []
