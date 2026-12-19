# ruff: noqa: F811  (imported fixtures are used as parameters)
"""Review regression: text colours on the statistics pages reach WCAG AA in light and dark.

Real Chromium (see ``tests/integration/ui_ops/test_review_layout.py`` for how the page is served).
The default Bootstrap link blue is 3.4:1 on the pink of an over-limit row and the plain
``text-danger`` red is 3.4:1 on the dark background; both need the "emphasis" colours.
"""

from __future__ import annotations

from typing import Any

import pytest

from tests.integration.ui_ops.test_review_layout import browser, min_contrast, page_of  # noqa: F401
from tests.integration.ui_stats.conftest import Ui, fast_argon2, ui, web_env, world  # noqa: F401
from tests.integration.ui_stats.seed import World

pytestmark = pytest.mark.slow

AA = 4.5


@pytest.mark.parametrize("scheme", ["light", "dark"])
async def test_an_over_limit_row_is_readable(
    browser: Any, ui: Ui, world: World, scheme: str
) -> None:
    async with page_of(browser, ui, "/devices", width=1280, scheme=scheme) as (page, _):
        row_links = await min_contrast(page, ".stats-row-over > td a")
        sustained = await min_contrast(page, "#open td .fw-semibold.text-danger-emphasis")
    assert row_links is not None, "the demo data has users over the limit"
    assert row_links >= AA
    assert sustained is not None
    assert sustained >= AA


@pytest.mark.parametrize("scheme", ["light", "dark"])
async def test_the_user_card_over_limit_minutes_are_readable(
    browser: Any, ui: Ui, world: World, scheme: str
) -> None:
    user = world.user_ids["alice"]
    async with page_of(browser, ui, f"/users/{user}", width=1280, scheme=scheme) as (page, _):
        await page.wait_for_selector(".stats-fragment")
        over = await min_contrast(page, ".stats-fragment dd.text-danger-emphasis")
    assert over is not None, "alice has 36 minutes over the limit today"
    assert over >= AA
