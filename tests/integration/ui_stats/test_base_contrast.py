# ruff: noqa: F811  (imported fixtures are used as parameters)
"""The base layout (sidebar footer, danger texts) reaches WCAG AA in light and dark.

Found by the statistics review: the sidebar buttons and links used Bootstrap's defaults, which are
2.8 to 4.3:1 on the sidebar background. Measured in real Chromium like the other contrast tests.
"""

from __future__ import annotations

from typing import Any

import pytest

from tests.integration.ui_ops.test_review_layout import browser, min_contrast, page_of  # noqa: F401
from tests.integration.ui_stats.conftest import Ui, fast_argon2, ui, web_env, world  # noqa: F401
from tests.integration.ui_stats.seed import World

pytestmark = pytest.mark.slow

AA = 4.5

SIDEBAR = [
    ".app-sidebar-footer .btn-outline-secondary",
    ".app-sidebar-footer .btn-link",
    ".app-sidebar-footer a",
    ".app-nav .nav-link",
]


@pytest.mark.parametrize("scheme", ["light", "dark"])
@pytest.mark.parametrize("selector", SIDEBAR)
async def test_the_sidebar_is_readable(
    browser: Any, ui: Ui, world: World, scheme: str, selector: str
) -> None:
    async with page_of(browser, ui, "/overview", width=1280, scheme=scheme) as (page, _):
        found = await min_contrast(page, selector)
    assert found is not None, selector
    assert found >= AA, f"{selector} in {scheme}: {found:.2f}"


@pytest.mark.parametrize("scheme", ["light", "dark"])
@pytest.mark.parametrize(
    "selector", ["#h-danger", "label .text-danger", ".form-text", ".text-body-secondary"]
)
async def test_the_user_form_and_card_texts_are_readable(
    browser: Any, ui: Ui, world: World, scheme: str, selector: str
) -> None:
    path = "/users/new" if selector == "label .text-danger" else f"/users/{world.user_ids['alice']}"
    async with page_of(browser, ui, path, width=1280, scheme=scheme) as (page, _):
        found = await min_contrast(page, selector)
    if found is None:
        pytest.skip(f"{selector} is not on {path}")
    assert found >= AA, f"{selector} in {scheme}: {found:.2f}"
