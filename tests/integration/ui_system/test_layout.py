# ruff: noqa: F811  (imported fixtures are used as parameters)
"""Layout of the system screens: structure checks on the HTML and checks in a real browser.

The structure test needs nothing but the rendered pages. The browser tests load the rendered page
together with the real style sheets into headless Chromium (Playwright) at a phone and a desktop
width, and skip themselves when Playwright or Chromium is not installed (``MTPANEL_CHROMIUM``
points at another binary). They exist because these defects are only visible in a browser: a
phone card whose second value was squeezed into a one-letter-wide column, a table that scrolled
sideways inside its panel, an IP address broken in the middle.
"""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import pytest
import pytest_asyncio

from tests.integration.ui_system.conftest import (
    PAGES,
    Ui,
    World,
    add_audit_rows,
    add_backup,
    fast_argon2,  # noqa: F401  (autouse fixture)
    ui,  # noqa: F401  (fixture)
    web_env,  # noqa: F401  (fixture)
    world,  # noqa: F401  (fixture)
)

STATIC = Path(__file__).resolve().parents[3] / "src" / "mtpanel" / "web" / "static"
CHROMIUM = Path(
    os.environ.get("MTPANEL_CHROMIUM", "/opt/pw-browsers/chromium-1194/chrome-linux/chrome")
)
STYLE_SHEETS = ("vendor/bootstrap.min.css", "app.css", "system.css")

#: The most awkward address and action names the log can hold.
WORST_IP = "255.255.255.255"
LONG_ACTION = "restore.safe_mode.enter"


async def rich_world(ui: Ui, world: World) -> None:
    """Rows that stress the layout: wide IPs, long actions, every backup state."""
    now = ui.env.clock.now()
    await add_audit_rows(
        ui.env,
        [
            {
                "actor": "admin:1",
                "ip": WORST_IP,
                "action": "auth.login",
                "entity_type": "admin",
                "entity_id": 1,
                "summary": "Вход выполнен: «admin»",
            },
            {  # a long description widens its column at the expense of all the others
                "actor": "worker",
                "action": "user.update",
                "summary": "Очень длинное описание изменения пользователя " * 12,
            },
            {
                "actor": "cli",
                "action": LONG_ACTION,
                "summary": "Включён безопасный режим после восстановления из резервной копии",
            },
            {
                "actor": "worker",
                "action": "user.update",
                "entity_type": "user",
                "entity_id": world.user_ids["alice"],
                "summary": "Изменён пользователь Александр Константинович Нестеров-Рождественский",
                "diff_json": '{"display_name": {"from": "Саша"}}',
            },
        ],
    )
    for index, (kind, status) in enumerate(
        (
            ("hourly", "ok"),
            ("daily", "ok"),
            ("hostconf", "ok"),
            ("pre_upgrade", "ok"),
            ("hourly", "failed"),
            ("hourly", "running"),
        )
    ):
        fields: dict[str, Any] = {"kind": kind, "status": status, "started_at": now - 600 * index}
        if status == "failed":
            # an unbreakable run: the note row asks for far more width than the table has
            fields.update(error="pyrage: " + "x" * 300, uploaded_at=None)
        if status == "running":
            fields.update(finished_at=None, size_bytes=None, integrity_ok=None, uploaded_at=None)
        await add_backup(ui.env, **fields)


# --- structure: a phone card is a flex row, so a cell may hold one value --------------------------


class _Cells(HTMLParser):
    """Counts the flex items of every captioned ``<td>`` (elements and text runs, not blanks)."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.stack: list[str] = []
        self.items: dict[int, int] = {}
        self.cells: list[tuple[int, str, bool]] = []  # (id, label, block on phones)
        self._current: list[int] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        if self._current and self.stack[-1:] == ["td"] and tag not in {"br", "wbr"}:
            self.items[self._current[-1]] += 1
        if tag == "td":
            label = values.get("data-label") or ""
            classes = (values.get("class") or "").split()
            block = "sys-cell-title" in classes or "sys-cell-text" in classes
            cell_id = len(self.cells)
            self.cells.append((cell_id, label, block))
            self.items[cell_id] = 0
            self._current.append(cell_id)
        if tag not in {"br", "wbr", "input", "img", "hr", "link", "meta"}:
            self.stack.append(tag)

    def handle_endtag(self, tag: str) -> None:
        if tag in self.stack:
            while self.stack and self.stack.pop() != tag:
                pass
        if tag == "td" and self._current:
            self._current.pop()

    def handle_data(self, data: str) -> None:
        if self._current and self.stack[-1:] == ["td"] and data.strip():
            self.items[self._current[-1]] += 1


async def test_every_captioned_cell_holds_a_single_value(ui: Ui, world: World) -> None:
    """On a phone ``td`` is ``display: flex``: two children become two side-by-side columns.

    A value is one element (or one run of text). The cells that are blocks on phones (the card
    title, the description) and the note rows (no caption) are exempt.
    """
    await rich_world(ui, world)
    for path in PAGES:
        parser = _Cells()
        parser.feed((await ui.get(path)).text)
        crowded = [
            (label, parser.items[cell_id])
            for cell_id, label, block in parser.cells
            if label and not block and parser.items[cell_id] > 1
        ]
        assert crowded == [], path


async def test_the_action_name_can_wrap_only_after_a_dot_or_an_underscore(
    ui: Ui, world: World
) -> None:
    await rich_world(ui, world)
    page = (await ui.get("/audit")).text
    assert "restore.<wbr>safe_<wbr>mode.<wbr>enter" in page
    assert "auth.<wbr>login" in page


async def test_the_wrap_opportunity_is_never_taken_from_stored_text(ui: Ui) -> None:
    from tests.integration.ui_system.conftest import XSS, assert_escaped

    await add_audit_rows(ui.env, [{"action": f"test.{XSS}"}])
    page = (await ui.get("/audit")).text
    assert_escaped(page)


# --- the real browser ---------------------------------------------------------------------------

browser_only = pytest.mark.skipif(not CHROMIUM.exists(), reason="Chromium is not installed")
async_api = pytest.importorskip("playwright.async_api")


@pytest_asyncio.fixture
async def browser() -> AsyncIterator[Any]:
    if CHROMIUM is None:  # also for modules that import this fixture (their marks do not apply)
        pytest.skip("Chromium is not installed")
    async with async_api.async_playwright() as pw:
        instance = await pw.chromium.launch(executable_path=str(CHROMIUM), args=["--no-sandbox"])
        try:
            yield instance
        finally:
            await instance.close()


async def open_page(browser: Any, html: str, *, width: int) -> Any:
    page = await browser.new_page(viewport={"width": width, "height": 900})
    await page.set_content(html)
    for name in STYLE_SHEETS:
        await page.add_style_tag(content=(STATIC / name).read_text(encoding="utf-8"))
    return page


#: Leaf elements with a sentence of text that are only a few pixels wide: text squeezed into a
#: column of one letter ("2 / м / и / н ...").
SQUEEZED_TEXT = """() => {
  const found = [];
  document.querySelectorAll('main *').forEach((el) => {
    if (el.children.length || el.closest('thead')) { return; }
    const text = (el.textContent || '').trim();
    if (text.length < 8) { return; }
    const width = el.getBoundingClientRect().width;
    if (width > 0 && width < 60) { found.push(el.tagName + ' ' + Math.round(width) + ' ' + text); }
  });
  return found;
}"""

#: Captioned cells whose content sticks out of them (a nowrap value cut off at the card edge).
CLIPPED_CELLS = """() => {
  const found = [];
  document.querySelectorAll('main td').forEach((td) => {
    if (td.closest('thead')) { return; }
    const box = td.getBoundingClientRect();
    td.querySelectorAll('*').forEach((el) => {
      const r = el.getBoundingClientRect();
      if (r.width > 0 && r.right > box.right + 1) {
        found.push(td.dataset.label + ': ' + el.tagName + ' ' + Math.round(r.right - box.right));
      }
    });
    if (td.scrollWidth > td.clientWidth + 1) { found.push(td.dataset.label + ' scrolls'); }
  });
  return found;
}"""

SIDEWAYS = "() => document.documentElement.scrollWidth - document.documentElement.clientWidth"

#: Tables that scroll sideways inside their panel (only a phone card layout may avoid scrolling).
SCROLLING_WRAPS = """() => [...document.querySelectorAll('.sys-table-wrap')]
  .filter((w) => getComputedStyle(w).overflowX !== 'visible' && w.scrollWidth > w.clientWidth + 1)
  .map((w) => w.scrollWidth + ' > ' + w.clientWidth)"""


@browser_only
@pytest.mark.slow
@pytest.mark.parametrize("path", PAGES)
@pytest.mark.parametrize("width", [360, 390])
async def test_phone_pages_fit_and_keep_their_values_readable(
    ui: Ui, world: World, browser: Any, path: str, width: int
) -> None:
    await rich_world(ui, world)
    page = await open_page(browser, (await ui.get(path)).text, width=width)
    assert await page.evaluate(SIDEWAYS) <= 0
    assert await page.evaluate(SQUEEZED_TEXT) == []
    assert await page.evaluate(CLIPPED_CELLS) == []
    assert await page.evaluate(SCROLLING_WRAPS) == []
    await page.close()


@browser_only
@pytest.mark.slow
@pytest.mark.parametrize("path", PAGES)
async def test_desktop_tables_fit_without_scrolling(
    ui: Ui, world: World, browser: Any, path: str
) -> None:
    await rich_world(ui, world)
    page = await open_page(browser, (await ui.get(path)).text, width=1280)
    assert await page.evaluate(SIDEWAYS) <= 0
    assert await page.evaluate(SCROLLING_WRAPS) == []
    assert await page.evaluate(SQUEEZED_TEXT) == []
    await page.close()


@browser_only
@pytest.mark.slow
async def test_the_audit_table_keeps_addresses_and_object_links_on_one_line(
    ui: Ui, world: World, browser: Any
) -> None:
    await rich_world(ui, world)
    page = await open_page(browser, (await ui.get("/audit")).text, width=1280)
    # one line = one rectangle and a box no taller than about one line of text
    lines = await page.evaluate(
        """() => [...document.querySelectorAll('.sys-cell-actor .sys-sub, .sys-cell-entity a')]
             .map((el) => {
               const lineHeight = parseFloat(getComputedStyle(el).lineHeight) || 20;
               const wrapped = el.getClientRects().length > 1 ||
                               el.getBoundingClientRect().height > lineHeight * 1.4;
               return [el.textContent.trim(), wrapped];
             })"""
    )
    assert lines, "no address or object link on the page"
    assert [text for text, wrapped in lines if wrapped] == []
    assert any(text == WORST_IP for text, _ in lines)
    await page.close()


@browser_only
@pytest.mark.slow
async def test_a_backup_kind_never_breaks_inside_a_word(ui: Ui, world: World, browser: Any) -> None:
    await rich_world(ui, world)
    page = await open_page(browser, (await ui.get("/backups")).text, width=1280)
    # an inline element reports one rectangle per line: more lines than words means a cut word
    broken = await page.evaluate(
        """() => [...document.querySelectorAll('.sys-name-words')]
             .filter((el) => el.getClientRects().length >
                             el.textContent.trim().split(/\\s+/).length)
             .map((el) => el.textContent)"""
    )
    assert broken == []
    await page.close()


@browser_only
@pytest.mark.slow
async def test_the_settings_cards_use_two_columns_on_a_desktop_and_one_on_a_phone(
    ui: Ui, world: World, browser: Any
) -> None:
    html = (await ui.get("/settings")).text
    wide = await open_page(browser, html, width=1280)
    lefts = await wide.evaluate(
        "() => [...new Set([...document.querySelectorAll('.sys-columns > .sys-panel')]"
        ".map((el) => Math.round(el.getBoundingClientRect().left)))]"
    )
    assert len(lefts) == 2
    await wide.close()
    narrow = await open_page(browser, html, width=390)
    lefts = await narrow.evaluate(
        "() => [...new Set([...document.querySelectorAll('.sys-columns > .sys-panel')]"
        ".map((el) => Math.round(el.getBoundingClientRect().left)))]"
    )
    assert len(lefts) == 1
    await narrow.close()
