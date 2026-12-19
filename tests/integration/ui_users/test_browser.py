"""The scripts of the Users pages in a real browser (headless Chromium through Playwright).

The pages are rendered by the app, then loaded into a blank page together with the two scripts the
real pages load (``app.js`` and ``users.js``), so the interplay of the generic and the page script
is tested too. The tests skip themselves when Playwright or Chromium is not installed (set
``MTPANEL_CHROMIUM`` to point at another binary).
"""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
import pytest_asyncio

from tests.integration.ui_users.conftest import Ui, World

async_api = pytest.importorskip("playwright.async_api")

CHROMIUM = Path(
    os.environ.get("MTPANEL_CHROMIUM", "/opt/pw-browsers/chromium-1194/chrome-linux/chrome")
)
STATIC = Path(__file__).resolve().parents[3] / "src" / "mtpanel" / "web" / "static"

pytestmark = [
    pytest.mark.slow,
    pytest.mark.skipif(not CHROMIUM.exists(), reason="Chromium is not installed"),
]

#: A clipboard that records what was written; ``secure`` decides which copy path the page takes.
CLIPBOARD_STUB = """
window.__copied = [];
Object.defineProperty(window, 'isSecureContext', {value: %(secure)s, configurable: true});
if (%(secure)s) {
  Object.defineProperty(navigator, 'clipboard', {
    value: {writeText: function (text) { window.__copied.push(text); return Promise.resolve(); }},
    configurable: true,
  });
} else {
  Object.defineProperty(navigator, 'clipboard', {value: undefined, configurable: true});
  document.execCommand = function (command) {
    var buffer = document.querySelector('.users-copy-buffer');
    if (command !== 'copy' || !buffer || %(refuse)s) { return false; }
    window.__copied.push(buffer.value);
    return true;
  };
}
"""

COPY_BUTTON = "document.querySelector('button[data-copy]')"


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


@pytest_asyncio.fixture
async def card_html(ui: Ui, world: World) -> str:
    response = await ui.get(f"/users/{world.user_ids['alice']}")
    assert response.status_code == 200
    return response.text


@pytest_asyncio.fixture
async def new_html(ui: Ui, world: World) -> str:
    response = await ui.get("/users/new")
    assert response.status_code == 200
    return response.text


async def open_page(
    browser: Any, html: str, *, secure: bool = True, refuse: bool = False
) -> tuple[Any, list[str]]:
    """Load a rendered page and attach the scripts the real page loads (in the same order).

    Returns the page and the list that collects its script errors.
    """
    page = await browser.new_page()
    errors: list[str] = []
    page.on("pageerror", lambda exc: errors.append(str(exc)))
    await page.set_content(html)
    await page.evaluate(
        CLIPBOARD_STUB % {"secure": str(secure).lower(), "refuse": str(refuse).lower()}
    )
    await page.add_script_tag(content=(STATIC / "app.js").read_text(encoding="utf-8"))
    await page.add_script_tag(content=(STATIC / "users.js").read_text(encoding="utf-8"))
    return page, errors


async def test_a_copy_button_copies_its_link_once_and_restores_its_label(
    browser: Any, card_html: str
) -> None:
    page, errors = await open_page(browser, card_html)
    button = page.locator("button[data-copy]").first
    label = await button.inner_text()
    expected = await button.get_attribute("data-copy")
    assert expected is not None
    assert expected.startswith("https://t.me/proxy?")
    await button.click()
    await page.wait_for_function(f"{COPY_BUTTON}.textContent === 'Скопировано'")
    # users.js handles the click; app.js's generic copy must not run a second time
    assert await page.evaluate("window.__copied") == [expected]
    await page.wait_for_function(f"t => {COPY_BUTTON}.textContent === t", arg=label)
    assert errors == []
    await page.close()


async def test_the_tg_button_copies_the_tg_link(browser: Any, card_html: str) -> None:
    page, _ = await open_page(browser, card_html)
    button = page.locator("button[data-copy]").nth(1)
    expected = await button.get_attribute("data-copy")
    assert expected is not None
    assert expected.startswith("tg://proxy?")
    await button.click()
    await page.wait_for_function("window.__copied.length === 1")
    assert await page.evaluate("window.__copied") == [expected]
    await page.close()


async def test_a_second_click_does_not_leave_the_label_stuck(browser: Any, card_html: str) -> None:
    page, _ = await open_page(browser, card_html)
    button = page.locator("button[data-copy]").first
    label = await button.inner_text()
    await button.click()
    await page.wait_for_timeout(300)
    await button.click()
    await page.wait_for_function(f"t => {COPY_BUTTON}.textContent === t", arg=label, timeout=5000)
    await page.wait_for_timeout(1800)  # the first click's timer is long gone: nothing may change it
    assert await button.inner_text() == label
    assert len(await page.evaluate("window.__copied")) == 2
    await page.close()


async def test_copy_works_outside_a_secure_context_through_a_hidden_textarea(
    browser: Any, card_html: str
) -> None:
    page, _ = await open_page(browser, card_html, secure=False)
    button = page.locator("button[data-copy]").first
    expected = await button.get_attribute("data-copy")
    await button.click()
    await page.wait_for_function(f"{COPY_BUTTON}.textContent === 'Скопировано'")
    assert await page.evaluate("window.__copied") == [expected]
    assert await page.locator(".users-copy-buffer").count() == 0  # the helper is removed again
    await page.close()


async def test_a_refused_copy_is_reported_not_silent(browser: Any, card_html: str) -> None:
    page, _ = await open_page(browser, card_html, secure=False, refuse=True)
    button = page.locator("button[data-copy]").first
    label = await button.inner_text()
    await button.click()
    await page.wait_for_function(f"{COPY_BUTTON}.textContent === 'Не удалось скопировать'")
    assert await page.evaluate("window.__copied") == []
    assert await page.locator(".users-copy-buffer").count() == 0
    await page.wait_for_function(f"t => {COPY_BUTTON}.textContent === t", arg=label)
    await page.close()


async def test_the_plan_select_moves_the_date_until_the_admin_edits_it(
    browser: Any, new_html: str
) -> None:
    page, _ = await open_page(browser, new_html)
    options = await page.eval_on_selector_all(
        "#f-plan_id option", "els => els.map(e => [e.value, e.dataset.periodEnd])"
    )
    with_period = [pair for pair in options if pair[1]]
    assert len(with_period) >= 2  # two tariffs with a period: month and three months
    first, second = with_period[0], with_period[1]
    assert first[1] != second[1]
    await page.select_option("#f-plan_id", first[0])
    assert await page.input_value("#f-expires_on") == first[1]
    await page.select_option("#f-plan_id", second[0])
    assert await page.input_value("#f-expires_on") == second[1]  # untouched: it follows the plan
    await page.fill("#f-expires_on", "2031-05-06")
    await page.select_option("#f-plan_id", first[0])
    assert await page.input_value("#f-expires_on") == "2031-05-06"  # edited by hand: kept
    await page.close()


async def test_a_cleared_date_stays_empty_when_the_plan_changes(
    browser: Any, new_html: str
) -> None:
    page, _ = await open_page(browser, new_html)
    await page.fill("#f-expires_on", "")
    await page.select_option("#f-plan_id", index=1)
    assert await page.input_value("#f-expires_on") == ""
    await page.close()


async def test_a_form_cannot_be_submitted_twice(browser: Any, new_html: str) -> None:
    page, _ = await open_page(browser, new_html)
    # count the submits that reach the window without being cancelled by users.js; cancel them
    # here so the blank page does not navigate away
    await page.evaluate(
        """
        window.__submits = 0;
        window.addEventListener('submit', function (event) {
          if (!event.defaultPrevented) { window.__submits += 1; }
          event.preventDefault();
        });
        """
    )
    await page.fill("#f-username", "dbl")
    await page.fill("#f-display_name", "Double")
    await page.evaluate("document.querySelector('main form').requestSubmit()")
    await page.evaluate("document.querySelector('main form').requestSubmit()")
    assert await page.evaluate("window.__submits") == 1
    await page.wait_for_function(
        "document.querySelector('main form button[type=submit]').disabled === true"
    )
    await page.close()


async def test_the_scripts_raise_no_errors_on_either_page(
    browser: Any, card_html: str, new_html: str
) -> None:
    for html in (card_html, new_html):
        page, errors = await open_page(browser, html)
        await page.wait_for_timeout(200)
        assert errors == []
        await page.close()


# --- layout: the real stylesheets, at phone and desktop width ------------------------------------

VENDOR = STATIC / "vendor"
LONG_LOGIN = "very.long-login_name_" + "x" * 40  # 61 characters without a break opportunity


async def open_styled(browser: Any, html: str, *, width: int, height: int = 900) -> Any:
    """Load a rendered page with the stylesheets of the real page (Bootstrap, app, users)."""
    page = await browser.new_page(viewport={"width": width, "height": height}, color_scheme="light")
    await page.set_content(html)
    for sheet in (VENDOR / "bootstrap.min.css", STATIC / "app.css", STATIC / "users.css"):
        await page.add_style_tag(content=sheet.read_text(encoding="utf-8"))
    return page


async def no_horizontal_scroll(page: Any) -> bool:
    return bool(
        await page.evaluate(
            "document.documentElement.scrollWidth <= document.documentElement.clientWidth + 1"
        )
    )


async def test_a_long_login_in_the_flash_stays_inside_the_alert_on_a_phone(
    browser: Any, ui: Ui, world: World
) -> None:
    created = await ui.post(
        "/users",
        {
            "username": LONG_LOGIN,
            "display_name": "Long",
            "plan_id": str(world.plan_ids["m1d2"]),
            "expires_on": "",
        },
    )
    page_html = (await ui.follow(created)).text
    assert f"Пользователь {LONG_LOGIN} создан." in page_html
    page = await open_styled(browser, page_html, width=390)
    assert await no_horizontal_scroll(page)
    # the text must wrap inside the alert, not run under the close button or out of the box
    assert await page.evaluate(
        "(() => { const a = document.querySelector('#flash-area .alert');"
        " return a.scrollWidth <= a.clientWidth + 1; })()"
    )
    await page.close()


async def test_the_phone_list_shows_four_rows_per_user_and_no_horizontal_scroll(
    browser: Any, ui: Ui, world: World
) -> None:
    page = await open_styled(browser, (await ui.get("/users")).text, width=390)
    assert await no_horizontal_scroll(page)
    shown = await page.evaluate(
        "Array.from(document.querySelector('tbody tr').children)"
        ".filter(td => getComputedStyle(td).display !== 'none')"
        ".map(td => td.dataset.label)"
    )
    # created, devices and category are dropped (the category moves under the login)
    assert shown == ["Пользователь", "Тариф", "Срок", "Статус"]
    # the category is still readable: it moved under the login
    assert (
        await page.evaluate(
            "getComputedStyle(document.querySelector('.users-category-inline')).display"
        )
        == "block"
    )
    assert not await page.locator(".users-devices-note").is_visible()
    await page.close()


async def test_the_desktop_list_keeps_every_column(browser: Any, ui: Ui, world: World) -> None:
    page = await open_styled(browser, (await ui.get("/users")).text, width=1280)
    assert await no_horizontal_scroll(page)
    shown = await page.evaluate(
        "Array.from(document.querySelectorAll('thead th'))"
        ".filter(th => getComputedStyle(th).display !== 'none').length"
    )
    assert shown == 7
    assert await page.locator(".users-devices-note").is_visible()
    assert not await page.locator(".users-category-inline").first.is_visible()
    await page.close()


async def test_the_filters_share_a_row_and_the_tariff_select_is_the_widest(
    browser: Any, ui: Ui, world: World
) -> None:
    page = await open_styled(browser, (await ui.get("/users")).text, width=1280)
    boxes = await page.evaluate(
        "Array.from(document.querySelectorAll('.users-filters select')).map(el => {"
        " const r = el.getBoundingClientRect();"
        " return [el.name, Math.round(r.top), Math.round(r.width)]; })"
    )
    by_name = {name: (top, width) for name, top, width in boxes}
    assert len(by_name) == 6
    # status, category, tariff and expiry share the first row; the tariff select has two columns
    assert len({by_name[name][0] for name in ("status", "category", "plan", "expiry")}) == 1
    assert by_name["plan"][1] > 1.8 * by_name["status"][1]
    await page.close()


CUT_OFF = """
() => {
  const cut = [];
  const canvas = document.createElement('canvas').getContext('2d');
  document.querySelectorAll('.users-filters select').forEach(select => {
    const style = getComputedStyle(select);
    canvas.font = `${style.fontWeight} ${style.fontSize} ${style.fontFamily}`;
    const padding = parseFloat(style.paddingLeft) + parseFloat(style.paddingRight);
    const room = select.clientWidth - padding;
    for (const option of select.options) {
      if (canvas.measureText(option.textContent).width > room) {
        cut.push([select.name, option.textContent]);
      }
    }
  });
  return cut;
}
"""


@pytest.mark.parametrize("width", [390, 768, 1024, 1280])
async def test_no_option_of_a_filter_is_cut_off_in_the_closed_select(
    browser: Any, ui: Ui, world: World, width: int
) -> None:
    page = await open_styled(browser, (await ui.get("/users")).text, width=width)
    assert await page.evaluate(CUT_OFF) == []
    await page.close()


@pytest.mark.parametrize("width", [390, 768, 1024, 1280])
async def test_the_card_has_no_horizontal_scroll_with_long_texts(
    browser: Any, ui: Ui, world: World, width: int
) -> None:
    created = await ui.post(
        "/users",
        {
            "username": LONG_LOGIN,
            "display_name": "Александр Константинович Вознесенский-Прекрасноголосов " * 2,
            "plan_id": str(world.plan_ids["m1d2"]),
            "expires_on": "",
            "email": "someone.with.a.very.long.address.that.goes.on@a-very-long-domain.example.com",
            "category": "категория с очень длинным названием для проверки переносов",
            "notes": "длинное-слово-" * 20,
        },
    )
    page = await open_styled(browser, (await ui.follow(created)).text, width=width)
    assert await no_horizontal_scroll(page)
    await page.close()


async def test_the_qr_code_is_large_enough_to_scan_and_fits_a_phone(
    browser: Any, card_html: str
) -> None:
    desktop = await open_styled(browser, card_html, width=1280)
    box = await desktop.locator(".qr-image").first.bounding_box()
    assert box is not None
    assert 240 <= box["width"] <= 260  # 16 rem: about 4 px per module with the quiet zone
    assert abs(box["width"] - box["height"]) < 1  # square
    await desktop.close()
    phone = await open_styled(browser, card_html, width=360)
    box = await phone.locator(".qr-image").first.bounding_box()
    assert box is not None
    assert box["width"] <= 360 - 2 * 16  # never wider than the screen minus the gutters
    assert await no_horizontal_scroll(phone)
    await phone.close()
