# ruff: noqa: F811  (imported fixtures are used as parameters)
"""Review tests of the Notifications screens: hostile POSTs, masking, layout of long values."""

from __future__ import annotations

from typing import Any

import pytest

from tests.integration.ui_notifications.conftest import (
    EMAIL,
    EMAIL_USER,
    TG,
    TG_USER,
    Ui,
    add_notification,
    add_user,
    fast_argon2,  # noqa: F401  (autouse fixture)
    row_of,
    ui,  # noqa: F401  (fixture)
    web_env,  # noqa: F401  (fixture)
)
from tests.integration.ui_ops.test_review_layout import (  # noqa: F401  (fixture and helpers)
    CHROMIUM,
    browser,
    page_of,
)

LONG = "Константинопольский" * 6


@pytest.mark.parametrize("action", ["retry", "cancel", "checked"])
@pytest.mark.parametrize("status", ["failed", "unknown", "sent", "sending", "pending"])
@pytest.mark.parametrize("seen", ["", "pending", "sending", "failed", "unknown"])
async def test_no_crafted_post_makes_a_user_row_sendable(
    ui: Ui, action: str, status: str, seen: str
) -> None:
    row_id = await add_notification(
        ui.env, channel=EMAIL_USER, recipient="a@b.org", status=status, attempts=2
    )
    await ui.post(f"/notifications/{row_id}/{action}", {"seen": seen, "next": "/notifications"})
    row = await row_of(ui.env, row_id)
    fresh = seen in ("", status)
    if action == "cancel" and status == "pending" and fresh:
        assert row.status == "cancelled"
    elif action == "checked" and status == "unknown" and fresh:
        assert row.status == "unknown"
    else:
        assert row.status == status
    assert row.status not in ("pending", "sending") or status in ("pending", "sending")
    assert row.attempts == 2


@pytest.mark.parametrize(
    "target",
    [
        "//evil.example/notifications",
        "https://evil.example/notifications",
        "/\\evil.example",
        "/notifications/../login",
        "/notifications%2f..%2fusers",
        "/notifications/12/../..",
        "/notifications\r\nSet-Cookie: x=1",
        "/users",
        "javascript:alert(1)",
    ],
)
async def test_the_return_target_never_leaves_the_notification_pages(ui: Ui, target: str) -> None:
    row_id = await add_notification(ui.env, status="failed")
    response = await ui.post(f"/notifications/{row_id}/retry", {"next": target})
    assert response.status_code == 303
    location = response.headers["location"]
    assert location.startswith("/notifications")
    assert "evil" not in location
    assert "\n" not in location
    assert "\r" not in location


async def test_an_address_inside_an_error_is_masked_on_every_page(ui: Ui) -> None:
    row_id = await add_notification(
        ui.env,
        channel=EMAIL_USER,
        recipient="alice@example.com",
        status="failed",
        last_error="550 <alice@example.com> rejected",
    )
    for path in ("/notifications", f"/notifications/{row_id}"):
        page = (await ui.get(path)).text
        assert "alice@example.com" not in page, path
        assert "a***@e***.com" in page, path


async def test_a_stored_script_in_every_text_column_is_escaped(ui: Ui) -> None:
    payload = "<script>alert(1)</script>"
    row_id = await add_notification(
        ui.env,
        channel=EMAIL,
        recipient="boss@example.com",
        status="failed",
        subject=payload,
        body=payload,
        last_error=payload,
        provider_msg_id=payload,
        dedup_key="x" + payload,
    )
    for path in ("/notifications", f"/notifications/{row_id}"):
        page = (await ui.get(path)).text
        assert payload not in page, path


@pytest.mark.slow
@pytest.mark.skipif(CHROMIUM is None, reason="Chromium is not installed")
@pytest.mark.parametrize("scheme", ["light", "dark"])
async def test_long_values_keep_the_table_inside_the_page_and_the_labels_readable(
    browser: Any, ui: Ui, scheme: str
) -> None:
    uid = await add_user(ui.env, "alice_with_a_very_long_name", "Алиса " + LONG)
    now = ui.env.clock.now()
    await add_notification(
        ui.env,
        status="unknown",
        channel=EMAIL_USER,
        recipient="x@y.org",
        user_id=uid,
        template_key="user.expired",
        dedup_key="r1",
    )
    await add_notification(
        ui.env,
        status="failed",
        channel=EMAIL_USER,
        recipient="x@y.org",
        user_id=uid,
        last_error=LONG * 3,
        template_key="user.reminder",
        dedup_key="r2",
    )
    await add_notification(ui.env, status="failed", channel=TG, last_error=LONG, dedup_key="r3")
    await add_notification(
        ui.env, status="pending", channel=TG_USER, not_before=now, dedup_key="r4"
    )
    async with page_of(browser, ui, "/notifications", width=1280, scheme=scheme) as (page, _):
        clipped = await page.evaluate(
            "(() => { const w = document.querySelector('.ops-table-wrap');"
            " return w.scrollWidth - w.clientWidth; })()"
        )
        assert clipped <= 1, "the journal table needs a horizontal scroll at 1280px"
        buttons = await page.evaluate(
            "Array.from(document.querySelectorAll('.ops-table .btn'))"
            ".map(b => b.getBoundingClientRect().width)"
        )
        assert buttons
        assert min(buttons) >= 80
    async with page_of(browser, ui, "/notifications", width=390, scheme=scheme) as (page, _):
        # Each label (the td's ::before, text from data-label) must stay on ONE line and must not
        # run into the cell's value. A pseudo-element has no box to query and canvas.measureText
        # does not reproduce its font (computed `font` is "" for some cells, and the fallback
        # face differs per host), so the label's text is measured with a hidden probe span that
        # copies the pseudo-element's computed font properties, and compared with where the
        # value really starts (a Range over the cell's own nodes). The label's own flex box MAY
        # be narrower than its text on a long row (the text then spills into the 1rem gap): that
        # is fine as long as the text ends before the value begins.
        labels = await page.evaluate(
            """Array.from(document.querySelectorAll('.ops-table td'))
            .filter(td => td.dataset.label && getComputedStyle(td, '::before').content !== 'none')
            .map(td => {
              const cs = getComputedStyle(td, '::before');
              const tcs = getComputedStyle(td);
              const cell = td.getBoundingClientRect();
              const range = document.createRange();
              range.selectNodeContents(td);  // the pseudo-element is not a node: value only
              const valueRects = Array.from(range.getClientRects()).filter(r => r.width > 0);
              const probe = document.createElement('span');
              for (const p of ['fontFamily', 'fontSize', 'fontWeight', 'fontStyle',
                               'fontStretch', 'letterSpacing', 'wordSpacing', 'textTransform',
                               'fontVariantNumeric', 'fontFeatureSettings'])
                probe.style[p] = cs[p];
              probe.style.cssText += ';position:absolute;visibility:hidden;white-space:nowrap';
              probe.textContent = td.dataset.label;
              td.appendChild(probe);
              const text = probe.getBoundingClientRect().width;
              probe.remove();
              const height = parseFloat(cs.height);
              const inner = cell.height - parseFloat(tcs.paddingTop)
                - parseFloat(tcs.paddingBottom);
              const top = cell.top + parseFloat(tcs.paddingTop)
                + (tcs.display === 'flex' ? Math.max(0, (inner - height) / 2) : 0);
              const left = cell.left + parseFloat(tcs.paddingLeft);
              const hits = valueRects.filter(r =>
                r.top < top + height - 1 && r.bottom > top + 1 && r.left < left + text - 0.5);
              return {
                label: td.dataset.label,
                boxWidth: parseFloat(cs.width),
                height: height,
                font: parseFloat(cs.fontSize),
                text: text,
                collisions: hits.length,
              };
            })"""
        )
        assert labels
        for item in labels:
            assert item["text"] > 0, item  # the probe measured something
            assert item["height"] <= item["font"] * 1.8, item  # one line, not wrapped
            assert item["collisions"] == 0, item  # the label text ends before the value starts
