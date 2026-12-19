"""The «Рассылка» screen: one message to many users (release 2026-11-19).

===========================================  ====================================================
``GET  /notifications/announce``             the form (subject, text, who gets it)
``POST /notifications/announce/preview``     the dry run: recipient counts per channel, one
                                             preview with the links masked, the confirm form
``POST /notifications/announce/send``        queue the messages; needs the dry run's total typed
                                             back and the one-time token of the dry run page
===========================================  ====================================================

Nothing is sent by the first two. ``send`` re-computes the audience: a total that differs from the
typed number (a stale form) sends nothing and shows a new dry run. The token makes a second click of
the same confirm form a no-op (see :mod:`mtpanel.domain.announcements`). The default text is the
current «Шаблоны» entry ``user.announcement`` (the owner's text unless the admin edited it); the
text sent is whatever is in the form.
"""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass, field
from typing import Final

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse, Response

from mtpanel.channels.render import MAX_SUBJECT_CHARS, MAX_TEMPLATE_CHARS
from mtpanel.db.engine import read_session, write_tx
from mtpanel.domain import announcements as ann
from mtpanel.domain import notify_config as nc
from mtpanel.domain.errors import DomainError
from mtpanel.domain.user_notices import TPL_USER_ANNOUNCEMENT, user_messages_allowed
from mtpanel.timeutil import Clock
from mtpanel.web.deps import CurrentAdmin, Sessionmaker, flash, render
from mtpanel.web.forms import read_form
from mtpanel.web.security import request_id_var

__all__ = ["router"]

router = APIRouter()

_TOKEN_RE: Final = re.compile(r"[0-9a-f]{32}")
_COUNT_RE: Final = re.compile(r"[0-9]{1,7}")
_ECHO_LIMIT: Final = MAX_TEMPLATE_CHARS * 2


@dataclass(slots=True)
class FormState:
    subject: str = ""
    body: str = ""
    include_expired: bool = False
    include_telegram: bool = False
    problems: list[str] = field(default_factory=list)


def _clock(request: Request) -> Clock:
    clock: Clock = request.app.state.clock
    return clock


def _state_from(form: dict[str, str]) -> FormState:
    return FormState(
        subject=form.get("subject", "")[:_ECHO_LIMIT],
        body=form.get("body", "")[:_ECHO_LIMIT],
        include_expired=form.get("include_expired") == "1",
        include_telegram=form.get("include_telegram") == "1",
    )


def _page(
    request: Request,
    state: FormState,
    *,
    audience: ann.Audience | None = None,
    preview: nc.Preview | None = None,
    token: str = "",
    allowed: bool = True,
    confirm_error: str = "",
    status_code: int = 200,
) -> Response:
    return render(
        request,
        "notifications/announce.html",
        {
            "state": state,
            "audience": audience,
            "preview": preview,
            "token": token,
            "allowed": allowed,
            "confirm_error": confirm_error,
            "max_chars": MAX_TEMPLATE_CHARS,
            "max_subject": MAX_SUBJECT_CHARS,
        },
        status_code=status_code,
    )


async def _dry_run(
    request: Request, sm: Sessionmaker, state: FormState, *, confirm_error: str = ""
) -> Response:
    problems = ann.validate_text(state.subject.strip(), nc.normalize_text(state.body))
    if problems:
        state.problems = problems
        return _page(request, state, status_code=422)
    now = int(_clock(request).now())
    async with read_session(sm) as session:
        audience = await ann.select_audience(
            session,
            now=now,
            include_expired=state.include_expired,
            include_telegram=state.include_telegram,
        )
        allowed = await user_messages_allowed(session)
    preview = ann.build_preview(state.subject.strip(), nc.normalize_text(state.body))
    return _page(
        request,
        state,
        audience=audience,
        preview=preview,
        token=secrets.token_hex(16),
        allowed=allowed,
        confirm_error=confirm_error,
        status_code=409 if confirm_error else 200,
    )


@router.get("/notifications/announce")
async def announce_form(request: Request, admin: CurrentAdmin, sm: Sessionmaker) -> Response:
    async with read_session(sm) as session:
        view = await nc.get_template(session, TPL_USER_ANNOUNCEMENT, "email")
    return _page(request, FormState(subject=view.subject or "", body=view.body))


@router.post("/notifications/announce/preview")
async def announce_preview(request: Request, admin: CurrentAdmin, sm: Sessionmaker) -> Response:
    state = _state_from(await read_form(request))
    return await _dry_run(request, sm, state)


@router.post("/notifications/announce/send")
async def announce_send(request: Request, admin: CurrentAdmin, sm: Sessionmaker) -> Response:
    form = await read_form(request)
    state = _state_from(form)
    token = form.get("token", "")
    typed = form.get("confirm_total", "").strip()
    if not _TOKEN_RE.fullmatch(token):
        return await _dry_run(
            request, sm, state, confirm_error="Форма устарела: повторите пробный запуск."
        )
    if not _COUNT_RE.fullmatch(typed):
        return await _dry_run(
            request, sm, state, confirm_error="Введите число получателей из пробного запуска."
        )
    now = int(_clock(request).now())
    try:
        async with write_tx(sm) as session:
            result = await ann.send_announcement(
                session,
                subject=state.subject,
                body=state.body,
                token=token,
                include_expired=state.include_expired,
                include_telegram=state.include_telegram,
                expected_total=int(typed),
                actor=admin.actor,
                now=now,
                ip=admin.ip,
                request_id=request_id_var.get(),
            )
    except ann.StaleAudience as exc:
        return await _dry_run(request, sm, state, confirm_error=exc.message)
    except nc.TemplateInvalid as exc:
        state.problems = exc.problems
        return _page(request, state, status_code=422)
    except DomainError as exc:
        return await _dry_run(request, sm, state, confirm_error=exc.message)
    if result.already_sent:
        flash(
            request,
            "Эта рассылка уже была отправлена: повторно ничего не поставлено в очередь.",
            "info",
        )
    else:
        flash(request, f"Рассылка: {result.emails} писем, {result.telegrams} в Telegram.")
    return RedirectResponse("/notifications?template=user.announcement", status_code=303)
