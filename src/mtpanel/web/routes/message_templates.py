"""The message templates screens ("Шаблоны", design 3, 8.5).

===========================================  ====================================================
``GET  /templates``                          every template key and channel: overridden or default
``GET  /templates/{key}/{channel}``          the editor (subject for e-mail, body, variables,
                                             the default text)
``POST /templates/{key}/{channel}``          validate and save an override
``POST /templates/{key}/{channel}/preview``  render the *edited* text against sample data; always
                                             200, an HTML fragment for htmx (``HX-Request``) and
                                             the whole editor page otherwise
``POST /templates/{key}/{channel}/reset``    delete the override (back to the packaged default)
===========================================  ====================================================

Decisions (the safer option was taken):

* **The domain is the only judge.** ``notify_config.validate_template_text`` decides on save and on
  preview; the page shows its Russian messages (with the line number of a syntax error).
* **A rejected form is shown again with the input** (status 422), except that anything that looks
  like a secret is masked in the echo (``mask_secrets``), so a pasted key is never reflected.
* **The preview is plain text.** Jinja's autoescape of the page template escapes it; links in the
  sample are the mask ``ee3f…***``. A failed preview is a 200 page with the problems, never a 500.
* **Unknown keys and channels are a plain 404**, whatever their shape.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Annotated, Final

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse, Response

from mtpanel.channels.render import MAX_SUBJECT_CHARS, MAX_TEMPLATE_CHARS
from mtpanel.db.engine import read_session, write_tx
from mtpanel.domain import audit
from mtpanel.domain import notify_config as nc
from mtpanel.domain.errors import NotFound
from mtpanel.timeutil import Clock
from mtpanel.web.deps import CurrentAdmin, DbSession, Sessionmaker, flash, render
from mtpanel.web.errors import WebError
from mtpanel.web.forms import read_form, safe_next
from mtpanel.web.nav import NavItem

__all__ = ["NAV", "router"]

router = APIRouter()
NAV = [NavItem("Шаблоны", "/templates", order=72)]

#: A body is at most ``MAX_TEMPLATE_CHARS`` long; anything far past that is cut before validation
#: so the echo of a rejected form stays small.
_ECHO_LIMIT: Final = MAX_TEMPLATE_CHARS * 2


@dataclass(slots=True)
class EditorState:
    """What the editor form shows: the texts in the inputs and the messages."""

    subject: str
    body: str
    problems: list[str] = field(default_factory=list)
    preview: nc.Preview | None = None


def _clock(request: Request) -> Clock:
    clock: Clock = request.app.state.clock
    return clock


def _not_found() -> WebError:
    return WebError(404, "Шаблон не найден.")


def _target(key: str, channel: str) -> tuple[str, str]:
    """The ``{key}/{channel}`` path segments; an unknown pair is a plain 404."""
    if not nc.known_template(key, channel):
        raise _not_found()
    return key, channel


async def _pair(request: Request, key: str, channel: str) -> tuple[str, str]:
    return _target(key, channel)


Pair = Annotated[tuple[str, str], Depends(_pair)]


def _echo(text: str) -> str:
    """Input echoed back after a rejection: bounded, and with anything secret-like masked."""
    masked = audit.mask_secrets(text[:_ECHO_LIMIT])
    return masked if isinstance(masked, str) else ""


def _editor_page(
    request: Request, view: nc.TemplateView, state: EditorState, *, status_code: int = 200
) -> Response:
    return render(
        request,
        "message_templates/editor.html",
        {
            "view": view,
            "state": state,
            "channel_label": nc.CHANNEL_LABELS.get(view.channel, view.channel),
            "variables": nc.template_variables(view.key),
            "is_mail": view.channel == "email",
            "max_chars": MAX_TEMPLATE_CHARS,
            "max_subject": MAX_SUBJECT_CHARS,
        },
        status_code=status_code,
    )


def _path(key: str, channel: str) -> str:
    return f"/templates/{key}/{channel}"


@router.get("/templates")
async def templates_list(request: Request, admin: CurrentAdmin, db: DbSession) -> Response:
    rows = await nc.list_templates(db)
    return render(
        request,
        "message_templates/list.html",
        {"rows": rows, "channel_labels": nc.CHANNEL_LABELS},
    )


@router.get("/templates/{key}/{channel}")
async def template_edit(
    request: Request, pair: Pair, admin: CurrentAdmin, db: DbSession
) -> Response:
    key, channel = pair
    view = await nc.get_template(db, key, channel)
    return _editor_page(request, view, EditorState(subject=view.subject or "", body=view.body))


@router.post("/templates/{key}/{channel}")
async def template_save(
    request: Request, pair: Pair, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    key, channel = pair
    form = await read_form(request)
    subject = form.get("subject", "")
    body = form.get("body", "")
    warnings: list[str] = []
    try:
        async with write_tx(sm) as session:
            warnings = await nc.save_template(
                session,
                actor=admin.actor,
                key=key,
                channel=channel,
                subject=subject if channel == "email" else None,
                body=body,
                now=int(_clock(request).now()),
            )
    except nc.TemplateInvalid as exc:
        async with read_session(sm) as session:
            view = await nc.get_template(session, key, channel)
        state = EditorState(subject=_echo(subject), body=_echo(body), problems=exc.problems)
        return _editor_page(request, view, state, status_code=422)
    except NotFound as exc:
        raise _not_found() from exc
    title = nc.TEMPLATE_TITLES.get(key, key)
    flash(request, f"Шаблон «{title}» ({nc.CHANNEL_LABELS[channel]}) сохранён.")
    for warning in warnings:
        flash(request, warning, "warning")
    return RedirectResponse(safe_next(form.get("next"), _path(key, channel)), status_code=303)


@router.post("/templates/{key}/{channel}/preview")
async def template_preview(
    request: Request, pair: Pair, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    key, channel = pair
    form = await read_form(request)
    subject = form.get("subject", "")
    body = form.get("body", "")
    preview = nc.build_preview(key, channel, subject if channel == "email" else None, body)
    if request.headers.get("HX-Request"):
        return render(request, "message_templates/_preview.html", {"preview": preview})
    async with read_session(sm) as session:
        view = await nc.get_template(session, key, channel)
    state = EditorState(subject=_echo(subject), body=_echo(body), preview=preview)
    return _editor_page(request, view, state)


@router.post("/templates/{key}/{channel}/reset")
async def template_reset(
    request: Request, pair: Pair, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    key, channel = pair
    async with write_tx(sm) as session:
        removed = await nc.reset_template(
            session, actor=admin.actor, key=key, channel=channel, now=int(_clock(request).now())
        )
    if removed:
        flash(request, "Возвращён текст по умолчанию.")
    else:
        flash(request, "Шаблон и так использует текст по умолчанию.", "info")
    return RedirectResponse(_path(key, channel), status_code=303)
