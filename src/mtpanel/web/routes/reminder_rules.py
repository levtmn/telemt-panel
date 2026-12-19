"""The reminder rules screens ("Напоминания", design 3, 8.3).

===================================  =========================================================
``GET  /reminders``                  the rules: label, audience, template, kinds, state, sent
``GET  /reminders/new``              create form
``POST /reminders``                  create (redirects to the list)
``GET  /reminders/{id}/edit``        edit form, state buttons and "who would be reminded today"
``POST /reminders/{id}``             save the edit form
``POST /reminders/{id}/enable``      switch the rule on
``POST /reminders/{id}/disable``     switch it off (the default rule needs the confirmation box)
``POST /reminders/{id}/delete``      delete (history stays); needs the confirmation box
===================================  =========================================================

Decisions (the safer option was taken):

* **Nothing is re-sent by a change.** The reminders already queued or sent keep their dedup keys,
  which carry the rule id; an edit keeps the id, a deletion leaves the notifications alone. The
  pages say so. See :mod:`mtpanel.domain.notify_config` for the details.
* **The default rule asks twice.** Switching it off (also through the edit form) or deleting it
  needs a ticked confirmation box; without it the page is shown again (``422``) with a warning.
* **A form is shown again with the input** after an error (``422``).
* **Unknown or malformed ids are a plain 404.**
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Annotated, Final

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse, Response
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.engine import read_session, write_tx
from mtpanel.domain import notify_config as nc
from mtpanel.domain.errors import NotFound
from mtpanel.timeutil import Clock
from mtpanel.web.deps import CurrentAdmin, DbSession, Sessionmaker, flash, render
from mtpanel.web.errors import WebError
from mtpanel.web.forms import field_bool, read_form
from mtpanel.web.nav import NavItem

__all__ = ["NAV", "router"]

router = APIRouter()
NAV = [NavItem("Напоминания", "/reminders", order=71)]

_ID_RE: Final = re.compile(r"[0-9]{1,18}")

AUDIENCE_OPTIONS: Final = (("user", "Пользователю"), ("admin", "Администратору"))
AUDIENCE_LABELS: Final = dict(AUDIENCE_OPTIONS)


@dataclass(slots=True)
class FormView:
    """Field values (strings, as posted) and the messages of a rule form."""

    values: dict[str, str] = field(default_factory=dict)
    errors: dict[str, str] = field(default_factory=dict)


def _clock(request: Request) -> Clock:
    clock: Clock = request.app.state.clock
    return clock


def _now(request: Request) -> int:
    return int(_clock(request).now())


def _not_found() -> WebError:
    return WebError(404, "Правило не найдено.")


def _rule_id(rule_id: str) -> int:
    if not _ID_RE.fullmatch(rule_id):
        raise _not_found()
    return int(rule_id)


RuleId = Annotated[int, Depends(_rule_id)]


def _template_options() -> list[tuple[str, str]]:
    """Reminder templates only: ``user.expired`` / ``user.renewed`` are sent by their own events."""
    return [
        (key, f"{nc.TEMPLATE_TITLES.get(key, key)} ({key})")
        for key in nc.TEMPLATE_CHANNELS
        if key.startswith("admin.") or key in nc.REMINDER_USER_TEMPLATES
    ]


def _values_from_row(row: nc.RuleRow) -> dict[str, str]:
    values = {
        "offset_days": str(row.offset_days),
        "send_at_local": row.send_at_local,
        "audience": row.audience,
        "template_key": row.template_key,
        "enabled": "1" if row.enabled else "",
        "confirm": "",
    }
    for kind in nc.PLAN_KIND_ORDER:
        values[f"kind_{kind}"] = "1" if kind in row.plan_kinds else ""
    return values


def _values_from_form(form: Mapping[str, str]) -> dict[str, str]:
    values = {
        "offset_days": form.get("offset_days", "").strip(),
        "send_at_local": form.get("send_at_local", "").strip(),
        "audience": form.get("audience", ""),
        "template_key": form.get("template_key", ""),
        "enabled": "1" if field_bool(form, "enabled") else "",
        "confirm": "1" if field_bool(form, "confirm") else "",
    }
    for kind in nc.PLAN_KIND_ORDER:
        values[f"kind_{kind}"] = "1" if field_bool(form, f"kind_{kind}") else ""
    return values


def _fields_from_values(values: Mapping[str, str]) -> nc.RuleFields:
    kinds = [kind for kind in nc.PLAN_KIND_ORDER if values.get(f"kind_{kind}")]
    return nc.check_rule_fields(
        offset_days=values["offset_days"],
        send_at_local=values["send_at_local"],
        audience=values["audience"],
        template_key=values["template_key"],
        plan_kinds=kinds,
        enabled=bool(values["enabled"]),
    )


def _form_context(mode: str, form: FormView) -> dict[str, object]:
    return {
        "mode": mode,
        "form": form,
        "audience_options": AUDIENCE_OPTIONS,
        "template_options": _template_options(),
        "kind_options": [(kind, nc.PLAN_KIND_LABELS[kind]) for kind in nc.PLAN_KIND_ORDER],
        "max_offset": nc.MAX_OFFSET_DAYS,
    }


async def _edit_page(
    request: Request,
    session: AsyncSession,
    rule_id: int,
    form: FormView | None = None,
    *,
    status_code: int = 200,
) -> Response:
    try:
        row = await nc.get_rule(session, rule_id)
        targets = await nc.preview_targets(session, rule_id, _now(request))
    except NotFound as exc:
        raise _not_found() from exc
    view = form or FormView(values=_values_from_row(row))
    context = _form_context("edit", view)
    options = context["template_options"]
    if isinstance(options, list) and row.template_key not in [key for key, _ in options]:
        # an old row: show what is stored instead of silently selecting the first option
        title = nc.TEMPLATE_TITLES.get(row.template_key, row.template_key)
        options.append((row.template_key, f"{title} ({row.template_key}): не для напоминаний"))
    context.update(
        rule=row,
        targets=targets,
        audience_labels=AUDIENCE_LABELS,
        warnings=nc.rule_warnings(row.fields()),
    )
    return render(request, "reminder_rules/form.html", context, status_code=status_code)


def _to_list() -> RedirectResponse:
    return RedirectResponse("/reminders", status_code=303)


@router.get("/reminders")
async def rules_list(request: Request, admin: CurrentAdmin, db: DbSession) -> Response:
    rows = await nc.list_rules(db)
    return render(
        request,
        "reminder_rules/list.html",
        {
            "rules": rows,
            "audience_labels": AUDIENCE_LABELS,
            "kind_labels": nc.PLAN_KIND_LABELS,
            "template_titles": nc.TEMPLATE_TITLES,
            "enabled_count": sum(1 for row in rows if row.enabled),
        },
    )


@router.get("/reminders/new")
async def rule_new(request: Request, admin: CurrentAdmin) -> Response:
    values = {
        "offset_days": "-1",
        "send_at_local": "12:00",
        "audience": "user",
        "template_key": "user.reminder",
        "enabled": "1",
        "confirm": "",
        **{f"kind_{kind}": "1" for kind in nc.PLAN_KIND_ORDER},
    }
    return render(
        request, "reminder_rules/form.html", _form_context("new", FormView(values=values))
    )


@router.post("/reminders")
async def rule_create(request: Request, admin: CurrentAdmin, sm: Sessionmaker) -> Response:
    values = _values_from_form(await read_form(request))
    errors: dict[str, str] = {}
    label = ""
    warnings: list[str] = []
    try:
        fields = _fields_from_values(values)
        async with write_tx(sm) as session:
            row = await nc.create_rule(session, actor=admin.actor, fields=fields, now=_now(request))
            label = row.label
        warnings = nc.rule_warnings(fields)
    except nc.RuleInvalid as exc:
        errors = exc.errors
    if errors:
        return render(
            request,
            "reminder_rules/form.html",
            _form_context("new", FormView(values=values, errors=errors)),
            status_code=422,
        )
    flash(request, f"Правило создано: {label}.")
    for note in warnings:
        flash(request, note, "warning")
    return _to_list()


@router.get("/reminders/{rule_id}/edit")
async def rule_edit(
    request: Request, rule_id: RuleId, admin: CurrentAdmin, db: DbSession
) -> Response:
    return await _edit_page(request, db, rule_id)


@router.post("/reminders/{rule_id}")
async def rule_update(
    request: Request, rule_id: RuleId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    form = await read_form(request)
    values = _values_from_form(form)
    errors: dict[str, str] = {}
    label = ""
    warnings: list[str] = []
    try:
        fields = _fields_from_values(values)
        async with write_tx(sm) as session:
            row = await nc.update_rule(
                session,
                rule_id,
                actor=admin.actor,
                fields=fields,
                now=_now(request),
                confirm_disable_default=bool(values["confirm"]),
            )
            label = row.label
        warnings = nc.rule_warnings(fields)
    except NotFound as exc:
        raise _not_found() from exc
    except nc.RuleInvalid as exc:
        errors = exc.errors
    if errors:
        async with read_session(sm) as session:
            return await _edit_page(
                request, session, rule_id, FormView(values=values, errors=errors), status_code=422
            )
    flash(
        request,
        f"Правило сохранено: {label}. Уже отправленные и поставленные в очередь "
        "напоминания не меняются.",
    )
    for note in warnings:
        flash(request, note, "warning")
    return _to_list()


@router.post("/reminders/{rule_id}/enable")
async def rule_enable(
    request: Request, rule_id: RuleId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    await read_form(request)
    try:
        async with write_tx(sm) as session:
            changed = await nc.set_rule_enabled(
                session, rule_id, actor=admin.actor, enabled=True, now=_now(request)
            )
    except NotFound as exc:
        raise _not_found() from exc
    flash(
        request,
        "Правило включено." if changed else "Правило уже было включено.",
        "success" if changed else "info",
    )
    return _to_list()


@router.post("/reminders/{rule_id}/disable")
async def rule_disable(
    request: Request, rule_id: RuleId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    form = await read_form(request)
    errors: dict[str, str] = {}
    changed = False
    try:
        async with write_tx(sm) as session:
            changed = await nc.set_rule_enabled(
                session,
                rule_id,
                actor=admin.actor,
                enabled=False,
                now=_now(request),
                confirm=field_bool(form, "confirm"),
            )
    except NotFound as exc:
        raise _not_found() from exc
    except nc.RuleInvalid as exc:
        errors = exc.errors
    if errors:
        async with read_session(sm) as session:
            # the form of this button carries only the checkbox: show the stored definition
            try:
                row = await nc.get_rule(session, rule_id)
            except NotFound as exc:
                raise _not_found() from exc
            values = {**_values_from_row(row), "enabled": "1"}
            return await _edit_page(
                request, session, rule_id, FormView(values=values, errors=errors), status_code=422
            )
    flash(
        request,
        "Правило выключено." if changed else "Правило уже было выключено.",
        "success" if changed else "info",
    )
    return _to_list()


@router.post("/reminders/{rule_id}/delete")
async def rule_delete(
    request: Request, rule_id: RuleId, admin: CurrentAdmin, sm: Sessionmaker
) -> Response:
    form = await read_form(request)
    label = ""
    if not field_bool(form, "confirm_delete"):
        async with read_session(sm) as session:
            try:
                row = await nc.get_rule(session, rule_id)
            except NotFound as exc:
                raise _not_found() from exc
            view = FormView(
                values=_values_from_row(row),
                errors={"confirm_delete": "Отметьте подтверждение, чтобы удалить правило."},
            )
            return await _edit_page(request, session, rule_id, view, status_code=422)
    try:
        async with write_tx(sm) as session:
            row = await nc.delete_rule(
                session, rule_id, actor=admin.actor, now=_now(request), confirm=True
            )
            label = row.label
    except NotFound as exc:
        raise _not_found() from exc
    flash(request, f"Правило удалено: {label}. Отправленные напоминания остаются в журнале.")
    return _to_list()
