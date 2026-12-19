"""Jinja2 environment, the ``render`` helper and generic error pages.

Autoescape is ON for every template and ``|safe`` is forbidden: the lint test
``tests/unit/test_web_templates_lint.py`` fails the build for ``|safe``, ``autoescape false``,
inline ``<script>``/``<style>``, ``on*=`` and ``style=`` attributes and ``hx-on`` (the CSP
``script-src 'self'; style-src 'self'`` would block them anyway). QR codes are rendered as
``<img src="data:image/svg+xml;base64,...">`` or by an escaped route, never inlined.

Filters (all tolerate ``None`` and print an em dash)::

    {{ ts|dt_msk }}            05.10.2026 23:59 МСК
    {{ ts|expiry_ru }}         05.10.2026 (23:59 МСК) / бессрочно
    {{ day|date_ru }}          5 октября 2026
    {{ minor|money }}          1 500 ₽           (also money('USD'))
    {{ n|bytes_ru }}           1,5 ГБ
    {{ n|plural('день', 'дня', 'дней') }}
    {{ expires_at|days_left(now) }}

Globals: ``url_with(request, page=2, q=None)`` (current URL with query parameters replaced, ``None``
or ``''`` removes one).

``render(request, "page.html", **context)`` adds ``csrf_token``, ``nav``, ``flashes``, ``env``,
``show_env_banner``, ``admin``, ``current_path``, ``now`` to the context.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Final
from urllib.parse import parse_qsl, quote, urlencode

from jinja2 import Environment, FileSystemLoader
from starlette.requests import Request
from starlette.responses import HTMLResponse, PlainTextResponse, Response

from mtpanel.i18n import ru
from mtpanel.web.nav import NavItem

__all__ = [
    "STATIC_DIR",
    "TEMPLATES_DIR",
    "NavLink",
    "error_response",
    "get_env",
    "render",
    "request_path",
    "request_target",
    "url_with",
]

logger = logging.getLogger("mtpanel.web.templating")

WEB_DIR: Final = Path(__file__).resolve().parent
TEMPLATES_DIR: Final = WEB_DIR / "templates"
STATIC_DIR: Final = WEB_DIR / "static"

DASH: Final = "—"

#: status -> (title, text); shown on ``error.html``. Never exception details.
STATUS_TEXT_RU: Final[Mapping[int, tuple[str, str]]] = {
    400: ("Некорректный запрос", "Запрос не удалось обработать."),
    401: ("Требуется вход", "Войдите в панель, чтобы продолжить."),
    403: (
        "Доступ запрещён",
        "Действие отклонено: токен безопасности недействителен или у вас нет прав. "
        "Обновите страницу и повторите.",
    ),
    404: ("Страница не найдена", "Такой страницы нет."),
    405: ("Метод не поддерживается", "Этот адрес не принимает такой запрос."),
    409: ("Конфликт", "Действие конфликтует с текущим состоянием. Обновите страницу и повторите."),
    413: ("Слишком большой запрос", "Объём отправленных данных превышает допустимый."),
    422: ("Некорректные данные", "Проверьте введённые значения и повторите."),
    429: ("Слишком много запросов", "Подождите немного и повторите."),
    500: (
        "Внутренняя ошибка",
        "Что-то пошло не так. Подробности записаны в журнал; назовите код ошибки, если он указан.",
    ),
    503: ("Сервис недоступен", "Панель временно не может обработать запрос."),
}


@dataclass(frozen=True, slots=True)
class NavLink:
    """A sidebar entry as the template sees it."""

    label_ru: str
    href: str
    icon: str | None
    active: bool


# ---------------------------------------------------------------------------
# Environment
# ---------------------------------------------------------------------------


def _none_safe(func: Any) -> Any:
    def wrapper(value: Any, *args: Any, **kwargs: Any) -> str:
        if value is None or value == "":
            return DASH
        return str(func(value, *args, **kwargs))

    wrapper.__name__ = getattr(func, "__name__", "filter")
    return wrapper


def _days_left(expires_at: int | None, now: int) -> str:
    return ru.days_left_text(expires_at, now)


def _plural(n: int | float | None, one: str, few: str, many: str) -> str:
    return DASH if n is None else ru.plural_ru(n, one, few, many)


def _count(n: int | None, one: str, few: str, many: str) -> str:
    return DASH if n is None else ru.count_ru(n, one, few, many)


def request_path(request: Request) -> str:
    """The (decoded) request path from the ASGI scope.

    ``request.url`` is rebuilt from the ``Host`` header (or, without one, from the server address:
    behind uvicorn on a unix socket that is the socket path), so a missing or odd ``Host`` made its
    ``.path`` garbage, and a decoded ``?``/``#`` in the path cut it short. The scope is the truth.
    """
    return str(request.scope["path"])


def request_target(request: Request) -> str:
    """Path plus query of the current request, percent-encoded as a relative URL."""
    query = request.scope.get("query_string", b"").decode("latin-1")
    return quote(request_path(request), safe="/:@!$&'()*+,;=-._~") + (f"?{query}" if query else "")


def url_with(request: Request, **params: object) -> str:
    """Current path with the query parameters in ``params`` replaced (``None``/``''`` removes)."""
    raw_query = request.scope.get("query_string", b"").decode("latin-1")
    query = dict(parse_qsl(raw_query, keep_blank_values=True))
    for key, value in params.items():
        if value is None or value == "":
            query.pop(key, None)
        else:
            query[key] = str(value)
    encoded = urlencode(query)
    path = quote(request_path(request), safe="/:@!$&'()*+,;=-._~")
    return path + (f"?{encoded}" if encoded else "")


@lru_cache(maxsize=1)
def get_env() -> Environment:
    """The shared Jinja environment (autoescape on, templates from ``web/templates``)."""
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=True,
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
    )
    env.filters.update(
        {
            "dt_msk": _none_safe(ru.format_dt_msk),
            "expiry_ru": ru.format_expiry_ru,
            "date_ru": _none_safe(ru.format_date_ru),
            "money": _none_safe(ru.format_money_minor),
            "bytes_ru": _none_safe(ru.format_bytes_ru),
            "plural": _plural,
            "count_ru": _count,
            "days_left": _days_left,
        }
    )
    env.globals["url_with"] = url_with
    return env


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


def _nav_links(request: Request) -> list[NavLink]:
    items: tuple[NavItem, ...] = getattr(request.app.state, "nav", ())
    path = request_path(request)
    return [
        NavLink(
            label_ru=item.label_ru,
            href=item.href,
            icon=item.icon,
            # a "/" entry is active on the root only: every other path starts with "/"
            active=path == item.href
            or (item.href != "/" and path.startswith(item.href.rstrip("/") + "/")),
        )
        for item in items
    ]


def base_context(request: Request) -> dict[str, Any]:
    """Context every page gets (see the module docstring)."""
    state = request.app.state
    settings = state.settings
    auth = getattr(request.state, "auth", None)
    if auth is not None:
        csrf_token = auth.csrf_token
        flashes = state.flashes.pop(auth.id_hash)
    else:
        csrf_token = getattr(request.state, "anon_csrf", "")
        flashes = []
    return {
        "csrf_token": csrf_token,
        "nav": _nav_links(request),
        "flashes": flashes,
        "env": settings.env,
        "show_env_banner": settings.env != "prod",
        "admin": auth,
        "current_path": request_path(request),
        "now": state.clock.now(),
        "observe_text": getattr(request.state, "observe_banner_text", None),
    }


def render(
    request: Request,
    template: str,
    context: Mapping[str, Any] | None = None,
    *,
    status_code: int = 200,
    headers: Mapping[str, str] | None = None,
    **extra: Any,
) -> HTMLResponse:
    """Render ``template`` with the base context, ``context`` and ``extra`` (later wins)."""
    ctx = base_context(request)
    ctx["request"] = request
    if context:
        ctx.update(context)
    ctx.update(extra)
    body = get_env().get_template(template).render(ctx)
    return HTMLResponse(body, status_code=status_code, headers=dict(headers or {}))


def error_response(
    status_code: int,
    *,
    message: str | None = None,
    request_id: str | None = None,
    headers: Mapping[str, str] | None = None,
) -> Response:
    """Generic Russian error page (standalone: no request, no session, no database).

    ``message`` overrides the standard sentence; only fixed texts of this code base are passed here,
    never exception details. If even rendering fails a fixed plain-text body is returned.
    """
    title, text = STATUS_TEXT_RU.get(status_code, ("Ошибка", "Запрос не удалось выполнить."))
    try:
        body = (
            get_env()
            .get_template("error.html")
            .render(
                code=status_code,
                title=title,
                message=message or text,
                request_id=request_id if status_code >= 500 else None,
                show_env_banner=False,
                admin=None,
                nav=[],
                flashes=[],
                csrf_token="",
            )
        )
    except Exception:  # the page that reports errors must never raise
        logger.exception("cannot render error.html")
        return PlainTextResponse(f"{title}", status_code=status_code, headers=dict(headers or {}))
    return HTMLResponse(body, status_code=status_code, headers=dict(headers or {}))
