"""Login, logout, "logout everywhere" and password change (design 11.2, 11.3)."""

from __future__ import annotations

import logging
from typing import Annotated, Final

from fastapi import APIRouter, Form, Query, Request
from fastapi.responses import RedirectResponse, Response

from mtpanel.db.engine import write_tx
from mtpanel.domain import auth
from mtpanel.i18n.ru import plural_ru
from mtpanel.web.deps import CurrentAdmin, Sessionmaker, flash, public, render
from mtpanel.web.forms import FormErrors, safe_next
from mtpanel.web.security import request_id_var
from mtpanel.web.session import (
    clear_anon_csrf_cookie,
    clear_session_cookie,
    client_ip,
    new_anon_csrf,
    read_anon_csrf,
    resolve_auth,
    session_cookie_name,
    set_anon_csrf_cookie,
    set_session_cookie,
)

__all__ = ["router"]

logger = logging.getLogger("mtpanel.web.auth")

router = APIRouter()

#: The only text shown for a failed login: wrong user, wrong password and locked account alike.
LOGIN_ERROR: Final = "Неверное имя пользователя или пароль"

#: ``/login?msg=<key>``: fixed texts only, never echoed from the query.
INFO_MESSAGES: Final = {
    "logged_out": "Вы вышли из панели.",
    "logged_out_all": "Все сессии завершены.",
    "session_expired": "Сессия истекла. Войдите снова.",
}


def _blocked_text(seconds: int) -> str:
    minutes = max(1, -(-seconds // 60))
    return (
        "Слишком много неудачных попыток входа. Повторите через "
        f"{minutes} {plural_ru(minutes, 'минуту', 'минуты', 'минут')}."
    )


def _login_page(
    request: Request,
    *,
    token: str,
    status_code: int = 200,
    next_url: str = "",
    username: str = "",
    error: str | None = None,
    info: str | None = None,
    retry_after: int | None = None,
) -> Response:
    request.state.anon_csrf = token
    headers = {"Retry-After": str(retry_after)} if retry_after else None
    return render(
        request,
        "login.html",
        status_code=status_code,
        headers=headers,
        next=next_url,
        username=username,
        error=error,
        info=info,
    )


@router.get("/login")
@public
async def login_form(
    request: Request,
    next_: Annotated[str, Query(alias="next")] = "",
    msg: Annotated[str, Query(max_length=32)] = "",
) -> Response:
    target = safe_next(next_)
    if await resolve_auth(request) is not None:
        return RedirectResponse(target, status_code=303)
    existing = read_anon_csrf(request)
    token = existing or new_anon_csrf()
    response = _login_page(
        request,
        token=token,
        next_url=target if next_ and target != "/" else "",
        info=INFO_MESSAGES.get(msg),
    )
    if existing is None:
        set_anon_csrf_cookie(response, request.app.state.settings, token)
    return response


@router.post("/login")
@public
async def login_submit(
    request: Request,
    sm: Sessionmaker,
    username: Annotated[str, Form(max_length=256)] = "",
    password: Annotated[str, Form(max_length=1024)] = "",
    next_: Annotated[str, Form(alias="next")] = "",
) -> Response:
    settings = request.app.state.settings
    clock = request.app.state.clock
    policy = settings.sessions
    ip = client_ip(request)
    request_id = request_id_var.get()
    token = read_anon_csrf(request) or new_anon_csrf()  # the guard validated the cookie
    target = safe_next(next_)
    shown_username = username.strip()[:64]

    async with write_tx(sm) as db:
        gate = await auth.begin_login(
            db, username=username, ip=ip, now=clock.now(), policy=policy, request_id=request_id
        )
    if not gate.allowed:
        return _login_page(
            request,
            token=token,
            status_code=429,
            next_url=target if next_ else "",
            username=shown_username,
            error=_blocked_text(gate.retry_after),
            retry_after=gate.retry_after,
        )

    # Slow (Argon2 in a worker thread, no transaction held); a dummy hash for unknown/locked users.
    verified = await auth.verify_password(gate.password_hash, password)

    old_cookie = request.cookies.get(session_cookie_name(settings))
    async with write_tx(sm) as db:
        now = clock.now()
        outcome = await auth.finish_login(
            db,
            gate,
            verified=verified,
            ip=ip,
            user_agent=request.headers.get("user-agent"),
            now=now,
            policy=policy,
            request_id=request_id,
        )
        if outcome.success and old_cookie and auth.is_plausible_token(old_cookie):
            await auth.revoke_session(db, auth.hash_session_token(old_cookie), now)
    if not outcome.success or outcome.session_token is None or outcome.admin_id is None:
        return _login_page(
            request,
            token=token,
            status_code=401,
            next_url=target if next_ else "",
            username=shown_username,
            error=LOGIN_ERROR,
        )

    if gate.password_hash is not None and auth.needs_rehash(gate.password_hash):
        new_hash = await auth.hash_password(password)
        async with write_tx(sm) as db:
            await auth.replace_password_hash(
                db, admin_id=outcome.admin_id, expected_hash=gate.password_hash, new_hash=new_hash
            )

    response = RedirectResponse(target, status_code=303)
    set_session_cookie(response, settings, outcome.session_token)
    clear_anon_csrf_cookie(response, settings)
    return response


def _logged_out(request: Request, message_key: str) -> Response:
    settings = request.app.state.settings
    response = RedirectResponse(f"/login?msg={message_key}", status_code=303)
    clear_session_cookie(response, settings)
    return response


@router.post("/logout")
async def logout(request: Request, admin: CurrentAdmin, sm: Sessionmaker) -> Response:
    async with write_tx(sm) as db:
        await auth.logout(
            db,
            admin_id=admin.admin_id,
            username=admin.username,
            id_hash=admin.id_hash,
            now=request.app.state.clock.now(),
            ip=admin.ip,
            request_id=request_id_var.get(),
        )
    request.app.state.flashes.discard(admin.id_hash)
    return _logged_out(request, "logged_out")


@router.post("/logout/all")
async def logout_all(request: Request, admin: CurrentAdmin, sm: Sessionmaker) -> Response:
    async with write_tx(sm) as db:
        await auth.logout_everywhere(
            db,
            admin.admin_id,
            actor=admin.actor,
            now=request.app.state.clock.now(),
            ip=admin.ip,
            request_id=request_id_var.get(),
        )
    request.app.state.flashes.discard(admin.id_hash)
    return _logged_out(request, "logged_out_all")


def _password_page(
    request: Request,
    *,
    errors: FormErrors | None = None,
    error: str | None = None,
    status: int = 200,
) -> Response:
    return render(
        request,
        "account_password.html",
        status_code=status,
        min_len=request.app.state.settings.sessions.min_password_len,
        errors=errors.fields if errors else {},
        error=error,
    )


@router.get("/account/password")
async def password_form(request: Request, admin: CurrentAdmin) -> Response:
    return _password_page(request)


@router.post("/account/password")
async def password_submit(
    request: Request,
    admin: CurrentAdmin,
    sm: Sessionmaker,
    current_password: Annotated[str, Form(max_length=1024)] = "",
    new_password: Annotated[str, Form(max_length=1024)] = "",
    new_password2: Annotated[str, Form(max_length=1024)] = "",
) -> Response:
    """Change the password: the current one is re-verified (and counted by the login limiter)."""
    settings = request.app.state.settings
    clock = request.app.state.clock
    policy = settings.sessions
    request_id = request_id_var.get()

    errors = FormErrors()
    if new_password != new_password2:
        errors.add("new_password2", "Пароли не совпадают.")
    try:
        auth.validate_new_password(
            new_password, min_len=policy.min_password_len, username=admin.username
        )
    except auth.PasswordPolicyError as exc:
        errors.add("new_password", exc.message_ru)
    if errors:
        return _password_page(request, errors=errors, status=422)

    async with write_tx(sm) as db:
        gate = await auth.begin_login(
            db,
            username=admin.username,
            ip=admin.ip,
            now=clock.now(),
            policy=policy,
            purpose="reauth",
            request_id=request_id,
        )
    if not gate.allowed:
        return _password_page(request, error=_blocked_text(gate.retry_after), status=429)
    verified = await auth.verify_password(gate.password_hash, current_password)
    async with write_tx(sm) as db:
        outcome = await auth.finish_login(
            db,
            gate,
            verified=verified,
            ip=admin.ip,
            user_agent=None,
            now=clock.now(),
            policy=policy,
            purpose="reauth",
            request_id=request_id,
        )
    if not outcome.success:
        errors.add("current_password", "Неверный текущий пароль.")
        return _password_page(request, errors=errors, status=422)

    async with write_tx(sm) as db:
        revoked = await auth.change_password(
            db,
            admin_id=admin.admin_id,
            new_password=new_password,
            actor=admin.actor,
            now=clock.now(),
            min_password_len=policy.min_password_len,
            keep_session=admin.id_hash,
            ip=admin.ip,
            request_id=request_id,
        )
    flash(request, f"Пароль изменён. Завершено других сессий: {revoked}.")
    return RedirectResponse("/account/password", status_code=303)
