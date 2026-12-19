"""The Settings screen ("Настройки", design 3, 11): a read-only view of the configuration.

====================================  =====================================================
``GET  /settings``                    environment, access, sessions, backups, safe mode, admin
``POST /settings/logout-all``         "Выйти на всех устройствах" (needs the confirm checkbox)
====================================  =====================================================

Everything shown comes from ``/etc/mtpanel/mtpanel.toml`` (loaded at start-up) or from the
administrator's own row; nothing can be edited here yet.

Decisions where the design is silent (the safer option was taken):

* **No secrets, ever.** Only non-secret settings are rendered, explicitly one by one (the
  template never receives the ``Settings`` object): no SMTP or Telegram values, no keys, no
  paths of key files, and for backups only the *number* of age recipients and the bucket name.
* **The IP allowlist is shown but never editable**, and the page says where it is changed. The
  address the request came from is shown next to it so a mistake is visible before it locks the
  admin out (the allowlist middleware has already admitted it, so it is the current egress).
* **Safe mode is read-only.** The page shows the flag and the command that clears it
  (``mtpanel backup safe-mode leave``); there is no button, because leaving it without the
  reconciliation can push stale state to the nodes (``domain.restore``).
* **Logout everywhere is its own POST with a confirmation checkbox**, not the sidebar's
  ``/logout/all``: an unchecked box re-renders the page with ``422`` and ends nothing. On success
  every session of the admin, the current one included, is revoked (audit ``auth.logout_all``)
  and the browser lands on ``/login?msg=logged_out_all``, which says so; a flash message cannot
  be shown there (the session that owned it is gone), the login page's fixed notice replaces it.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Annotated, Any, Final

from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.config import Settings
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import Admin
from mtpanel.domain import auth, restore
from mtpanel.i18n.ru import plural_ru
from mtpanel.web.deps import CurrentAdmin, DbSession, Sessionmaker, render
from mtpanel.web.errors import WebError
from mtpanel.web.forms import FormErrors, field_bool
from mtpanel.web.nav import NavItem
from mtpanel.web.routes.backups import safe_epoch
from mtpanel.web.security import request_id_var
from mtpanel.web.session import clear_session_cookie

__all__ = ["NAV", "router"]

router = APIRouter()
NAV = [NavItem("Настройки", "/settings", order=90)]

SAFE_MODE_COMMAND: Final = "mtpanel backup safe-mode leave"
EGRESS_COMMAND: Final = "mtpanel admin set-egress"
CONFIG_FILE: Final = "/etc/mtpanel/mtpanel.toml"
ENV_LABELS: Final = {"prod": "Боевая", "staging": "Тестовая", "dev": "Разработка"}
ENV_TONES: Final = {"prod": "success", "staging": "warning", "dev": "info"}

_MINUTE: Final = 60
_HOUR: Final = 3600


def duration_ru(seconds: int) -> str:
    """``15 минут``, ``1 час``, ``8 часов``, ``72 часа``: whole hours when exact, else minutes."""
    if seconds >= _HOUR and seconds % _HOUR == 0:
        n = seconds // _HOUR
        return f"{n} {plural_ru(n, 'час', 'часа', 'часов')}"
    if seconds >= _MINUTE and seconds % _MINUTE == 0:
        n = seconds // _MINUTE
        return f"{n} {plural_ru(n, 'минута', 'минуты', 'минут')}"
    return f"{seconds} {plural_ru(seconds, 'секунда', 'секунды', 'секунд')}"


@dataclass(frozen=True, slots=True)
class AdminAccount:
    username: str
    last_login_at: int | None
    last_login_ip: str | None
    password_changed_at: int
    active_sessions: int


async def _account(db: AsyncSession, admin_id: int, settings: Settings, now: int) -> AdminAccount:
    row = (await db.execute(select(Admin).where(Admin.id == admin_id))).scalar_one_or_none()
    if row is None:  # the session outlived its account: nothing to show
        raise WebError(404, "Учётная запись не найдена.")
    return AdminAccount(
        username=row.username,
        last_login_at=safe_epoch(row.last_login_at),
        last_login_ip=row.last_login_ip,
        password_changed_at=safe_epoch(row.password_changed_at) or 0,
        active_sessions=await auth.count_active_sessions(
            db, admin_id, now=now, policy=settings.sessions
        ),
    )


def _context(
    request: Request,
    account: AdminAccount,
    safe_mode: restore.SafeModeInfo | None,
    admin_ip: str,
    *,
    errors: dict[str, str] | None = None,
) -> dict[str, Any]:
    settings: Settings = request.app.state.settings
    policy = settings.sessions
    backup = settings.backup
    return {
        "env_key": settings.env,
        "env_label": ENV_LABELS.get(settings.env, settings.env),
        "env_tone": ENV_TONES.get(settings.env, "secondary"),
        "base_url": settings.base_url,
        "secure_cookies": settings.secure_cookies,
        "allowed_ips": [str(net) for net in settings.access.allowed_admin_ips],
        "admin_ip": admin_ip,
        "config_file": CONFIG_FILE,
        "egress_command": EGRESS_COMMAND,
        "session_rows": [
            ("Автовыход при бездействии", duration_ru(policy.idle_timeout_s)),
            ("Предельная длительность сессии", duration_ru(policy.absolute_timeout_s)),
            ("Минимальная длина пароля", f"{policy.min_password_len} символов"),
            (
                "Блокировка адреса",
                f"{policy.ip_fail_limit} неудачных входов за {duration_ru(policy.ip_fail_window_s)}"
                f", блокировка на {duration_ru(policy.ip_block_s)}",
            ),
            (
                "Блокировка учётной записи",
                f"{policy.account_fail_limit} неудачных входов за "
                f"{duration_ru(policy.account_fail_window_s)}"
                f", блокировка на {duration_ru(policy.account_block_s)}",
            ),
            ("Лимит запросов на вход", f"{policy.login_rate_per_min} в минуту с одного адреса"),
        ],
        "backup_recipients": len(backup.age_recipients),
        "backup_keep_days": backup.keep_local_days,
        "backup_hourly_keep": backup.hourly_keep,
        "gcs_bucket": backup.gcs_bucket,
        "safe_mode": safe_mode,
        "safe_mode_entered_at": (
            safe_mode.entered_at if safe_mode is not None and safe_mode.entered_at > 0 else None
        ),
        "safe_mode_command": SAFE_MODE_COMMAND,
        "account": account,
        "errors": errors or {},
    }


@router.get("/settings")
async def settings_page(request: Request, admin: CurrentAdmin, db: DbSession) -> Response:
    settings: Settings = request.app.state.settings
    now: int = request.app.state.clock.now()
    account = await _account(db, admin.admin_id, settings, now)
    safe_mode = await restore.safe_mode_info(db)
    return render(request, "settings/index.html", _context(request, account, safe_mode, admin.ip))


@router.post("/settings/logout-all")
async def logout_all(
    request: Request,
    admin: CurrentAdmin,
    sm: Sessionmaker,
    confirm: Annotated[str, Form(max_length=16)] = "",
) -> Response:
    """Revoke every session of the admin (this one too); needs the ``confirm`` checkbox."""
    settings: Settings = request.app.state.settings
    clock = request.app.state.clock
    form = {"confirm": confirm}
    if not field_bool(form, "confirm"):
        errors = FormErrors()
        errors.add("confirm", "Отметьте, что хотите завершить все сессии, включая текущую.")
        async with read_session(sm) as db:
            account = await _account(db, admin.admin_id, settings, clock.now())
            safe_mode = await restore.safe_mode_info(db)
        return render(
            request,
            "settings/index.html",
            _context(request, account, safe_mode, admin.ip, errors=errors.fields),
            status_code=422,
        )
    async with write_tx(sm) as db:
        await auth.logout_everywhere(
            db,
            admin.admin_id,
            actor=admin.actor,
            now=clock.now(),
            ip=admin.ip,
            request_id=request_id_var.get(),
        )
    request.app.state.flashes.discard(admin.id_hash)
    response = RedirectResponse("/login?msg=logged_out_all", status_code=303)
    clear_session_cookie(response, settings)
    return response
