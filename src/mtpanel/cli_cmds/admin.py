"""``mtpanel admin``: administrator accounts of the web panel (design 11.3).

* ``create USERNAME``: new administrator; the password is read with a no-echo prompt (twice) or,
  with ``--password-stdin``, as one line from stdin. There is deliberately **no** option that takes
  the password on the command line: argv is visible in ``ps`` and shell history.
* ``set-password USERNAME``: new password (same input rules); revokes every session of that admin.
* ``unlock [USERNAME] [--ip IP]``: clear account locks and IP blocks of the login limiter.
* ``list``: administrators, last login, lock state, live sessions.
* ``logout-all [USERNAME]``: revoke all sessions (of one admin, or of everybody).

The database path comes from the panel settings (``paths.db_path``); ``--db`` overrides it (tests,
operating on a copy) and then the default session policy is used. Every change is audited with the
actor ``cli``. Exit codes: 0 ok, 1 refused or failed (message on stderr), 2 usage error.
"""

from __future__ import annotations

import asyncio
import ipaddress
import sqlite3
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Final, NoReturn

import typer
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.config import SessionPolicy, load_settings
from mtpanel.db.engine import make_engine, make_sessionmaker, read_session, write_tx
from mtpanel.domain import auth
from mtpanel.timeutil import SystemClock

COMMAND_NAME = "admin"

app = typer.Typer(
    no_args_is_help=True, add_completion=False, help="Administrator accounts of the web panel"
)

ACTOR: Final = "cli"

DbOption = Annotated[
    Path | None,
    typer.Option("--db", help="Database file (default: paths.db_path from the panel settings)."),
]
PasswordStdinOption = Annotated[
    bool,
    typer.Option(
        "--password-stdin", help="Read the password as one line from stdin instead of prompting."
    ),
]
UsernameArg = Annotated[str, typer.Argument(help="Administrator user name.")]

_DB_ERRORS = (OSError, RuntimeError, sqlite3.Error, SQLAlchemyError)


def _fail(message: str, code: int = 1) -> NoReturn:
    typer.echo(f"error: {message}", err=True)
    raise typer.Exit(code)


def _resolve(db: Path | None) -> tuple[Path, SessionPolicy]:
    """Database file and session policy; the settings file is read only when needed."""
    if db is not None:
        return db, SessionPolicy()
    try:
        settings = load_settings()
    except (OSError, ValueError) as exc:
        _fail(f"cannot load the panel settings ({exc}); use --db to name the database file")
    return settings.paths.db_path, settings.sessions


def _read_password(from_stdin: bool, *, confirm: bool) -> str:
    if from_stdin:
        password = typer.get_text_stream("stdin").readline().rstrip("\r\n")
        if not password:
            _fail("no password on stdin")
        return password
    return str(typer.prompt("Password", hide_input=True, confirmation_prompt=confirm))


def _run_write[T](db_path: Path, op: Callable[[AsyncSession], Awaitable[T]]) -> T:
    async def main() -> T:
        engine = make_engine(db_path)
        try:
            async with write_tx(make_sessionmaker(engine)) as session:
                return await op(session)
        finally:
            await engine.dispose()

    try:
        return asyncio.run(main())
    except auth.AuthError as exc:
        _fail(str(exc))
    except _DB_ERRORS as exc:
        _fail(f"database error: {exc}")


def _run_read[T](db_path: Path, op: Callable[[AsyncSession], Awaitable[T]]) -> T:
    async def main() -> T:
        engine = make_engine(db_path)
        try:
            async with read_session(make_sessionmaker(engine)) as session:
                return await op(session)
        finally:
            await engine.dispose()

    try:
        return asyncio.run(main())
    except _DB_ERRORS as exc:
        _fail(f"database error: {exc}")


def _stamp(ts: int | None) -> str:
    return "-" if ts is None else datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


@app.command()
def create(
    username: UsernameArg, password_stdin: PasswordStdinOption = False, db: DbOption = None
) -> None:
    """Create an administrator (password: prompt, or one line on stdin)."""
    db_path, policy = _resolve(db)
    password = _read_password(password_stdin, confirm=True)
    now = SystemClock().now()

    async def op(session: AsyncSession) -> str:
        admin = await auth.create_admin(
            session,
            username=username,
            password=password,
            actor=ACTOR,
            now=now,
            min_password_len=policy.min_password_len,
        )
        return admin.username

    typer.echo(f"created administrator {_run_write(db_path, op)}")


@app.command("set-password")
def set_password(
    username: UsernameArg, password_stdin: PasswordStdinOption = False, db: DbOption = None
) -> None:
    """Set a new password for an administrator and revoke all of their sessions."""
    db_path, policy = _resolve(db)
    password = _read_password(password_stdin, confirm=True)
    now = SystemClock().now()

    async def op(session: AsyncSession) -> tuple[str, int]:
        admin = await auth.get_admin_by_username(session, username)
        if admin is None:
            raise auth.AdminNotFoundError(
                f"no administrator {username!r}", "Администратор не найден."
            )
        revoked = await auth.change_password(
            session,
            admin_id=admin.id,
            new_password=password,
            actor=ACTOR,
            now=now,
            min_password_len=policy.min_password_len,
            keep_session=None,
        )
        return admin.username, revoked

    name, revoked = _run_write(db_path, op)
    typer.echo(f"password of {name} changed; {revoked} session(s) revoked")


@app.command()
def unlock(
    username: Annotated[
        str | None, typer.Argument(help="Only this account (default: every account and IP).")
    ] = None,
    ip: Annotated[str | None, typer.Option("--ip", help="Only this IP address.")] = None,
    db: DbOption = None,
) -> None:
    """Clear the account lock and the failed-attempt history that blocks logins."""
    db_path, _ = _resolve(db)
    if ip is not None:
        try:
            parsed = ipaddress.ip_address(ip.strip())
        except ValueError:
            _fail(f"not an IP address: {ip!r}", 2)
        if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
            parsed = parsed.ipv4_mapped  # the web layer records the IPv4 form (login_attempts.ip)
        ip = str(parsed)
    now = SystemClock().now()

    async def op(session: AsyncSession) -> auth.UnlockResult:
        return await auth.unlock(session, actor=ACTOR, now=now, username=username, ip=ip)

    result = _run_write(db_path, op)
    typer.echo(
        f"unlocked {result.accounts} account(s); cleared {result.attempts} failed attempt(s)"
    )


@app.command("list")
def list_admins(db: DbOption = None) -> None:
    """List administrators."""
    db_path, policy = _resolve(db)
    now = SystemClock().now()

    async def op(session: AsyncSession) -> list[auth.AdminSummary]:
        return await auth.list_admins(session, now=now, policy=policy)

    rows = _run_read(db_path, op)
    if not rows:
        typer.echo("no administrators")
        return
    typer.echo(
        f"{'ID':<4} {'USERNAME':<20} {'LAST LOGIN (UTC)':<21} {'LAST IP':<16} "
        f"{'LOCKED':<7} SESSIONS"
    )
    for row in rows:
        locked = "yes" if row.locked_until is not None and row.locked_until > now else "no"
        typer.echo(
            f"{row.id:<4} {row.username:<20} {_stamp(row.last_login_at):<21} "
            f"{row.last_login_ip or '-':<16} {locked:<7} {row.active_sessions}"
        )


@app.command("logout-all")
def logout_all(
    username: Annotated[
        str | None, typer.Argument(help="Only this administrator (default: everybody).")
    ] = None,
    db: DbOption = None,
) -> None:
    """Revoke every session (one administrator or all of them)."""
    db_path, policy = _resolve(db)
    now = SystemClock().now()

    async def op(session: AsyncSession) -> int:
        if username is not None:
            found = await auth.get_admin_by_username(session, username)
            if found is None:
                raise auth.AdminNotFoundError(
                    f"no administrator {username!r}", "Администратор не найден."
                )
            ids = [found.id]
        else:
            ids = [row.id for row in await auth.list_admins(session, now=now, policy=policy)]
        return sum(
            [
                await auth.logout_everywhere(session, admin_id, actor=ACTOR, now=now)
                for admin_id in ids
            ]
        )

    typer.echo(f"revoked {_run_write(db_path, op)} session(s)")
