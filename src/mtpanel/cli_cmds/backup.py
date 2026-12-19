"""``mtpanel backup``: encrypted backups, restore and the restore safe-mode flag (design 13).

Commands
--------
* ``create [--kind auto|hourly|daily|pre_upgrade] [--no-retention]``: take one backup (see
  :func:`mtpanel.domain.backup.create_backup`). The default ``auto`` writes a ``daily`` backup for
  the first run of each Moscow calendar day and ``hourly`` otherwise, so the hourly systemd timer
  (which runs plain ``backup create``) produces both. After a successful backup the local
  retention is applied (``--no-retention`` skips it; a retention failure is a warning, not a
  failed backup, because the upload that follows must still run).
* ``list [--limit N]``: the newest rows of the ``backups`` table.
* ``verify FILE --identity PATH``: decrypt to a private temp file and check the database in it.
* ``retention``: apply the retention policy now.
* ``keygen --out PATH``: generate an age identity (private key to ``PATH`` with mode ``0600``,
  never overwriting; **only the public key** is printed, the warning goes to stderr).
* ``restore FILE --identity PATH --to DB [--replace]``: restore into ``DB`` and enter safe mode.
  ``restore`` is a command of this group (``mtpanel backup restore``, as in design 13.2); a
  separate top-level ``restore`` group is not possible because every module under ``cli_cmds``
  registers exactly one command name. ``--identity -`` reads the age key from stdin (design 13.2:
  the key is passed on stdin and never stored).
* ``safe-mode status`` / ``safe-mode leave [--confirm "I UNDERSTAND"]``: the flag of
  :mod:`mtpanel.domain.restore`. Leaving without finishing the reconciliation screens (milestone
  M3) can push a stale state to the nodes; see that module.

Settings come from ``--config`` / ``$MTPANEL_CONFIG`` / ``/etc/mtpanel/mtpanel.toml``. Exit codes:
0 success, 1 failure.
"""

from __future__ import annotations

import asyncio
import os
import sqlite3
import sys
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from pyrage import x25519
from sqlalchemy.exc import SQLAlchemyError

from mtpanel.config import Settings, load_settings
from mtpanel.db.engine import make_engine, make_sessionmaker, read_session, write_tx
from mtpanel.db.models import Backup
from mtpanel.domain import backup as backup_domain
from mtpanel.domain import restore as restore_domain
from mtpanel.domain.errors import DomainError
from mtpanel.timeutil import SystemClock

COMMAND_NAME = "backup"

app = typer.Typer(
    no_args_is_help=True,
    add_completion=False,
    help="Encrypted backups, restore and the restore safe-mode flag",
)
safe_mode_app = typer.Typer(
    no_args_is_help=True,
    add_completion=False,
    help="Restore safe mode: status and leave",
)
app.add_typer(safe_mode_app, name="safe-mode")

ConfigOption = Annotated[
    Path | None,
    typer.Option(
        "--config",
        help="Panel config (default: $MTPANEL_CONFIG or /etc/mtpanel/mtpanel.toml).",
    ),
]
DbOption = Annotated[
    Path | None,
    typer.Option("--db", help="Database file (default: paths.db_path from the panel config)."),
]
IdentityOption = Annotated[
    str | None,
    typer.Option(
        "--identity",
        help="age identity (private key) file; '-' reads it from stdin. Needed for .age files.",
    ),
]

ACTOR = "cli"


class CreateKind(StrEnum):
    """Values of ``backup create --kind``."""

    AUTO = "auto"
    HOURLY = "hourly"
    DAILY = "daily"
    PRE_UPGRADE = "pre_upgrade"


# Everything a failing open / snapshot / restore can raise; reported as one line, exit code 1.
_ERRORS = (
    backup_domain.BackupError,
    DomainError,
    OSError,
    sqlite3.Error,
    SQLAlchemyError,
    RuntimeError,
    ValueError,
)


def _fail(message: str) -> typer.Exit:
    typer.echo(message, err=True)
    return typer.Exit(1)


def _settings(config: Path | None) -> Settings:
    try:
        return load_settings(config)
    except (OSError, ValueError) as exc:  # unreadable file, bad TOML, failed validation
        raise _fail(f"cannot load the panel config: {exc}") from exc


def _db_path(db: Path | None, config: Path | None) -> Path:
    return db if db is not None else _settings(config).paths.db_path


def _stamp(ts: int | None) -> str:
    return "-" if ts is None else datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%d %H:%M:%SZ")


def _identities(identity: str | None) -> list[object] | None:
    """Identities from ``--identity`` (a file, or ``-`` for stdin); ``None`` if not given."""
    if identity is None:
        return None
    if identity == "-":
        return list(backup_domain.parse_identities(sys.stdin.read()))
    return list(backup_domain.load_identities(identity))


# --- create / list / retention ----------------------------------------------------------------


async def _create(
    settings: Settings, kind: CreateKind, *, retention: bool
) -> tuple[backup_domain.BackupResult, backup_domain.RetentionResult | None, str | None]:
    engine = make_engine(settings.paths.db_path)
    try:
        sm = make_sessionmaker(engine)
        clock = SystemClock()
        chosen = (
            await backup_domain.choose_kind(sm, clock=clock)
            if kind is CreateKind.AUTO
            else kind.value
        )
        result = await backup_domain.create_backup(
            settings, kind=chosen, clock=clock, sessionmaker=sm, actor=ACTOR
        )
        outcome: backup_domain.RetentionResult | None = None
        warning: str | None = None
        if retention:
            try:
                outcome = await backup_domain.apply_retention(
                    settings, clock=clock, sessionmaker=sm, actor=ACTOR
                )
            except Exception as exc:  # the backup itself succeeded: warn, do not fail
                warning = f"retention failed: {exc}"
        return result, outcome, warning
    finally:
        await engine.dispose()


@app.command()
def create(
    kind: Annotated[
        CreateKind,
        typer.Option("--kind", help="auto: daily for the first run of a Moscow day, else hourly."),
    ] = CreateKind.AUTO,
    no_retention: Annotated[
        bool, typer.Option("--no-retention", help="Do not rotate old local backups afterwards.")
    ] = False,
    config: ConfigOption = None,
) -> None:
    """Take one backup: VACUUM INTO, integrity check, zstd, age, atomic write."""
    settings = _settings(config)
    try:
        result, retention, warning = asyncio.run(
            _create(settings, kind, retention=not no_retention)
        )
    except _ERRORS as exc:
        raise _fail(f"backup failed: {exc}") from exc
    if not result.encrypted:
        typer.echo(
            "WARNING: backup.age_recipients is empty; this pre_upgrade snapshot is stored "
            f"UNENCRYPTED (mode 0600, directory 0700) and is never uploaded: {result.path}",
            err=True,
        )
    typer.echo(f"ok {result.kind} {result.path}")
    typer.echo(f"size: {result.size_bytes} bytes, sha256: {result.sha256}")
    typer.echo(f"tables: {len(result.row_counts)}, rows: {sum(result.row_counts.values())}")
    if retention is not None and (retention.deleted or retention.failed):
        typer.echo(f"retention: removed {len(retention.deleted)} old backup(s)")
        for name, error in retention.failed:
            typer.echo(f"retention: could not remove {name}: {error}", err=True)
    if warning is not None:
        typer.echo(f"WARNING: {warning}", err=True)


async def _list(db_path: Path, limit: int) -> list[Backup]:
    engine = make_engine(db_path)
    try:
        async with read_session(make_sessionmaker(engine)) as session:
            return list(await backup_domain.list_backups(session, limit=limit))
    finally:
        await engine.dispose()


@app.command("list")
def list_backups(
    limit: Annotated[int, typer.Option("--limit", min=1, help="How many rows to show.")] = 20,
    db: DbOption = None,
    config: ConfigOption = None,
) -> None:
    """Show the newest rows of the backups table."""
    path = _db_path(db, config)
    try:
        rows = asyncio.run(_list(path, limit))
    except _ERRORS as exc:
        raise _fail(f"cannot read the backups table: {exc}") from exc
    if not rows:
        typer.echo("no backups recorded")
        return
    typer.echo("id  kind         status   started               size       file")
    for row in rows:
        file_name = Path(row.local_path).name if row.local_path else "-"
        size = "-" if row.size_bytes is None else str(row.size_bytes)
        typer.echo(
            f"{row.id:<3} {row.kind:<12} {row.status:<8} {_stamp(row.started_at):<21} "
            f"{size:<10} {file_name}"
        )
        if row.error:
            typer.echo(f"      error: {row.error}")


@app.command()
def retention(config: ConfigOption = None) -> None:
    """Apply the retention policy to the local backups now."""
    settings = _settings(config)
    try:
        outcome = asyncio.run(
            backup_domain.apply_retention(settings, clock=SystemClock(), actor=ACTOR)
        )
    except _ERRORS as exc:
        raise _fail(f"retention failed: {exc}") from exc
    typer.echo(f"removed {len(outcome.deleted)} backup(s), kept {outcome.kept}")
    for name in outcome.deleted:
        typer.echo(f"  removed {name}")
    if outcome.stale_running_marked:
        typer.echo(f"marked {outcome.stale_running_marked} stale running row(s) as failed")
    if outcome.stale_temp_removed:
        typer.echo(f"removed {outcome.stale_temp_removed} abandoned temporary item(s)")
    for name, error in outcome.failed:
        typer.echo(f"could not remove {name}: {error}", err=True)
    if outcome.failed:
        raise typer.Exit(1)


# --- verify / keygen / restore ----------------------------------------------------------------


@app.command()
def verify(
    file: Annotated[Path, typer.Argument(help="Backup file (*.sqlite.zst.age).")],
    identity: IdentityOption = None,
) -> None:
    """Decrypt FILE into a private temp file, run integrity_check and print the row counts."""
    try:
        result = backup_domain.verify_backup(file, _identities(identity))
    except _ERRORS as exc:
        raise _fail(f"verification failed: {exc}") from exc
    typer.echo(f"ok: {file.name} decrypts and the database is healthy")
    typer.echo(f"schema revision: {result.schema_revision or 'none'}")
    for table, count in result.row_counts.items():
        typer.echo(f"  {table}: {count}")


@app.command()
def keygen(
    out: Annotated[Path, typer.Option("--out", help="Where to write the private key (0600).")],
) -> None:
    """Generate an age identity: private key to --out, public key to stdout."""
    identity = x25519.Identity.generate()
    public = str(identity.to_public())
    text = f"# public key: {public}\n{identity}\n"
    try:
        fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError as exc:
        raise _fail(f"{out} already exists; refusing to overwrite a key file") from exc
    except OSError as exc:
        raise _fail(f"cannot create {out}: {exc}") from exc
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            os.fchmod(fh.fileno(), 0o600)
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
    except OSError as exc:
        out.unlink(missing_ok=True)
        raise _fail(f"cannot write {out}: {exc}") from exc
    typer.echo(public)
    typer.echo(
        f"WARNING: the private key was written to {out}. Copy it to offline storage NOW and "
        "remove it from this machine: without it the backups cannot be decrypted, and anyone "
        "who has it can read them. Put the public key above into [backup] age_recipients.",
        err=True,
    )


@app.command()
def restore(
    file: Annotated[Path, typer.Argument(help="Backup file (*.sqlite.zst.age).")],
    to: Annotated[Path, typer.Option("--to", help="Database file to create.")],
    identity: IdentityOption = None,
    replace: Annotated[
        bool,
        typer.Option(
            "--replace",
            help="Move an existing database (and its -wal/-shm) aside instead of refusing.",
        ),
    ] = False,
) -> None:
    """Restore FILE into --to and put the restored database into safe mode.

    Stop every mtpanel-* unit first when replacing a live database. With --replace the old
    database is renamed to <name>.pre-restore-<UTC stamp>, never deleted.
    """
    try:
        result = asyncio.run(
            backup_domain.restore_backup(
                file, _identities(identity), to, replace=replace, clock=SystemClock(), actor=ACTOR
            )
        )
    except _ERRORS as exc:
        raise _fail(f"restore failed: {exc}") from exc
    typer.echo(f"restored {file.name} to {result.target}")
    for aside in result.moved_aside:
        typer.echo(f"old file moved aside: {aside}")
    if result.moved_aside:
        typer.echo(
            "The moved-aside files are the old database and hold every user secret in plaintext: "
            "keep them until the restored panel is verified, then delete them."
        )
    typer.echo(f"backup taken at: {_stamp(result.backup_taken_at)}")
    typer.echo(f"schema revision: {result.schema_revision or 'none'}")
    typer.echo(f"tables: {len(result.row_counts)}, rows: {sum(result.row_counts.values())}")
    typer.echo(
        "SAFE MODE IS ON: the nodes may disagree with this database. Do not enable management "
        "until the reconciliation is finished ('mtpanel backup safe-mode status'). If the schema "
        "revision is behind this code, run 'mtpanel db upgrade'."
    )


# --- safe mode --------------------------------------------------------------------------------


async def _safe_mode_status(db_path: Path) -> restore_domain.SafeModeInfo | None:
    engine = make_engine(db_path)
    try:
        async with read_session(make_sessionmaker(engine)) as session:
            return await restore_domain.safe_mode_info(session)
    finally:
        await engine.dispose()


async def _safe_mode_leave(db_path: Path, phrase: str) -> restore_domain.SafeModeInfo:
    engine = make_engine(db_path)
    try:
        async with write_tx(make_sessionmaker(engine)) as session:
            return await restore_domain.leave_safe_mode(
                session, actor=ACTOR, confirm_phrase=phrase, now=SystemClock().now()
            )
    finally:
        await engine.dispose()


@safe_mode_app.command("status")
def safe_mode_status(db: DbOption = None, config: ConfigOption = None) -> None:
    """Print whether restore safe mode is on (exit code 0 either way)."""
    path = _db_path(db, config)
    try:
        info = asyncio.run(_safe_mode_status(path))
    except _ERRORS as exc:
        raise _fail(f"cannot read safe mode: {exc}") from exc
    if info is None:
        typer.echo("safe mode: off")
        return
    typer.echo("safe mode: ON")
    typer.echo(f"entered at: {_stamp(info.entered_at)}")
    typer.echo(f"source: {info.source}")
    typer.echo(f"backup taken at: {_stamp(info.backup_taken_at)}")


@safe_mode_app.command("leave")
def safe_mode_leave(
    confirm: Annotated[
        str | None,
        typer.Option(
            "--confirm",
            help=f"The exact phrase '{restore_domain.CONFIRM_PHRASE}' (asked for when omitted).",
        ),
    ] = None,
    db: DbOption = None,
    config: ConfigOption = None,
) -> None:
    """Leave restore safe mode. Finish the reconciliation (milestone M3) before you do this."""
    path = _db_path(db, config)
    phrase = confirm
    if phrase is None:
        typer.echo(
            "Leaving safe mode lets the panel push its state to the nodes again. Do it only "
            "after the post-restore reconciliation is finished.",
            err=True,
        )
        phrase = typer.prompt(f"Type {restore_domain.CONFIRM_PHRASE!r} to confirm", err=True)
    try:
        info = asyncio.run(_safe_mode_leave(path, phrase))
    except _ERRORS as exc:
        raise _fail(f"cannot leave safe mode: {exc}") from exc
    typer.echo(f"safe mode: off (was entered at {_stamp(info.entered_at)}, source {info.source})")
