"""``mtpanel import legacy``: import the v1 files into the v2 database (design 12.1).

::

    mtpanel import legacy --telemt-toml /etc/telemt.toml --users-meta users_meta.json \\
        --notification-log notification_log.jsonl --config config.toml          # dry-run
    mtpanel import legacy ... --sync                                              # apply

The legacy files are usually readable by root only. ``--telemt-toml -`` (also ``--users-meta -``
and ``--config -``, at most one of them) reads that file from standard input::

    sudo cat /etc/telemt.toml | mtpanel import legacy --telemt-toml - --links-file links.toml

The input is never echoed or logged (it holds every user secret).

``--links-file FILE`` (TOML without secrets, see ``deploy/control/legacy-links.example.toml``)
describes the links of the old panel, which builds them from a list in its code: one ``[[links]]``
table per link, direct or through a front (``kind = "mirror"``). The dry run shows which entry
points would be created, updated or (with ``--retire-missing-links``) retired, and compares the
links the new panel would give with the file. ``--sync`` applies it, through the same domain code
as the UI. With a links file ``--config`` is not needed for the link check, and ``--node-name``
is not allowed.

``--dry-run`` is the default and never opens a write transaction; ``--sync`` is explicit, runs in
one write transaction (all or nothing), is repeatable (a second run changes nothing) and requires
``--config``: the byte-for-byte link check against the legacy ``[[links]]`` is mandatory and any
difference refuses the sync.

Exit codes: ``0`` nothing needs attention; ``1`` at least one user was skipped (invalid username,
secret or expiry, case duplicate...), the plan has blocking problems, the link check found a
difference, or a sync could not be applied (nothing is written then; any unexpected error is
reported by its type only, because a traceback with locals could print a secret); ``2`` an input
could not be read or parsed (a legacy file, the database, the panel settings) or the options are
inconsistent.

The option names of the design (``--meta``, ``--notify-log``, ``--old-config``, and ``--apply``
for ``--sync``) are accepted as aliases.

The command reads and writes only the paths it is given plus the database; the panel settings
file is read only when ``--db`` is not given (it names the database) or ``MTPANEL_CONFIG`` is set.
The report never contains a secret (see :mod:`mtpanel.importer.report`).
"""

from __future__ import annotations

import asyncio
import os
import sqlite3
from pathlib import Path
from typing import Annotated

import typer
from pydantic import ValidationError as SettingsError
from sqlalchemy.exc import SQLAlchemyError

from mtpanel.config import Settings, load_settings
from mtpanel.db.engine import make_engine, make_sessionmaker
from mtpanel.importer.apply import ImportApplyError
from mtpanel.importer.legacy import (
    MAX_FILE_BYTES,
    InlineText,
    LegacyParseError,
    LegacyState,
    load_legacy,
)
from mtpanel.importer.linksfile import LinksFile, load_links_file
from mtpanel.importer.plan import ImportOptions
from mtpanel.importer.report import render_json, render_text
from mtpanel.importer.runner import RunResult, run_dry_run, run_sync
from mtpanel.stdin_input import STDIN_MARK, StdinError, read_stdin_text
from mtpanel.timeutil import Clock, SystemClock

COMMAND_NAME = "import"

app = typer.Typer(no_args_is_help=True, add_completion=False, help="Import data from other systems")


@app.callback()
def _group() -> None:
    """Import data from other systems."""


def _clock() -> Clock:
    """The clock of a run. A module-level hook so tests can inject a ``FakeClock``."""
    return SystemClock()


def _fail(message: str, code: int) -> typer.Exit:
    typer.echo(f"error: {message}", err=True)
    return typer.Exit(code)


def _settings(db: Path | None) -> Settings:
    """Panel settings. With ``--db`` they are loaded only when ``MTPANEL_CONFIG`` names a file."""
    if db is not None and not os.environ.get("MTPANEL_CONFIG"):
        return Settings(env="dev")
    try:
        return load_settings()
    except (OSError, SettingsError, ValueError) as exc:
        raise _fail(f"cannot load the panel settings: {type(exc).__name__}", 2) from exc


def _split_ips(value: str | None) -> tuple[str, ...]:
    if value is None:
        return ()
    return tuple(part.strip() for part in value.split(",") if part.strip())


def _resolve_stdin(
    **options: Path | None,
) -> dict[str, Path | InlineText | None]:
    """Replace the option whose value is ``-`` by the text of standard input (at most one)."""
    marked = [
        name for name, value in options.items() if value is not None and str(value) == STDIN_MARK
    ]
    out: dict[str, Path | InlineText | None] = dict(options)
    if len(marked) > 1:
        names = ", ".join(f"--{name.replace('_', '-')}" for name in marked)
        raise _fail(f"only one option may be '-' (standard input), got {names}", 2)
    if marked:
        try:
            out[marked[0]] = InlineText(read_stdin_text(MAX_FILE_BYTES))
        except StdinError as exc:
            raise _fail(str(exc), 2) from None
    return out


class _CannotOpenError(Exception):
    """The database file is missing, empty or SQLite is too old (``make_engine`` refused)."""


async def _run(
    db_path: Path, legacy: LegacyState, settings: Settings, options: ImportOptions, sync: bool
) -> RunResult:
    try:
        engine = make_engine(db_path)
    except (FileNotFoundError, RuntimeError) as exc:
        raise _CannotOpenError(str(exc)) from exc
    try:
        sm = make_sessionmaker(engine)
        runner = run_sync if sync else run_dry_run
        return await runner(sm, legacy, settings, options)
    finally:
        await engine.dispose()


@app.command("legacy")
def legacy(
    telemt_toml: Annotated[
        Path,
        typer.Option(
            "--telemt-toml",
            help="The primary node's /etc/telemt.toml; '-' reads it from standard input.",
        ),
    ],
    users_meta: Annotated[
        Path | None,
        typer.Option(
            "--users-meta",
            "--meta",
            help="Legacy users_meta.json (may be absent); '-' reads standard input.",
        ),
    ] = None,
    notification_log: Annotated[
        Path | None,
        typer.Option(
            "--notification-log",
            "--notify-log",
            help="Legacy notification_log.jsonl (report only).",
        ),
    ] = None,
    config: Annotated[
        Path | None,
        typer.Option(
            "--config",
            "--old-config",
            help="Legacy config.toml (its links); '-' reads standard input. --sync needs it "
            "or --links-file.",
        ),
    ] = None,
    links_file: Annotated[
        Path | None,
        typer.Option(
            "--links-file",
            help="TOML list of the old panel's links ([[links]], no secrets): entry points to "
            "create or update, and the reference of the link check.",
        ),
    ] = None,
    retire_missing_links: Annotated[
        bool,
        typer.Option(
            "--retire-missing-links",
            help="With --links-file: retire panel entry points that the file does not list.",
        ),
    ] = False,
    sync: Annotated[
        bool,
        typer.Option(
            "--sync/--dry-run",
            "--apply",
            help="--dry-run (default) only reports; --sync (or --apply) writes, in one "
            "transaction.",
        ),
    ] = False,
    as_json: Annotated[bool, typer.Option("--json", help="Print the report as JSON.")] = False,
    db: Annotated[
        Path | None,
        typer.Option("--db", help="Database file (default: paths.db_path from the settings)."),
    ] = None,
    node_name: Annotated[
        str | None,
        typer.Option(
            "--node-name",
            help="Register the legacy links of this node as direct entry points (with --node-ips).",
        ),
    ] = None,
    node_ips: Annotated[
        str | None,
        typer.Option("--node-ips", help="Comma-separated addresses (links' servers) of the node."),
    ] = None,
    node_awg_ip: Annotated[
        str | None,
        typer.Option("--node-awg-ip", help="AWG address, needed to register a node that is new."),
    ] = None,
    plan_code: Annotated[
        str, typer.Option("--plan", help="Plan code for users that have an expiry.")
    ] = "import",
    allow_mass_delete: Annotated[
        bool,
        typer.Option(
            "--allow-mass-delete",
            help="Allow marking many imported users deleted because they left the legacy files.",
        ),
    ] = False,
    allow_managed_overwrite: Annotated[
        bool,
        typer.Option(
            "--allow-managed-overwrite",
            help="Allow overwriting existing users from the legacy files while a node is managed.",
        ),
    ] = False,
) -> None:
    """Import the legacy v1 files (dry-run by default)."""
    if retire_missing_links and links_file is None:
        raise _fail("--retire-missing-links needs --links-file", 2)
    if links_file is not None and node_name is not None:
        raise _fail("--node-name cannot be combined with --links-file", 2)
    if str(links_file) == STDIN_MARK:
        raise _fail("--links-file must be a file ('-' is not accepted here)", 2)
    given = _resolve_stdin(telemt_toml=telemt_toml, users_meta=users_meta, config=config)
    links: LinksFile | None = None
    if links_file is not None:
        try:
            links = load_links_file(links_file)
        except LegacyParseError as exc:
            raise _fail(str(exc), 2) from None
    try:
        state = load_legacy(
            given["telemt_toml"] or telemt_toml,
            given["users_meta"],
            notification_log,
            given["config"],
        )
    except LegacyParseError as exc:
        raise _fail(str(exc), 2) from None
    except Exception as exc:  # a parser bug must not print a traceback with the file's text in it
        raise _fail(f"cannot read the legacy files: unexpected {type(exc).__name__}", 2) from None
    if sync and state.config is None and links is None:
        raise _fail("--sync needs --config or --links-file: the link verification is mandatory", 2)
    if (node_name is None) != (node_ips is None):
        raise _fail("--node-name and --node-ips must be given together", 2)

    settings = _settings(db)
    db_path = db if db is not None else settings.paths.db_path
    options = ImportOptions(
        clock=_clock(),
        plan_code=plan_code,
        node_name=node_name,
        node_ips=_split_ips(node_ips),
        node_awg_ip=node_awg_ip,
        allow_mass_delete=allow_mass_delete,
        allow_managed_overwrite=allow_managed_overwrite,
        links_file=links,
        retire_missing_links=retire_missing_links,
    )
    try:
        result = asyncio.run(_run(db_path, state, settings, options, sync))
    except _CannotOpenError as exc:
        raise _fail(f"cannot open the database: {exc}", 2) from exc
    except ImportApplyError as exc:
        raise _fail(f"sync failed, nothing was written: {exc}", 1) from exc
    except (SQLAlchemyError, sqlite3.Error, OSError) as exc:
        # only the type: a driver message may quote the statement parameters (secrets)
        raise _fail(f"database error, nothing was written: {type(exc).__name__}", 1) from None
    except Exception as exc:  # never let a traceback (with locals) reach the terminal
        raise _fail(f"unexpected error, nothing was written: {type(exc).__name__}", 1) from None

    typer.echo(render_json(result) if as_json else render_text(result), nl=False)
    if result.refused is not None:
        typer.echo(f"sync refused: {result.refused}", err=True)
    raise typer.Exit(result.exit_code)
