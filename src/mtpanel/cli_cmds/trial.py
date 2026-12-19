"""``mtpanel trial``: the trial API process and the history import (T16).

* ``serve``: the narrow HTTP listener for the website form (what ``mtpanel-trial.service`` starts).
  Listens on ``[trial] listen`` and answers only the peers of ``[trial] allowed_sources``. While
  ``[trial] enabled`` is false it logs one line ("trials are disabled ([trial] enabled = false);
  not listening"), exits with status 0 and never binds the port (the old telemt-trial service may
  still own it; the unit has ``Restart=on-failure``, so a clean exit stays stopped). It refuses
  to start when the disposable-domain list or the master key or the database schema is not usable
  (the reason is printed, never a secret).
* ``import-legacy --db PATH --pepper-stdin [--apply]``: reads the old ``telemt-trial`` SQLite file
  (read-only) and the service's pepper from **standard input** (one line, never echoed, logged or
  stored in the clear), and imports the history so nobody gets a second trial. A dry run by
  default; ``--apply`` writes (the pepper is sealed with the master key into
  ``settings['trial.legacy_pepper']``). The report has counts only.
"""

from __future__ import annotations

import asyncio
import logging
import sys
from pathlib import Path
from typing import Annotated

import typer

from mtpanel.cli_cmds.worker import _load
from mtpanel.crypto import CryptoError, SecretBox, load_master_key
from mtpanel.db import migrate
from mtpanel.db.engine import make_engine, make_sessionmaker, write_tx
from mtpanel.domain import trials
from mtpanel.logging_setup import setup_logging
from mtpanel.timeutil import SystemClock

COMMAND_NAME = "trial"

app = typer.Typer(no_args_is_help=True, add_completion=False, help="Free trials: API and import")

ConfigOption = Annotated[
    Path | None,
    typer.Option("--config", help="Panel config (default: $MTPANEL_CONFIG or /etc/mtpanel)."),
]

log = logging.getLogger(__name__)

#: A pepper longer than this is not a pepper.
MAX_PEPPER_CHARS = 4096


def _fail(message: str, code: int = 1) -> typer.Exit:
    typer.echo(message, err=True)
    return typer.Exit(code)


@app.command("serve")
def serve(
    config: ConfigOption = None,
    log_level: Annotated[
        str, typer.Option("--log-level", envvar="MTPANEL_LOG_LEVEL", help="Log level.")
    ] = "INFO",
) -> None:
    """Run the trial API on ``[trial] listen`` until SIGTERM (mtpanel-trial.service)."""
    import uvicorn

    from mtpanel.trialapi import create_app

    settings = _load(config)
    setup_logging(log_level)
    if not settings.trial.enabled:
        # Exit 0 so that an ENABLED unit (Restart=on-failure) does not restart-loop and never
        # takes the port while the old telemt-trial service still owns it.
        log.info("trials are disabled ([trial] enabled = false); not listening")
        raise typer.Exit(0)
    try:
        trials.disposable_domains(settings.trial.disposable_domains_file)
        SecretBox(load_master_key())
        migrate.assert_schema_at_head(settings.paths.db_path)
    except trials.TrialConfigError as exc:
        log.error("trial api: %s", exc)
        raise _fail(f"cannot start: {exc}") from None
    except (CryptoError, migrate.SchemaVersionError) as exc:
        raise _fail(f"cannot start: {exc}") from None
    except OSError as exc:
        raise _fail(f"cannot start: {type(exc).__name__}: {exc.strerror or exc}") from None
    uvicorn.run(
        create_app(settings),
        host=settings.trial.listen_host,
        port=settings.trial.listen_port,
        workers=1,
        proxy_headers=False,
        server_header=False,
        access_log=False,
        log_config=None,
    )


def _read_pepper() -> bytes:
    """One line of standard input as the pepper (a terminal is refused: no echo, no prompt)."""
    stream = sys.stdin
    try:
        if stream.isatty():
            raise _fail("standard input is a terminal: pipe the pepper into the command", 2)
        line = stream.readline(MAX_PEPPER_CHARS + 2)
    except (OSError, ValueError):
        raise _fail("cannot read the pepper from standard input", 2) from None
    value = line.rstrip("\r\n")
    if not value:
        raise _fail("no pepper on standard input", 2)
    if len(value) > MAX_PEPPER_CHARS:
        raise _fail("the pepper on standard input is too long", 2)
    return value.encode("utf-8")


@app.command("import-legacy")
def import_legacy(
    db: Annotated[Path, typer.Option("--db", help="The old service's SQLite file (read-only).")],
    pepper_stdin: Annotated[
        bool,
        typer.Option("--pepper-stdin", help="Read the old service's pepper from standard input."),
    ] = False,
    apply: Annotated[bool, typer.Option("--apply", help="Write (default: a dry run).")] = False,
    config: ConfigOption = None,
) -> None:
    """Import the old trial history (dry run unless ``--apply``). Counts only are printed."""
    settings = _load(config)
    pepper = _read_pepper() if pepper_stdin else None
    try:
        rows = trials.read_legacy_rows(db)
    except trials.TrialConfigError as exc:
        raise _fail(str(exc)) from None
    try:
        box = SecretBox(load_master_key())
    except CryptoError as exc:
        raise _fail(f"the master key is not available ({exc})") from None

    async def main() -> trials.ImportReport:
        engine = make_engine(settings.paths.db_path)
        try:
            async with write_tx(make_sessionmaker(engine)) as session:
                return await trials.import_legacy(
                    session, rows, box=box, pepper=pepper, now=SystemClock().now(), apply=apply
                )
        finally:
            await engine.dispose()

    try:
        report = asyncio.run(main())
    except Exception as exc:  # a database error quotes SQL: class name only
        raise _fail(f"import failed ({type(exc).__name__})") from None
    mode = "applied" if report.applied else "dry run (nothing written; pass --apply)"
    typer.echo(f"{mode}: {report.rows} rows in the old database")
    typer.echo(f"  new: {report.new} (with an address: {report.with_email})")
    typer.echo(f"  already known: {report.already}, skipped (unusable): {report.skipped}")
    for reason, count in sorted(report.skip_reasons.items()):
        typer.echo(f"    skipped, {reason}: {count}")
    typer.echo(f"  linked to existing users: {report.linked_users}")
    typer.echo(f"  converted: {report.converted}, deleted: {report.deleted}")
    if pepper is None:
        typer.echo("  no pepper given: the old hashes are stored but cannot be matched to new ones")
    else:
        typer.echo(
            f"  pepper check on rows that still have an address: {report.hash_matched} match the "
            f"stored hash, {report.hash_mismatched} do not"
        )
