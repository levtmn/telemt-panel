"""``mtpanel worker``: the worker process and a development helper (design 1.3, 13.3).

Commands
--------
* ``run``: the production entry point. Loads the configuration (``--config`` / ``$MTPANEL_CONFIG`` /
  ``/etc/mtpanel/mtpanel.toml``) and the master key (``$CREDENTIALS_DIRECTORY/master.key`` from
  systemd's ``LoadCredential``, else ``$MTPANEL_MASTER_KEY_FILE``), takes the single-instance lock,
  checks that the database is at the head migration and runs :class:`mtpanel.worker.runtime.Worker`
  until ``SIGTERM``/``SIGINT``. Exit status ``0`` after a clean stop, ``1`` when it could not start
  (the reason is printed, never a secret), ``2`` when run as root.
* ``once [--ticks N]``: a development helper. Runs ``N`` fast ticks (one per minute boundary) and
  one full round against the configured nodes, without the lock and without any loop, and prints a
  JSON summary of counts and node ids (no secrets, no error texts). Alerts are evaluated by each
  tick as in production, but no notification is sent (the sender is not started). Do not run it
  next to a live worker of the same database.

``main()`` is what ``python -m mtpanel.worker`` runs (the line in
``deploy/control/systemd/mtpanel-worker.service``): it is ``mtpanel worker run`` with the
refusal to run as root of every other entry point.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import tomllib
from pathlib import Path
from typing import Annotated

import typer
from pydantic import ValidationError

from mtpanel.channels import scrub_text
from mtpanel.config import Settings, load_settings
from mtpanel.crypto import CryptoError
from mtpanel.db.migrate import SchemaVersionError
from mtpanel.logging_setup import setup_logging

COMMAND_NAME = "worker"

app = typer.Typer(no_args_is_help=True, add_completion=False, help="The worker process")

ConfigOption = Annotated[
    Path | None,
    typer.Option(
        "--config",
        help="Panel config (default: $MTPANEL_CONFIG or /etc/mtpanel/mtpanel.toml).",
    ),
]
LogLevelOption = Annotated[
    str,
    typer.Option("--log-level", envvar="MTPANEL_LOG_LEVEL", help="DEBUG, INFO, WARNING or ERROR."),
]

log = logging.getLogger(__name__)


def _fail(message: str, code: int = 1) -> typer.Exit:
    typer.echo(message, err=True)
    return typer.Exit(code)


_TOML_WHERE = re.compile(r"\(at (?:line \d+, column \d+|end of document)\)")
_MAX_PROBLEMS = 10


def describe_config_error(exc: Exception) -> str:
    """Where a configuration file is wrong, never what it says there.

    The file is meant to hold no secrets, but a bot token or an SMTP password pasted into it by
    mistake (``extra = "forbid"`` rejects the key) must not be echoed to the terminal and from
    there to a journal or a pasted bug report: pydantic's own message quotes ``input_value``. Only
    the key path and the generic reason are printed (``telegram.bogus: Extra inputs are not
    permitted``); a TOML syntax error only gets its line and column.
    """
    if isinstance(exc, ValidationError):
        problems = [
            f"{'.'.join(str(part) for part in err['loc']) or '(top level)'}: {err['msg']}"
            for err in exc.errors(include_url=False, include_context=False, include_input=False)
        ]
        shown = "; ".join(problems[:_MAX_PROBLEMS])
        if len(problems) > _MAX_PROBLEMS:
            shown += f"; ... and {len(problems) - _MAX_PROBLEMS} more"
        return scrub_text(shown, limit=600)
    if isinstance(exc, tomllib.TOMLDecodeError):
        where = _TOML_WHERE.search(str(exc))
        return "TOML syntax error" + (f" {where.group(0)}" if where else "")
    return type(exc).__name__


def _load(config: Path | None) -> Settings:
    try:
        return load_settings(config)
    except FileNotFoundError:
        raise _fail("configuration file not found (use --config or $MTPANEL_CONFIG)") from None
    except Exception as exc:
        raise _fail(f"invalid configuration: {describe_config_error(exc)}") from None


async def _run(settings: Settings) -> int:
    from mtpanel.worker.runtime import Worker

    worker = Worker.from_settings(settings)
    return await worker.run_until_signalled()


async def _once(settings: Settings, ticks: int) -> dict[str, object]:
    from mtpanel.worker.runtime import Worker

    worker = Worker.from_settings(settings, use_lock=False)
    return await worker.run_once(ticks)


def _startup_failure(exc: BaseException) -> typer.Exit:
    """Translate an error that ended the process into a one-line message and exit status ``1``.

    Only errors whose text is known to be free of values are printed in full (the schema check,
    the lock, the master key loader, file-system errors by their ``strerror``). Anything else, a
    database error (its text quotes SQL), an ``ExceptionGroup`` of the task group, a bug, is
    reduced to its class name: it must not reach a journal with its message, and it must not
    reach Typer's traceback printer, which shows the local variables of every frame.
    """
    from mtpanel.worker.runtime import WorkerAlreadyRunning

    if isinstance(exc, SchemaVersionError | WorkerAlreadyRunning | CryptoError):
        return _fail(f"cannot start: {exc}")
    if isinstance(exc, FileNotFoundError | PermissionError):
        return _fail(f"cannot start: {type(exc).__name__}: {exc.strerror or exc}")
    return _fail(f"cannot start: {type(exc).__name__}")


@app.command("run")
def run_command(config: ConfigOption = None, log_level: LogLevelOption = "INFO") -> None:
    """Run the worker until SIGTERM or SIGINT (what mtpanel-worker.service starts)."""
    settings = _load(config)
    setup_logging(log_level)
    try:
        code = asyncio.run(_run(settings))
    except Exception as exc:
        raise _startup_failure(exc) from None
    raise typer.Exit(code)


@app.command("once")
def once_command(
    ticks: Annotated[int, typer.Option("--ticks", min=1, max=60, help="Fast ticks to run.")] = 1,
    config: ConfigOption = None,
    log_level: LogLevelOption = "WARNING",
) -> None:
    """Run N fast ticks and one full round, print a JSON summary (development helper)."""
    settings = _load(config)
    setup_logging(log_level)
    try:
        summary = asyncio.run(_once(settings, ticks))
    except Exception as exc:
        raise _startup_failure(exc) from None
    typer.echo(json.dumps(summary, sort_keys=True, indent=2))


def main() -> None:
    """Entry point of ``python -m mtpanel.worker``: ``mtpanel worker run`` for systemd."""
    if os.geteuid() == 0 and os.environ.get("MTPANEL_ALLOW_ROOT") != "1":
        typer.echo("the worker must not run as root (use the mtpanel user).", err=True)
        raise SystemExit(2)
    app(args=["run"])
