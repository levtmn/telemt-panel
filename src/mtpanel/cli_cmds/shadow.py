"""``mtpanel shadow``: tooling for shadow mode (design 12.2), before the cutover.

* ``script NODE --telemt-toml PATH``: generate ``legacy-shadow.sh`` for a legacy node. The script
  patches the node's ``/etc/telemt.toml`` (API open to the hub, links off the journal, a PROXY
  listener for the mirrors), installs the journald drop-in and the node firewall table, restarts
  telemt ONCE and restarts the legacy units it stopped. ``PATH`` is a copy of the node's current
  ``/etc/telemt.toml``; the script refuses to run if the file on the node differs by one byte.
  The script contains every user secret: it is written with mode 0600 (never over an existing
  file without ``--force``), never printed to a terminal, and this command prints only the
  warnings, the changes and the two sha256 digests. A ``shadow.script_generated`` audit row holds
  the node and the digests.
* ``mirror NODE --kind haproxy|nginx``: print the example mirror config of design 1.5.

The hub's AWG address comes from the panel settings (``net.hub_awg_ip``), the node's mirrors from
the entry points of kind ``mirror`` (their ``mirror_source_ip``), the ports from the node row.

Exit codes: 0 ok; 1 refused or failed (unknown node, the file cannot be patched, an existing
output file, a database error); 2 usage or input error (bad options, an unreadable file, no
panel settings). Messages never contain a value of the telemt.toml.
"""

from __future__ import annotations

import asyncio
import os
import sqlite3
import sys
import tempfile
from collections.abc import Sequence
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Final, NoReturn

import typer
from sqlalchemy.exc import SQLAlchemyError

from mtpanel.config import Settings, load_settings
from mtpanel.db.engine import make_engine, make_sessionmaker, read_session, write_tx
from mtpanel.db.enums import EntryKind, NodeStatus
from mtpanel.domain import audit, entry_points
from mtpanel.domain import nodes as nodes_domain
from mtpanel.domain.errors import DomainError, NotFound
from mtpanel.shadow.mirror import render_mirror_config
from mtpanel.shadow.patch import MAX_CONFIG_BYTES
from mtpanel.shadow.script import RenderedScript, render_script
from mtpanel.stdin_input import STDIN_MARK, StdinError, read_stdin_text
from mtpanel.timeutil import Clock, SystemClock

COMMAND_NAME = "shadow"
ACTOR: Final = "cli"
AUDIT_ACTION: Final = "shadow.script_generated"

app = typer.Typer(
    no_args_is_help=True,
    add_completion=False,
    help="Shadow mode: observe a legacy node before the cutover (design 12.2)",
)


@app.callback()
def _group() -> None:
    """Shadow mode tooling."""


class MirrorKind(StrEnum):
    HAPROXY = "haproxy"
    NGINX = "nginx"


DbOption = Annotated[
    Path | None,
    typer.Option("--db", help="Database file (default: paths.db_path from the panel settings)."),
]
ConfigOption = Annotated[
    Path | None,
    typer.Option(
        "--config",
        help="Panel settings file (default: $MTPANEL_CONFIG or /etc/mtpanel/mtpanel.toml).",
    ),
]
NodeArg = Annotated[str, typer.Argument(help="Node name or numeric id.")]

_DB_ERRORS = (OSError, RuntimeError, sqlite3.Error, SQLAlchemyError)


def _clock() -> Clock:
    """The clock of a run. A module-level hook so tests can inject a ``FakeClock``."""
    return SystemClock()


def _fail(message: str, code: int = 1) -> NoReturn:
    typer.echo(f"error: {message}", err=True)
    raise typer.Exit(code)


def _settings(db: Path | None, config: Path | None) -> Settings:
    """Panel settings; with ``--db`` only when ``--config`` or ``MTPANEL_CONFIG`` names a file."""
    if config is None and db is not None and not os.environ.get("MTPANEL_CONFIG"):
        return Settings(env="dev")
    try:
        return load_settings(config)
    except (OSError, ValueError) as exc:
        _fail(
            f"cannot load the panel settings ({type(exc).__name__}); use --db and --hub-awg-ip", 2
        )


# ---------------------------------------------------------------------------
# Database access
# ---------------------------------------------------------------------------


async def _load_node(db_path: Path, ref: str) -> tuple[nodes_domain.NodeRow, list[str]]:
    """The node (by name, else by numeric id) and the source IPs of its live mirrors."""
    engine = make_engine(db_path)
    try:
        async with read_session(make_sessionmaker(engine)) as session:
            node = await nodes_domain.get_node_by_name(session, ref)
            if node is None and ref.isascii() and ref.isdigit():
                try:
                    node = await nodes_domain.get_node(session, int(ref))
                except NotFound:
                    node = None
            if node is None:
                raise NotFound("node not found")
            if node.status == NodeStatus.REMOVED.value:
                raise DomainError("the node is removed")
            rows = await entry_points.list_entry_points(session, node_id=node.id)
            mirrors = [
                r.mirror_source_ip
                for r in rows
                if r.kind == EntryKind.MIRROR.value and r.mirror_source_ip
            ]
            return node, mirrors
    finally:
        await engine.dispose()


async def _load_mirror_backends(db_path: Path, node_id: int) -> list[entry_points.EntryPointRow]:
    """The live mirror entry points of the node (``effective_backend`` is set on each)."""
    engine = make_engine(db_path)
    try:
        async with read_session(make_sessionmaker(engine)) as session:
            rows = await entry_points.list_entry_points(session, node_id=node_id)
            return [r for r in rows if r.kind == EntryKind.MIRROR.value]
    finally:
        await engine.dispose()


async def _record(
    db_path: Path, node: nodes_domain.NodeRow, rendered: RenderedScript, now: int
) -> None:
    engine = make_engine(db_path)
    try:
        async with write_tx(make_sessionmaker(engine)) as session:
            await audit.record(
                session,
                actor=ACTOR,
                action=AUDIT_ACTION,
                entity_type="node",
                entity_id=node.id,
                summary=f"Сгенерирован скрипт теневого режима для ноды {node.name}",
                diff={
                    "node": node.name,
                    "old_sha256": _grouped(rendered.old_sha256),
                    "new_sha256": _grouped(rendered.new_sha256),
                },
                now=now,
            )
    finally:
        await engine.dispose()


def _grouped(digest: str) -> str:
    """A hex digest in groups of 16: the audit scrubber masks any run of 32+ hex digits."""
    return "-".join(digest[i : i + 16] for i in range(0, len(digest), 16))


# ---------------------------------------------------------------------------
# Files
# ---------------------------------------------------------------------------


def read_telemt_copy(path: Path) -> str:
    """The text of the copy of the node's telemt.toml (strict UTF-8, no newline translation).

    ``-`` reads standard input (``sudo cat /etc/telemt.toml | mtpanel ... --telemt-toml -``).
    """
    if str(path) == STDIN_MARK:
        try:
            return read_stdin_text(MAX_CONFIG_BYTES)
        except StdinError as exc:
            _fail(str(exc), 2)
    try:
        size = path.stat().st_size
        if size > MAX_CONFIG_BYTES:
            _fail(f"{path} is larger than 8 MiB (telemt refuses such files)", 2)
        return path.read_bytes().decode("utf-8")
    except UnicodeDecodeError:
        _fail(f"{path} is not valid UTF-8", 2)
    except OSError as exc:
        _fail(f"cannot read {path}: {type(exc).__name__}", 2)


def write_private(path: Path, data: bytes, *, force: bool) -> None:
    """Write ``data`` to ``path`` with mode 0600; never over an existing file without ``force``."""
    if path.is_dir():
        _fail(f"{path} is a directory", 2)
    exists = path.exists() or path.is_symlink()
    if exists and not force:
        _fail(f"{path} exists; refusing to overwrite it (use --force)")
    try:
        if not exists:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "wb") as fh:
                    fh.write(data)
            except BaseException:
                path.unlink(missing_ok=True)
                raise
            return
        tmp_fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
        try:
            os.fchmod(tmp_fd, 0o600)
            with os.fdopen(tmp_fd, "wb") as fh:
                fh.write(data)
            os.replace(tmp_name, path)
        except BaseException:
            Path(tmp_name).unlink(missing_ok=True)
            raise
    except OSError as exc:
        _fail(f"cannot write {path}: {type(exc).__name__}", 2)


# ---------------------------------------------------------------------------
# script
# ---------------------------------------------------------------------------


def run_script_command(
    *,
    node_ref: str,
    telemt_toml: Path,
    stop_units: Sequence[str] = (),
    start_units: Sequence[str] = (),
    vacuum_journal: bool = False,
    out: Path | None = None,
    to_stdout: bool = False,
    force: bool = False,
    db: Path | None = None,
    config: Path | None = None,
    hub_awg_ip: str | None = None,
    config_path: str = "/etc/telemt.toml",
    telemt_unit: str = "telemt.service",
) -> None:
    """Everything ``mtpanel shadow script`` does (also the entry point of its node alias)."""
    if out is not None and to_stdout:
        _fail("--out and --stdout are mutually exclusive", 2)
    if out is None and not to_stdout and sys.stdout.isatty():
        _fail(
            "refusing to print a script that contains user secrets to a terminal; "
            "use --out FILE (mode 0600) or --stdout",
            2,
        )
    stop = list(stop_units)
    start = list(start_units) if start_units else list(reversed(stop))
    text = read_telemt_copy(telemt_toml)
    settings = _settings(db, config)
    db_path = db if db is not None else settings.paths.db_path
    try:
        node, mirrors = asyncio.run(_load_node(db_path, node_ref))
    except NotFound:
        _fail(f"no node {node_ref!r}")
    except DomainError as exc:
        _fail(f"node {node_ref!r}: {exc}")
    except _DB_ERRORS as exc:
        _fail(f"cannot read the database: {type(exc).__name__}")
    hub = hub_awg_ip or nodes_domain.panel_ip_for(node, settings)
    now = _clock().now()
    try:
        rendered = render_script(
            node_name=node.name,
            telemt_toml=text,
            hub_awg_ip=hub,
            mirror_source_ips=mirrors,
            mirror_listen_port=node.mirror_listen_port,
            stop_units=stop,
            start_units=start,
            telemt_unit=telemt_unit,
            config_path=config_path,
            api_port=node.api_port,
            vacuum_journal=vacuum_journal,
            generated_at=now,
        )
    except (ValueError, TypeError) as exc:
        _fail(f"cannot build the script: {exc}")

    info = sys.stderr if (out is None) else sys.stdout
    if out is not None:
        write_private(out, rendered.text.encode("utf-8"), force=force)
    try:
        asyncio.run(_record(db_path, node, rendered, now))
    except _DB_ERRORS as exc:
        if out is not None:
            out.unlink(missing_ok=True)  # no trace in the audit log, no secret-bearing file
        _fail(f"cannot write the audit row, the script was not kept: {type(exc).__name__}")

    def say(line: str = "") -> None:
        typer.echo(line, file=info)

    say(f"node: {node.name} (id {node.id}), API port {node.api_port}, hub {hub}")
    say(f"mirror source IPs: {', '.join(mirrors) if mirrors else 'none'}")
    say(f"stop units: {', '.join(stop) or 'none'}; start units: {', '.join(start) or 'none'}")
    for change in rendered.changes:
        say(f"change: {change}")
    if not rendered.changes:
        say("change: none (the file already holds every shadow setting)")
    for warning in rendered.warnings:
        say(f"warning: {warning}")
    say(f"old sha256: {rendered.old_sha256}")
    say(f"new sha256: {rendered.new_sha256}")
    if out is not None:
        say(
            f"script written to {out} (mode 0600, CONTAINS USER SECRETS: copy it over SSH, "
            "run it once, delete it)"
        )
    else:
        typer.echo(rendered.text, nl=False)


@app.command("script")
def script_command(
    node: NodeArg,
    telemt_toml: Annotated[
        Path,
        typer.Option("--telemt-toml", help="A copy of the node's current /etc/telemt.toml."),
    ],
    stop_unit: Annotated[
        list[str] | None,
        typer.Option(
            "--stop-unit",
            help="Legacy unit to stop during the edit (repeatable): the old panel and its timers "
            "on the primary, telemt-access-sync.timer on the secondary.",
        ),
    ] = None,
    start_unit: Annotated[
        list[str] | None,
        typer.Option(
            "--start-unit",
            help="Unit to start afterwards (repeatable; default: the stop units, reversed).",
        ),
    ] = None,
    vacuum_journal: Annotated[
        bool,
        typer.Option(
            "--vacuum-journal",
            help="Also run `journalctl --rotate && journalctl --vacuum-time=1s` on the node "
            "(deletes ALL journal history; the legacy journals hold every link).",
        ),
    ] = False,
    out: Annotated[
        Path | None, typer.Option("--out", help="Write the script here (mode 0600).")
    ] = None,
    stdout: Annotated[
        bool, typer.Option("--stdout", help="Print the script to stdout (it holds secrets).")
    ] = False,
    force: Annotated[
        bool, typer.Option("--force", help="Overwrite an existing --out file.")
    ] = False,
    db: DbOption = None,
    config: ConfigOption = None,
    hub_awg_ip: Annotated[
        str | None,
        typer.Option(
            "--hub-awg-ip",
            help="The panel's address on the node's tunnel (default: the node's panel address).",
        ),
    ] = None,
    config_path: Annotated[
        str, typer.Option("--config-path", help="Path of telemt.toml ON THE NODE.")
    ] = "/etc/telemt.toml",
    telemt_unit: Annotated[
        str, typer.Option("--telemt-unit", help="The telemt systemd unit on the node.")
    ] = "telemt.service",
) -> None:
    """Generate legacy-shadow.sh for NODE from a copy of its telemt.toml."""
    run_script_command(
        node_ref=node,
        telemt_toml=telemt_toml,
        stop_units=stop_unit or (),
        start_units=start_unit or (),
        vacuum_journal=vacuum_journal,
        out=out,
        to_stdout=stdout,
        force=force,
        db=db,
        config=config,
        hub_awg_ip=hub_awg_ip,
        config_path=config_path,
        telemt_unit=telemt_unit,
    )


# ---------------------------------------------------------------------------
# mirror
# ---------------------------------------------------------------------------


@app.command("mirror")
def mirror_command(
    node: NodeArg,
    kind: Annotated[MirrorKind, typer.Option("--kind", help="Mirror software.")],
    listen_port: Annotated[
        int, typer.Option("--listen-port", help="The port clients connect to on the mirror.")
    ] = 443,
    entry: Annotated[
        int | None,
        typer.Option(
            "--entry",
            help="Id of the mirror entry point: its backend address and port are used "
            "(default: the node's mirrors; they must agree on one backend).",
        ),
    ] = None,
    db: DbOption = None,
    config: ConfigOption = None,
) -> None:
    """Print the example HAProxy / nginx config of a mirror in front of NODE (design 1.5).

    The forwarding target is the mirror's backend: the node's public address and mirror port, or
    the entry point's own backend address and port (a tunnel address).
    """
    settings = _settings(db, config)
    db_path = db if db is not None else settings.paths.db_path
    try:
        row, _ = asyncio.run(_load_node(db_path, node))
    except NotFound:
        _fail(f"no node {node!r}")
    except DomainError as exc:
        _fail(f"node {node!r}: {exc}")
    except _DB_ERRORS as exc:
        _fail(f"cannot read the database: {type(exc).__name__}")
    try:
        mirrors = asyncio.run(_load_mirror_backends(db_path, row.id))
    except _DB_ERRORS as exc:
        _fail(f"cannot read the database: {type(exc).__name__}")
    if entry is not None:
        mirrors = [m for m in mirrors if m.id == entry and m.retired_at is None]
        if not mirrors:
            _fail(f"node {node!r} has no live mirror entry point {entry}")
    backends = {m.effective_backend for m in mirrors if m.effective_backend is not None}
    if len(backends) > 1:
        _fail("the node's mirrors forward to different backends: choose one with --entry ID")
    backend_host: str | None = None
    backend_port: int | None = None
    if backends:
        backend_host, backend_port = next(iter(backends))
    try:
        text = render_mirror_config(
            kind.value,
            node_public_ipv4=row.public_ipv4,
            mirror_listen_port=row.mirror_listen_port,
            listen_port=listen_port,
            backend_host=backend_host,
            backend_port=backend_port,
        )
    except ValueError as exc:
        _fail(str(exc))
    typer.echo(text, nl=False)
