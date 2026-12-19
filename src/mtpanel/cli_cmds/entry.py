"""``mtpanel entry``: entry points (client-facing addresses of the nodes) from the command line.

* ``list [--node NAME] [--all]``: id, node, kind, label, address, backend (mirrors), flags.
* ``show ID``: every field of one entry point.
* ``add --node NAME --kind direct|mirror --label TEXT --host HOST ...``: create one.
* ``set ID [options]``: change the given fields only (an empty ``--backend-host ""`` /
  ``--mirror-source-ip ""`` clears the field; ``--backend-port 0`` clears the port).
* ``order ID1 ID2 ...``: put the listed entry points first, in this order (all must be live and
  listed once); the others follow in their old order. This is the order of the links users get.
* ``--ru-blocked/--no-ru-blocked`` (``add``, ``set``): mark a link "not for Russia"; users see
  marked links after the others, with a note. ``list`` shows the mark in the NOT-RU column.
* ``retire ID --yes``: take it out of the links and probes (the row stays).

Everything goes through ``mtpanel.domain.entry_points`` (validation, uniqueness, audit rows with the
actor ``cli``); nothing is written to a node. Entry points hold no secrets and nothing here prints
one. ``--backend-host`` / ``--backend-port`` (mirrors only) say where the mirror forwards to: empty
is the node's public address and mirror port, the tunnel address is set for a front that reaches the
node over a tunnel (production example: ``--backend-host 10.99.3.1 --backend-port 8444``).

Exit codes: 0 ok, 1 refused or failed (conflict, database), 2 usage error, unknown node or entry
point, or a value the domain refuses (its Russian message is printed after the field name).
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Annotated, Any, Final, NoReturn

import typer
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.cli_cmds.node import _DB_ERRORS, DbOption, _clean, _settings, _stamp_age
from mtpanel.db.engine import make_engine, make_sessionmaker, read_session, write_tx
from mtpanel.db.enums import EntryKind
from mtpanel.db.models import EntryPoint
from mtpanel.domain import entry_points as ep_domain
from mtpanel.domain import node_lifecycle
from mtpanel.domain.errors import DomainError, NotFound, ValidationError
from mtpanel.timeutil import Clock, SystemClock

COMMAND_NAME = "entry"
ACTOR: Final = "cli"

app = typer.Typer(
    no_args_is_help=True,
    add_completion=False,
    help="Entry points: list, show, add, set, order, retire (links, mirrors and their backend)",
)

NodeOpt = Annotated[str | None, typer.Option("--node", help="Node name or numeric id.")]


def _clock() -> Clock:
    """The clock of a run. A module-level hook so tests can inject a ``FakeClock``."""
    return SystemClock()


def _fail(message: str, code: int = 1) -> NoReturn:
    typer.echo(f"error: {message}", err=True)
    raise typer.Exit(code)


def _describe(exc: DomainError) -> tuple[str, int]:
    if isinstance(exc, node_lifecycle.LifecycleError):
        return exc.message_en, 2
    if isinstance(exc, NotFound):
        return "no such entry point", 2
    where = f"{exc.field}: " if exc.field else ""
    return f"{where}{_clean(exc.message)}", 2 if isinstance(exc, ValidationError) else 1


def _run[T](db_path: Path, op: Callable[[AsyncSession], Awaitable[T]], *, write: bool) -> T:
    async def main() -> T:
        engine = make_engine(db_path)
        try:
            sm = make_sessionmaker(engine)
            if write:
                async with write_tx(sm) as session:
                    return await op(session)
            async with read_session(sm) as session:
                return await op(session)
        finally:
            await engine.dispose()

    try:
        return asyncio.run(main())
    except DomainError as exc:
        text, code = _describe(exc)
        _fail(text, code)
    except _DB_ERRORS as exc:
        shown = getattr(exc, "orig", None) or type(exc).__name__
        _fail(f"database error: {_clean(shown)}")


def _hostport(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _backend_text(row: ep_domain.EntryPointRow) -> str:
    if row.effective_backend is None:
        return "-"
    text = _hostport(*row.effective_backend)
    return text if row.backend_host or row.backend_port else f"{text} (default)"


def _flag(value: bool) -> str:
    return "yes" if value else "no"


async def _get_row(session: AsyncSession, entry_id: int) -> ep_domain.EntryPointRow:
    for row in await ep_domain.list_entry_points(session, include_retired=True):
        if row.id == entry_id:
            return row
    raise NotFound("Точка входа не найдена")


# --- list / show ------------------------------------------------------------------------------


@app.command("list")
def list_command(
    node: NodeOpt = None,
    all_entries: Annotated[
        bool, typer.Option("--all", help="Include retired entry points.")
    ] = False,
    db: DbOption = None,
) -> None:
    """List the entry points (live ones unless --all)."""
    db_path = db if db is not None else _settings(None).paths.db_path

    async def op(session: AsyncSession) -> list[ep_domain.EntryPointRow]:
        node_id = None
        if node is not None:
            try:
                node_id = (await node_lifecycle.resolve_node(session, node)).id
            except NotFound:
                raise ValidationError(f"no node matches {node!r}", "node") from None
        return await ep_domain.list_entry_points(
            session, node_id=node_id, include_retired=all_entries
        )

    rows = _run(db_path, op, write=False)
    if not rows:
        typer.echo("no entry points")
        return
    header = (
        "ID",
        "NODE",
        "KIND",
        "LABEL",
        "ADDRESS",
        "BACKEND",
        "LINKS",
        "NOT-RU",
        "PROBE",
        "STATE",
    )
    table = [header] + [
        (
            str(r.id),
            _clean(r.node_name),
            r.kind,
            _clean(r.label),
            _hostport(_clean(r.host), r.port),
            _clean(_backend_text(r)),
            _flag(r.in_links),
            _flag(r.ru_blocked),
            _flag(r.probe_enabled),
            "retired" if r.retired_at else "live",
        )
        for r in rows
    ]
    widths = [max(len(row[i]) for row in table) for i in range(len(header))]
    for row in table:
        typer.echo("  ".join(c.ljust(w) for c, w in zip(row, widths, strict=True)).rstrip())


@app.command("show")
def show_command(
    entry_id: Annotated[int, typer.Argument(metavar="ID")], db: DbOption = None
) -> None:
    """Show one entry point."""
    db_path = db if db is not None else _settings(None).paths.db_path
    now = _clock().now()

    async def op(session: AsyncSession) -> ep_domain.EntryPointRow:
        return await _get_row(session, entry_id)

    r = _run(db_path, op, write=False)
    fields: list[tuple[str, object]] = [
        ("id", r.id),
        ("node", r.node_name),
        ("kind", r.kind),
        ("label", r.label),
        ("host", r.host),
        ("port", r.port),
        ("tls_domain", r.tls_domain),
        ("mirror_source_ip", r.mirror_source_ip or "-"),
        ("backend_host", r.backend_host or "-"),
        ("backend_port", r.backend_port if r.backend_port is not None else "-"),
        ("effective_backend", _backend_text(r)),
        ("sort_order", r.sort_order),
        ("in_links", _flag(r.in_links)),
        ("ru_blocked", _flag(r.ru_blocked)),
        ("probe_enabled", _flag(r.probe_enabled)),
        ("created", _stamp_age(now, r.created_at)),
        ("retired", _stamp_age(now, r.retired_at) if r.retired_at else "-"),
    ]
    width = max(len(name) for name, _ in fields)
    for name, value in fields:
        typer.echo(f"{name.ljust(width)}  {_clean(value)}")


# --- add / set --------------------------------------------------------------------------------


@app.command("add")
def add_command(
    node: Annotated[str, typer.Option("--node", help="Node name or numeric id.")],
    kind: Annotated[EntryKind, typer.Option("--kind", help="direct or mirror.")],
    label: Annotated[str, typer.Option("--label", help="Link label shown to users.")],
    host: Annotated[str, typer.Option("--host", help="Address in the link: IP or host name.")],
    port: Annotated[int, typer.Option("--port", help="Port in the link.")] = 443,
    tls_domain: Annotated[
        str | None, typer.Option("--tls-domain", help="SNI domain (default: the node's).")
    ] = None,
    mirror_source_ip: Annotated[
        str | None, typer.Option("--mirror-source-ip", help="Mirror only: the IP it connects from.")
    ] = None,
    backend_host: Annotated[
        str | None,
        typer.Option(
            "--backend-host",
            help="Mirror only: where it forwards to (the node's public address or its tunnel "
            "address); default the node's public IPv4.",
        ),
    ] = None,
    backend_port: Annotated[
        int | None,
        typer.Option("--backend-port", help="Mirror only: default the node's mirror port."),
    ] = None,
    sort_order: Annotated[int | None, typer.Option("--sort-order", help="Default: append.")] = None,
    links: Annotated[
        bool, typer.Option("--links/--no-links", help="Put it into user links.")
    ] = True,
    probe: Annotated[bool, typer.Option("--probe/--no-probe", help="Probe it.")] = True,
    ru_blocked: Annotated[
        bool,
        typer.Option(
            "--ru-blocked/--no-ru-blocked",
            help='Mark it "not for Russia": users see it last, with a note.',
        ),
    ] = False,
    db: DbOption = None,
) -> None:
    """Add an entry point."""
    settings = _settings(db)
    db_path = db if db is not None else settings.paths.db_path
    clock = _clock()

    async def op(session: AsyncSession) -> EntryPoint:
        try:
            found = await node_lifecycle.resolve_node(session, node)
        except NotFound:
            raise ValidationError(f"no node matches {node!r}", "node") from None
        return await ep_domain.create_entry_point(
            session,
            actor=ACTOR,
            node_id=found.id,
            kind=kind.value,
            label=label,
            host=host,
            port=port,
            tls_domain=tls_domain or found.tls_domain,
            mirror_source_ip=mirror_source_ip,
            backend_host=backend_host,
            backend_port=backend_port,
            sort_order=sort_order,
            in_links=links,
            probe_enabled=probe,
            ru_blocked=ru_blocked,
            settings=settings,
            clock=clock,
        )

    entry = _run(db_path, op, write=True)
    typer.echo(f"added entry point {_clean(entry.label)!r} (id {entry.id}): {entry.kind}")


@app.command("set")
def set_command(
    entry_id: Annotated[int, typer.Argument(metavar="ID")],
    node: NodeOpt = None,
    kind: Annotated[EntryKind | None, typer.Option("--kind")] = None,
    label: Annotated[str | None, typer.Option("--label")] = None,
    host: Annotated[str | None, typer.Option("--host")] = None,
    port: Annotated[int | None, typer.Option("--port")] = None,
    tls_domain: Annotated[str | None, typer.Option("--tls-domain")] = None,
    mirror_source_ip: Annotated[
        str | None, typer.Option("--mirror-source-ip", help='"" clears it.')
    ] = None,
    backend_host: Annotated[
        str | None, typer.Option("--backend-host", help='"" clears it (the node\'s public IPv4).')
    ] = None,
    backend_port: Annotated[
        int | None, typer.Option("--backend-port", help="0 clears it (the node's mirror port).")
    ] = None,
    sort_order: Annotated[int | None, typer.Option("--sort-order")] = None,
    links: Annotated[bool | None, typer.Option("--links/--no-links")] = None,
    probe: Annotated[bool | None, typer.Option("--probe/--no-probe")] = None,
    ru_blocked: Annotated[bool | None, typer.Option("--ru-blocked/--no-ru-blocked")] = None,
    db: DbOption = None,
) -> None:
    """Change the given fields of an entry point (the others stay)."""
    settings = _settings(db)
    db_path = db if db is not None else settings.paths.db_path
    clock = _clock()
    given: dict[str, Any] = {
        "kind": None if kind is None else kind.value,
        "label": label,
        "host": host,
        "port": port,
        "tls_domain": tls_domain,
        "mirror_source_ip": mirror_source_ip,
        "backend_host": backend_host,
        "backend_port": None if backend_port == 0 else backend_port,
        "sort_order": sort_order,
        "in_links": links,
        "probe_enabled": probe,
        "ru_blocked": ru_blocked,
    }
    fields = {k: v for k, v in given.items() if v is not None}
    if backend_port == 0:
        fields["backend_port"] = None
    if not fields and node is None:
        _fail("nothing to change: give at least one option", 2)

    async def op(session: AsyncSession) -> EntryPoint:
        if node is not None:
            try:
                fields["node_id"] = (await node_lifecycle.resolve_node(session, node)).id
            except NotFound:
                raise ValidationError(f"no node matches {node!r}", "node") from None
        return await ep_domain.update_entry_point(
            session, entry_id, actor=ACTOR, settings=settings, clock=clock, **fields
        )

    entry = _run(db_path, op, write=True)
    typer.echo(f"entry point {entry.id} ({_clean(entry.label)!r}) updated")


# --- order ------------------------------------------------------------------------------------


@app.command("order")
def order_command(
    ids: Annotated[
        list[int],
        typer.Argument(metavar="ID...", help="Entry point ids, first = first in the links."),
    ],
    db: DbOption = None,
) -> None:
    """Put the listed entry points first, in this order; the others follow in their old order."""
    db_path = db if db is not None else _settings(None).paths.db_path
    clock = _clock()

    async def op(session: AsyncSession) -> list[ep_domain.EntryPointRow]:
        return await ep_domain.set_entry_order(session, ids=ids, actor=ACTOR, clock=clock)

    rows = _run(db_path, op, write=True)
    typer.echo(f"order of {len(rows)} entry points saved: " + " ".join(str(r.id) for r in rows))


# --- retire -----------------------------------------------------------------------------------


@app.command("retire")
def retire_command(
    entry_id: Annotated[int, typer.Argument(metavar="ID")],
    yes: Annotated[bool, typer.Option("--yes", help="Confirm (required).")] = False,
    db: DbOption = None,
) -> None:
    """Retire an entry point: it leaves the links and probes, its address is freed."""
    if not yes:
        _fail("retiring is not undone: repeat with --yes", 2)
    db_path = db if db is not None else _settings(None).paths.db_path
    clock = _clock()

    async def op(session: AsyncSession) -> EntryPoint:
        return await ep_domain.retire_entry_point(session, entry_id, actor=ACTOR, clock=clock)

    entry = _run(db_path, op, write=True)
    typer.echo(f"entry point {entry.id} ({_clean(entry.label)!r}) retired")
