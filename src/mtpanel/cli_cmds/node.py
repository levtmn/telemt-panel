"""``mtpanel node``: register nodes and move them in and out of observation (design 1.3, 4.3, 12.2).

* ``list [--all]``: id, name, status, mode, layout, AWG address, age of the last successful poll.
* ``show NODE``: the registry fields of one node (never the API key, only whether one is set).
* ``retire NODE --yes``: take a node out of the panel (status ``removed``);
  ``restore NODE|ID --yes`` brings it back as ``paused``. Both change **the panel only**:
  telemt on the host is not touched.
  A retired node is hidden from ``list`` (shown by ``list --all``) and frees its name and AWG
  address; it stays reachable by its numeric id (``show 7``, ``restore 7``).
* ``start NODE``: begin observing (status ``new`` -> ``active``); the worker's pollers then read the
  node. ``pause NODE`` stops polling and alerting; ``resume NODE`` starts them again. None of these
  touches the node itself.
* ``set-api-auth NODE [--stdin] [--clear]``: store (or, with ``--clear``, remove) the node's API
  credential. The value is read with a no-echo prompt or, with ``--stdin``, as one line from stdin;
  there is deliberately **no** option that takes it on the command line (argv is visible in ``ps``
  and shell history). The command prints ``stored`` / ``cleared`` and nothing else about it.
* ``add --name ... --public-ipv4 ... --awg-ip ... --tls-domain ...``: register a node with the same
  validation as the web form (``domain.nodes.create_node``). A node added this way is ``new`` until
  ``start``; ``--layout legacy`` marks an adopted host whose telemt was not installed by the panel
  (shadow mode, design 12.2).

* ``switch-managed NODE (--confirm-list FILE | --confirm-all-expected)``: the observe -> managed
  switch (design 12.3 step 5). ``--confirm-list`` reads the confirmed ids (``kind:username`` per
  line, as printed by ``--show``) and refuses when they differ from the node's expected list;
  ``--confirm-all-expected`` confirms the list as it is at that moment (print it first with
  ``--show``). ``switch-observe NODE`` returns a node to observation.

* ``legacy-shadow-script NODE --telemt-toml FILE``: the same as ``mtpanel shadow script``
  (design 12.2).

``NODE`` is a node name or a numeric id. A number that is the id of one node and the name of another
is ambiguous: write ``id:12`` or ``name:12``. An unknown or ambiguous reference exits with status 2.

The commands are thin: every rule lives in ``mtpanel.domain.node_lifecycle`` / ``domain.nodes``.
The database path comes from the panel settings (``paths.db_path``); ``--db`` overrides it (tests,
operating on a copy) and then the panel settings file is read only when ``MTPANEL_CONFIG`` names one
(``add`` validates the AWG address against ``net.allowed_subnets``, the default subnet
otherwise). The master key for ``set-api-auth`` comes from ``$CREDENTIALS_DIRECTORY/master.key`` or
``$MTPANEL_MASTER_KEY_FILE``. Every change is audited with the actor ``cli``.

Exit codes: 0 ok, 1 refused or failed (message on stderr), 2 usage error, unknown or ambiguous node,
or a value the registry refuses. Messages are English; the registry's own validation texts are
Russian (they are the ones the web form shows) and are printed as they are, prefixed by the field.
Nothing a command prints contains a credential, a user secret or a link.
"""

from __future__ import annotations

import asyncio
import os
import re
import sqlite3
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Annotated, Final, NoReturn

import typer
from pydantic import ValidationError as SettingsError
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.cli_cmds.shadow import script_command as _shadow_script
from mtpanel.config import Settings, load_settings
from mtpanel.crypto import CryptoError, SecretBox, load_master_key
from mtpanel.db.engine import make_engine, make_sessionmaker, read_session, write_tx
from mtpanel.db.enums import NodeLayout
from mtpanel.domain import node_lifecycle, node_mode
from mtpanel.domain import nodes as nodes_domain
from mtpanel.domain.errors import DomainError, NotFound, ValidationError
from mtpanel.domain.nodes import NodeRow
from mtpanel.redact import redact_text
from mtpanel.timeutil import Clock, SystemClock

COMMAND_NAME = "node"

app = typer.Typer(
    no_args_is_help=True,
    add_completion=False,
    help="Registered nodes: add, list, show, start/pause/resume observation, API key",
)

ACTOR: Final = "cli"

DbOption = Annotated[
    Path | None,
    typer.Option("--db", help="Database file (default: paths.db_path from the panel settings)."),
]
NodeArg = Annotated[str, typer.Argument(help="Node name or numeric id (id:N / name:X to force).")]

_DB_ERRORS = (OSError, RuntimeError, sqlite3.Error, SQLAlchemyError)
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f‪-‮⁦-⁩]")


def _clock() -> Clock:
    """The clock of a run. A module-level hook so tests can inject a ``FakeClock``."""
    return SystemClock()


def _fail(message: str, code: int = 1) -> NoReturn:
    typer.echo(f"error: {message}", err=True)
    raise typer.Exit(code)


def _clean(value: object) -> str:
    """Text for the terminal: control characters (ANSI escapes, newlines) become ``?``."""
    return _CONTROL_CHARS.sub("?", str(value))


def _settings(db: Path | None) -> Settings:
    """Panel settings. With ``--db`` they are loaded only when ``MTPANEL_CONFIG`` names a file."""
    if db is not None and not os.environ.get("MTPANEL_CONFIG"):
        return Settings(env="dev")
    try:
        return load_settings()
    except (OSError, SettingsError, ValueError) as exc:
        _fail(f"cannot load the panel settings: {type(exc).__name__}")


def _db_path(db: Path | None) -> Path:
    if db is not None:
        return db
    return _settings(None).paths.db_path


class NotFoundRef(NotFound):
    """No node matches the reference; carries it for the message."""

    def __init__(self, ref: str) -> None:
        super().__init__("Нода не найдена")
        self.ref = ref


def _describe_error(exc: DomainError) -> tuple[str, int]:
    """(English text, exit code) of a domain error."""
    if isinstance(exc, node_lifecycle.LifecycleError):
        usage = isinstance(exc, node_lifecycle.AmbiguousNodeRef | node_lifecycle.RetireRefused)
        return exc.message_en, 2 if usage else 1
    if isinstance(exc, NotFoundRef):
        return f"no node matches {_clean(exc.ref)!r}", 2
    if isinstance(exc, NotFound):
        return "no such node", 2
    where = f"{exc.field}: " if exc.field else ""
    return f"{where}{_clean(exc.message)}", 2 if isinstance(exc, ValidationError) else 1


def _run[T](db_path: Path, op: Callable[[AsyncSession], Awaitable[T]], *, write: bool) -> T:
    """Run ``op`` in one transaction on ``db_path`` and map the failures to exit statuses."""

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
        text, code = _describe_error(exc)
        _fail(text, code)
    except _DB_ERRORS as exc:
        shown = getattr(exc, "orig", None) or type(exc).__name__
        _fail(f"database error: {_clean(shown)}")


async def _resolve(session: AsyncSession, ref: str) -> NodeRow:
    try:
        return await node_lifecycle.resolve_node(session, ref)
    except NotFound:
        raise NotFoundRef(ref) from None


def _stamp_age(now: int, ts: int | None) -> str:
    if ts is None:
        return "never"
    seconds = max(now - ts, 0)
    if seconds < 60:
        return f"{seconds}s ago"
    if seconds < 3600:
        return f"{seconds // 60}m ago"
    if seconds < 86400:
        return f"{seconds // 3600}h ago"
    return f"{seconds // 86400}d ago"


def _last_poll(node: NodeRow) -> int | None:
    return max(
        (t for t in (node.last_fast_poll_ok_at, node.last_full_poll_ok_at) if t), default=None
    )


# --- list / show -----------------------------------------------------------------------------


@app.command("list")
def list_command(
    all_nodes: Annotated[
        bool, typer.Option("--all", help="Include nodes removed from the registry.")
    ] = False,
    db: DbOption = None,
) -> None:
    """List the registered nodes."""
    db_path = _db_path(db)
    now = _clock().now()

    async def op(session: AsyncSession) -> list[NodeRow]:
        return await nodes_domain.list_nodes(session, include_removed=all_nodes)

    rows = _run(db_path, op, write=False)
    if not rows:
        typer.echo("no nodes")
        return
    header = ("ID", "NAME", "STATUS", "MODE", "LAYOUT", "AWG_IP", "LAST_POLL")
    table = [header] + [
        (
            str(n.id),
            _clean(n.name),
            _clean(n.status),
            _clean(n.mode),
            _clean(n.layout),
            _clean(n.awg_ip),
            _stamp_age(now, _last_poll(n)),
        )
        for n in rows
    ]
    widths = [max(len(row[i]) for row in table) for i in range(len(header))]
    for row in table:
        typer.echo(
            "  ".join(cell.ljust(width) for cell, width in zip(row, widths, strict=True)).rstrip()
        )


@app.command("show")
def show_command(node: NodeArg, db: DbOption = None) -> None:
    """Show one node (the API key is never printed). A retired node: use its numeric id."""
    db_path = _db_path(db)
    now = _clock().now()

    async def op(session: AsyncSession) -> NodeRow:
        return await _resolve(session, node)

    row = _run(db_path, op, write=False)
    actions = node_lifecycle.describe_transitions(row.status)
    offered = [
        verb
        for verb, flag in (
            ("start", actions.can_start),
            ("pause", actions.can_pause),
            ("resume", actions.can_resume),
        )
        if flag
    ]
    if row.has_api_auth:
        key_state = "set" + (" (previous key kept)" if row.has_api_auth_prev else "")
    else:
        key_state = "not set"
    last_error = redact_text(row.last_poll_error) if row.last_poll_error else "-"
    fields: list[tuple[str, object]] = [
        ("id", row.id),
        ("name", row.name),
        ("status", row.status),
        ("mode", row.mode),
        ("layout", row.layout),
        ("public_ipv4", row.public_ipv4),
        ("public_ipv6", row.public_ipv6 or "-"),
        ("awg_ip", row.awg_ip),
        ("panel_ip", row.panel_ip or "- (hub address)"),
        ("api_port", row.api_port),
        ("ssh", f"{row.ssh_user}@port {row.ssh_port}"),
        ("listen_port", row.listen_port),
        ("mirror_listen_port", row.mirror_listen_port),
        ("tls_domain", row.tls_domain),
        ("api_auth", key_state),
        ("telemt_version", row.telemt_version or "-"),
        ("last_fast_poll", _stamp_age(now, row.last_fast_poll_ok_at)),
        ("last_full_poll", _stamp_age(now, row.last_full_poll_ok_at)),
        ("fail_streak", row.fast_fail_streak),
        ("last_poll_error", last_error),
        ("paused_at", _stamp_age(now, row.paused_at) if row.paused_at else "-"),
        ("created", _stamp_age(now, row.created_at)),
        ("notes", row.notes or "-"),
        ("actions", ", ".join(offered) or "none"),
    ]
    width = max(len(name) for name, _ in fields)
    for name, value in fields:  # every value is cleaned here, hostile notes and errors included
        typer.echo(f"{name.ljust(width)}  {_clean(value)}")


# --- start / pause / resume -------------------------------------------------------------------


def _lifecycle(
    node: str,
    db: Path | None,
    action: Callable[..., Awaitable[node_lifecycle.LifecycleResult]],
    done: str,
    already: str,
) -> None:
    db_path = _db_path(db)
    clock = _clock()

    async def op(session: AsyncSession) -> node_lifecycle.LifecycleResult:
        found = await _resolve(session, node)
        return await action(session, found.id, actor=ACTOR, clock=clock)

    result = _run(db_path, op, write=True)
    name = _clean(result.node.name)
    if result.changed:
        typer.echo(
            f"node {name!r} (id {result.node.id}): {done} "
            f"({result.previous_status} -> {result.node.status})"
        )
    else:
        typer.echo(f"node {name!r} (id {result.node.id}): {already}; nothing changed")


@app.command("start")
def start_command(node: NodeArg, db: DbOption = None) -> None:
    """Begin observing a node: the worker starts polling it (reads only, never writes)."""
    _lifecycle(node, db, node_lifecycle.start_observing, "observation started", "already observed")


@app.command("pause")
def pause_command(node: NodeArg, db: DbOption = None) -> None:
    """Stop polling and alerting for a node (telemt on the node keeps running)."""
    _lifecycle(node, db, node_lifecycle.pause_observing, "polling paused", "already paused")


@app.command("resume")
def resume_command(node: NodeArg, db: DbOption = None) -> None:
    """Resume polling a paused node."""
    _lifecycle(node, db, node_lifecycle.resume_observing, "polling resumed", "not paused")


# --- retire / restore -------------------------------------------------------------------------


@app.command("retire")
def retire_command(
    node: NodeArg,
    yes: Annotated[
        bool, typer.Option("--yes", help="Confirm: take the node out of the panel.")
    ] = False,
    db: DbOption = None,
) -> None:
    """Take NODE out of service in the panel (status removed); the host is not touched.

    Refused while the node has live entry points or running jobs. The node's name and AWG address
    become free; 'node restore' brings it back (as paused). Hidden from 'node list', shown by
    'node list --all'.
    """
    if not yes:
        _fail(
            "retiring a node changes the panel only (telemt on the host is not touched); "
            "nothing was changed: pass --yes to confirm",
            2,
        )
    db_path = _db_path(db)
    clock = _clock()

    async def op(session: AsyncSession) -> node_lifecycle.LifecycleResult:
        found = await _resolve(session, node)
        return await node_lifecycle.retire_node(session, found.id, actor=ACTOR, clock=clock)

    result = _run(db_path, op, write=True)
    name = _clean(result.node.name)
    if result.changed:
        typer.echo(f"{name}: retired (panel only; telemt on the host was not touched)")
    else:
        typer.echo(f"{name}: already retired; nothing changed")


@app.command("restore")
def restore_command(
    node: NodeArg,
    yes: Annotated[bool, typer.Option("--yes", help="Confirm: bring the node back.")] = False,
    db: DbOption = None,
) -> None:
    """Bring a retired NODE back into the panel as paused (use the numeric id: ``restore 7``).

    A name that a live node took meanwhile resolves to that live node; address the retired one by
    its id (see 'node list --all'). Refused when a live node uses the same name or AWG address.
    Retired entry points stay retired. Afterwards 'node resume' starts observing it.
    """
    if not yes:
        _fail("restoring a node changes the panel only; nothing was changed: pass --yes", 2)
    db_path = _db_path(db)
    clock = _clock()

    async def op(session: AsyncSession) -> node_lifecycle.LifecycleResult:
        found = await _resolve(session, node)
        return await node_lifecycle.restore_node(session, found.id, actor=ACTOR, clock=clock)

    result = _run(db_path, op, write=True)
    typer.echo(
        f"{_clean(result.node.name)}: restored as paused; "
        "use 'mtpanel node resume' to observe it again"
    )


# --- set-api-auth -----------------------------------------------------------------------------


def _read_api_auth(from_stdin: bool) -> str:
    if from_stdin:
        value = typer.get_text_stream("stdin").readline().strip()
        if not value:
            _fail("no API key on stdin", 2)
        return value
    return str(typer.prompt("API key (input hidden)", hide_input=True)).strip()


@app.command("set-api-auth")
def set_api_auth_command(
    node: NodeArg,
    stdin: Annotated[
        bool, typer.Option("--stdin", help="Read the key as one line from stdin, not a prompt.")
    ] = False,
    clear: Annotated[
        bool, typer.Option("--clear", help="Remove the stored key (and the previous one).")
    ] = False,
    db: DbOption = None,
) -> None:
    """Store, replace (or with --clear remove) the node's API key. The key is never an argument."""
    if clear and stdin:
        _fail("--clear takes no key; do not combine it with --stdin", 2)
    db_path = _db_path(db)
    clock = _clock()
    if clear:

        async def clear_op(session: AsyncSession) -> NodeRow:
            found = await _resolve(session, node)
            return await node_lifecycle.clear_api_auth(session, found.id, actor=ACTOR, clock=clock)

        _run(db_path, clear_op, write=True)
        typer.echo("cleared")
        return

    # resolve first (a read), so that a typo in the name is reported before the key is asked for
    async def check(session: AsyncSession) -> NodeRow:
        found = await _resolve(session, node)
        node_lifecycle.ensure_live(found.status, "set-api-auth")
        return found

    found = _run(db_path, check, write=False)
    value = _read_api_auth(stdin)
    try:
        box = SecretBox(load_master_key())
    except CryptoError as exc:
        _fail(f"master key unavailable: {exc}")

    async def op(session: AsyncSession) -> NodeRow:
        return await nodes_domain.set_api_auth(
            session, found.id, value, box=box, actor=ACTOR, clock=clock
        )

    try:
        _run(db_path, op, write=True)
    except typer.Exit:
        raise
    except Exception as exc:
        # An unexpected failure must not reach Typer's traceback printer: it shows the local
        # variables of every frame, and ``value`` is the key.
        _fail(f"unexpected error: {type(exc).__name__}")
    typer.echo("stored")


# --- add --------------------------------------------------------------------------------------


@app.command("add")
def add_command(
    name: Annotated[str, typer.Option("--name", help="Node name: a lowercase slug, 1-32 chars.")],
    public_ipv4: Annotated[str, typer.Option("--public-ipv4", help="Public (global) IPv4.")],
    awg_ip: Annotated[
        str,
        typer.Option(
            "--awg-ip",
            help="Node address inside an allowed AmneziaWG subnet (API goes here), "
            "or 127.0.0.1 for the panel's own host.",
        ),
    ],
    tls_domain: Annotated[str, typer.Option("--tls-domain", help="Fake-TLS (SNI) domain.")],
    layout: Annotated[
        NodeLayout,
        typer.Option(
            "--layout", help="legacy: telemt was installed by hand; managed: the panel installs it."
        ),
    ] = NodeLayout.MANAGED,
    api_port: Annotated[int, typer.Option("--api-port", help="telemt API port.")] = 9091,
    ssh_port: Annotated[int, typer.Option("--ssh-port", help="SSH port.")] = 22,
    public_ipv6: Annotated[str | None, typer.Option("--public-ipv6", help="Public IPv6.")] = None,
    listen_port: Annotated[int, typer.Option("--listen-port", help="Proxy port.")] = 443,
    mirror_listen_port: Annotated[
        int, typer.Option("--mirror-listen-port", help="Port the mirrors connect to.")
    ] = 8443,
    ssh_user: Annotated[str, typer.Option("--ssh-user", help="SSH user.")] = "mtpanel",
    notes: Annotated[str | None, typer.Option("--notes", help="Free-text notes.")] = None,
    panel_ip: Annotated[
        str | None,
        typer.Option(
            "--panel-ip",
            help="The address the node sees the panel from, on this node's own tunnel "
            "(default: the hub address net.hub_awg_ip).",
        ),
    ] = None,
    db: DbOption = None,
) -> None:
    """Register a node (status new; use 'start' to begin observing it)."""
    settings = _settings(db)
    db_path = db if db is not None else settings.paths.db_path
    clock = _clock()

    async def op(session: AsyncSession) -> NodeRow:
        return await nodes_domain.create_node(
            session,
            actor=ACTOR,
            name=name,
            public_ipv4=public_ipv4,
            awg_ip=awg_ip,
            panel_ip=panel_ip,
            tls_domain=tls_domain,
            listen_port=listen_port,
            mirror_listen_port=mirror_listen_port,
            api_port=api_port,
            ssh_port=ssh_port,
            ssh_user=ssh_user,
            public_ipv6=public_ipv6,
            settings=settings,
            notes=notes,
            layout=layout.value,
            clock=clock,
        )

    row = _run(db_path, op, write=True)
    typer.echo(
        f"added node {_clean(row.name)!r} (id {row.id}): status {row.status}, mode {row.mode}, "
        f"layout {row.layout}"
    )
    typer.echo(f"next: mtpanel node set-api-auth {row.id} (optional), mtpanel node start {row.id}")


# --- set-panel-ip -----------------------------------------------------------------------------


@app.command("set-panel-ip")
def set_panel_ip_command(
    node: NodeArg,
    ip: Annotated[
        str | None,
        typer.Argument(help="The address the node sees the panel from (on its own tunnel)."),
    ] = None,
    clear: Annotated[
        bool,
        typer.Option("--clear", help="Forget the address: use the hub address net.hub_awg_ip."),
    ] = False,
    db: DbOption = None,
) -> None:
    """Set (or with --clear remove) the panel-side tunnel address of NODE."""
    if clear == (ip is not None):
        _fail("give exactly one of IP or --clear", 2)
    settings = _settings(db)
    db_path = db if db is not None else settings.paths.db_path
    clock = _clock()

    async def op(session: AsyncSession) -> NodeRow:
        found = await _resolve(session, node)
        return await nodes_domain.update_node(
            session,
            found.id,
            actor=ACTOR,
            settings=settings,
            clock=clock,
            panel_ip=None if clear else ip,
        )

    row = _run(db_path, op, write=True)
    shown = row.panel_ip or "(hub address)"
    typer.echo(f"node {_clean(row.name)!r}: panel address {shown}")


# design 12.2 names this command `mtpanel node legacy-shadow-script <node>`; the implementation (and
# its options) live in the `shadow` command group.
app.command(
    "legacy-shadow-script",
    help="Generate legacy-shadow.sh for NODE from a copy of its telemt.toml "
    "(same as `mtpanel shadow script`).",
)(_shadow_script)


# --- switch-managed / switch-observe ----------------------------------------------------------


@app.command("switch-managed")
def switch_managed_command(
    node: NodeArg,
    confirm_list: Annotated[
        Path | None,
        typer.Option(
            "--confirm-list", help="File with the confirmed ids, one 'kind:user' per line."
        ),
    ] = None,
    confirm_all_expected: Annotated[
        bool,
        typer.Option("--confirm-all-expected", help="Confirm the expected list as it is now."),
    ] = False,
    show: Annotated[
        bool, typer.Option("--show", help="Only print the gate report; change nothing.")
    ] = False,
    db: DbOption = None,
) -> None:
    """Switch an observed node to managed mode (never touches the node itself)."""
    db_path = _db_path(db)
    clock = _clock()
    if show:

        async def report_op(session: AsyncSession) -> node_mode.GateReport:
            found = await _resolve(session, node)
            return await node_mode.gate_for_node(session, found.id, clock.now())

        report = _run(db_path, report_op, write=False)
        typer.echo(f"node {_clean(report.node_name)!r} (id {report.node_id}): mode {report.mode}")
        typer.echo(f"ready: {'yes' if report.ready else 'no'}")
        for code in report.blockers:
            typer.echo(f"blocker: {code}")
        for item in report.unexpected:
            typer.echo(f"unexpected: {_clean(item.id)}")
        if report.unlisted_unknown:
            typer.echo(f"unexpected: {report.unlisted_unknown} unknown users without names")
        for item in report.expected:
            typer.echo(_clean(item.id))
        return
    if (confirm_list is None) == (not confirm_all_expected):
        _fail("give exactly one of --confirm-list FILE and --confirm-all-expected", 2)
    given: node_mode.ConfirmedSet | None = None
    if confirm_list is not None:
        try:
            given = node_mode.ConfirmedSet.from_text(confirm_list.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError) as exc:
            _fail(f"cannot read the confirmation file: {type(exc).__name__}", 2)

    async def op(session: AsyncSession) -> node_mode.SwitchResult:
        found = await _resolve(session, node)
        confirmed = (
            given
            if given is not None
            else await node_mode.confirm_all_expected(session, found.id, clock.now())
        )
        return await node_mode.switch_to_managed(
            session, found.id, confirmed=confirmed, actor=ACTOR, clock=clock
        )

    result = _run(db_path, op, write=True)
    name = _clean(result.node_name)
    if result.changed:
        typer.echo(
            f"node {name!r} (id {result.node_id}): switched to managed; "
            f"{result.expected_count} confirmed changes will be applied"
        )
    else:
        typer.echo(f"node {name!r} (id {result.node_id}): already managed; nothing changed")


@app.command("switch-observe")
def switch_observe_command(node: NodeArg, db: DbOption = None) -> None:
    """Return a node to observation (always allowed)."""
    db_path = _db_path(db)
    clock = _clock()

    async def op(session: AsyncSession) -> node_mode.SwitchResult:
        found = await _resolve(session, node)
        return await node_mode.switch_to_observe(session, found.id, actor=ACTOR, clock=clock)

    result = _run(db_path, op, write=True)
    name = _clean(result.node_name)
    if result.changed:
        typer.echo(f"node {name!r} (id {result.node_id}): back to observe")
    else:
        typer.echo(f"node {name!r} (id {result.node_id}): already observed; nothing changed")


# --- set-layout -------------------------------------------------------------------------------


class _LayoutRefused(Exception):
    def __init__(self, name: str, code: str) -> None:
        super().__init__(code)
        self.name = name
        self.code = code

    def text(self) -> str:
        who = f"node {_clean(self.name)!r}"
        if self.code == "removed":
            return f"{who} is removed; its layout cannot be changed"
        return (
            f"{who} is not in managed mode, so it cannot have the managed layout; "
            "use `mtpanel node switch-managed` first"
        )


@app.command("set-layout")
def set_layout_command(
    node: NodeArg,
    layout: Annotated[NodeLayout, typer.Argument(help="The layout to record: managed or legacy.")],
    yes: Annotated[bool, typer.Option("--yes", help="Confirm the change.")] = False,
    db: DbOption = None,
) -> None:
    """Record the telemt layout of NODE by hand (for nodes switched before it was recorded)."""
    if not yes:
        _fail("this changes the recorded layout of the node; repeat with --yes to confirm", 2)
    db_path = _db_path(db)
    clock = _clock()

    async def op(session: AsyncSession) -> tuple[str, str, str]:
        found = await _resolve(session, node)
        try:
            old, new = await node_mode.set_layout_by_hand(
                session, found.id, layout, actor=ACTOR, clock=clock
            )
        except node_mode.SwitchRefused as exc:
            raise _LayoutRefused(found.name, exc.code) from None
        return found.name, old, new

    try:
        name, old, new = _run(db_path, op, write=True)
    except _LayoutRefused as exc:
        _fail(exc.text(), 2)
    if old == new:
        typer.echo(f"{_clean(name)}: layout already {new}; nothing to change")
    else:
        typer.echo(f"{_clean(name)}: layout {old} -> {new}")
