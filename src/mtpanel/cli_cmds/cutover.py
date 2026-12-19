"""``mtpanel cutover``: the cutover night tooling (design 12.3, 12.4).

* ``script NODE --telemt-toml FILE --api-auth-file FILE --ssh-public-key-file FILE --telemt-bin
  PATH``: generate ``cutover-node.sh`` for one node. ``FILE`` is the copy of the node's legacy
  ``/etc/telemt.toml`` that was imported. The script contains every user secret and the node's
  API key: it is written with mode 0600 (never over an existing file without ``--force``), never
  printed to a terminal, and this command prints only changes, warnings and digests. The API key
  is embedded ONLY from ``--api-auth-file`` (store the same value with
  ``mtpanel node set-api-auth NODE``); without it the command refuses and says how to make one.
* ``export-legacy --out DIR``: write ``access.toml`` and ``users_meta.json`` (legacy formats,
  mode 0600) from the database; prints only counts.
* ``rollback-script NODE --legacy-file FILE --out FILE``: generate ``rollback-node.sh`` that
  merges the database users into the node's ``telemt.toml.legacy`` and restores the old layout.

Exit codes: 0 ok; 1 refused or failed (unknown node, file cannot be split, existing output,
database error); 2 usage or input error. Messages never contain a secret.
"""

from __future__ import annotations

import asyncio
import hmac
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Annotated, Final

import typer

from mtpanel.cli_cmds.shadow import (
    _DB_ERRORS,
    ConfigOption,
    DbOption,
    NodeArg,
    _clock,
    _fail,
    _grouped,
    _load_node,
    _settings,
    read_telemt_copy,
    write_private,
)
from mtpanel.crypto import CryptoError, SecretBox, load_master_key
from mtpanel.cutover.export_legacy import load_export, render_access_toml, render_users_meta
from mtpanel.cutover.script import (
    CutoverError,
    render_rollback_script,
    render_script,
)
from mtpanel.db.engine import make_engine, make_sessionmaker, read_session, write_tx
from mtpanel.domain import audit
from mtpanel.domain import nodes as nodes_domain
from mtpanel.domain.errors import DomainError, NotFound

COMMAND_NAME = "cutover"
ACTOR: Final = "cli"
MAX_SMALL_FILE: Final = 64 * 1024

app = typer.Typer(
    no_args_is_help=True,
    add_completion=False,
    help="Cutover night: node script, legacy export, rollback script (design 12.3, 12.4)",
)


@app.callback()
def _group() -> None:
    """Cutover tooling."""


OutOption = Annotated[Path | None, typer.Option("--out", help="Write the script here (0600).")]


def _read_small(path: Path, what: str) -> str:
    try:
        if path.stat().st_size > MAX_SMALL_FILE:
            _fail(f"{what} is larger than 64 KiB", 2)
        return path.read_bytes().decode("utf-8")
    except UnicodeDecodeError:
        _fail(f"{what} is not valid UTF-8", 2)
    except OSError as exc:
        _fail(f"cannot read {what}: {type(exc).__name__}", 2)


def _db_path(db: Path | None, config: Path | None) -> tuple[Path, object]:
    settings = _settings(db, config)
    return (db if db is not None else settings.paths.db_path), settings


def _node(db_path: Path, ref: str):  # type: ignore[no-untyped-def]
    try:
        return asyncio.run(_load_node(db_path, ref))[0]
    except NotFound:
        _fail(f"no node {ref!r}")
    except DomainError as exc:
        _fail(f"node {ref!r}: {exc}")
    except _DB_ERRORS as exc:
        _fail(f"cannot read the database: {type(exc).__name__}")


async def _audit(
    db_path: Path,
    action: str,
    entity_id: int | None,
    summary: str,
    diff: dict[str, object],
    now: int,
) -> None:
    engine = make_engine(db_path)
    try:
        async with write_tx(make_sessionmaker(engine)) as session:
            await audit.record(
                session,
                actor=ACTOR,
                action=action,
                entity_type="node" if entity_id is not None else "system",
                entity_id=entity_id,
                summary=summary,
                diff=diff,
                now=now,
            )
    finally:
        await engine.dispose()


def _stored_key_warning(db_path: Path, node_id: int, has_key: bool, api_auth: str) -> str | None:
    """Compare the key that goes into the script with the one stored for the node.

    A script that installs another key than the panel holds would leave the node cut over and
    unreachable for the panel. A mismatch ends the command (``_fail``); a missing stored key or an
    unavailable master key gives a warning text instead. Neither text contains a key.
    """
    if not has_key:
        return (
            "the panel has no API key stored for this node: store the same key with "
            "`mtpanel node set-api-auth NODE --stdin` before the night, or the worker cannot "
            "poll the node after the cutover"
        )
    try:
        box = SecretBox(load_master_key())
    except CryptoError:
        return "could not verify the key against the stored one (master key unavailable)"

    async def fetch() -> str | None:
        engine = make_engine(db_path)
        try:
            async with read_session(make_sessionmaker(engine)) as session:
                return await nodes_domain.get_api_auth(session, node_id, box=box)
        finally:
            await engine.dispose()

    try:
        stored = asyncio.run(fetch())
    except (CryptoError, DomainError, *_DB_ERRORS):
        return "could not verify the key against the stored one (cannot open the stored key)"
    if stored is not None and not hmac.compare_digest(stored.encode(), api_auth.encode()):
        _fail(
            "the key in --api-auth-file is not the key stored for this node: the panel could "
            "not talk to the node after the cutover. Store this key (`mtpanel node "
            "set-api-auth NODE --stdin`) or pass the right file",
            2,
        )
    return None


def _refuse_tty(out: Path | None, to_stdout: bool) -> None:
    if out is not None and to_stdout:
        _fail("--out and --stdout are mutually exclusive", 2)
    if out is None and not to_stdout and sys.stdout.isatty():
        _fail(
            "refusing to print a script that contains user secrets to a terminal; "
            "use --out FILE (mode 0600) or --stdout",
            2,
        )


def _emit(text: str, out: Path | None, force: bool) -> None:
    if out is not None:
        write_private(out, text.encode("utf-8"), force=force)
    else:
        typer.echo(text, nl=False)


@app.command("script")
def script_command(
    node: NodeArg,
    telemt_toml: Annotated[
        Path, typer.Option("--telemt-toml", help="The node's legacy telemt.toml as imported.")
    ],
    api_auth_file: Annotated[
        Path | None,
        typer.Option(
            "--api-auth-file",
            help="File with the node's API key (one line). Make one with `openssl rand -hex 32 "
            "> FILE`, store it with `mtpanel node set-api-auth NODE --stdin < FILE`.",
        ),
    ] = None,
    ssh_public_key_file: Annotated[
        Path | None,
        typer.Option("--ssh-public-key-file", help="The panel's SSH public key (ed25519)."),
    ] = None,
    telemt_bin: Annotated[
        str | None,
        typer.Option("--telemt-bin", help="Binary of the legacy unit (`systemctl cat telemt`)."),
    ] = None,
    stop_unit: Annotated[
        list[str] | None,
        typer.Option("--stop-unit", help="Legacy unit to stop (repeatable)."),
    ] = None,
    disable_unit: Annotated[
        list[str] | None,
        typer.Option(
            "--disable-unit",
            help="Unit to disable and stop, e.g. telemt-access-sync.timer (repeatable); "
            "enabled again when the run fails and by the rollback script's --start-unit.",
        ),
    ] = None,
    start_unit: Annotated[
        list[str] | None,
        typer.Option(
            "--start-unit", help="Unit started again on FAILURE (default: stop reversed)."
        ),
    ] = None,
    no_ssh_provisioning: Annotated[
        bool,
        typer.Option(
            "--no-ssh-provisioning",
            help="Skip user mtpanel, sudoers, the forced-command key and /etc/mtpanel-node "
            "(only the frozen M6 needs them; the API-managed mode does not).",
        ),
    ] = False,
    no_expire_timer: Annotated[
        bool,
        typer.Option("--no-expire-timer", help="Skip the mtpanel-expire units (design 7.4)."),
    ] = False,
    no_system_tuning: Annotated[
        bool,
        typer.Option("--no-system-tuning", help="Skip systemd-timesyncd and the journald limits."),
    ] = False,
    rebind_api_listen: Annotated[
        bool,
        typer.Option(
            "--rebind-api-listen",
            help="Rebind the API to 0.0.0.0:<api port> (for a node whose API is not reachable "
            "from the panel today). Default: keep the node's own [server.api] listen address "
            "and add the panel's address to the whitelist.",
        ),
    ] = False,
    read_write_path: Annotated[
        list[str] | None,
        typer.Option("--read-write-path", help="Extra ReadWritePaths for telemt (repeatable)."),
    ] = None,
    install_packages: Annotated[
        bool, typer.Option("--install-packages", help="apt-get install missing sudo/python3/curl.")
    ] = False,
    out: OutOption = None,
    stdout: Annotated[
        bool, typer.Option("--stdout", help="Print the script (it holds secrets).")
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
            help="Panel address on the node's tunnel (default: the node's panel address).",
        ),
    ] = None,
    config_path: Annotated[
        str, typer.Option("--config-path", help="Path of the legacy telemt.toml ON THE NODE.")
    ] = "/etc/telemt.toml",
    telemt_unit: Annotated[
        str, typer.Option("--telemt-unit", help="telemt unit on the node.")
    ] = "telemt.service",
) -> None:
    """Generate cutover-node.sh for NODE (design 12.3 step 3)."""
    _refuse_tty(out, stdout)
    if api_auth_file is None:
        _fail(
            "--api-auth-file is required: the script embeds the API key only from a file you "
            "pass. Create one: `openssl rand -hex 32 > node.auth && chmod 600 node.auth`, store "
            "it: `mtpanel node set-api-auth NODE --stdin < node.auth`, then pass --api-auth-file",
            2,
        )
    if telemt_bin is None or (ssh_public_key_file is None and not no_ssh_provisioning):
        _fail("--telemt-bin is required, and --ssh-public-key-file unless --no-ssh-provisioning", 2)
    text = read_telemt_copy(telemt_toml)
    api_auth = _read_small(api_auth_file, "the API key file").strip("\r\n")
    key_line = (
        _read_small(ssh_public_key_file, "the SSH public key file")
        if ssh_public_key_file is not None
        else None
    )
    db_path, settings = _db_path(db, config)
    row = _node(db_path, node)
    hub = hub_awg_ip or nodes_domain.panel_ip_for(row, settings)  # type: ignore[arg-type]
    now = _clock().now()
    key_warning = _stored_key_warning(db_path, row.id, row.has_api_auth, api_auth)
    stop: Sequence[str] = stop_unit or ()
    try:
        rendered = render_script(
            node_name=row.name,
            telemt_toml=text,
            hub_awg_ip=hub,
            api_auth=api_auth,
            ssh_public_key=key_line,
            telemt_bin=telemt_bin,
            stop_units=stop,
            disable_units=disable_unit or (),
            start_units=start_unit,
            ssh_provisioning=not no_ssh_provisioning,
            expire_timer=not no_expire_timer,
            system_tuning=not no_system_tuning,
            rebind_api_listen=rebind_api_listen,
            telemt_unit=telemt_unit,
            config_path=config_path,
            api_port=row.api_port,
            read_write_paths=read_write_path or (),
            install_packages=install_packages,
            generated_at=now,
        )
    except (CutoverError, ValueError, TypeError) as exc:
        _fail(f"cannot build the script: {exc}")
    info = sys.stderr if out is None else sys.stdout
    if out is not None:
        write_private(out, rendered.text.encode("utf-8"), force=force)
    try:
        asyncio.run(
            _audit(
                db_path,
                "cutover.script_generated",
                row.id,
                f"Сгенерирован скрипт перехода для ноды {row.name}",
                {
                    "node": row.name,
                    "old_sha256": _grouped(rendered.old_sha256),
                    "root_sha256": _grouped(rendered.root_sha256),
                    "users": rendered.users,
                },
                now,
            )
        )
    except _DB_ERRORS as exc:
        if out is not None:
            out.unlink(missing_ok=True)
        _fail(f"cannot write the audit row, the script was not kept: {type(exc).__name__}")

    def say(line: str = "") -> None:
        typer.echo(line, file=info)

    say(f"node: {row.name} (id {row.id}), API port {row.api_port}, hub {hub}")
    say(f"users moved to access/access.toml: {rendered.users}")
    for change in rendered.changes:
        say(f"change: {change}")
    for warning in rendered.warnings:
        say(f"warning: {warning}")
    if key_warning is not None:
        say(f"warning: {key_warning}")
    say(f"legacy sha256: {rendered.old_sha256}")
    say(f"new root sha256: {rendered.root_sha256}")
    if out is not None:
        say(f"script written to {out} (mode 0600, CONTAINS SECRETS: copy over SSH, run once)")
    else:
        typer.echo(rendered.text, nl=False)


@app.command("export-legacy")
def export_legacy_command(
    out: Annotated[
        Path, typer.Option("--out", help="Directory for access.toml and users_meta.json.")
    ],
    force: Annotated[bool, typer.Option("--force", help="Overwrite existing files.")] = False,
    db: DbOption = None,
    config: ConfigOption = None,
) -> None:
    """Write the legacy access tables and users_meta.json from the database (design 12.4)."""
    db_path, _ = _db_path(db, config)
    now = _clock().now()

    async def run() -> tuple[str, str, int]:
        engine = make_engine(db_path)
        try:
            async with read_session(make_sessionmaker(engine)) as session:
                data = await load_export(session, now=now)
        finally:
            await engine.dispose()
        return render_access_toml(data.users), render_users_meta(data), len(data.users)

    try:
        access_text, meta_text, count = asyncio.run(run())
    except _DB_ERRORS as exc:
        _fail(f"cannot read the database: {type(exc).__name__}")
    except ValueError as exc:
        _fail(f"cannot export: {exc}")
    try:
        out.mkdir(parents=True, exist_ok=True, mode=0o700)
    except OSError as exc:
        _fail(f"cannot create {out}: {type(exc).__name__}", 2)
    if not force:  # decide before writing: never leave one file of the pair behind
        for name in ("access.toml", "users_meta.json"):
            target = out / name
            if target.exists() or target.is_symlink():
                _fail(f"{target} exists; refusing to overwrite it (use --force)")
    write_private(out / "access.toml", access_text.encode("utf-8"), force=force)
    write_private(out / "users_meta.json", meta_text.encode("utf-8"), force=force)
    try:
        asyncio.run(
            _audit(
                db_path,
                "cutover.export_legacy",
                None,
                "Экспорт в формат старой панели",
                {"users": count},
                now,
            )
        )
    except _DB_ERRORS as exc:
        _fail(f"files written, but the audit row failed: {type(exc).__name__}")
    typer.echo(f"exported {count} users to {out} (access.toml, users_meta.json; mode 0600)")


@app.command("rollback-script")
def rollback_script_command(
    node: NodeArg,
    legacy_file: Annotated[
        Path, typer.Option("--legacy-file", help="Copy of the node's telemt.toml.legacy.")
    ],
    start_unit: Annotated[
        list[str] | None,
        typer.Option("--start-unit", help="Old unit to enable and start afterwards (repeatable)."),
    ] = None,
    out: OutOption = None,
    stdout: Annotated[
        bool, typer.Option("--stdout", help="Print the script (it holds secrets).")
    ] = False,
    force: Annotated[
        bool, typer.Option("--force", help="Overwrite an existing --out file.")
    ] = False,
    db: DbOption = None,
    config: ConfigOption = None,
    config_path: Annotated[
        str, typer.Option("--config-path", help="Path of the legacy telemt.toml ON THE NODE.")
    ] = "/etc/telemt.toml",
    telemt_unit: Annotated[
        str, typer.Option("--telemt-unit", help="telemt unit on the node.")
    ] = "telemt.service",
) -> None:
    """Generate rollback-node.sh for NODE (design 12.4, after the panel managed the node)."""
    _refuse_tty(out, stdout)
    legacy_text = read_telemt_copy(legacy_file)
    db_path, _ = _db_path(db, config)
    row = _node(db_path, node)
    now = _clock().now()

    async def load() -> str:
        engine = make_engine(db_path)
        try:
            async with read_session(make_sessionmaker(engine)) as session:
                return render_access_toml((await load_export(session, now=now)).users)
        finally:
            await engine.dispose()

    try:
        access_text = asyncio.run(load())
        rendered = render_rollback_script(
            node_name=row.name,
            legacy_toml=legacy_text,
            access_toml=access_text,
            start_units=start_unit or (),
            telemt_unit=telemt_unit,
            config_path=config_path,
            api_port=row.api_port,
            generated_at=now,
        )
    except _DB_ERRORS as exc:
        _fail(f"cannot read the database: {type(exc).__name__}")
    except (CutoverError, ValueError, TypeError) as exc:
        _fail(f"cannot build the script: {exc}")
    info = sys.stderr if out is None else sys.stdout
    if out is not None:
        write_private(out, rendered.text.encode("utf-8"), force=force)
    try:
        asyncio.run(
            _audit(
                db_path,
                "cutover.rollback_script_generated",
                row.id,
                f"Сгенерирован скрипт отката для ноды {row.name}",
                {"node": row.name, "legacy_sha256": _grouped(rendered.legacy_sha256)},
                now,
            )
        )
    except _DB_ERRORS as exc:
        if out is not None:
            out.unlink(missing_ok=True)
        _fail(f"cannot write the audit row, the script was not kept: {type(exc).__name__}")
    for warning in rendered.warnings:
        typer.echo(f"warning: {warning}", file=info)
    typer.echo(f"legacy sha256: {rendered.legacy_sha256}", file=info)
    typer.echo(f"merged sha256: {rendered.merged_sha256}", file=info)
    typer.echo(
        f"users: {rendered.users}, disabled: {rendered.disabled}, "
        f"with expiry: {rendered.with_expiry} (no names)",
        file=info,
    )
    if out is not None:
        typer.echo(f"script written to {out} (mode 0600, CONTAINS SECRETS)", file=info)
    else:
        typer.echo(rendered.text, nl=False)
