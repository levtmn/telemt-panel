"""``mtpanel provision``: scripts that prepare and install a node (design 10.1, 10.4).

(``mtpanel node`` is taken by the registry commands, so these live in their own group.)

* ``bootstrap-script NODE``: the root script the admin runs ONCE on a fresh host (users, the
  forced-command key, sudoers, the helper, the layout; prints the SSH host key to paste into the
  node form). It holds no secret, so it may go to stdout; with ``--out FILE`` it is written with
  mode 0600. The PUBLIC SSH key is the node's key from the panel (``ssh_keys``) or
  ``--ssh-public-key-file``; the hub address is ``net.hub_awg_ip`` or ``--hub-awg-ip``; the ports
  the firewall check looks at are the node's proxy and mirror ports.
* ``install-script NODE --telemt-toml FILE``: ``install.sh``, the stand-alone installer (bootstrap
  plus the pinned telemt binary, the config, the access file, units and firewall). It ALWAYS holds
  secrets (the node's API key, the ``_probe`` secret): it is written to a 0600 file with
  ``--out`` and printed only with an explicit ``--stdout``. By default the access file holds only
  ``_probe`` (its secret comes from the panel database or ``--probe-secret-file``).
  ``--include-users FILE`` embeds a complete ``access.toml`` instead (every user secret): the
  command warns about it. An existing ``access.toml`` on the node is never overwritten by the
  script. The version and the archive digests come from ``--version`` / ``--sha256 ARCH=HEX`` or,
  by default, from ``settings.telemt.pinned_version`` and the ``telemt_releases`` table.

Exit codes: 0 ok; 1 refused or failed (unknown node, no key, an existing output file, a database
error); 2 usage or input error. Messages never contain the script, the config or a secret.
"""

from __future__ import annotations

import asyncio
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Final

import typer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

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
from mtpanel.db.engine import make_engine, make_sessionmaker, read_session, write_tx
from mtpanel.db.models import SshKey, TelemtRelease, User
from mtpanel.domain import audit
from mtpanel.domain.errors import DomainError, NotFound
from mtpanel.domain.nodes import NodeRow, panel_ip_for
from mtpanel.provision.bootstrap import render_bootstrap
from mtpanel.provision.common import KNOWN_ARCHES, ProvisionError, RenderedScript
from mtpanel.provision.install_script import (
    PROBE_USERNAME,
    default_access_toml,
    render_install_script,
)
from mtpanel.worker.hostinfo import read_setting

COMMAND_NAME = "provision"
ACTOR: Final = "cli"
MAX_SMALL_FILE: Final = 1024 * 1024

app = typer.Typer(
    no_args_is_help=True,
    add_completion=False,
    help="Scripts that prepare and install a node: bootstrap-script, install-script (design 10.4)",
)


@app.callback()
def _group() -> None:
    """Node provisioning scripts."""


OutOption = Annotated[Path | None, typer.Option("--out", help="Write the script here (mode 0600).")]
ForceOption = Annotated[bool, typer.Option("--force", help="Overwrite an existing --out file.")]
SshKeyFileOption = Annotated[
    Path | None,
    typer.Option(
        "--ssh-public-key-file",
        help="The panel's SSH PUBLIC key (ed25519); default: the node's key in the panel.",
    ),
]
HubOption = Annotated[
    str | None,
    typer.Option("--hub-awg-ip", help="Hub AWG address (default: the node's panel address)."),
]


def _read_small(path: Path, what: str) -> str:
    try:
        if path.stat().st_size > MAX_SMALL_FILE:
            _fail(f"{what} is larger than 1 MiB", 2)
        return path.read_bytes().decode("utf-8")
    except UnicodeDecodeError:
        _fail(f"{what} is not valid UTF-8", 2)
    except OSError as exc:
        _fail(f"cannot read {what}: {type(exc).__name__}", 2)


@dataclass(frozen=True, slots=True)
class _Facts:
    """What the commands read from the panel database in one read transaction."""

    node: NodeRow
    mirrors: list[str]
    ssh_public_key: str | None
    probe_secret: str | None
    pinned_version: str | None
    release_shas: dict[str, str]


async def _gather(
    db_path: Path, ref: str, *, release_version: str | None, want_release: bool
) -> _Facts:
    node, mirrors = await _load_node(db_path, ref)
    engine = make_engine(db_path)
    try:
        async with read_session(make_sessionmaker(engine)) as session:
            key = await _ssh_key(session, node)
            probe = await session.scalar(
                select(User.secret).where(User.username == PROBE_USERNAME, User.is_system.is_(True))
            )
            pinned: str | None = None
            shas: dict[str, str] = {}
            if want_release:
                value = await read_setting(session, "telemt.pinned_version")
                pinned = value if isinstance(value, str) and value.strip() else None
                version = release_version or pinned
                if version:
                    shas = await _release_shas(session, version)
            return _Facts(node, mirrors, key, probe, pinned, shas)
    finally:
        await engine.dispose()


async def _ssh_key(session: AsyncSession, node: NodeRow) -> str | None:
    if node.ssh_key_id is None:
        return None
    row = await session.scalar(
        select(SshKey.public_key).where(SshKey.id == node.ssh_key_id, SshKey.retired_at.is_(None))
    )
    return row if isinstance(row, str) else None


async def _release_shas(session: AsyncSession, version: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for arch in KNOWN_ARCHES:
        asset = f"telemt-{arch}-linux-musl.tar.gz"
        sha = await session.scalar(
            select(TelemtRelease.tar_sha256).where(
                TelemtRelease.version == version, TelemtRelease.asset == asset
            )
        )
        if isinstance(sha, str):
            out[arch] = sha
    return out


def _load(db_path: Path, ref: str, **kw: object) -> _Facts:
    try:
        return asyncio.run(_gather(db_path, ref, **kw))  # type: ignore[arg-type]
    except NotFound:
        _fail(f"no node {ref!r}")
    except DomainError as exc:
        _fail(f"node {ref!r}: {exc}")
    except _DB_ERRORS as exc:
        _fail(f"cannot read the database: {type(exc).__name__}")


async def _audit(
    db_path: Path, action: str, node: NodeRow, diff: dict[str, object], now: int
) -> None:
    engine = make_engine(db_path)
    try:
        async with write_tx(make_sessionmaker(engine)) as session:
            await audit.record(
                session,
                actor=ACTOR,
                action=action,
                entity_type="node",
                entity_id=node.id,
                summary=f"Сгенерирован скрипт подготовки ноды {node.name}"
                if action.startswith("provision.bootstrap")
                else f"Сгенерирован скрипт установки ноды {node.name}",
                diff=diff,
                now=now,
            )
    finally:
        await engine.dispose()


def _check_output(out: Path | None, to_stdout: bool, *, secret: bool) -> None:
    if out is not None and to_stdout:
        _fail("--out and --stdout are mutually exclusive", 2)
    if out is None and not to_stdout and (secret or sys.stdout.isatty()):
        if secret:
            _fail(
                "this script contains secrets: use --out FILE (mode 0600); --stdout prints it "
                "explicitly",
                2,
            )
        _fail("refusing to print a long script to a terminal; use --out FILE or --stdout", 2)


def _finish(
    rendered: RenderedScript,
    *,
    node: NodeRow,
    db_path: Path,
    action: str,
    out: Path | None,
    to_stdout: bool,
    force: bool,
    now: int,
    extra_diff: dict[str, object],
    notes: list[str],
) -> None:
    if out is not None:
        write_private(out, rendered.text.encode("utf-8"), force=force)
    try:
        asyncio.run(
            _audit(
                db_path,
                action,
                node,
                {
                    "node": node.name,
                    "script_sha256": _grouped(rendered.script_sha256),
                    "helper_sha256": _grouped(rendered.helper_sha256),
                    "helper_version": rendered.helper_version,
                    **extra_diff,
                },
                now,
            )
        )
    except _DB_ERRORS as exc:
        if out is not None:
            out.unlink(missing_ok=True)
        _fail(f"cannot write the audit row, the script was not kept: {type(exc).__name__}")

    info = sys.stderr if out is None else sys.stdout

    def say(line: str = "") -> None:
        typer.echo(line, file=info)

    say(f"node: {node.name} (id {node.id})")
    for note in notes:
        say(f"note: {note}")
    for warning in rendered.warnings:
        say(f"warning: {warning}")
    say(f"script sha256: {rendered.script_sha256}")
    say(f"helper: version {rendered.helper_version}, sha256 {rendered.helper_sha256}")
    if out is not None:
        mode = "CONTAINS SECRETS: " if rendered.contains_secrets else ""
        say(f"script written to {out} (mode 0600, {mode}copy it over SSH, run it once as root)")
    else:
        typer.echo(rendered.text, nl=False)


@app.command("bootstrap-script")
def bootstrap_script_command(
    node: NodeArg,
    ssh_public_key_file: SshKeyFileOption = None,
    out: OutOption = None,
    stdout: Annotated[bool, typer.Option("--stdout", help="Print the script.")] = False,
    force: ForceOption = False,
    db: DbOption = None,
    config: ConfigOption = None,
    hub_awg_ip: HubOption = None,
) -> None:
    """Generate the root bootstrap script for NODE (design 10.4 "Adding a server" step 3)."""
    _check_output(out, stdout, secret=False)
    settings = _settings(db, config)
    db_path = db if db is not None else settings.paths.db_path
    facts = _load(db_path, node, release_version=None, want_release=False)
    key = (
        _read_small(ssh_public_key_file, "the SSH public key file").strip()
        if ssh_public_key_file is not None
        else facts.ssh_public_key
    )
    if key is None:
        _fail(
            "the node has no active SSH key in the panel: pass --ssh-public-key-file with the "
            "panel's PUBLIC key",
            2,
        )
    hub = hub_awg_ip or panel_ip_for(facts.node, settings)
    now = _clock().now()
    try:
        rendered = render_bootstrap(
            node_name=facts.node.name,
            hub_awg_ip=hub,
            ssh_public_key=key,
            firewall_ports=sorted({facts.node.listen_port, facts.node.mirror_listen_port}),
            generated_at=now,
        )
    except (ProvisionError, ValueError, TypeError) as exc:
        _fail(f"cannot build the script: {exc}")
    _finish(
        rendered,
        node=facts.node,
        db_path=db_path,
        action="provision.bootstrap_script_generated",
        out=out,
        to_stdout=stdout,
        force=force,
        now=now,
        extra_diff={"hub_awg_ip": hub},
        notes=[
            f"hub (AWG) {hub}; the firewall check covers TCP ports "
            f"{rendered.fields['firewall_ports']}",
            "run it as root once on the fresh host; it prints the SSH host key: paste it into the "
            "node form BEFORE the first connection",
        ],
    )


_SHA_ENTRY_RE: Final = re.compile(r"(x86_64|aarch64)=([0-9a-f]{64})")


def _parse_sha_entries(entries: list[str] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for entry in entries or []:
        match = _SHA_ENTRY_RE.fullmatch(entry)
        if match is None:
            _fail("--sha256 must look like x86_64=<64 hex digits> (or aarch64=...)", 2)
        out[match.group(1)] = match.group(2)
    return out


@app.command("install-script")
def install_script_command(
    node: NodeArg,
    telemt_toml: Annotated[
        Path, typer.Option("--telemt-toml", help="The root telemt.toml rendered for this node.")
    ],
    include_users: Annotated[
        Path | None,
        typer.Option(
            "--include-users",
            help="A complete access.toml to embed (carries EVERY user secret). "
            "Default: only _probe.",
        ),
    ] = None,
    probe_secret_file: Annotated[
        Path | None,
        typer.Option("--probe-secret-file", help="The _probe secret (default: from the panel DB)."),
    ] = None,
    version: Annotated[
        str | None,
        typer.Option("--version", help="telemt version (default: settings telemt.pinned_version)."),
    ] = None,
    sha256: Annotated[
        list[str] | None,
        typer.Option(
            "--sha256",
            help="Archive digest ARCH=HEX (repeatable; default: the telemt_releases table).",
        ),
    ] = None,
    ssh_public_key_file: SshKeyFileOption = None,
    out: OutOption = None,
    stdout: Annotated[
        bool, typer.Option("--stdout", help="Print the script (it holds secrets).")
    ] = False,
    force: ForceOption = False,
    db: DbOption = None,
    config: ConfigOption = None,
    hub_awg_ip: HubOption = None,
) -> None:
    """Generate install.sh for NODE (design 10.4 "install.sh")."""
    _check_output(out, stdout, secret=True)
    config_text = read_telemt_copy(telemt_toml)
    settings = _settings(db, config)
    db_path = db if db is not None else settings.paths.db_path
    facts = _load(db_path, node, release_version=version, want_release=True)
    key = (
        _read_small(ssh_public_key_file, "the SSH public key file").strip()
        if ssh_public_key_file is not None
        else facts.ssh_public_key
    )
    if key is None:
        _fail(
            "the node has no active SSH key in the panel: pass --ssh-public-key-file with the "
            "panel's PUBLIC key",
            2,
        )
    ver = version or facts.pinned_version
    if ver is None:
        _fail("no telemt version: pass --version or set settings telemt.pinned_version", 2)
    shas = {**facts.release_shas, **_parse_sha_entries(sha256)}
    if not shas:
        _fail(
            f"no archive digest known for telemt {ver}: pass --sha256 ARCH=HEX or download the "
            "release in the panel first",
            2,
        )
    notes: list[str] = []
    if include_users is not None:
        access = _read_small(include_users, "the access file")
        notes.append(
            "WARNING: the script carries the secrets of the users in the access file; handle it "
            "like the access file itself (0600, never in a chat or a ticket)"
        )
    else:
        probe = (
            _read_small(probe_secret_file, "the probe secret file").strip()
            if probe_secret_file is not None
            else facts.probe_secret
        )
        if probe is None:
            _fail(
                "the panel has no _probe user yet: pass --probe-secret-file or create it first", 2
            )
        try:
            access = default_access_toml(probe)
        except ProvisionError as exc:
            _fail(f"cannot build the access file: {exc}", 2)
    hub = hub_awg_ip or panel_ip_for(facts.node, settings)
    now = _clock().now()
    try:
        rendered = render_install_script(
            node_name=facts.node.name,
            hub_awg_ip=hub,
            ssh_public_key=key,
            telemt_toml=config_text,
            access_toml=access,
            version=ver,
            tar_sha256=shas,
            mirror_cidrs=tuple(facts.mirrors),
            mirror_port=facts.node.mirror_listen_port if facts.mirrors else None,
            include_users=include_users is not None,
            generated_at=now,
        )
    except (ProvisionError, ValueError, TypeError) as exc:
        _fail(f"cannot build the script: {exc}")
    notes.append(
        f"telemt {ver} for {', '.join(sorted(shas))}; users in the access file: "
        f"{rendered.fields['users']}"
    )
    _finish(
        rendered,
        node=facts.node,
        db_path=db_path,
        action="provision.install_script_generated",
        out=out,
        to_stdout=stdout,
        force=force,
        now=now,
        extra_diff={
            "telemt_version": ver,
            "users": int(rendered.fields["users"]),
            "include_users": include_users is not None,
        },
        notes=notes,
    )
