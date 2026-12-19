# DRAFT (M6-D, frozen 2026-11-13): unreviewed, parked out of auto-discovery. Do not ship.
# ruff: noqa
"""``mtpanel rollout``: staged telemt upgrades (design 10.4 "Rollout").

* ``start VERSION [--node NODE ...]``: create a rollout to VERSION over the given nodes (default:
  every active node the panel installed). The release must already be downloaded (the
  «Обновления» screen or a ``release.fetch`` job); ``telemt.pinned_version`` changes only when the
  last node succeeded. Outside the 23:30-00:30 MSK window the first node starts at once.
* ``status [ID]``: the active rollout (or the one with the given id): state, reason of a halt, one
  line per node (done / current / pending, and the status of its job).
* ``continue ID``: «Повторить»: a halted rollout runs again from the node that failed.
* ``rollback ID``: «Откатить всё»: the nodes done so far go back to the old version.
* ``cancel ID``: «Отменить»: stop where it is; upgraded nodes stay on the new version.

``NODE`` is a node name or numeric id (``id:N`` / ``name:X`` to force). Every change is audited with
the actor ``cli``. Exit codes: 0 ok, 1 refused or failed, 2 usage error or an unknown reference.
"""

from __future__ import annotations

from typing import Annotated, Final

import typer
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.cli_cmds import node as node_cli
from mtpanel.cli_cmds.node import DbOption, _clean, _clock, _db_path, _resolve, _run
from mtpanel.domain import rollouts

COMMAND_NAME = "rollout"
ACTOR: Final = node_cli.ACTOR

app = typer.Typer(
    no_args_is_help=True,
    add_completion=False,
    help="Staged telemt upgrades: start, status, continue, rollback, cancel",
)

NodeOption = Annotated[
    list[str] | None,
    typer.Option("--node", help="Node name or id to include (repeatable); default: all active."),
]


def _show(view: rollouts.RolloutView) -> None:
    typer.echo(
        f"rollout {view.id}: {view.from_version} -> {view.to_version}  state={view.state}  "
        f"node {min(view.current_idx + 1, len(view.node_ids))}/{len(view.node_ids)}"
    )
    if view.halted_reason:
        typer.echo(f"halted: {_clean(view.halted_reason)}")


@app.command("start")
def start_command(
    version: Annotated[str, typer.Argument(help="The telemt version to roll out, e.g. 3.6.0.")],
    node: NodeOption = None,
    db: DbOption = None,
) -> None:
    """Create a rollout to VERSION and queue the job of its first node."""
    path = _db_path(db)
    now = _clock().now()

    async def op(session: AsyncSession) -> rollouts.RolloutView:
        ids = None
        if node:
            ids = [(await _resolve(session, ref)).id for ref in node]
        return await rollouts.create_rollout(
            session, to_version=version, node_ids=ids, actor=ACTOR, now=now
        )

    view = _run(path, op, write=True)
    _show(view)


@app.command("status")
def status_command(
    rollout_id: Annotated[
        int | None, typer.Argument(help="Rollout id (default: the active one).")
    ] = None,
    db: DbOption = None,
) -> None:
    """Show a rollout and its nodes."""
    path = _db_path(db)

    async def op(
        session: AsyncSession,
    ) -> tuple[rollouts.RolloutView | None, list[rollouts.NodeProgress]]:
        view = (
            await rollouts.active_rollout(session)
            if rollout_id is None
            else await rollouts.get_rollout(session, rollout_id)
        )
        if view is None:
            return None, []
        return view, await rollouts.node_progress(session, view)

    view, progress = _run(path, op, write=False)
    if view is None:
        typer.echo("no active rollout")
        return
    _show(view)
    for item in progress:
        job = (
            f"job {item.job_id} {item.job_status} {item.job_step or ''}".strip()
            if item.job_id
            else "no job"
        )
        typer.echo(f"  {item.state:8} {_clean(item.name)}  {job}")


def _act(rollout_id: int, db: DbOption, action: str) -> None:
    path = _db_path(db)
    now = _clock().now()

    async def op(session: AsyncSession) -> rollouts.RolloutView:
        if action == "continue":
            return await rollouts.retry(session, rollout_id, actor=ACTOR, now=now)
        if action == "rollback":
            return await rollouts.rollback_all(session, rollout_id, actor=ACTOR, now=now)
        return await rollouts.cancel(session, rollout_id, actor=ACTOR, now=now)

    _show(_run(path, op, write=True))


@app.command("continue")
def continue_command(rollout_id: Annotated[int, typer.Argument()], db: DbOption = None) -> None:
    """Run a halted rollout again from the node that failed."""
    _act(rollout_id, db, "continue")


@app.command("rollback")
def rollback_command(rollout_id: Annotated[int, typer.Argument()], db: DbOption = None) -> None:
    """Bring the nodes upgraded so far back to the old version."""
    _act(rollout_id, db, "rollback")


@app.command("cancel")
def cancel_command(rollout_id: Annotated[int, typer.Argument()], db: DbOption = None) -> None:
    """Stop the rollout where it is."""
    _act(rollout_id, db, "cancel")
