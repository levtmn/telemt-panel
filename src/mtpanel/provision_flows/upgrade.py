"""``node.upgrade``: move one node to another telemt version (design 10.4 "Rollout").

One job is the whole life of one node inside a rollout::

    gate         node is ``active`` and ours, the rollout still runs, the old version is on disk
    release      the verified binary of ``to_version`` is on the control VM
    maintenance  ``maintenance_until = now + 10 min`` (alerts stay quiet, only cuts are synced)
    put-binary   upload (the helper verifies the sha256)
    activate     ``current`` -> ``to_version``, restart
    health       ``/v1/health`` within 60 s and ``version == to_version``
    ready        ``/v1/health/ready`` within 120 s
    poll         full poll: no drift of the pairs the panel believes applied
    canary       wait ``canary_wait_min`` minutes, checking the node again at every tick
    finish       maintenance off, the rollout moves to the next node (or completes and pins)

The FIRST failure after ``activate`` (health, ready, version, drift, a failed canary check, a failed
``activate`` itself) brings the node back with ``activate <from_version>`` and halts the rollout
with the reason; the nodes after it have no job yet, the ones before it stay as they are. A
failure before ``activate`` is retried like any job and halts the rollout once the attempts are
used up. The admin then chooses Retry / Roll back all / Cancel (:mod:`mtpanel.domain.rollouts`).

A job without ``rollout_id`` is a *convergence* upgrade (the "roll back all" of a rollout, a node
catching up): it has no rollback target, and a failure marks the node ``error``.

A node that is no longer ``active`` when its turn comes (paused, removed) is skipped: it is brought
to the pinned version when it is resumed. If the rollout was cancelled or halted meanwhile the job
does nothing.

Three versions are kept on disk by the helper's ``activate`` (it reports what it pruned; the
panel has no purge verb and only records the report).
"""

from __future__ import annotations

from typing import Final

from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import Node
from mtpanel.domain import node_ops, rollouts
from mtpanel.domain.node_ops import NodeAction
from mtpanel.provision_flows.common import (
    Prepared,
    db_write,
    ensure_release,
    file_chunks,
    guarded,
    load_node,
    open_ssh,
    permanent,
    poll_node,
    prepare,
    read_facts,
    refuse,
    run_step,
    set_node_status,
    supported_arch,
    translate,
    wait_api,
)
from mtpanel.provision_flows.deps import FlowDeps
from mtpanel.ssh.results import Facts
from mtpanel.worker.jobs_runner import (
    JobContext,
    JobHandler,
    JobLeaseLost,
    PermanentJobError,
    RetryableJobError,
    job_handler,
)

__all__ = ["UPGRADE_STEPS", "make_upgrade"]

UPGRADE_STEPS: Final = (
    "gate",
    "release",
    "maintenance",
    "put-binary",
    "activate",
    "health",
    "ready",
    "poll",
    "canary",
    "finish",
)


def make_upgrade(deps: FlowDeps) -> JobHandler:
    @job_handler(mutates_node=True, steps=UPGRADE_STEPS)
    async def upgrade(ctx: JobContext) -> None:
        to_version = str(ctx.payload["to_version"])
        rollout_id = ctx.payload.get("rollout_id")
        canary_min = int(ctx.payload.get("canary_wait_min", 5))
        flow = _Upgrade(deps, ctx, to_version, rollout_id if isinstance(rollout_id, int) else None)

        async def on_failure(reason: str) -> None:
            await flow.give_up(reason)

        async def body() -> None:
            if not await flow.start():
                return
            prep = flow.prep
            assert prep is not None  # noqa: S101 (set by start())
            await run_step(ctx, "gate", flow.s_gate)
            await run_step(ctx, "release", flow.s_release)
            await run_step(ctx, "maintenance", flow.s_maintenance)
            await run_step(ctx, "put-binary", flow.s_put_binary)
            try:
                await run_step(ctx, "activate", flow.s_activate)
                await run_step(ctx, "health", flow.s_health)
                await run_step(ctx, "ready", flow.s_ready)
                await run_step(ctx, "poll", flow.s_poll)
                await run_step(ctx, "canary", lambda: flow.s_canary(canary_min))
            except JobLeaseLost:
                raise
            except Exception as exc:
                known = isinstance(exc, PermanentJobError | RetryableJobError)
                err = exc if known else translate(exc)
                text = str(err) if err else f"unexpected_error: {type(exc).__name__}"
                await flow.revert(text)
                raise PermanentJobError(text) from None
            await run_step(ctx, "finish", flow.s_finish)

        await guarded(ctx, body, on_failure=on_failure)

    return upgrade


class _Upgrade:
    def __init__(
        self, deps: FlowDeps, ctx: JobContext, to_version: str, rollout_id: int | None
    ) -> None:
        self.deps = deps
        self.ctx = ctx
        self.to_version = to_version
        self.rollout_id = rollout_id
        self.prep: Prepared | None = None
        self.old_version: str | None = None
        self._arch: str | None = None

    # -- before the first step -----------------------------------------------------------------

    async def start(self) -> bool:
        """Gate the run; ``False`` when the job has nothing to do (skipped node, dead rollout)."""
        deps, ctx = self.deps, self.ctx
        if self.rollout_id is not None:
            view = await self._rollout()
            if view.state != "running":
                await ctx.log(f"rollout is {view.state}: nothing to do")
                return False
            self.old_version = view.from_version
        node = await load_node(deps, ctx.node_id)
        if node.status != "active" or node.layout != "managed":
            if self.rollout_id is None:
                refuse("status_not_allowed", f"{node.status}/{node.layout}")
            await ctx.log(f"node is {node.status}/{node.layout}: skipped (catches up on resume)")
            await self._advance()
            return False
        self.prep = await prepare(deps, ctx.node_id, NodeAction.UPGRADE)
        return True

    async def _rollout(self) -> rollouts.RolloutView:
        assert self.rollout_id is not None  # noqa: S101
        async with read_session(self.deps.sessionmaker) as session:
            return await rollouts.get_rollout(session, self.rollout_id)

    async def _advance(self) -> None:
        if self.rollout_id is None:
            return
        rollout_id, node_id, now = self.rollout_id, self._node_id(), self.deps.now()
        outcome = await db_write(
            self.deps,
            lambda s: rollouts.advance(s, rollout_id, node_id, now=now, actor="worker"),
        )
        await self.ctx.log(f"rollout: {outcome}")

    def _node_id(self) -> int:
        if self.ctx.node_id is None:
            raise permanent("node_not_found")
        return self.ctx.node_id

    # -- steps ---------------------------------------------------------------------------------

    async def _ssh_facts(self) -> Facts:
        assert self.prep is not None  # noqa: S101
        async with open_ssh(self.deps, self.prep) as ssh:
            return await read_facts(ssh)

    async def arch(self) -> str:
        if self._arch is None:
            self._arch = supported_arch(await self._ssh_facts())
        return self._arch

    async def s_gate(self) -> None:
        facts = await self._ssh_facts()
        self._arch = supported_arch(facts)
        missing = (
            self.old_version is not None
            and self.old_version not in facts.installed_versions
            and facts.current_version != self.to_version
        )
        if missing:
            refuse("old_version_missing", str(self.old_version))
        if self.to_version == facts.current_version:
            await self.ctx.log("node already runs the target version")
        await self.ctx.log(f"gate ok: {facts.current_version} -> {self.to_version}")

    async def s_release(self) -> None:
        await ensure_release(self.deps, self.to_version, await self.arch())

    async def s_maintenance(self) -> None:
        deps, node_id = self.deps, self._node_id()
        until = deps.now() + deps.timing.maintenance_s
        now = deps.now()
        await db_write(deps, lambda s: node_ops.set_maintenance(s, node_id, until, now=now))

    async def s_put_binary(self) -> None:
        assert self.prep is not None  # noqa: S101
        release = await ensure_release(self.deps, self.to_version, await self.arch())
        async with open_ssh(self.deps, self.prep) as ssh:
            await ssh.put_binary(self.to_version, release.bin_sha256, file_chunks(release.path))

    async def s_activate(self) -> None:
        assert self.prep is not None  # noqa: S101
        async with open_ssh(self.deps, self.prep) as ssh:
            facts = await ssh.facts()
            active = facts.telemt_unit.get("active_state") == "active"
            if facts.current_version == self.to_version and active:
                return
            result = await ssh.activate(self.to_version)
        if result.pruned:
            await self.ctx.log("versions pruned by the helper: " + ",".join(result.pruned))

    async def s_health(self) -> None:
        await wait_api(
            self.deps,
            self._node_id(),
            version=self.to_version,
            timeout_s=self.deps.timing.upgrade_health_s,
        )

    async def s_ready(self) -> None:
        await wait_api(
            self.deps,
            self._node_id(),
            version=self.to_version,
            timeout_s=self.deps.timing.upgrade_ready_s,
            need_ready=True,
        )

    async def s_poll(self) -> None:
        report = await poll_node(self.deps, self._node_id(), mark=False)
        if report.mismatched:
            raise permanent("drift_after_upgrade", f"{report.mismatched} users")
        await self.ctx.log(f"full poll ok: {report.users_on_node} users on the node, no drift")

    async def s_canary(self, minutes: int) -> None:
        deps = self.deps
        end = deps.now() + minutes * 60
        while deps.now() < end:
            await deps.sleep(min(deps.timing.canary_tick_s, max(end - deps.now(), 0)))
            await wait_api(deps, self._node_id(), version=self.to_version, timeout_s=0)
        await self.ctx.log(f"canary wait of {minutes} min passed")

    async def s_finish(self) -> None:
        deps, node_id, now = self.deps, self._node_id(), self.deps.now()
        async with write_tx(deps.sessionmaker) as session:
            await session.execute(
                update(Node)
                .where(Node.id == node_id)
                .values(maintenance_until=None, updated_at=now)
            )
        await self._advance()
        await self.ctx.log(f"node upgraded to {self.to_version}")

    # -- failure paths ---------------------------------------------------------------------------

    async def revert(self, reason: str) -> None:
        """First failure after ``activate``: back to the old version, then halt (or mark error)."""
        deps, ctx = self.deps, self.ctx
        old = self.old_version
        final = reason
        if old is not None and self.prep is not None:
            try:
                async with open_ssh(deps, self.prep) as ssh:
                    await ssh.activate(old)
                await wait_api(
                    deps, self._node_id(), version=old, timeout_s=deps.timing.upgrade_health_s
                )
                await ctx.log(f"rolled back to {old}")
            except JobLeaseLost:
                raise
            except Exception as exc:
                err = translate(exc)
                await ctx.log("rollback to the old version failed")
                final = "rollback_failed: " + (str(err).split(":", 1)[0] if err else "unexpected")
                await set_node_status(
                    deps, self._node_id(), "error", expect=frozenset({"active"}), reason=final[:80]
                )
        elif old is None:
            await set_node_status(
                deps, self._node_id(), "error", expect=frozenset({"active"}), reason=reason[:80]
            )
        await self.give_up(final)

    async def give_up(self, reason: str) -> None:
        """Clear the maintenance window and halt the rollout (idempotent)."""
        deps, node_id, now = self.deps, self._node_id(), self.deps.now()
        rollout_id = self.rollout_id

        async def write(session: AsyncSession) -> None:
            await node_ops.set_maintenance(session, node_id, None, now=now)
            if rollout_id is not None:
                await rollouts.halt(
                    session,
                    rollout_id,
                    node_id,
                    reason,
                    now=now,
                    actor="worker",
                    recipients=deps.recipients,
                )

        await db_write(deps, write)
