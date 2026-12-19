"""``node.pause``, ``node.resume``, ``node.remove`` (design 10.4).

pause
    ``stop`` + ``disable``, then ``status = paused`` (the worker forgets the node's runtime state).
resume
    1. while telemt is stopped, ``put-access`` with a FRESH snapshot (users deleted, rejected or
       renewed during the pause are exactly what the node serves when it starts);
    2. upload the pinned binary when the node runs another version, ``enable`` and ``start`` (or
       ``activate <pinned>``, which starts it);
    3. health (and ``version == pinned``), a full poll, ``status = active``.
    A node that was only paused for observation (telemt still running) skips the snapshot: the
    reconciler repairs differences, and ``put-access`` is refused by the helper on a running telemt.
remove
    typed name confirmation (enforced when the job is queued), ``stop`` + ``disable`` for a node
    the panel installed, ``status = removed``, the entry points get ``retired_at``, the worker
    forgets the node. A host the panel never installed on (``new`` or a ``legacy`` layout) is not
    touched. If the node cannot be reached on the LAST attempt, it is removed from the registry
    anyway and the log says that telemt was not stopped (the node-side expiry timer remains the
    safety net).
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Final

from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.engine import read_session
from mtpanel.domain import node_ops
from mtpanel.domain.node_ops import NodeAction
from mtpanel.provision_flows.common import (
    PollReport,
    Prepared,
    build_access,
    db_write,
    ensure_release,
    file_chunks,
    gate,
    guarded,
    load_node,
    open_ssh,
    poll_node,
    prepare,
    read_facts,
    run_step,
    set_node_status,
    supported_arch,
    wait_api,
)
from mtpanel.provision_flows.deps import FlowDeps
from mtpanel.ssh.errors import SshError, Unreachable
from mtpanel.ssh.results import Facts
from mtpanel.worker.jobs_runner import JobContext, JobHandler, job_handler

__all__ = [
    "PAUSE_STEPS",
    "REMOVE_STEPS",
    "RESUME_STEPS",
    "make_pause",
    "make_remove",
    "make_resume",
]

PAUSE_STEPS: Final = ("gate", "stop", "disable", "finish")
RESUME_STEPS: Final = ("gate", "access", "binary", "enable", "start", "health", "poll", "finish")
REMOVE_STEPS: Final = ("gate", "stop", "disable", "finish")


def _forget(deps: FlowDeps, node_id: int) -> None:
    if deps.on_node_forgotten is not None:
        deps.on_node_forgotten(node_id)


def make_pause(deps: FlowDeps) -> JobHandler:
    @job_handler(mutates_node=True, steps=PAUSE_STEPS)
    async def pause(ctx: JobContext) -> None:
        async def body() -> None:
            prep = await prepare(deps, ctx.node_id, NodeAction.PAUSE)
            node_id = prep.node.id

            async def s_stop() -> None:
                async with open_ssh(deps, prep) as ssh:
                    if (await ssh.status()).active:
                        await ssh.stop()

            async def s_disable() -> None:
                async with open_ssh(deps, prep) as ssh:
                    await ssh.disable()

            async def s_finish() -> None:
                await set_node_status(
                    deps,
                    node_id,
                    "paused",
                    expect=frozenset({"active", "error"}),
                    reason="pause",
                )
                _forget(deps, node_id)
                await ctx.log("node status: paused")

            await run_step(ctx, "gate", _noop)
            await run_step(ctx, "stop", s_stop)
            await run_step(ctx, "disable", s_disable)
            await run_step(ctx, "finish", s_finish)

        await guarded(ctx, body)

    return pause


async def _noop() -> None:
    return None


def make_resume(deps: FlowDeps) -> JobHandler:
    @job_handler(mutates_node=True, steps=RESUME_STEPS)
    async def resume(ctx: JobContext) -> None:
        async def body() -> None:
            prep = await prepare(deps, ctx.node_id, NodeAction.RESUME)
            async with read_session(deps.sessionmaker) as session:
                pinned = await node_ops.pinned_version(session)
            flow = _Resume(deps, ctx, prep, pinned)

            await run_step(ctx, "gate", _noop)
            await run_step(ctx, "access", flow.s_access)
            await run_step(ctx, "binary", flow.s_binary)
            await run_step(ctx, "enable", flow.s_enable)
            await run_step(ctx, "start", flow.s_start)
            await run_step(ctx, "health", flow.s_health)
            await run_step(ctx, "poll", flow.s_poll)
            await run_step(ctx, "finish", flow.s_finish)

        await guarded(ctx, body)

    return resume


class _Resume:
    def __init__(self, deps: FlowDeps, ctx: JobContext, prep: Prepared, pinned: str | None) -> None:
        self.deps = deps
        self.ctx = ctx
        self.prep = prep
        self.pinned = pinned

    async def _facts(self) -> Facts:
        async with open_ssh(self.deps, self.prep) as ssh:
            return await read_facts(ssh)

    async def s_access(self) -> None:
        deps, node = self.deps, self.prep.node
        async with open_ssh(deps, self.prep) as ssh:
            if (await ssh.status()).active:
                await self.ctx.log("telemt is running (observation pause): no new snapshot")
                return
        access = await build_access(deps, node)
        async with open_ssh(deps, self.prep) as ssh:
            await ssh.put_access(access.sha, access.text.encode("utf-8"))
        await self.ctx.log(f"fresh access snapshot written ({len(access.rev_map)} users)")

    async def _needs_version(self) -> bool:
        if self.pinned is None:
            return False
        facts = await self._facts()
        return facts.current_version != self.pinned

    async def s_binary(self) -> None:
        if not await self._needs_version() or self.pinned is None:
            return
        facts = await self._facts()
        release = await ensure_release(self.deps, self.pinned, supported_arch(facts))
        async with open_ssh(self.deps, self.prep) as ssh:
            await ssh.put_binary(self.pinned, release.bin_sha256, file_chunks(release.path))

    async def s_enable(self) -> None:
        async with open_ssh(self.deps, self.prep) as ssh:
            await ssh.enable()

    async def s_start(self) -> None:
        async with open_ssh(self.deps, self.prep) as ssh:
            if await self._needs_version() and self.pinned is not None:
                await ssh.activate(self.pinned)  # starts (restarts) telemt on the pinned version
            elif not (await ssh.status()).active:
                await ssh.start()

    async def s_health(self) -> None:
        state = await wait_api(
            self.deps,
            self.prep.node.id,
            version=self.pinned,
            timeout_s=self.deps.timing.install_health_s,
        )
        await self.ctx.log(f"telemt {state.version} answers")

    async def s_poll(self) -> None:
        report: PollReport = await poll_node(self.deps, self.prep.node.id, mark=True)
        await self.ctx.log(
            f"full poll: {report.users_on_node} users on the node, {report.marked} marked applied"
        )

    async def s_finish(self) -> None:
        await set_node_status(
            self.deps,
            self.prep.node.id,
            "active",
            expect=frozenset({"paused"}),
            reason="resume",
        )
        await self.ctx.log("node status: active")


def make_remove(deps: FlowDeps) -> JobHandler:
    @job_handler(mutates_node=True, steps=REMOVE_STEPS)
    async def remove(ctx: JobContext) -> None:
        async def body() -> None:
            node = await load_node(deps, ctx.node_id)
            gate(node, NodeAction.REMOVE)
            node_id = node.id
            ours = (
                node.layout == "managed"
                and node.status in ("active", "error", "paused")
                and node.ssh_key_id is not None
                and bool(node.ssh_host_key)
            )
            prep: Prepared | None = None
            if ours:
                prep = await prepare(deps, node_id, NodeAction.REMOVE)
            skipped = {"value": False}

            async def unreachable_ok(
                fn_name: str, coro_factory: Callable[[], Awaitable[None]]
            ) -> None:
                try:
                    await coro_factory()
                except SshError as exc:
                    last = ctx.attempt >= ctx.max_attempts
                    if isinstance(exc, Unreachable) and last:
                        skipped["value"] = True
                        await ctx.log(f"{fn_name}: node unreachable on the last attempt")
                        return
                    raise

            async def s_stop() -> None:
                if prep is None or skipped["value"]:
                    return

                async def do() -> None:
                    assert prep is not None  # noqa: S101
                    async with open_ssh(deps, prep) as ssh:
                        if (await ssh.status()).active:
                            await ssh.stop()

                await unreachable_ok("stop", do)

            async def s_disable() -> None:
                if prep is None or skipped["value"]:
                    return

                async def do() -> None:
                    assert prep is not None  # noqa: S101
                    async with open_ssh(deps, prep) as ssh:
                        await ssh.disable()

                await unreachable_ok("disable", do)

            async def s_finish() -> None:
                now = deps.now()

                async def write(session: AsyncSession) -> None:
                    await node_ops.set_status(
                        session,
                        node_id,
                        "removed",
                        actor="worker",
                        now=now,
                        expect=frozenset({"new", "error", "paused", "active"}),
                        reason="remove",
                    )
                    await node_ops.retire_entry_points(session, node_id, actor="worker", now=now)
                    await node_ops.set_maintenance(session, node_id, None, now=now)
                    await node_ops.put_json_setting(
                        session,
                        f"{node_ops.RENDERED_KEY_PREFIX}{node_id}",
                        None,
                        now=now,
                        actor="worker",
                    )

                await db_write(deps, write)
                _forget(deps, node_id)
                suffix = " (telemt was NOT stopped)" if skipped["value"] else ""
                await ctx.log("node status: removed" + suffix)

            await run_step(ctx, "gate", _noop)
            await run_step(ctx, "stop", s_stop)
            await run_step(ctx, "disable", s_disable)
            await run_step(ctx, "finish", s_finish)

        await guarded(ctx, body)

    return remove
