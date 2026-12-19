"""``node.config`` (design 10.4 "Config change") and the config push it shares with key rotation.

The admin sees the masked diff in the UI and confirms it with the diff token (stale diffs are
refused there and again here: the job carries the sha of the config it was confirmed for)::

    gate         node is ``active`` and ours; the config rendered NOW has the confirmed sha
    maintenance  ``maintenance_until = now + 10 min``
    put-config   the new root file (the helper keeps the old one as ``.prev``)
    restart      ``restart`` (drops connections for a few seconds)
    health       ``/v1/health`` answers
    firewall     ``apply-firewall`` when the mirrors changed
    finish       maintenance off, the applied config is remembered (masked) for the next diff

A failed restart or health check runs ``rollback-config`` (the helper restores ``.prev`` and
restarts), waits for the node, and fails the job with ``config_failed_rolled_back``. If the node
already held exactly this config, nothing is restarted. A transient SSH failure is never treated as
a bad config: the job is retried and resumes at the same step.
"""

from __future__ import annotations

from typing import Final

from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.models import Node
from mtpanel.domain import node_ops
from mtpanel.domain.node_ops import NodeAction
from mtpanel.provision_flows.common import (
    Prepared,
    RenderedNode,
    db_write,
    guarded,
    open_ssh,
    permanent,
    prepare,
    refuse,
    render_config,
    run_step,
    translate,
    wait_api,
)
from mtpanel.provision_flows.deps import FlowDeps
from mtpanel.worker.jobs_runner import (
    JobContext,
    JobHandler,
    JobLeaseLost,
    PermanentJobError,
    RetryableJobError,
    job_handler,
)

__all__ = ["CONFIG_STEPS", "make_config", "push_config", "record_applied"]

CONFIG_STEPS: Final = (
    "gate",
    "maintenance",
    "put-config",
    "restart",
    "health",
    "firewall",
    "finish",
)


async def set_maintenance(deps: FlowDeps, node_id: int, until: int | None) -> None:
    now = deps.now()
    await db_write(deps, lambda s: node_ops.set_maintenance(s, node_id, until, now=now))


async def record_applied(
    deps: FlowDeps, node_id: int, rendered: RenderedNode, *, helper_version: str | None = None
) -> None:
    """Remember the applied config (masked), clear the maintenance window."""
    now = deps.now()

    async def write(session: AsyncSession) -> None:
        await node_ops.store_rendered(
            session,
            node_id,
            root_text=rendered.config.root_toml,
            root_sha=rendered.config.root_sha,
            mirror_ips=rendered.mirror_ips,
            now=now,
            actor="worker",
        )
        await node_ops.set_maintenance(session, node_id, None, now=now)
        if helper_version:
            await session.execute(
                update(Node).where(Node.id == node_id).values(helper_version=helper_version[:32])
            )

    await db_write(deps, write)


async def push_config(
    deps: FlowDeps,
    ctx: JobContext,
    prep: Prepared,
    rendered: RenderedNode,
    *,
    failure_code: str,
) -> None:
    """The steps ``put-config``, ``restart``, ``health`` with the rollback of a bad config."""
    node_id = prep.node.id
    config = rendered.config
    changed = {"value": True}

    async def s_put() -> None:
        async with open_ssh(deps, prep) as ssh:
            result = await ssh.put_config(config.root_sha, config.root_toml.encode("utf-8"))
        changed["value"] = not result.unchanged
        if result.unchanged:
            await ctx.log("the node already holds this config; no restart")

    async def s_restart() -> None:
        if changed["value"]:
            async with open_ssh(deps, prep) as ssh:
                await ssh.restart()

    async def s_health() -> None:
        await wait_api(deps, node_id, version=None, timeout_s=deps.timing.restart_health_s)

    await run_step(ctx, "put-config", s_put)
    try:
        await run_step(ctx, "restart", s_restart)
        await run_step(ctx, "health", s_health)
    except JobLeaseLost:
        raise
    except Exception as exc:
        err = exc if isinstance(exc, PermanentJobError | RetryableJobError) else translate(exc)
        if isinstance(err, RetryableJobError) and not isinstance(exc, RetryableJobError):
            raise err from None  # a transient SSH failure: not a bad config
        if isinstance(exc, RetryableJobError):
            raise
        await _rollback(deps, ctx, prep)
        code = str(err).split(":", 1)[0] if err else type(exc).__name__
        raise permanent(failure_code, code) from None


async def _rollback(deps: FlowDeps, ctx: JobContext, prep: Prepared) -> None:
    try:
        async with open_ssh(deps, prep) as ssh:
            await ssh.rollback_config()
        await wait_api(deps, prep.node.id, version=None, timeout_s=deps.timing.restart_health_s)
        await ctx.log("config rolled back")
    except JobLeaseLost:
        raise
    except Exception:
        await ctx.log("rollback of the config failed")


def make_config(deps: FlowDeps) -> JobHandler:
    @job_handler(mutates_node=True, steps=CONFIG_STEPS)
    async def config(ctx: JobContext) -> None:
        async def body() -> None:
            prep = await prepare(deps, ctx.node_id, NodeAction.CONFIG)
            node = prep.node
            rendered = await render_config(deps, node)
            if rendered.config.root_sha != ctx.payload["config_sha"]:
                refuse("config_stale")

            async def s_gate() -> None:
                await ctx.log("config confirmed; applying in a maintenance window")

            async def s_maintenance() -> None:
                await set_maintenance(deps, node.id, deps.now() + deps.timing.maintenance_s)

            async def s_firewall() -> None:
                if not ctx.payload.get("mirrors_changed"):
                    return
                async with open_ssh(deps, prep) as ssh:
                    await ssh.apply_firewall(
                        node.listen_port, node.mirror_listen_port, rendered.mirror_ips
                    )

            async def s_finish() -> None:
                await record_applied(deps, node.id, rendered)
                await ctx.log("config applied")

            await run_step(ctx, "gate", s_gate)
            await run_step(ctx, "maintenance", s_maintenance)
            await push_config(deps, ctx, prep, rendered, failure_code="config_failed_rolled_back")
            await run_step(ctx, "firewall", s_firewall)
            await run_step(ctx, "finish", s_finish)

        async def on_failure(reason: str) -> None:
            if ctx.node_id is not None:
                await set_maintenance(deps, ctx.node_id, None)

        await guarded(ctx, body, on_failure=on_failure)

    return config
