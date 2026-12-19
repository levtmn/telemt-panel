"""``node.rotate_auth``: switch the node's API ``auth_header`` to the stored new key (design 10.4).

The enqueue step (:func:`mtpanel.domain.node_ops.begin_rotation`) stored the NEW key in
``api_auth_enc`` and moved the old one to ``api_auth_prev_enc``. The telemt client answers a 401
with the previous key, so the panel keeps working while the node still runs the old config::

    gate         node is ``active`` and ours
    maintenance  ``maintenance_until = now + 10 min``
    put-config   the root file rendered with the new key
    restart      the node now answers to the new key only
    health       a request with the new key succeeds (the client falls back to the old key until
                 the restart is done)
    finish       the previous key is cleared once the pooled client confirmed the new one

A bad config rolls back like ``node.config``; the previous key stays stored (the node runs it
again). If the pool could not confirm the new key in ``finish``, the full poller does it on its
next round (it calls the same confirmation).
"""

from __future__ import annotations

from typing import Final

from mtpanel.domain.node_ops import NodeAction
from mtpanel.provision_flows.common import (
    db_write,
    guarded,
    prepare,
    refuse,
    render_config,
    run_step,
)
from mtpanel.provision_flows.config import push_config, record_applied, set_maintenance
from mtpanel.provision_flows.deps import FlowDeps
from mtpanel.worker.jobs_runner import JobContext, JobHandler, job_handler

__all__ = ["ROTATE_STEPS", "make_rotate"]

ROTATE_STEPS: Final = ("gate", "maintenance", "put-config", "restart", "health", "finish")


def make_rotate(deps: FlowDeps) -> JobHandler:
    @job_handler(mutates_node=True, steps=ROTATE_STEPS)
    async def rotate(ctx: JobContext) -> None:
        async def body() -> None:
            prep = await prepare(deps, ctx.node_id, NodeAction.ROTATE_AUTH)
            node = prep.node
            if node.api_auth_enc is None:
                refuse("api_auth_missing")
            rendered = await render_config(deps, node)

            async def s_gate() -> None:
                await ctx.log("rotating the API key")

            async def s_maintenance() -> None:
                await set_maintenance(deps, node.id, deps.now() + deps.timing.maintenance_s)

            async def s_finish() -> None:
                now = deps.now()
                confirmed = await db_write(
                    deps, lambda s: deps.clients.promote_auth_if_confirmed(node.id, s, now=now)
                )
                await record_applied(deps, node.id, rendered)
                await ctx.log(
                    "the new API key is confirmed; the previous one was dropped"
                    if confirmed
                    else "the poller will drop the previous API key after its next poll"
                )

            await run_step(ctx, "gate", s_gate)
            await run_step(ctx, "maintenance", s_maintenance)
            await push_config(deps, ctx, prep, rendered, failure_code="rotation_failed_rolled_back")
            await run_step(ctx, "finish", s_finish)

        async def on_failure(reason: str) -> None:
            if ctx.node_id is not None:
                await set_maintenance(deps, ctx.node_id, None)

        await guarded(ctx, body, on_failure=on_failure)

    return rotate
