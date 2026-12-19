"""``node.check``: ask the helper for facts and store what the UI needs (design 10.4 step 4).

Read-only: it runs inside the 23:30-00:30 window and in the restore safe mode. It stores the
helper version, the architecture, free disk space, the versions on the node and whether an active
ufw/firewalld blocks the proxy ports (the install refuses on that with ``firewall_blocks_ports``).
A helper older than the one this panel ships does **not** fail the job: it succeeds with the
``bootstrap_outdated`` result (a log line, and ``facts_json.check.bootstrap_outdated``) and the
card shows the bootstrap command again. For a ``legacy`` node the check also reads the node's
config once and keeps the adoption prefill (never the config text, never the ``auth_header``).
"""

from __future__ import annotations

import json
from typing import Any, Final

from sqlalchemy import func, select

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import EntryPoint
from mtpanel.domain import node_ops
from mtpanel.domain.audit import mask_secrets
from mtpanel.domain.node_ops import NodeAction
from mtpanel.provision_flows.common import (
    guarded,
    open_ssh,
    prepare,
    read_facts,
    required_helper,
    run_step,
)
from mtpanel.provision_flows.deps import FlowDeps
from mtpanel.ssh.errors import RemoteRefused
from mtpanel.worker.jobs_runner import JobContext, JobHandler, job_handler

__all__ = ["CHECK_STEPS", "make_check"]

CHECK_STEPS: Final = ("facts", "store")
_FACTS_MAX_BYTES: Final = 64 * 1024


def make_check(deps: FlowDeps) -> JobHandler:
    @job_handler(mutates_node=False, steps=CHECK_STEPS)
    async def check(ctx: JobContext) -> None:
        async def body() -> None:
            prep = await prepare(deps, ctx.node_id, NodeAction.CHECK)
            node = prep.node
            state: dict[str, Any] = {}

            async def s_facts() -> None:
                async with open_ssh(deps, prep) as ssh:
                    facts = await read_facts(ssh)
                    state["facts"] = facts
                    if node.layout == "legacy":
                        try:
                            state["config"] = (await ssh.read_config()).text
                        except RemoteRefused:
                            state["config"] = None

            await run_step(ctx, "facts", s_facts)
            facts = state.get("facts")
            if facts is None:  # resumed after the facts step: ask again (cheap, read-only)
                async with open_ssh(deps, prep) as ssh:
                    facts = await read_facts(ssh)

            required = required_helper(deps)
            outdated = node_ops.version_lt(facts.helper_version, required)
            async with read_session(deps.sessionmaker) as session:
                mirrors = await session.scalar(
                    select(func.count())
                    .select_from(EntryPoint)
                    .where(
                        EntryPoint.node_id == node.id,
                        EntryPoint.kind == "mirror",
                        EntryPoint.retired_at.is_(None),
                    )
                )
            ports = [node.listen_port] + ([node.mirror_listen_port] if mirrors else [])
            blocked = node_ops.firewall_blockers(facts.firewall, ports)
            summary: dict[str, Any] = {
                "helper_version": facts.helper_version,
                "required_helper_version": required,
                "bootstrap_outdated": outdated,
                "firewall_blocked_ports": blocked,
                "arch": facts.arch,
                "layout": facts.layout,
                "current_version": facts.current_version,
                "installed_versions": list(facts.installed_versions),
                "disk_free_bytes": facts.raw.get("disk_free_bytes"),
            }
            payload: dict[str, Any] = {"at": deps.now(), "check": summary}
            raw = mask_secrets(facts.raw)
            if len(json.dumps(raw)) <= _FACTS_MAX_BYTES:
                payload["facts"] = raw
            text = json.dumps(payload, separators=(",", ":"), sort_keys=True, default=str)
            config = state.get("config")
            prefill = node_ops.adoption_prefill(config) if isinstance(config, str) else None
            now = deps.now()

            async def s_store() -> None:
                async with write_tx(deps.sessionmaker) as session:
                    await node_ops.store_check(
                        session,
                        node.id,
                        facts_json=text,
                        helper_version=facts.helper_version,
                        now=now,
                    )
                    if prefill is not None:
                        await node_ops.store_adoption(
                            session, node.id, prefill, now=now, actor="worker"
                        )

            await run_step(ctx, "store", s_store)
            if outdated:
                await ctx.log(
                    f"result: bootstrap_outdated required={required} found={facts.helper_version}"
                )
            if blocked:
                await ctx.log("result: firewall_blocks_ports " + ",".join(str(p) for p in blocked))
            if not outdated and not blocked:
                await ctx.log("result: ok")

        await guarded(ctx, body)

    return check
