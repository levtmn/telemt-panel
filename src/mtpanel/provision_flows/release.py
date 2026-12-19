"""``release.fetch`` and ``node.firewall``.

``release.fetch``
    Downloads and verifies ``telemt <version>`` for the architectures in use (``x86_64`` always,
    ``aarch64`` when a live node reported it) with :class:`~mtpanel.telemt.releases.ReleaseFetcher`
    and records the hashes. A version that is not in ``deploy/telemt-releases.lock`` fails with
    ``release_unlisted: <arch>:<sha>`` so the UI can show the hash for the admin's confirmation
    (:func:`~mtpanel.domain.node_ops.confirm_unlisted_release` queues the job again with
    ``allow_unlocked``). A hash that differs from the recorded one raises the
    ``release_hash_changed`` alert and fails permanently.
``node.firewall``
    Re-applies the nft rules (listen port, mirror port, mirror source IPs of the live mirror entry
    points). Used after the entry points changed without a config change.
"""

from __future__ import annotations

import json
from typing import Final

from sqlalchemy import select

from mtpanel.db.engine import read_session
from mtpanel.db.models import Node
from mtpanel.domain.node_ops import NodeAction
from mtpanel.domain.rollouts import KNOWN_ARCHES
from mtpanel.provision_flows.common import (
    ensure_release,
    guarded,
    open_ssh,
    prepare,
    render_config,
    run_step,
)
from mtpanel.provision_flows.deps import FlowDeps
from mtpanel.worker.jobs_runner import JobContext, JobHandler, job_handler

__all__ = ["FIREWALL_STEPS", "RELEASE_STEPS", "make_firewall", "make_release_fetch"]

RELEASE_STEPS: Final = ("fetch",)
FIREWALL_STEPS: Final = ("gate", "apply")


async def _arches_in_use(deps: FlowDeps) -> list[str]:
    arches = {"x86_64"}
    async with read_session(deps.sessionmaker) as session:
        rows = (
            await session.execute(
                select(Node.facts_json).where(Node.status.in_(("active", "paused", "error")))
            )
        ).scalars()
        for raw in rows:
            if not raw:
                continue
            try:
                data = json.loads(raw)
            except (ValueError, RecursionError):
                continue
            facts = data.get("facts") if isinstance(data, dict) else None
            arch = facts.get("arch") if isinstance(facts, dict) else None
            if arch in KNOWN_ARCHES:
                arches.add(str(arch))
    return sorted(arches)


def make_release_fetch(deps: FlowDeps) -> JobHandler:
    @job_handler(mutates_node=False, steps=RELEASE_STEPS)
    async def release_fetch(ctx: JobContext) -> None:
        async def body() -> None:
            version = str(ctx.payload["version"])
            allow = bool(ctx.payload.get("allow_unlocked"))

            async def s_fetch() -> None:
                for arch in await _arches_in_use(deps):
                    release = await ensure_release(deps, version, arch, allow_unlocked=allow)
                    await ctx.log(f"release {version} {arch}: {release.size} bytes verified")

            await run_step(ctx, "fetch", s_fetch)

        await guarded(ctx, body)

    return release_fetch


def make_firewall(deps: FlowDeps) -> JobHandler:
    @job_handler(mutates_node=True, steps=FIREWALL_STEPS)
    async def firewall(ctx: JobContext) -> None:
        async def body() -> None:
            prep = await prepare(deps, ctx.node_id, NodeAction.FIREWALL)
            node = prep.node
            rendered = await render_config(deps, node)  # validates the mirror entries too

            async def s_apply() -> None:
                async with open_ssh(deps, prep) as ssh:
                    await ssh.apply_firewall(
                        node.listen_port, node.mirror_listen_port, rendered.mirror_ips
                    )
                await ctx.log(f"firewall applied ({len(rendered.mirror_ips)} mirror IPs)")

            await run_step(ctx, "gate", _noop)
            await run_step(ctx, "apply", s_apply)

        await guarded(ctx, body)

    return firewall


async def _noop() -> None:
    return None
