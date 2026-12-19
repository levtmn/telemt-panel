"""``node.install``: bring a host to a running, pinned-version telemt (design 10.4), also adoption.

Steps, in order (each is skipped when an earlier run completed it; a step that was not marked is
checked and redone)::

    check          gate, helper version, architecture, firewall, (adoption: unknown users);
                   the node becomes ``provisioning``
    release        the verified binary of the pinned version is on the control VM
    put-binary     upload it (the helper verifies the sha256)
    stop           stop telemt when it runs (``put-access`` needs it stopped)
    put-config     the rendered root ``telemt.toml``
    put-access     the snapshot of the desired state; the ``user -> rev`` map goes to the payload
    install-unit   unit files, timer, lock file
    apply-firewall nft rules for the proxy and mirror listeners
    activate       ``current`` -> the version, ``enable``
    health         ``/v1/health`` within 90 s and ``version == pinned``
    poll           full poll: ``applied_rev = rev`` only where the node matches the snapshot
    finish         ``status = active``

Everything that comes from the database is validated and rendered before the first SSH byte
(:func:`~mtpanel.provision_flows.common.prepare`, :func:`render_config`, :func:`build_access`), so a
hostile field fails the job without any traffic. On a permanent failure (or the last retry) a node
that is ``provisioning`` becomes ``error``; a refusal in ``check`` leaves the node as it was.

Modes. The install never changes ``nodes.mode``: a node in ``observe`` stays ``observe`` (the
switch to ``managed`` is the separate M3 flow and its gate).

Adoption of a ``legacy`` node (design 12.2) is the same job. It additionally refuses when the node
serves users the panel does not know (``unknown_users_present``: automation never deletes users it
cannot account for), always writes the complete snapshot (``enable_users`` is forced), and at
the end sets ``layout = managed``. The legacy binary and unit are replaced; telemt is stopped
once and started once.
"""

from __future__ import annotations

from typing import Any, Final

from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.engine import read_session
from mtpanel.db.models import Node
from mtpanel.domain import node_ops
from mtpanel.domain.node_ops import NodeAction
from mtpanel.domain.node_render import RenderedAccess
from mtpanel.provision_flows.common import (
    PollReport,
    Prepared,
    RenderedNode,
    build_access,
    db_write,
    ensure_release,
    file_chunks,
    guarded,
    open_ssh,
    permanent,
    poll_node,
    prepare,
    read_facts,
    refuse,
    render_config,
    required_helper,
    run_step,
    set_node_status,
    supported_arch,
    translate,
    wait_api,
)
from mtpanel.provision_flows.deps import FlowDeps
from mtpanel.ssh.results import Facts
from mtpanel.worker.jobs_runner import JobContext, JobHandler, job_handler

__all__ = ["INSTALL_STEPS", "make_install"]

INSTALL_STEPS: Final = (
    "check",
    "release",
    "put-binary",
    "stop",
    "put-config",
    "put-access",
    "install-unit",
    "apply-firewall",
    "activate",
    "health",
    "poll",
    "finish",
)
_FAILABLE_FROM: Final = frozenset({"provisioning"})


def _rev_map(payload: Any) -> dict[int, int]:
    raw = payload.get("snapshot_revs") if hasattr(payload, "get") else None
    if not isinstance(raw, dict):
        return {}
    return {int(k): int(v) for k, v in raw.items()}


def make_install(deps: FlowDeps) -> JobHandler:
    @job_handler(mutates_node=True, steps=INSTALL_STEPS)
    async def install(ctx: JobContext) -> None:
        async def on_failure(reason: str) -> None:
            if await set_node_status(
                deps, _node_id(ctx), "error", expect=_FAILABLE_FROM, reason=reason[:80]
            ):
                await ctx.log("node status: error")

        async def body() -> None:
            payload = ctx.payload
            pinned = payload.get("pinned_version") or await _settings_pinned(deps)
            if pinned is None:
                refuse("no_pinned_version")
            prep = await prepare(
                deps, ctx.node_id, NodeAction.INSTALL, extra_statuses=frozenset({"provisioning"})
            )
            node = prep.node
            adoption = node.layout == "legacy"
            if node.status == "active" and not adoption:
                refuse("status_not_allowed", f"{node.status}/{node.layout}")
            enable_users = bool(payload.get("enable_users"))
            if adoption and not enable_users:
                refuse("adoption_requires_users")
            rendered = await render_config(deps, node)  # validates the node fields
            run = _Run(deps, ctx, prep, pinned, adoption, enable_users, rendered)

            await run_step(ctx, "check", run.s_check)
            await run_step(ctx, "release", run.s_release)
            await run_step(ctx, "put-binary", run.s_put_binary)
            await run_step(ctx, "stop", run.s_stop)
            await run_step(ctx, "put-config", run.s_put_config)
            await run_step(ctx, "put-access", run.s_put_access)
            await run_step(ctx, "install-unit", run.s_install_unit)
            await run_step(ctx, "apply-firewall", run.s_firewall)
            await run_step(ctx, "activate", run.s_activate)
            await run_step(ctx, "health", run.s_health)
            await run_step(ctx, "poll", run.s_poll)
            await run_step(ctx, "finish", run.s_finish)

        await guarded(ctx, body, on_failure=on_failure)

    return install


def _node_id(ctx: JobContext) -> int:
    if ctx.node_id is None:
        raise permanent("node_not_found")
    return ctx.node_id


async def _settings_pinned(deps: FlowDeps) -> str | None:
    async with read_session(deps.sessionmaker) as session:
        return await node_ops.pinned_version(session)


class _Run:
    """The state of one run of the install (rebuilt from scratch after a restart)."""

    def __init__(
        self,
        deps: FlowDeps,
        ctx: JobContext,
        prep: Prepared,
        version: str,
        adoption: bool,
        enable_users: bool,
        rendered: RenderedNode,
    ) -> None:
        self.deps = deps
        self.ctx = ctx
        self.prep = prep
        self.node: Node = prep.node
        self.version = version
        self.adoption = adoption
        self.enable_users = enable_users
        self.rendered = rendered
        self._facts: Facts | None = None
        self._access: RenderedAccess | None = None

    # -- lazily rebuilt inputs ---------------------------------------------------------------

    async def facts(self, *, fresh: bool = False) -> Facts:
        if self._facts is None or fresh:
            async with open_ssh(self.deps, self.prep) as ssh:
                self._facts = await read_facts(ssh)
        return self._facts

    # -- steps -------------------------------------------------------------------------------

    async def s_check(self) -> None:
        deps, node = self.deps, self.node
        facts = await self.facts(fresh=True)
        required = required_helper(deps)
        if node_ops.version_lt(facts.helper_version, required):
            refuse("bootstrap_outdated", f"{facts.helper_version}<{required}")
        supported_arch(facts)
        ports = [node.listen_port] + ([node.mirror_listen_port] if self.rendered.mirror_ips else [])
        blocked = node_ops.firewall_blockers(facts.firewall, ports)
        if blocked:
            refuse("firewall_blocks_ports", ",".join(str(p) for p in blocked))
        if self.adoption:
            report = await self._adoption_poll()
            if report.unknown:
                refuse("unknown_users_present", str(len(report.unknown)))
        await set_node_status(
            deps,
            node.id,
            "provisioning",
            expect=frozenset({"new", "error", "active", "provisioning"}),
            reason="install",
        )
        await self.ctx.log(
            f"check ok: helper {facts.helper_version}, arch {facts.arch}, version {self.version}"
            + (", adoption" if self.adoption else "")
        )

    async def _adoption_poll(self) -> PollReport:
        try:
            return await poll_node(self.deps, self.node.id, mark=False)
        except Exception as exc:
            err = translate(exc)
            if err is not None:
                raise permanent("adoption_needs_api", str(err).split(":", 1)[0]) from None
            raise

    async def s_release(self) -> None:
        facts = await self.facts()
        release = await ensure_release(self.deps, self.version, supported_arch(facts))
        await self.ctx.log(f"release {self.version} ready ({release.size} bytes)")

    async def s_put_binary(self) -> None:
        facts = await self.facts()
        release = await ensure_release(self.deps, self.version, supported_arch(facts))
        async with open_ssh(self.deps, self.prep) as ssh:
            await ssh.put_binary(self.version, release.bin_sha256, file_chunks(release.path))

    async def s_stop(self) -> None:
        async with open_ssh(self.deps, self.prep) as ssh:
            if (await ssh.status()).active:
                await ssh.stop()

    async def s_put_config(self) -> None:
        config = self.rendered.config
        async with open_ssh(self.deps, self.prep) as ssh:
            await ssh.put_config(config.root_sha, config.root_toml.encode("utf-8"))

    async def s_put_access(self) -> None:
        access = await build_access(self.deps, self.node, only_system=not self.enable_users)
        self._access = access
        await self.ctx.update_payload(snapshot_revs={str(k): v for k, v in access.rev_map.items()})
        async with open_ssh(self.deps, self.prep) as ssh:
            if (await ssh.status()).active:  # a restart race: put-access needs telemt stopped
                await ssh.stop()
            await ssh.put_access(access.sha, access.text.encode("utf-8"))

    async def s_install_unit(self) -> None:
        async with open_ssh(self.deps, self.prep) as ssh:
            result = await ssh.install_unit()
        await self.ctx.log(
            f"units written: {len(result.written)}, legacy unit: {result.legacy_renamed}"
        )

    async def s_firewall(self) -> None:
        node = self.node
        async with open_ssh(self.deps, self.prep) as ssh:
            await ssh.apply_firewall(
                node.listen_port, node.mirror_listen_port, self.rendered.mirror_ips
            )

    async def s_activate(self) -> None:
        async with open_ssh(self.deps, self.prep) as ssh:
            facts = await ssh.facts()
            unit_state = facts.telemt_unit.get("active_state")
            if facts.current_version != self.version or unit_state != "active":
                result = await ssh.activate(self.version)
                if result.pruned:
                    await self.ctx.log("versions pruned by the helper: " + ",".join(result.pruned))
            await ssh.enable()

    async def s_health(self) -> None:
        state = await wait_api(
            self.deps,
            self.node.id,
            version=self.version,
            timeout_s=self.deps.timing.install_health_s,
        )
        await self.ctx.log(f"telemt {state.version} answers")

    async def s_poll(self) -> None:
        rev_map = _rev_map(self.ctx.payload)
        report = await poll_node(self.deps, self.node.id, rev_map=rev_map, mark=True)
        await self.ctx.log(
            f"full poll: {report.users_on_node} users on the node, {report.marked} marked applied, "
            f"{report.stale} changed since the snapshot"
        )

    async def s_finish(self) -> None:
        deps, node = self.deps, self.node
        facts = await self.facts(fresh=True)
        rendered = self.rendered
        now = deps.now()

        async def write(session: AsyncSession) -> None:
            await session.execute(
                update(Node)
                .where(Node.id == node.id)
                .values(
                    layout="managed",
                    helper_version=facts.helper_version[:32],
                    maintenance_until=None,
                    updated_at=now,
                )
            )
            await node_ops.store_rendered(
                session,
                node.id,
                root_text=rendered.config.root_toml,
                root_sha=rendered.config.root_sha,
                mirror_ips=rendered.mirror_ips,
                now=now,
                actor="worker",
            )
            await node_ops.set_status(
                session,
                node.id,
                "active",
                actor="worker",
                now=now,
                expect=frozenset({"provisioning"}),
                reason="install_done",
            )

        await db_write(deps, write)
        await self.ctx.log("node status: active")
