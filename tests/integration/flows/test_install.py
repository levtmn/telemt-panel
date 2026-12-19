"""``node.install`` end to end over the fake helper and the fake telemt."""

from __future__ import annotations

from mtpanel.db.enums import JobStatus
from tests.integration.flows.conftest import OLD_VERSION, FlowsEnv


async def install_ready(env: FlowsEnv, name: str = "n1", **kw: object) -> int:
    await env.add_users()
    handle = await env.add_node(name, index=1, **kw)  # type: ignore[arg-type]
    env.serve_release(OLD_VERSION)
    await env.pin(OLD_VERSION)
    from mtpanel.domain import node_ops

    async with __import__("mtpanel.db.engine", fromlist=["write_tx"]).write_tx(env.sm) as s:
        job_id = await node_ops.enqueue_install(
            s, handle.id, box=env.box, actor="admin:1", now=env.clock.now()
        )
    return int(job_id)


async def test_clean_host_becomes_a_working_node(flows: FlowsEnv) -> None:
    job_id = await install_ready(flows)
    started = flows.clock.now()
    await flows.run_jobs()
    job = await flows.job(job_id)
    assert job.status == JobStatus.SUCCEEDED.value, (job.last_error, job.log)
    node = await flows.node_row("n1")
    assert node.status == "active"
    assert node.mode == "observe"
    assert flows.clock.now() - started < 600
    print(flows.nodes["n1"].verbs())
