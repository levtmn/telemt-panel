"""The provisioning flows: durable, resumable job handlers for the nodes (design 10.4, M6).

One module per flow; :func:`build_handlers` returns the registry the worker gives to
:class:`~mtpanel.worker.jobs_runner.JobRunner`::

    deps = FlowDeps(sessionmaker=sm, clock=clock, box=box, settings=settings, pool=ssh_pool,
                    clients=node_client_pool, fetcher=ReleaseFetcher(...),
                    on_node_forgotten=...)
    runner = JobRunner(sm, clock, build_handlers(deps), worker_id, state=state, runtime=runtime)

See ``docs/operations/node-bootstrap.md`` for the wiring and for what each flow does.
"""

from __future__ import annotations

from collections.abc import Mapping

from mtpanel.db.enums import JobKind
from mtpanel.provision_flows.check import make_check
from mtpanel.provision_flows.config import make_config
from mtpanel.provision_flows.deps import FlowDeps, Timing
from mtpanel.provision_flows.install import make_install
from mtpanel.provision_flows.lifecycle import make_pause, make_remove, make_resume
from mtpanel.provision_flows.release import make_firewall, make_release_fetch
from mtpanel.provision_flows.rotate import make_rotate
from mtpanel.provision_flows.upgrade import make_upgrade
from mtpanel.worker.jobs_runner import JobHandler

__all__ = ["FlowDeps", "Timing", "build_handlers"]


def build_handlers(deps: FlowDeps) -> Mapping[str, JobHandler]:
    """Every kind of :class:`~mtpanel.db.enums.JobKind` mapped to its handler."""
    return {
        JobKind.NODE_CHECK.value: make_check(deps),
        JobKind.NODE_INSTALL.value: make_install(deps),
        JobKind.NODE_UPGRADE.value: make_upgrade(deps),
        JobKind.NODE_CONFIG.value: make_config(deps),
        JobKind.NODE_FIREWALL.value: make_firewall(deps),
        JobKind.NODE_PAUSE.value: make_pause(deps),
        JobKind.NODE_RESUME.value: make_resume(deps),
        JobKind.NODE_REMOVE.value: make_remove(deps),
        JobKind.NODE_ROTATE_AUTH.value: make_rotate(deps),
        JobKind.RELEASE_FETCH.value: make_release_fetch(deps),
    }
