"""In-memory state shared by the worker's loops (design 1.3).

Everything here is deliberately volatile: the database holds what must survive a restart, this
module holds what only matters while the process lives (the latest facts the rule engine looks at,
and the loop heartbeats). A value of ``None`` always means "not known yet", never "false".

The pollers write, the alerting loop reads. All of it runs on one asyncio event loop, so plain
attribute assignment is safe and no locking is needed; never share this object with a thread.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(slots=True)
class NodeRuntime:
    """What the pollers learned about one node that is not stored in the database.

    ``ready`` is ``/v1/health/ready`` of the last fast poll. ``ssh_reachable`` is the TCP connect
    to ``awg_ip:ssh_port`` that is made only while the API does not answer (``None``: not
    tested, and reset to ``None`` as soon as the API answers again). ``connections`` is the sum
    of the users' ``current_connections`` of the last full poll. ``censorship_domains`` are the
    node's configured fake-TLS domains (lower case; refreshed hourly). ``mirror_ips_seen`` are
    the ``mirror_source_ip`` values of registered mirrors that appeared among the node's active
    IPs in the last fast poll (``None``: that poll failed). ``tick`` is the minute of the last
    fast poll that was processed. ``api_read_only`` is ``/v1/health`` ``read_only`` of the last
    successful fast poll (``None``: not known) and ``api_read_only_at`` the tick that saw it.
    """

    node_id: int
    ready: bool | None = None
    ssh_reachable: bool | None = None
    connections: int | None = None
    censorship_domains: frozenset[str] | None = None
    mirror_ips_seen: frozenset[str] | None = frozenset()
    tick: int | None = None
    api_read_only: bool | None = None
    api_read_only_at: int | None = None


@dataclass(slots=True)
class WorkerState:
    """The worker's shared volatile state: per-node runtime facts and loop heartbeats."""

    nodes: dict[int, NodeRuntime] = field(default_factory=dict)
    heartbeats: dict[str, int] = field(default_factory=dict)

    def node(self, node_id: int) -> NodeRuntime:
        """The runtime record of ``node_id`` (created empty on first use)."""
        runtime = self.nodes.get(node_id)
        if runtime is None:
            runtime = self.nodes[node_id] = NodeRuntime(node_id)
        return runtime

    def forget_node(self, node_id: int) -> None:
        """Drop everything known about a node that was paused or removed."""
        self.nodes.pop(node_id, None)

    def beat(self, loop: str, now: int) -> None:
        """Record that ``loop`` made progress at ``now`` (epoch seconds)."""
        self.heartbeats[loop] = now

    def stale_loops(self, now: int, max_age_s: dict[str, int]) -> list[str]:
        """Loops whose last heartbeat is older than their allowance (or that never beat).

        ``max_age_s`` maps loop name to the longest acceptable silence; a loop without an entry
        is not judged. The result is sorted, so it is stable in logs and tests.
        """
        stale = [
            name
            for name, allowed in max_age_s.items()
            if (last := self.heartbeats.get(name)) is None or now - last > allowed
        ]
        return sorted(stale)
