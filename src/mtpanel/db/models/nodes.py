"""Nodes, entry points, sync state, releases, rollouts and jobs (design section 4.3)."""

from __future__ import annotations

from sqlalchemy import CheckConstraint, ForeignKey, Index, text
from sqlalchemy.orm import Mapped, mapped_column

from mtpanel.db.base import Base
from mtpanel.db.enums import (
    EntryKind,
    JobStatus,
    NodeLayout,
    NodeMode,
    NodeStatus,
    RolloutState,
    check_in,
    sql_list,
)


class SshKey(Base):
    """An SSH key pair used to provision nodes; the private half is AES-GCM encrypted."""

    __tablename__ = "ssh_keys"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(unique=True)
    public_key: Mapped[str]
    private_key_enc: Mapped[bytes]
    created_at: Mapped[int]
    retired_at: Mapped[int | None]


class Node(Base):
    """A telemt host reachable over AmneziaWG.

    The "observed" columns (``facts_json``, versions, revisions, poll bookkeeping) are written
    by the worker's pollers; the rest is desired configuration. ``ssh_host_key`` is pasted
    from the bootstrap output and never learned on first use. ``last_poll_error`` is stored
    redacted.
    """

    __tablename__ = "nodes"
    __table_args__ = (
        CheckConstraint(check_in("status", NodeStatus), name="status"),
        CheckConstraint(check_in("mode", NodeMode), name="mode"),
        CheckConstraint(check_in("layout", NodeLayout), name="layout"),
        # A name and an AWG address are unique among live nodes only: a retired (``removed``) node
        # frees both (migration 0009).
        Index(
            "ux_nodes_name_live",
            "name",
            unique=True,
            sqlite_where=text("status != 'removed'"),
        ),
        Index(
            "ux_nodes_awg_ip_live",
            "awg_ip",
            unique=True,
            sqlite_where=text("status != 'removed'"),
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str]
    status: Mapped[str]
    mode: Mapped[str] = mapped_column(server_default="observe")
    layout: Mapped[str] = mapped_column(server_default="managed")
    public_ipv4: Mapped[str]
    public_ipv6: Mapped[str | None]
    awg_ip: Mapped[str]
    api_port: Mapped[int] = mapped_column(server_default=text("9091"))
    api_auth_enc: Mapped[bytes | None]
    api_auth_prev_enc: Mapped[bytes | None]
    ssh_port: Mapped[int] = mapped_column(server_default=text("22"))
    ssh_user: Mapped[str] = mapped_column(server_default="mtpanel")
    ssh_key_id: Mapped[int | None] = mapped_column(ForeignKey("ssh_keys.id"))
    ssh_host_key: Mapped[str | None]
    listen_port: Mapped[int] = mapped_column(server_default=text("443"))
    mirror_listen_port: Mapped[int] = mapped_column(server_default=text("8443"))
    tls_domain: Mapped[str]
    client_mss: Mapped[str | None]
    use_middle_proxy: Mapped[bool] = mapped_column(server_default=text("1"))
    max_connections: Mapped[int] = mapped_column(server_default=text("50000"))
    facts_json: Mapped[str | None]
    helper_version: Mapped[str | None]
    telemt_version: Mapped[str | None]
    rendered_config_sha: Mapped[str | None]
    rendered_at: Mapped[int | None]
    process_started_at: Mapped[int | None]
    api_revision: Mapped[str | None]
    last_own_revision: Mapped[str | None]
    traffic_proc_started_at: Mapped[int | None]
    clock_skew_s: Mapped[float | None]
    last_fast_poll_ok_at: Mapped[int | None]
    last_full_poll_ok_at: Mapped[int | None]
    fast_fail_streak: Mapped[int] = mapped_column(server_default=text("0"))
    last_poll_error: Mapped[str | None]
    maintenance_until: Mapped[int | None]
    sync_paused: Mapped[bool] = mapped_column(server_default=text("0"))
    sync_paused_reason: Mapped[str | None]
    paused_at: Mapped[int | None]
    created_at: Mapped[int]
    updated_at: Mapped[int]
    notes: Mapped[str | None]
    panel_ip: Mapped[str | None]


class EntryPoint(Base):
    """A client-facing address of a node (direct, or a mirror forwarding to it).

    Unique per ``(host, port, lower(tls_domain))`` among entry points that are not retired.
    ``mirror_source_ip`` is normalized (IPv4-mapped IPv6 becomes IPv4). ``backend_host`` /
    ``backend_port`` (mirrors only) say where the mirror forwards to; ``NULL`` is the node's
    ``public_ipv4`` / ``mirror_listen_port``.
    """

    __tablename__ = "entry_points"
    __table_args__ = (
        CheckConstraint(check_in("kind", EntryKind), name="kind"),
        Index(
            "ux_entry_host_port_tls",
            "host",
            "port",
            text("lower(tls_domain)"),
            unique=True,
            sqlite_where=text("retired_at IS NULL"),
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    node_id: Mapped[int] = mapped_column(ForeignKey("nodes.id"))
    kind: Mapped[str]
    label: Mapped[str]
    host: Mapped[str]
    port: Mapped[int] = mapped_column(server_default=text("443"))
    tls_domain: Mapped[str]
    mirror_source_ip: Mapped[str | None]
    sort_order: Mapped[int] = mapped_column(server_default=text("0"))
    in_links: Mapped[bool] = mapped_column(server_default=text("1"))
    probe_enabled: Mapped[bool] = mapped_column(server_default=text("1"))
    created_at: Mapped[int]
    updated_at: Mapped[int]
    retired_at: Mapped[int | None]
    backend_host: Mapped[str | None]
    backend_port: Mapped[int | None]
    ru_blocked: Mapped[bool] = mapped_column(server_default=text("0"))


class NodeUserState(Base):
    """Desired-vs-observed sync state of one user on one node (level-based reconciler).

    ``obs_*`` columns are the last observation; a NULL means "unknown", which is different
    from "absent"/"disabled" (``obs_secret_fp`` NULL means the node secret is unobservable).
    """

    __tablename__ = "node_user_state"
    __table_args__ = (
        Index("ix_nus_user", "user_id"),
        Index("ix_nus_retry", "node_id", "next_attempt_at"),
        {"sqlite_with_rowid": False},
    )

    node_id: Mapped[int] = mapped_column(ForeignKey("nodes.id"), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), primary_key=True)
    applied_rev: Mapped[int] = mapped_column(server_default=text("0"))
    applied_hash: Mapped[str | None]
    obs_present: Mapped[bool | None]
    obs_enabled: Mapped[bool | None]
    obs_expires_at: Mapped[int | None]
    obs_secret_fp: Mapped[str | None]
    obs_limits_hash: Mapped[str | None]
    obs_in_runtime: Mapped[bool | None]
    obs_at: Mapped[int | None]
    not_in_runtime_since: Mapped[int | None]
    attempts: Mapped[int] = mapped_column(server_default=text("0"))
    next_attempt_at: Mapped[int | None]
    last_attempt_at: Mapped[int | None]
    last_applied_at: Mapped[int | None]
    last_error: Mapped[str | None]
    last_error_class: Mapped[str | None]


class TelemtRelease(Base):
    """A downloaded telemt release asset; ``in_repo_lock`` means its hash matched the lock."""

    __tablename__ = "telemt_releases"
    __table_args__ = ({"sqlite_with_rowid": False},)

    version: Mapped[str] = mapped_column(primary_key=True)
    asset: Mapped[str] = mapped_column(primary_key=True)
    tar_sha256: Mapped[str]
    bin_sha256: Mapped[str]
    size_bytes: Mapped[int]
    local_path: Mapped[str]
    in_repo_lock: Mapped[bool]
    downloaded_at: Mapped[int]


class Rollout(Base):
    """A staged telemt upgrade across nodes. At most one rollout is active at a time."""

    __tablename__ = "rollouts"
    __table_args__ = (
        CheckConstraint(check_in("state", RolloutState), name="state"),
        # ``((1))`` is a constant expression index: every active row collides on it.
        Index(
            "ux_rollout_active",
            text("(1)"),
            unique=True,
            sqlite_where=text(f"state IN ({sql_list(RolloutState.RUNNING, RolloutState.HALTED)})"),
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    from_version: Mapped[str]
    to_version: Mapped[str]
    state: Mapped[str]
    node_ids_json: Mapped[str]
    current_idx: Mapped[int] = mapped_column(server_default=text("0"))
    halted_reason: Mapped[str | None]
    not_before: Mapped[int | None]
    created_at: Mapped[int]
    created_by: Mapped[str]
    finished_at: Mapped[int | None]


class Job(Base):
    """A durable background job (see ``JobKind``). ``dedup_key`` is unique among active jobs.

    ``log`` is redacted and capped to its last 256 KB by the writer.
    """

    __tablename__ = "jobs"
    __table_args__ = (
        CheckConstraint(check_in("status", JobStatus), name="status"),
        Index(
            "ux_jobs_dedup_active",
            "dedup_key",
            unique=True,
            sqlite_where=text(f"status IN ({sql_list(JobStatus.QUEUED, JobStatus.RUNNING)})"),
        ),
        Index("ix_jobs_ready", "status", "run_after"),
        Index("ix_jobs_node", "node_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str]
    payload_json: Mapped[str]
    dedup_key: Mapped[str | None]
    node_id: Mapped[int | None]
    status: Mapped[str]
    step: Mapped[str | None]
    run_after: Mapped[int]
    attempts: Mapped[int] = mapped_column(server_default=text("0"))
    max_attempts: Mapped[int] = mapped_column(server_default=text("3"))
    locked_by: Mapped[str | None]
    locked_until: Mapped[int | None]
    last_error: Mapped[str | None]
    log: Mapped[str | None]
    created_at: Mapped[int]
    created_by: Mapped[str]
    started_at: Mapped[int | None]
    finished_at: Mapped[int | None]
