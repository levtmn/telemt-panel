"""Building blocks shared by the provisioning flows.

Rules every flow follows (design 10.4, M6 prelude):

* **Level-based, resumable.** A handler starts by loading and validating the node and rendering
  what it will send (all of it BEFORE the first SSH byte), then walks its ``steps`` with
  :func:`run_step`: a step that the job already completed is skipped, otherwise the fact is
  checked, the action done and the step marked. Nothing is carried between steps in memory that a
  restart could not rebuild (the user -> rev map of an install is saved in the job payload).
* **Gates in the handler.** Status and layout are verified here (the routes and the enqueue
  wrappers check them too; a queued job may outlive the state it was queued in). The 23:30-00:30
  MSK window is held by the job claim itself.
* **One door to the node.** Every SSH call goes through :func:`open_ssh` (pinned host key, one
  channel at a time per node); every API call through :func:`open_api` (the worker's client pool).
* **No secret anywhere.** Errors are reduced to a short English code plus, at most, a scrubbed
  detail (:func:`translate`); logs get fixed phrases and public values (versions, counts, hashes).
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Final, NoReturn

from sqlalchemy import and_, select
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.crypto import CryptoError
from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import EntryPoint, Node, NodeUserState, SshKey, TelemtRelease, User
from mtpanel.domain import node_ops, rollouts
from mtpanel.domain import nodes as nodes_domain
from mtpanel.domain.desired import Snapshot, desired, desired_hash
from mtpanel.domain.diff import is_converged
from mtpanel.domain.node_ops import ActionRefused, NodeAction, check_action
from mtpanel.domain.node_render import (
    AccessUser,
    RenderedAccess,
    RenderedConfig,
    RenderError,
    render_access_toml,
    render_node_config,
)
from mtpanel.domain.sync_queue import ObsUpdate, record_success
from mtpanel.provision_flows.deps import MAX_SLEEP_S, FlowDeps
from mtpanel.redact import redact_text
from mtpanel.ssh.client import NodeSsh
from mtpanel.ssh.errors import (
    AuthFailed,
    HostKeyMismatch,
    HostKeyNotPinned,
    InvalidArgument,
    ProtocolError,
    RemoteRefused,
    RemoteTimeout,
    SshError,
    Unreachable,
)
from mtpanel.ssh.hostkey import parse_pinned_host_keys
from mtpanel.ssh.results import Facts
from mtpanel.telemt.client import TelemtClient
from mtpanel.telemt.errors import TelemtAuthError, TelemtError
from mtpanel.telemt.releases import (
    ARCHES,
    ArchiveError,
    FetchedRelease,
    ReleaseDownloadError,
    ReleaseHashChanged,
    ReleaseVerifyError,
    UnlistedRelease,
    asset_name,
    record_release,
    sha256_file,
)
from mtpanel.worker.clients import NodeCredentialError
from mtpanel.worker.jobs_runner import (
    JobContext,
    JobLeaseLost,
    PermanentJobError,
    RetryableJobError,
)
from mtpanel.worker.observe import obs_row_absent, obs_row_present, observed_user

__all__ = [
    "ApiState",
    "PollReport",
    "Prepared",
    "ReleaseFile",
    "RenderedNode",
    "build_access",
    "db_write",
    "ensure_release",
    "file_chunks",
    "gate",
    "guarded",
    "load_node",
    "open_api",
    "open_ssh",
    "permanent",
    "poll_node",
    "prepare",
    "read_facts",
    "refuse",
    "render_config",
    "required_helper",
    "run_step",
    "set_node_status",
    "supported_arch",
    "transient",
    "translate",
    "wait_api",
]

log = logging.getLogger("mtpanel.provision_flows")

_DETAIL_MAX: Final = 200


# ---------------------------------------------------------------------------
# Errors: a short English code the UI translates, plus a scrubbed detail
# ---------------------------------------------------------------------------


def _reason(code: str, detail: str | None = None) -> str:
    text = code if not detail else f"{code}: {detail}"
    return redact_text(text)[:300]


def permanent(code: str, detail: str | None = None) -> PermanentJobError:
    """A failure no retry can fix: ``code`` (snake_case) and an optional public detail."""
    return PermanentJobError(_reason(code, detail))


def transient(code: str, detail: str | None = None) -> RetryableJobError:
    """A failure worth another attempt (the job is queued again with backoff)."""
    return RetryableJobError(_reason(code, detail))


def refuse(code: str, detail: str | None = None) -> NoReturn:
    """Raise :func:`permanent`."""
    raise permanent(code, detail)


def translate(exc: BaseException) -> Exception | None:
    """Map a known low-level error to a job error; ``None`` for anything unknown.

    Messages of SSH errors are already scrubbed by their classes; a telemt/release/render error
    contributes its class name or a fixed phrase only.
    """
    if isinstance(exc, HostKeyMismatch):
        return permanent("host_key_mismatch")
    if isinstance(exc, HostKeyNotPinned):
        return permanent("host_key_not_pinned")
    if isinstance(exc, AuthFailed):
        return permanent("ssh_auth_failed")
    if isinstance(exc, InvalidArgument):
        return permanent("invalid_argument")
    if isinstance(exc, ProtocolError):
        return permanent("helper_protocol_error")
    if isinstance(exc, RemoteRefused):
        code = f"helper_refused_{exc.exit_code}"
        detail = exc.message[:_DETAIL_MAX]
        return transient(code, detail) if exc.retryable else permanent(code, detail)
    if isinstance(exc, RemoteTimeout):
        return transient("ssh_timeout")
    if isinstance(exc, Unreachable):
        return transient("ssh_unreachable") if exc.retryable else permanent("ssh_unreachable")
    if isinstance(exc, SshError):
        return permanent("ssh_error")
    if isinstance(exc, TelemtAuthError):
        return permanent("api_auth_rejected")
    if isinstance(exc, NodeCredentialError):
        return permanent("api_credential_unusable")
    if isinstance(exc, TelemtError):
        return transient("api_error", type(exc).__name__)
    if isinstance(exc, CryptoError):
        return permanent("secret_unreadable")
    if isinstance(exc, RenderError):
        return permanent("render_failed", str(exc)[:_DETAIL_MAX])
    if isinstance(exc, ReleaseDownloadError):
        return transient("release_download_failed")
    if isinstance(exc, ReleaseVerifyError):
        return permanent("release_verify_failed")
    if isinstance(exc, ArchiveError):
        return permanent("release_archive_invalid")
    if isinstance(exc, UnlistedRelease):
        arch = exc.asset.removeprefix("telemt-").removesuffix("-linux-musl.tar.gz")
        return permanent("release_unlisted", f"{arch}:{exc.sha}")
    if isinstance(exc, ReleaseHashChanged):
        return permanent("release_hash_changed", exc.version)
    return None


FailureHook = Callable[[str], Awaitable[None]]


async def guarded(
    ctx: JobContext,
    body: Callable[[], Awaitable[None]],
    *,
    on_failure: FailureHook | None = None,
) -> None:
    """Run ``body``; reduce every failure to a job error and call ``on_failure`` on the last one.

    ``on_failure(reason)`` runs once, when the job will not be tried again (a permanent error, or
    a retryable one on the last attempt); it is where a flow marks the node ``error``. Cancellation
    and a lost lease pass through untouched (the job stays ``running`` and is recovered).
    """
    try:
        await body()
    except (asyncio.CancelledError, JobLeaseLost):
        raise
    except (PermanentJobError, RetryableJobError) as exc:
        final = isinstance(exc, PermanentJobError) or ctx.attempt >= ctx.max_attempts
        await _failed(on_failure, str(exc), final=final)
        raise
    except Exception as exc:
        err = translate(exc) or PermanentJobError(f"unexpected_error: {type(exc).__name__}")
        final = isinstance(err, PermanentJobError) or ctx.attempt >= ctx.max_attempts
        await _failed(on_failure, str(err), final=final)
        raise err from None


async def _failed(hook: FailureHook | None, reason: str, *, final: bool) -> None:
    if hook is None or not final:
        return
    try:
        await hook(reason)
    except (asyncio.CancelledError, JobLeaseLost):
        raise
    except Exception as exc:  # the original failure is what matters
        log.error("failure hook failed (%s)", type(exc).__name__)


async def run_step(ctx: JobContext, name: str, action: Callable[[], Awaitable[None]]) -> None:
    """Skip ``name`` when an earlier run completed it, else do it and record it."""
    if ctx.done(name):
        return
    await action()
    await ctx.mark(name)


# ---------------------------------------------------------------------------
# Loading and gates
# ---------------------------------------------------------------------------


async def db_write[T](deps: FlowDeps, fn: Callable[[AsyncSession], Awaitable[T]]) -> T:
    """One short write transaction (never held across a network wait)."""
    async with write_tx(deps.sessionmaker) as session:
        return await fn(session)


async def load_node(deps: FlowDeps, node_id: int | None) -> Node:
    """The node row (detached, readable); a missing node is a permanent failure."""
    if node_id is None:
        refuse("node_not_found")
    async with read_session(deps.sessionmaker) as session:
        node = await session.get(Node, node_id)
    if node is None:
        refuse("node_not_found")
    return node


async def load_key(deps: FlowDeps, node: Node) -> SshKey:
    """The node's SSH key row; none assigned or a retired one is a permanent failure."""
    if node.ssh_key_id is None:
        refuse("ssh_key_missing")
    async with read_session(deps.sessionmaker) as session:
        key = await session.get(SshKey, node.ssh_key_id)
    if key is None or key.retired_at is not None:
        refuse("ssh_key_missing")
    return key


def gate(
    node: Node,
    action: NodeAction,
    *,
    extra_statuses: frozenset[str] = frozenset(),
    require_layout: str | None = None,
) -> None:
    """Refuse (permanently) when the node's status/layout does not fit ``action`` right now."""
    if node.status == "removed":
        refuse("node_removed")
    if node.status not in extra_statuses:
        try:
            check_action(action, node.status, node.layout)
        except ActionRefused:
            refuse("status_not_allowed", f"{node.status}/{node.layout}")
    if require_layout is not None and node.layout != require_layout:
        refuse("layout_not_allowed", node.layout)


def _reserved(deps: FlowDeps) -> tuple[ipaddress.IPv4Address, ...]:
    net = deps.settings.net
    return (net.hub_awg_ip, net.probe_awg_ip)


def make_ssh(deps: FlowDeps, node: Node, key: SshKey) -> NodeSsh:
    """An unconnected client for the node; constructing it validates every field it uses."""
    if deps.ssh_factory is not None:
        return deps.ssh_factory(node, key)
    return NodeSsh.from_rows(
        node,
        key,
        box=deps.box,
        awg_subnet=deps.settings.net.allowed_subnets,
        reserved_ips=_reserved(deps),
    )


@dataclass(frozen=True, slots=True)
class Prepared:
    """A validated node and its key: everything checked, nothing sent yet."""

    node: Node
    key: SshKey


async def prepare(
    deps: FlowDeps,
    node_id: int | None,
    action: NodeAction,
    *,
    extra_statuses: frozenset[str] = frozenset(),
    require_layout: str | None = None,
) -> Prepared:
    """Load the node, check the gate, build the SSH client once (validates the fields) and parse
    the pinned host key. Raises before any network traffic."""
    node = await load_node(deps, node_id)
    gate(node, action, extra_statuses=extra_statuses, require_layout=require_layout)
    key = await load_key(deps, node)
    make_ssh(deps, node, key)
    try:
        parse_pinned_host_keys(node.ssh_host_key, host=node.awg_ip, port=node.ssh_port)
    except HostKeyNotPinned:
        refuse("host_key_not_pinned")
    return Prepared(node, key)


@asynccontextmanager
async def open_ssh(deps: FlowDeps, prepared: Prepared) -> AsyncIterator[NodeSsh]:
    """A connected helper client; exclusive on the node for the whole block."""
    node, key = prepared.node, prepared.key
    async with deps.pool.session(node.id, lambda: make_ssh(deps, node, key)) as ssh:
        yield ssh


@asynccontextmanager
async def open_api(deps: FlowDeps, node_id: int) -> AsyncIterator[TelemtClient]:
    """The worker's pooled telemt client of the node (rebuilt when its credentials changed)."""
    node = await load_node(deps, node_id)
    async with deps.clients.lease(node) as client:
        yield client


async def set_node_status(
    deps: FlowDeps,
    node_id: int,
    status: str,
    *,
    expect: frozenset[str] | None = None,
    reason: str | None = None,
) -> bool:
    """Move the node to ``status`` (audited); ``False`` when it was not in ``expect``."""
    now = deps.now()
    return await db_write(
        deps,
        lambda s: node_ops.set_status(
            s, node_id, status, actor="worker", now=now, expect=expect, reason=reason
        ),
    )


def required_helper(deps: FlowDeps) -> str:
    """The helper version this panel ships (``HELPER_VERSION`` of ``deploy/node/mtpanel-node``)."""
    if deps.required_helper_version is None:
        from mtpanel.provision.common import ProvisionError, load_node_assets

        try:
            deps.required_helper_version = load_node_assets().helper_version
        except ProvisionError:
            refuse("helper_assets_unavailable")
    return deps.required_helper_version


async def read_facts(ssh: NodeSsh) -> Facts:
    """``facts`` (a thin wrapper kept for symmetry and for tests that count calls)."""
    return await ssh.facts()


def supported_arch(facts: Facts) -> str:
    """The release architecture of the node, or a permanent ``unsupported_arch`` failure."""
    if facts.arch in ARCHES:
        return str(facts.arch)
    refuse("unsupported_arch", (facts.arch or "unknown")[:32])


# ---------------------------------------------------------------------------
# What is sent to the node
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RenderedNode:
    """The root config (holds the ``auth_header``: never printed) and the mirror source IPs."""

    config: RenderedConfig
    mirror_ips: tuple[str, ...]


async def render_config(deps: FlowDeps, node: Node) -> RenderedNode:
    """Render the node's ``telemt.toml`` from the database (validates every field)."""
    async with read_session(deps.sessionmaker) as session:
        api_auth = await nodes_domain.get_api_auth(session, node.id, box=deps.box)
        mirrors = list(
            (
                await session.execute(
                    select(EntryPoint)
                    .where(
                        EntryPoint.node_id == node.id,
                        EntryPoint.kind == "mirror",
                        EntryPoint.retired_at.is_(None),
                    )
                    .order_by(EntryPoint.id)
                )
            ).scalars()
        )
    if not api_auth:
        refuse("api_auth_missing")
    config = render_node_config(
        node, mirrors, nodes_domain.panel_ip_for(node, deps.settings), api_auth
    )
    return RenderedNode(config, node_ops.mirror_ips_of(mirrors))


async def build_access(deps: FlowDeps, node: Node, *, only_system: bool = False) -> RenderedAccess:
    """The ``access.toml`` snapshot of the desired state now (``rev_map`` inside).

    A user whose stored data cannot form a snapshot (a secret that is not 32 hex digits) is left
    out and logged by id only. ``only_system`` keeps the hidden probe user alone.
    """
    now = deps.now()
    async with read_session(deps.sessionmaker) as session:
        rows = (
            await session.execute(
                select(
                    User.id,
                    User.username,
                    User.rev,
                    User.status,
                    User.expires_at,
                    User.secret,
                    User.is_system,
                )
            )
        ).all()
    users: list[AccessUser] = []
    for row in rows:
        if only_system and not row.is_system:
            continue
        try:
            state = desired(
                Snapshot(
                    status=row.status,
                    expires_at=row.expires_at,
                    secret=row.secret,
                    is_system=bool(row.is_system),
                    node_status=node.status,
                ),
                now,
            )
        except ValueError:
            log.warning("user %s has invalid stored data; left out of the snapshot", row.id)
            continue
        users.append(AccessUser(row.id, row.username, row.rev, state))
    return render_access_toml(users)


# ---------------------------------------------------------------------------
# The API: waiting for health and the "full poll" that marks applied pairs
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ApiState:
    """What the node's API answered when it was healthy."""

    version: str
    ready: bool | None


async def wait_api(
    deps: FlowDeps,
    node_id: int,
    *,
    version: str | None,
    timeout_s: float,
    need_ready: bool = False,
) -> ApiState:
    """Poll ``/v1/health`` (and ``/v1/system/info``, ``/v1/health/ready``) until it is good.

    Good: health answers, ``version`` equals the expected one (when given) and, with
    ``need_ready``, the node reports ready. Time comes from the injected clock and ``deps.sleep``,
    so a test drives it without waiting. Raises a permanent ``health_timeout`` /
    ``version_mismatch`` / ``ready_timeout`` after ``timeout_s``.
    """
    deadline = deps.now() + timeout_s
    last = "no answer"
    code = "health_timeout"
    while True:
        try:
            async with open_api(deps, node_id) as client:
                await client.health()
                info = await client.system_info()
                ready: bool | None = None
                if need_ready:
                    ready = bool((await client.ready()).data.ready)
            got = info.data.version
            if version is not None and got != version:
                code, last = "version_mismatch", f"node runs {got[:32]}, expected {version}"
            elif need_ready and not ready:
                code, last = "ready_timeout", "not ready"
            else:
                return ApiState(got, ready)
        except NodeCredentialError:
            raise permanent("api_credential_unusable") from None
        except TelemtError as exc:
            code, last = "health_timeout", type(exc).__name__
        if deps.now() >= deadline:
            raise permanent(code, last)
        await deps.sleep(min(deps.timing.poll_interval_s, MAX_SLEEP_S))


@dataclass(frozen=True, slots=True)
class PollReport:
    """The outcome of :func:`poll_node`.

    ``marked`` pairs were recorded as applied; ``stale`` were skipped because the user changed
    after the snapshot; ``mismatched`` are pairs the panel believed applied that the node does not
    match (drift); ``unknown`` are user names on the node that the panel has never heard of.
    """

    users_on_node: int
    marked: int
    stale: int
    mismatched: int
    unknown: tuple[str, ...]


async def poll_node(
    deps: FlowDeps,
    node_id: int,
    *,
    rev_map: Mapping[int, int] | None = None,
    mark: bool = False,
) -> PollReport:
    """A full poll of one node: read its users, compare with the desired state, optionally mark.

    With ``mark`` a pair whose user is still at the revision of ``rev_map`` (any revision when
    ``rev_map`` is ``None``) and whose observed state equals the desired one gets
    ``applied_rev = rev`` and the observation; every other pair is left dirty for the
    reconciler. Nothing is written for a pair that does not match.
    """
    async with open_api(deps, node_id) as client:
        reply = await client.users()
    node = await load_node(deps, node_id)
    listing = {u.username: observed_user(u, node.tls_domain) for u in reply.data}
    now = deps.now()
    marked = stale = mismatched = 0
    async with write_tx(deps.sessionmaker) as session:
        await nodes_domain.ensure_node_user_states(session, node_ids=[node_id])
        rows = (
            await session.execute(
                select(
                    User.id,
                    User.username,
                    User.rev,
                    User.status,
                    User.expires_at,
                    User.secret,
                    User.is_system,
                    NodeUserState.applied_rev,
                    NodeUserState.not_in_runtime_since,
                )
                .select_from(User)
                .join(
                    NodeUserState,
                    and_(NodeUserState.user_id == User.id, NodeUserState.node_id == node_id),
                )
            )
        ).all()
        names = set((await session.execute(select(User.username))).scalars())
        for row in rows:
            try:
                want = desired(
                    Snapshot(
                        status=row.status,
                        expires_at=row.expires_at,
                        secret=row.secret,
                        is_system=bool(row.is_system),
                        node_status=node.status,
                    ),
                    now,
                )
            except ValueError:
                continue
            seen = listing.get(row.username)
            converged = is_converged(want, None if seen is None else seen.to_observed())
            if row.applied_rev >= row.rev and not converged:
                mismatched += 1
            if not mark or not converged:
                continue
            if rev_map is not None:
                if row.id not in rev_map:
                    continue
                if rev_map[row.id] != row.rev:
                    stale += 1
                    continue
            if row.applied_rev >= row.rev:
                continue
            obs = (
                obs_row_absent(row.id)
                if seen is None
                else obs_row_present(row.id, seen, row.not_in_runtime_since, now)
            )
            won = await record_success(
                session,
                node_id=node_id,
                user_id=row.id,
                rev0=row.rev,
                applied_hash=desired_hash(want),
                now=now,
                obs=ObsUpdate(
                    present=obs.present,
                    enabled=obs.enabled,
                    expires_at=obs.expires_at,
                    secret_fp=obs.secret_fp,
                    limits_hash=obs.limits_hash,
                    in_runtime=obs.in_runtime,
                    not_in_runtime_since=obs.not_in_runtime_since,
                ),
            )
            marked += int(won)
    unknown = tuple(sorted(n for n in listing if n not in names))
    return PollReport(len(listing), marked, stale, mismatched, unknown)


# ---------------------------------------------------------------------------
# Releases
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ReleaseFile:
    """A verified binary on the control VM's disk."""

    version: str
    arch: str
    path: Path
    bin_sha256: str
    size: int


async def file_chunks(path: Path, chunk: int = 64 * 1024) -> AsyncIterator[bytes]:
    """The file in blocks (reads happen in a thread: a 60 MB binary must not block the loop)."""
    handle = await asyncio.to_thread(path.open, "rb")
    try:
        while True:
            block = await asyncio.to_thread(handle.read, chunk)
            if not block:
                return
            yield block
    finally:
        await asyncio.to_thread(handle.close)


async def _stored_release(deps: FlowDeps, version: str, arch: str) -> ReleaseFile | None:
    async with read_session(deps.sessionmaker) as session:
        row = await session.get(TelemtRelease, (version, asset_name(arch)))
    if row is None:
        return None
    path = Path(row.local_path)
    try:
        if not await asyncio.to_thread(path.is_file):
            return None
        digest = await asyncio.to_thread(sha256_file, path)
    except OSError:
        return None
    if digest != row.bin_sha256:
        return None
    return ReleaseFile(version, arch, path, row.bin_sha256, row.size_bytes)


async def ensure_release(
    deps: FlowDeps, version: str, arch: str, *, allow_unlocked: bool = False
) -> ReleaseFile:
    """The verified binary of ``version`` for ``arch``: from disk when the stored hash still
    matches, otherwise downloaded (design 10.4 "Releases") and recorded.

    ``allow_unlocked`` lets the fetch use the archive hash the admin confirmed for a version that
    is not in the lock file (stored by :func:`mtpanel.domain.node_ops.confirm_unlisted_release`).
    A hash that differs from the stored one raises the ``release_hash_changed`` alert and fails
    permanently; an unconfirmed unlisted version fails with ``release_unlisted: <arch>:<sha>``.
    """
    found = await _stored_release(deps, version, arch)
    if found is not None:
        return found
    if deps.fetcher is None:
        refuse("release_fetcher_missing")
    confirm: str | None = None
    if allow_unlocked:
        async with read_session(deps.sessionmaker) as session:
            value = await node_ops.get_json_setting(
                session, node_ops.confirm_setting_key(version, arch)
            )
        confirm = value if isinstance(value, str) else None
    fetched: FetchedRelease = await deps.fetcher.fetch(version, arch, confirm_unlisted=confirm)
    now = deps.now()
    changed: ReleaseHashChanged | None = None
    async with write_tx(deps.sessionmaker) as session:
        try:
            await record_release(
                session,
                version=fetched.version,
                asset=fetched.asset,
                tar_sha256=fetched.tar_sha256,
                bin_sha256=fetched.bin_sha256,
                size_bytes=fetched.size_bytes,
                local_path=str(fetched.local_path),
                in_repo_lock=fetched.in_repo_lock,
                now=now,
            )
        except ReleaseHashChanged as exc:
            changed = exc
            await rollouts.fire_alert(
                session,
                rollouts.release_hash_finding(exc.version, exc.asset),
                now=now,
                recipients=deps.recipients,
            )
    if changed is not None:
        raise permanent("release_hash_changed", changed.version)
    return ReleaseFile(
        fetched.version, arch, fetched.local_path, fetched.bin_sha256, fetched.size_bytes
    )
