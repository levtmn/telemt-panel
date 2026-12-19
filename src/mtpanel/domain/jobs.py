"""The jobs engine: durable, idempotent, level-based background tasks (design 10.4, 4.3, 7.4).

A job row says "bring node N to state S". Handlers (the M6-D flows) check the fact before they act
and record ``jobs.step`` after each completed step, so a job that was interrupted (``kill -9``, a
lost lease) is simply claimed again and resumes after the recorded step.

Every function takes an :class:`~sqlalchemy.ext.asyncio.AsyncSession` first and **never commits**:
the caller owns :func:`~mtpanel.db.engine.write_tx`. Nothing here talks to a node.

Status machine (``ALLOWED_TRANSITIONS``)::

    queued  -> running      claim_next
    queued  -> cancelled    cancel
    running -> succeeded    succeed
    running -> failed       fail (permanent, or attempts exhausted), recover_expired (exhausted)
    running -> queued       fail (retryable, with backoff), recover_expired (lease expired)
    running -> cancelled    cancel (the owner notices at its next heartbeat/step and stops)
    succeeded, failed, cancelled: terminal

Every state-changing statement carries the expected current status (and, for the owner's own calls,
``locked_by``) in its ``WHERE``, so a transition that is not allowed, or one made by a worker that
lost its lease, changes nothing and returns ``False``.

Attempts. ``claim_next`` adds one to ``attempts``; that is the only place that counts. A job
recovered from an expired lease is *not* charged a second time (its claim already counted the run
that died); it fails for good when ``attempts >= max_attempts`` at recovery, otherwise it is
queued again and its next claim makes the count one higher. (The design text says "attempts+1" at
recovery; counting at both places would let one crash burn two of three attempts.)

The maintenance window (design 7.4). Between 23:30:00 and 00:30:00 Moscow time, **both ends
included** (the safer reading of "between"), :func:`claim_next` skips every node-changing kind
(:data:`WINDOW_BLOCKED_KINDS`: everything except ``node.check`` and ``release.fetch``). Skipped
jobs stay queued; they are not failed. A payload with ``"emergency": true`` ("экстренно") is
exempt. Whether a *handler* mutates a node (the restore safe mode and the clock guard) is the
runner's business: it passes the claimable ``kinds`` to :func:`claim_next`.

Logs are redacted by :func:`mtpanel.redact.redact_text` before they are stored and capped to the
last :data:`LOG_CAP_BYTES` bytes (oldest dropped). ``last_error`` is redacted and short.
"""

from __future__ import annotations

import json
import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from datetime import time as dtime
from typing import Annotated, Any, Final

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator
from sqlalchemy import bindparam, func, select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.enums import JobKind, JobStatus
from mtpanel.db.models import Job
from mtpanel.domain import audit
from mtpanel.domain.errors import NotFound
from mtpanel.domain.errors import ValidationError as DomainValidationError
from mtpanel.redact import redact_text
from mtpanel.timeutil import msk_dt

__all__ = [
    "ALLOWED_TRANSITIONS",
    "BACKOFF_BASE_S",
    "BACKOFF_MAX_S",
    "LOG_CAP_BYTES",
    "PAYLOAD_MODELS",
    "TERMINAL_STATUSES",
    "WINDOW_BLOCKED_KINDS",
    "InvalidPayload",
    "JobDetail",
    "JobPage",
    "JobView",
    "RecoveryReport",
    "append_log",
    "backoff_delay",
    "can_transition",
    "cancel",
    "claim_next",
    "enqueue",
    "fail",
    "get_job",
    "heartbeat",
    "in_expiry_window",
    "list_jobs",
    "parse_payload",
    "record_step",
    "recover_expired",
    "set_payload",
    "succeed",
]

#: ``jobs.log`` keeps this many trailing bytes (design 4.3: "tail 256 KB").
LOG_CAP_BYTES: Final = 256 * 1024
#: One appended text is cut to this many bytes before redaction (bounds the regex work).
_MAX_APPEND_BYTES: Final = 1024 * 1024
_MAX_ERROR_CHARS: Final = 1000
MAX_PAYLOAD_BYTES: Final = 256 * 1024
MAX_ATTEMPTS_LIMIT: Final = 10
#: Retry delay after the n-th failed attempt: ``BACKOFF_BASE_S * 2 ** (n - 1)``, capped.
BACKOFF_BASE_S: Final = 30
BACKOFF_MAX_S: Final = 1800
#: Window of design 7.4 in Moscow time, both ends blocked.
WINDOW_START: Final = dtime(23, 30, 0)
WINDOW_END: Final = dtime(0, 30, 0)

_QUEUED: Final = JobStatus.QUEUED.value
_RUNNING: Final = JobStatus.RUNNING.value
_SUCCEEDED: Final = JobStatus.SUCCEEDED.value
_FAILED: Final = JobStatus.FAILED.value
_CANCELLED: Final = JobStatus.CANCELLED.value

TERMINAL_STATUSES: Final = frozenset({_SUCCEEDED, _FAILED, _CANCELLED})

#: Allowed ``(from, to)`` pairs of ``jobs.status``.
ALLOWED_TRANSITIONS: Final[frozenset[tuple[str, str]]] = frozenset(
    {
        (_QUEUED, _RUNNING),
        (_QUEUED, _CANCELLED),
        (_RUNNING, _SUCCEEDED),
        (_RUNNING, _FAILED),
        (_RUNNING, _QUEUED),
        (_RUNNING, _CANCELLED),
    }
)

#: Kinds that never change a node: they run inside the window and in the restore safe mode.
_READ_ONLY_KINDS: Final = frozenset({JobKind.NODE_CHECK.value, JobKind.RELEASE_FETCH.value})
#: Kinds the window of design 7.4 holds back (deploy, upgrade, config, pause, ... all of them).
WINDOW_BLOCKED_KINDS: Final = frozenset(k.value for k in JobKind) - _READ_ONLY_KINDS

_ACTOR_RE: Final = re.compile(r"^[a-z][a-z0-9_]*(:[A-Za-z0-9_.-]+)?$")
_DEDUP_RE: Final = re.compile(r"^[A-Za-z0-9_.:@/-]{1,128}$")
_STEP_RE: Final = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
_WORKER_RE: Final = re.compile(r"^[A-Za-z0-9_.:@-]{1,64}$")
_VERSION_RE: Final = re.compile(r"[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}", re.ASCII)
_SHA256_RE: Final = re.compile(r"[0-9a-f]{64}", re.ASCII)
_ID_KEY_RE: Final = re.compile(r"[0-9]{1,18}", re.ASCII)

#: Largest ``snapshot_revs`` map accepted (a few thousand users at most).
_MAX_SNAPSHOT: Final = 20000


class InvalidPayload(DomainValidationError):
    """The job payload, kind, dedup key or another enqueue argument is not acceptable."""

    def __init__(self, reason: str) -> None:
        super().__init__(f"Некорректное задание: {reason}")
        self.reason = reason


# ---------------------------------------------------------------------------
# Payload schemas
# ---------------------------------------------------------------------------


class _Payload(BaseModel):
    """Base of every payload: unknown fields and type coercion are refused."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class _MutatingPayload(_Payload):
    """A payload of a kind that changes a node; ``emergency`` lifts the maintenance window."""

    emergency: bool = False


def _check_version(value: str) -> str:
    if len(value) > 32 or not _VERSION_RE.fullmatch(value):
        raise ValueError("version must look like 1.2.3")
    return value


class NodeCheckPayload(_Payload):
    """``node.check``: collect facts. Nothing to configure."""


class NodeInstallPayload(_MutatingPayload):
    """``node.install``. ``snapshot_revs`` maps user id -> rev of the put-access snapshot."""

    pinned_version: str | None = None
    enable_users: bool = False
    snapshot_revs: dict[str, Annotated[int, Field(ge=0, le=2**62)]] = Field(default_factory=dict)

    @field_validator("pinned_version")
    @classmethod
    def _version(cls, v: str | None) -> str | None:
        return None if v is None else _check_version(v)

    @field_validator("snapshot_revs")
    @classmethod
    def _revs(cls, v: dict[str, int]) -> dict[str, int]:
        if len(v) > _MAX_SNAPSHOT:
            raise ValueError("snapshot_revs is too large")
        for key in v:
            if not _ID_KEY_RE.fullmatch(key):
                raise ValueError("snapshot_revs keys must be user ids")
        return v


class NodeUpgradePayload(_MutatingPayload):
    """``node.upgrade`` (one node of a rollout, or a single upgrade)."""

    to_version: str
    rollout_id: int | None = Field(default=None, ge=1, le=2**62)
    canary_wait_min: int = Field(default=5, ge=0, le=60)

    @field_validator("to_version")
    @classmethod
    def _version(cls, v: str) -> str:
        return _check_version(v)


class NodeConfigPayload(_MutatingPayload):
    """``node.config``: apply the rendered config with this sha256."""

    config_sha: str
    mirrors_changed: bool = False

    @field_validator("config_sha")
    @classmethod
    def _sha(cls, v: str) -> str:
        if not _SHA256_RE.fullmatch(v):
            raise ValueError("config_sha must be 64 lower-case hex digits")
        return v


class NodeFirewallPayload(_MutatingPayload):
    """``node.firewall``."""


class NodePausePayload(_MutatingPayload):
    """``node.pause``."""


class NodeResumePayload(_MutatingPayload):
    """``node.resume``."""


class NodeRemovePayload(_MutatingPayload):
    """``node.remove``."""


class NodeRotateAuthPayload(_MutatingPayload):
    """``node.rotate_auth``."""


class ReleaseFetchPayload(_Payload):
    """``release.fetch``; ``allow_unlocked`` confirms a version that is not in the lock file."""

    version: str
    allow_unlocked: bool = False

    @field_validator("version")
    @classmethod
    def _version(cls, v: str) -> str:
        return _check_version(v)


PAYLOAD_MODELS: Final[Mapping[str, type[_Payload]]] = {
    JobKind.NODE_CHECK.value: NodeCheckPayload,
    JobKind.NODE_INSTALL.value: NodeInstallPayload,
    JobKind.NODE_UPGRADE.value: NodeUpgradePayload,
    JobKind.NODE_CONFIG.value: NodeConfigPayload,
    JobKind.NODE_FIREWALL.value: NodeFirewallPayload,
    JobKind.NODE_PAUSE.value: NodePausePayload,
    JobKind.NODE_RESUME.value: NodeResumePayload,
    JobKind.NODE_REMOVE.value: NodeRemovePayload,
    JobKind.NODE_ROTATE_AUTH.value: NodeRotateAuthPayload,
    JobKind.RELEASE_FETCH.value: ReleaseFetchPayload,
}


def parse_payload(kind: str, payload: object) -> _Payload:
    """Validate ``payload`` for ``kind``; raises :class:`InvalidPayload` (never echoes values)."""
    model = PAYLOAD_MODELS.get(kind) if isinstance(kind, str) else None
    if model is None:
        raise InvalidPayload("неизвестный тип задания")
    if not isinstance(payload, Mapping):
        raise InvalidPayload("payload must be an object")
    try:
        return model.model_validate(dict(payload))
    except ValidationError as exc:
        # Field names only: the offending values may be hostile or secret.
        fields = sorted({".".join(str(p) for p in e["loc"][:2]) or "payload" for e in exc.errors()})
        raise InvalidPayload("поля payload: " + ", ".join(fields)[:200]) from None


def _dump(payload: _Payload) -> str:
    text_ = json.dumps(payload.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
    if len(text_.encode()) > MAX_PAYLOAD_BYTES:
        raise InvalidPayload("payload is too large")
    return text_


# ---------------------------------------------------------------------------
# Pure helpers
# ---------------------------------------------------------------------------


def can_transition(old: str, new: str) -> bool:
    """True when ``jobs.status`` may move from ``old`` to ``new``."""
    return (old, new) in ALLOWED_TRANSITIONS


def backoff_delay(attempts: int) -> int:
    """Seconds to wait after the ``attempts``-th failed attempt (30, 60, 120 ... capped at 1800)."""
    n = max(int(attempts), 1)
    if n > 16:  # 30 * 2**15 already exceeds the cap; avoid giant shifts
        return BACKOFF_MAX_S
    return int(min(BACKOFF_BASE_S * 2 ** (n - 1), BACKOFF_MAX_S))


def in_expiry_window(now: int) -> bool:
    """True from 23:30:00 to 00:30:00 Moscow time, both ends included (design 7.4)."""
    t = msk_dt(int(now)).time()
    return t >= WINDOW_START or t <= WINDOW_END


def _clean_error(error: str | None) -> str | None:
    if error is None:
        return None
    return redact_text(str(error))[:_MAX_ERROR_CHARS]


def _redact_line(line: str) -> str:
    raw = line.encode("utf-8", "replace")
    if len(raw) > _MAX_APPEND_BYTES:
        line = raw[-_MAX_APPEND_BYTES:].decode("utf-8", "ignore")
    return redact_text(line)


def _cap_log(log: str) -> str:
    raw = log.encode("utf-8")
    if len(raw) <= LOG_CAP_BYTES:
        return log
    return raw[-LOG_CAP_BYTES:].decode("utf-8", "ignore")


def _check_worker(worker_id: str) -> str:
    if not isinstance(worker_id, str) or not _WORKER_RE.fullmatch(worker_id):
        raise ValueError("worker_id must match [A-Za-z0-9_.:@-]{1,64}")
    return worker_id


# ---------------------------------------------------------------------------
# Enqueue
# ---------------------------------------------------------------------------


async def _active_by_dedup(session: AsyncSession, dedup_key: str) -> int | None:
    return await session.scalar(
        select(Job.id).where(Job.dedup_key == dedup_key, Job.status.in_((_QUEUED, _RUNNING)))
    )


async def enqueue(
    session: AsyncSession,
    kind: str,
    payload: Mapping[str, Any],
    *,
    node_id: int | None,
    dedup_key: str | None,
    created_by: str,
    now: int,
    run_after: int | None = None,
    max_attempts: int = 3,
) -> int:
    """Insert a queued job and return its id; an active job with the same ``dedup_key`` wins.

    The payload is validated against the kind's schema and stored canonically. ``node.*`` kinds
    need a positive ``node_id``; ``release.fetch`` takes none. A duplicate of an *active*
    (queued/running) ``dedup_key`` returns the existing job id and inserts nothing (also when two
    sessions race: the unique index decides and the loser reads the winner).
    """
    if kind not in PAYLOAD_MODELS:
        raise InvalidPayload("неизвестный тип задания")
    model = parse_payload(kind, payload)
    body = _dump(model)
    is_node_kind = kind.startswith("node.")
    if is_node_kind:
        if isinstance(node_id, bool) or not isinstance(node_id, int) or not 0 < node_id < 2**62:
            raise InvalidPayload("node_id is required for node jobs")
    elif node_id is not None:
        raise InvalidPayload("node_id is not allowed for this kind")
    if dedup_key is not None and not _DEDUP_RE.fullmatch(dedup_key):
        raise InvalidPayload("dedup_key")
    if not isinstance(created_by, str) or not _ACTOR_RE.fullmatch(created_by):
        raise InvalidPayload("created_by")
    if (
        isinstance(max_attempts, bool)
        or not isinstance(max_attempts, int)
        or not 1 <= max_attempts <= MAX_ATTEMPTS_LIMIT
    ):
        raise InvalidPayload("max_attempts")
    start = now if run_after is None else int(run_after)

    if dedup_key is not None:
        existing = await _active_by_dedup(session, dedup_key)
        if existing is not None:
            return existing
    job = Job(
        kind=kind,
        payload_json=body,
        dedup_key=dedup_key,
        node_id=node_id,
        status=_QUEUED,
        run_after=start,
        attempts=0,
        max_attempts=max_attempts,
        created_at=now,
        created_by=created_by,
    )
    try:
        async with session.begin_nested():
            session.add(job)
            await session.flush()
    except IntegrityError:
        if dedup_key is not None:
            existing = await _active_by_dedup(session, dedup_key)
            if existing is not None:
                return existing
        raise
    await audit.record(
        session,
        actor=created_by,
        action="job.enqueue",
        entity_type="job",
        entity_id=job.id,
        summary=f"Поставлена задача {kind}",
        diff={"kind": kind, "node_id": node_id, "dedup_key": dedup_key},
        now=now,
    )
    return job.id


# ---------------------------------------------------------------------------
# Claiming and the lease
# ---------------------------------------------------------------------------

_CLAIM_SQL: Final = text(
    """
    UPDATE jobs SET status = 'running', locked_by = :worker, locked_until = :until,
                    attempts = attempts + 1, started_at = COALESCE(started_at, :now)
    WHERE id = (
        SELECT j.id FROM jobs j
        WHERE j.status = 'queued' AND j.run_after <= :now AND j.kind IN :kinds
          AND (j.node_id IS NULL OR NOT EXISTS (
                SELECT 1 FROM jobs r WHERE r.node_id = j.node_id AND r.status = 'running'))
          AND (:in_window = 0 OR j.kind NOT IN :blocked OR
               CASE WHEN json_valid(j.payload_json)
                    THEN json_extract(j.payload_json, '$.emergency') ELSE 0 END = 1)
        ORDER BY j.run_after, j.id
        LIMIT 1)
      AND status = 'queued'
    RETURNING id
    """
).bindparams(bindparam("kinds", expanding=True), bindparam("blocked", expanding=True))


async def claim_next(
    session: AsyncSession,
    worker_id: str,
    now: int,
    lease_s: int,
    *,
    kinds: Collection[str] | None = None,
) -> Job | None:
    """Atomically move the oldest claimable queued job to ``running`` and return it.

    Claimable: ``run_after <= now``, its node has no other running job, its kind is in ``kinds``
    (default: every kind) and, inside the 23:30-00:30 MSK window, it is not a blocked kind unless
    the payload says ``"emergency": true``. Jobs that are not claimable stay queued. Order:
    ``(run_after, id)``. The update is one statement under the caller's write lock, so two
    workers can never claim the same job. ``attempts`` is incremented; ``locked_until`` is
    ``now + lease_s``.
    """
    _check_worker(worker_id)
    if lease_s <= 0:
        raise ValueError("lease_s must be positive")
    allowed = sorted({k for k in (kinds if kinds is not None else PAYLOAD_MODELS) if k})
    if not allowed:
        return None
    result = await session.execute(
        _CLAIM_SQL,
        {
            "worker": worker_id,
            "until": now + lease_s,
            "now": now,
            "kinds": allowed,
            "blocked": sorted(WINDOW_BLOCKED_KINDS),
            "in_window": 1 if in_expiry_window(now) else 0,
        },
    )
    row = result.first()
    if row is None:
        return None
    return await session.scalar(
        select(Job).where(Job.id == row[0]).execution_options(populate_existing=True)
    )


async def heartbeat(
    session: AsyncSession, job_id: int, worker_id: str, now: int, lease_s: int
) -> bool:
    """Extend the lease of a job this worker still owns; ``False`` when it does not (any more)."""
    _check_worker(worker_id)
    res = await session.execute(
        update(Job)
        .where(Job.id == job_id, Job.status == _RUNNING, Job.locked_by == worker_id)
        .values(locked_until=now + lease_s)
    )
    return bool(res.rowcount)  # type: ignore[attr-defined]


async def record_step(
    session: AsyncSession, job_id: int, worker_id: str, step: str, *, now: int, lease_s: int
) -> bool:
    """Store the last completed step (and renew the lease); ``False`` when not the owner."""
    _check_worker(worker_id)
    if not isinstance(step, str) or not _STEP_RE.fullmatch(step):
        raise InvalidPayload("step")
    res = await session.execute(
        update(Job)
        .where(Job.id == job_id, Job.status == _RUNNING, Job.locked_by == worker_id)
        .values(step=step, locked_until=now + lease_s)
    )
    return bool(res.rowcount)  # type: ignore[attr-defined]


async def append_log(
    session: AsyncSession, job_id: int, line: str, *, now: int | None = None
) -> bool:
    """Append one redacted line to ``jobs.log``, keeping only the last 256 KB; ``False`` if no job.

    With ``now`` the line is prefixed with its Moscow time. The cap is on UTF-8 bytes and drops the
    oldest bytes first (a partial leading character is dropped too), so the result is never longer
    than :data:`LOG_CAP_BYTES`.
    """
    row = (await session.execute(select(Job.log).where(Job.id == job_id))).first()
    if row is None:
        return False
    current: str | None = row[0]
    entry = _redact_line(str(line))
    if now is not None:
        entry = f"{msk_dt(now):%Y-%m-%d %H:%M:%S} {entry}"
    new = _cap_log((current + "\n" if current else "") + entry)
    await session.execute(update(Job).where(Job.id == job_id).values(log=new))
    return True


async def set_payload(
    session: AsyncSession, job_id: int, worker_id: str, changes: Mapping[str, Any]
) -> bool:
    """Merge ``changes`` into a running job's payload (revalidated against the kind's schema).

    For facts a flow learns while it runs (design 10.4: the ``user -> rev`` snapshot map).
    ``False`` when the worker does not own the job.
    """
    _check_worker(worker_id)
    job = await session.scalar(
        select(Job).where(Job.id == job_id, Job.status == _RUNNING, Job.locked_by == worker_id)
    )
    if job is None:
        return False
    merged = {**json.loads(job.payload_json), **dict(changes)}
    job.payload_json = _dump(parse_payload(job.kind, merged))
    await session.flush()
    return True


# ---------------------------------------------------------------------------
# Finishing
# ---------------------------------------------------------------------------


async def succeed(session: AsyncSession, job_id: int, worker_id: str, now: int) -> bool:
    """``running -> succeeded`` for the owner; ``False`` otherwise."""
    _check_worker(worker_id)
    res = await session.execute(
        update(Job)
        .where(Job.id == job_id, Job.status == _RUNNING, Job.locked_by == worker_id)
        .values(
            status=_SUCCEEDED, locked_by=None, locked_until=None, finished_at=now, last_error=None
        )
    )
    return bool(res.rowcount)  # type: ignore[attr-defined]


async def fail(
    session: AsyncSession,
    job_id: int,
    worker_id: str,
    now: int,
    error: str,
    *,
    retryable: bool,
    backoff: int | None = None,
) -> JobStatus | None:
    """Record a failed run of a job the worker owns; returns the new status (``None``: not owner).

    Retryable and attempts left (``attempts < max_attempts``): back to ``queued`` with
    ``run_after = now + backoff`` (default :func:`backoff_delay`). Otherwise terminal ``failed``.
    """
    _check_worker(worker_id)
    job = await session.scalar(
        select(Job)
        .where(Job.id == job_id, Job.status == _RUNNING, Job.locked_by == worker_id)
        .execution_options(populate_existing=True)
    )
    if job is None:
        return None
    message = _clean_error(error)
    job.last_error = message
    job.locked_by = None
    job.locked_until = None
    if retryable and job.attempts < job.max_attempts:
        delay = backoff_delay(job.attempts) if backoff is None else max(int(backoff), 0)
        job.status = _QUEUED
        job.run_after = now + delay
        new = JobStatus.QUEUED
    else:
        job.status = _FAILED
        job.finished_at = now
        new = JobStatus.FAILED
    await session.flush()
    return new


async def cancel(session: AsyncSession, job_id: int, now: int, *, actor: str = "worker") -> bool:
    """Cancel a queued or running job; ``False`` (and no change) when it is already terminal.

    A running job is only marked: its owner's next heartbeat/step finds it is no longer
    ``running`` and stops.
    """
    if not _ACTOR_RE.fullmatch(actor):
        raise InvalidPayload("actor")
    res = await session.execute(
        update(Job)
        .where(Job.id == job_id, Job.status.in_((_QUEUED, _RUNNING)))
        .values(status=_CANCELLED, locked_by=None, locked_until=None, finished_at=now)
    )
    if not res.rowcount:  # type: ignore[attr-defined]
        return False
    await audit.record(
        session,
        actor=actor,
        action="job.cancel",
        entity_type="job",
        entity_id=job_id,
        summary="Задача отменена",
        now=now,
    )
    return True


@dataclass(frozen=True, slots=True)
class RecoveryReport:
    """The jobs :func:`recover_expired` touched."""

    requeued: tuple[int, ...] = ()
    failed: tuple[int, ...] = ()


async def recover_expired(session: AsyncSession, now: int) -> RecoveryReport:
    """Take back running jobs whose lease ran out (``locked_until <= now`` or missing).

    ``attempts < max_attempts``: ``queued`` again, claimable at once, ``step`` kept so the flow
    resumes. Otherwise terminal ``failed``. Either way a redacted line is added to the log.
    """
    rows = (
        (
            await session.execute(
                select(Job)
                .where(
                    Job.status == _RUNNING,
                    (Job.locked_until.is_(None)) | (Job.locked_until <= now),
                )
                .order_by(Job.id)
                .execution_options(populate_existing=True)
            )
        )
        .scalars()
        .all()
    )
    requeued: list[int] = []
    failed: list[int] = []
    for job in rows:
        job.locked_by = None
        job.locked_until = None
        if job.attempts < job.max_attempts:
            job.status = _QUEUED
            job.run_after = now
            job.last_error = "lease expired: the worker stopped; resuming"
            requeued.append(job.id)
            line = "recovered: lease expired, queued again"
        else:
            job.status = _FAILED
            job.finished_at = now
            job.last_error = "lease expired and no attempts are left"
            failed.append(job.id)
            line = "recovered: lease expired, attempts exhausted"
        await session.flush()
        await append_log(session, job.id, line, now=now)
    return RecoveryReport(tuple(requeued), tuple(failed))


# ---------------------------------------------------------------------------
# Reading (UI)
# ---------------------------------------------------------------------------

_MAX_PAGE: Final = 200


@dataclass(frozen=True, slots=True)
class JobView:
    """A job without its log (list rows)."""

    id: int
    kind: str
    node_id: int | None
    status: str
    step: str | None
    attempts: int
    max_attempts: int
    run_after: int
    created_at: int
    created_by: str
    started_at: int | None
    finished_at: int | None
    locked_by: str | None
    locked_until: int | None
    last_error: str | None
    dedup_key: str | None


@dataclass(frozen=True, slots=True)
class JobDetail:
    """One job with the redacted tail of its log."""

    job: JobView
    payload: dict[str, Any]
    log_tail: str
    log_truncated: bool


@dataclass(frozen=True, slots=True)
class JobPage:
    """A page of the job list, newest first."""

    items: tuple[JobView, ...]
    total: int
    limit: int
    offset: int


def _view(job: Job) -> JobView:
    return JobView(
        id=job.id,
        kind=job.kind,
        node_id=job.node_id,
        status=job.status,
        step=job.step,
        attempts=job.attempts,
        max_attempts=job.max_attempts,
        run_after=job.run_after,
        created_at=job.created_at,
        created_by=job.created_by,
        started_at=job.started_at,
        finished_at=job.finished_at,
        locked_by=job.locked_by,
        locked_until=job.locked_until,
        last_error=_clean_error(job.last_error),
        dedup_key=job.dedup_key,
    )


async def list_jobs(
    session: AsyncSession,
    *,
    status: str | None = None,
    kind: str | None = None,
    node_id: int | None = None,
    limit: int = 50,
    offset: int = 0,
) -> JobPage:
    """Jobs newest first with optional filters; ``limit`` is clamped to 1..200, ``offset`` >= 0."""
    limit = min(max(int(limit), 1), _MAX_PAGE)
    offset = max(int(offset), 0)
    conds = []
    if status is not None:
        conds.append(Job.status == status)
    if kind is not None:
        conds.append(Job.kind == kind)
    if node_id is not None:
        conds.append(Job.node_id == node_id)
    total = await session.scalar(select(func.count()).select_from(Job).where(*conds))
    rows = (
        (
            await session.execute(
                select(Job).where(*conds).order_by(Job.id.desc()).limit(limit).offset(offset)
            )
        )
        .scalars()
        .all()
    )
    return JobPage(tuple(_view(r) for r in rows), int(total or 0), limit, offset)


async def get_job(
    session: AsyncSession, job_id: int, *, log_tail_bytes: int = 32 * 1024
) -> JobDetail:
    """One job with the last ``log_tail_bytes`` of its log (redacted again on the way out)."""
    job = await session.get(Job, job_id)
    if job is None:
        raise NotFound("Задача не найдена")
    raw = (job.log or "").encode("utf-8")
    keep = min(max(int(log_tail_bytes), 0), LOG_CAP_BYTES)
    truncated = len(raw) > keep
    tail = raw[len(raw) - keep :] if keep else b""
    payload = json.loads(job.payload_json)
    return JobDetail(
        job=_view(job),
        payload=payload if isinstance(payload, dict) else {},
        log_tail=redact_text(tail.decode("utf-8", "ignore")),
        log_truncated=truncated,
    )
