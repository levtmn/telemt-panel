"""Facts about the control VM itself (design 1.3 ``hostinfo`` loop, 9.1, 13.1).

Every 60 seconds :class:`HostInfo` gathers a :class:`~mtpanel.domain.alerts_rules.HostFacts`:

* free and total bytes of the filesystem that holds the state directory (``shutil.disk_usage`` in
  a thread);
* the size of the SQLite ``-wal`` file (a missing file is ``0``: after a ``TRUNCATE`` checkpoint
  with no open connection SQLite removes it);
* the latest *finished* backup (kind, status, finish time) and the time of the first successful
  one from the ``backups`` table;
* the uploader's status file ``<upload_dir>/last.json`` (``deploy/control/upload.sh``): only
  ``last_upload_at`` is used. A missing file is "unknown"; a malformed one is logged and also
  "unknown" (the rules treat an unknown value as *undecided*, never as a verdict);
* whether uploads are expected at all (the ``backup.upload_enabled`` setting, else "a GCS bucket
  is configured");
* how many notifications ended ``failed`` in the look-back window (counted here with ``COUNT(*)``;
  ``outbox.recent_failures`` is capped at 50 and would saturate).

The facts go into a :class:`HostFactsStore`. The alerting loop reads the latest
:class:`HostSnapshot` from there, **not** from the database, and uses its ``generation`` so that one
observation is judged once (see :mod:`mtpanel.worker.alerting`).

Parsing and decisions are pure functions (``parse_uploader_status``, ``upload_enabled``,
``build_host_facts``); all I/O is in :class:`HostInfo`.

Settings helpers
----------------
:func:`read_setting` / :func:`write_setting` are the small ``settings``-table helpers shared by the
worker modules (the heartbeat, the daily jobs' ``last_day`` keys, the alerting baselines). A value
is stored as JSON text in ``value_json``; ``value_enc`` is left alone by readers and cleared by
writers (a key is either plain or encrypted, never both).
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import shutil
import sqlite3
import stat
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, NamedTuple

from sqlalchemy import func, select
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.exc import OperationalError as SAOperationalError
from sqlalchemy.exc import TimeoutError as SAPoolTimeoutError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import read_session
from mtpanel.db.enums import BackupStatus
from mtpanel.db.models import Backup, Notification, Setting
from mtpanel.domain.alerts_rules import HostFacts
from mtpanel.timeutil import Clock

__all__ = [
    "NOTIFY_FAILED_WINDOW_S",
    "TRANSIENT_DB_ERRORS",
    "UPLOADER_STATUS_NAME",
    "UPLOAD_ENABLED_KEY",
    "DiskUsage",
    "DiskUsageFn",
    "HostFactsStore",
    "HostInfo",
    "HostSnapshot",
    "UploaderStatus",
    "UploaderStatusError",
    "build_host_facts",
    "count_failed_notifications",
    "parse_uploader_status",
    "read_setting",
    "read_settings_prefix",
    "read_uploader_status",
    "system_disk_usage",
    "upload_enabled",
    "write_setting",
]

log = logging.getLogger(__name__)

#: Errors that mean "the database is busy or unreachable right now" (a locked file, a pool
#: timeout): the callers retry later instead of crashing their loop.
TRANSIENT_DB_ERRORS: Final = (
    SAOperationalError,
    SAPoolTimeoutError,
    sqlite3.OperationalError,
    TimeoutError,
)

#: File name of the uploader's status inside ``paths.upload_dir``.
UPLOADER_STATUS_NAME: Final = "last.json"
#: The uploader writes a few hundred bytes; anything bigger is not its file.
_UPLOADER_MAX_BYTES: Final = 64 * 1024
_MAX_EPOCH: Final = 253_402_300_799  # 9999-12-31T23:59:59Z
#: Error codes ``upload.sh`` writes; anything else is reported as ``other`` (never copied).
_UPLOADER_ERRORS: Final = frozenset({"no_bucket", "bad_bucket", "bad_header", "gcloud_failed"})

#: ``settings`` key that switches the "no uploaded backup" rule on or off (JSON boolean).
UPLOAD_ENABLED_KEY: Final = "backup.upload_enabled"

#: ``notify_failed`` looks at notifications that ended ``failed`` this long ago or later.
NOTIFY_FAILED_WINDOW_S: Final = 24 * 3600


# ---------------------------------------------------------------------------------------------
# Settings helpers
# ---------------------------------------------------------------------------------------------


async def read_setting(session: AsyncSession, key: str) -> Any:
    """The decoded JSON value of ``settings[key]``; ``None`` when missing, empty or not JSON."""
    raw = await session.scalar(select(Setting.value_json).where(Setting.key == key))
    if raw is None:
        return None
    try:
        return json.loads(raw)
    except (ValueError, RecursionError):  # not JSON, or nested deeper than the parser allows
        log.warning("setting %s is not valid JSON; ignored", key)
        return None


async def read_settings_prefix(session: AsyncSession, prefix: str) -> dict[str, str | None]:
    """``{key: value_json}`` of every setting whose key starts with ``prefix`` (raw JSON text)."""
    rows = await session.execute(
        select(Setting.key, Setting.value_json).where(
            Setting.key.startswith(prefix, autoescape=True)
        )
    )
    return {key: value for key, value in rows.all()}  # noqa: C416 (Row pairs)


async def write_setting(
    session: AsyncSession, key: str, value: Any, *, now: int, actor: str = "worker"
) -> None:
    """Upsert ``settings[key]`` as JSON text. The caller owns the transaction (no commit here)."""
    statement = sqlite_insert(Setting).values(
        key=key,
        value_json=json.dumps(value, separators=(",", ":"), sort_keys=True),
        value_enc=None,
        updated_at=now,
        updated_by=actor,
    )
    await session.execute(
        statement.on_conflict_do_update(
            index_elements=[Setting.key],
            set_={
                "value_json": statement.excluded.value_json,
                "value_enc": None,
                "updated_at": statement.excluded.updated_at,
                "updated_by": statement.excluded.updated_by,
            },
        )
    )


# ---------------------------------------------------------------------------------------------
# Pure parsing and decisions
# ---------------------------------------------------------------------------------------------


class UploaderStatusError(ValueError):
    """``last.json`` is not what ``upload.sh`` writes. The message never quotes the file."""


@dataclass(frozen=True, slots=True)
class UploaderStatus:
    """The parts of ``last.json`` the panel uses.

    ``last_upload_at`` is the time of the last *successful* upload (carried over by the uploader
    from earlier runs); ``ok``/``finished_at`` describe the latest run; ``error`` is a known short
    code or ``other``.
    """

    last_upload_at: int | None = None
    ok: bool | None = None
    finished_at: int | None = None
    error: str | None = None


def _epoch_or_none(data: dict[str, Any], name: str) -> int | None:
    value = data.get(name)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= _MAX_EPOCH:
        raise UploaderStatusError(f"{name} is not a valid epoch time")
    return value


def parse_uploader_status(raw: str | bytes) -> UploaderStatus:
    """Parse the text of ``last.json``; :class:`UploaderStatusError` when it does not fit.

    A field that is absent or ``null`` is unknown (``None``); a field of the wrong type makes the
    whole file malformed (a half-trusted status is worse than none).
    """
    if len(raw) > _UPLOADER_MAX_BYTES:
        raise UploaderStatusError("the status file is too large")
    try:
        data = json.loads(raw)
    except ValueError:
        raise UploaderStatusError("the status file is not valid JSON") from None
    except RecursionError:  # 64 KiB of '[' nests deeper than the parser's limit
        raise UploaderStatusError("the status file is nested too deeply") from None
    if not isinstance(data, dict):
        raise UploaderStatusError("the status file is not a JSON object")
    ok = data.get("ok")
    if ok is not None and not isinstance(ok, bool):
        raise UploaderStatusError("ok is not a boolean")
    error = data.get("error")
    if error is not None:
        if not isinstance(error, str):
            raise UploaderStatusError("error is not a string")
        error = error if error in _UPLOADER_ERRORS else "other"
    return UploaderStatus(
        last_upload_at=_epoch_or_none(data, "last_upload_at"),
        ok=ok,
        finished_at=_epoch_or_none(data, "finished_at"),
        error=error,
    )


def _read_regular_file(path: Path, limit: int) -> bytes:
    """Up to ``limit`` bytes of a regular file that is not a symlink.

    The directory belongs to the uploader's uid, so the file may be anything: a symlink is never
    followed (``O_NOFOLLOW``), the open cannot block on a FIFO (``O_NONBLOCK``) and only a regular
    file is read. Raises ``OSError`` for everything else, ``FileNotFoundError`` for a missing file.
    """
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a regular file")
        chunks: list[bytes] = []
        remaining = limit
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 65536))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def read_uploader_status(path: Path) -> UploaderStatus | None:
    """Read and parse ``path`` (blocking: call it in a thread). ``None`` means unknown.

    A missing file is normal before the first upload run; an unreadable one (a symlink, a FIFO, a
    directory, a permission error) or a malformed one is logged (without its content) and is
    unknown too. At most ``_UPLOADER_MAX_BYTES + 1`` bytes are read.
    """
    try:
        raw = _read_regular_file(path, _UPLOADER_MAX_BYTES + 1)
    except FileNotFoundError:
        return None
    except OSError as exc:
        log.warning("cannot read the uploader status file (%s)", type(exc).__name__)
        return None
    try:
        return parse_uploader_status(raw)
    except UploaderStatusError as exc:
        log.warning("the uploader status file is malformed: %s", exc)
        return None


def upload_enabled(setting_value: object, *, bucket_configured: bool) -> bool:
    """Are uploads expected? An explicit boolean setting wins, else "a bucket is configured"."""
    if isinstance(setting_value, bool):
        return setting_value
    return bucket_configured


class DiskUsage(NamedTuple):
    """Total and free bytes of a filesystem (the shape of ``shutil.disk_usage`` minus ``used``)."""

    total: int
    free: int


@dataclass(frozen=True, slots=True)
class LastBackup:
    """The most recent finished backup row."""

    kind: str
    status: str
    finished_at: int


def build_host_facts(
    *,
    disk: DiskUsage | None,
    wal_bytes: int | None,
    last_backup: LastBackup | None,
    first_ok_backup_at: int | None,
    uploader: UploaderStatus | None,
    upload_expected: bool,
    failed_notifications: int | None,
) -> HostFacts:
    """Assemble :class:`HostFacts` from gathered pieces (pure).

    ``backup_baseline_at`` is the finish time of the first successful backup: uploads are
    expected from then on, which keeps a fresh install (no backup yet, or one taken a minute ago)
    from raising ``backup_stale``.
    """
    return HostFacts(
        disk_total_bytes=None if disk is None else disk.total,
        disk_free_bytes=None if disk is None else disk.free,
        wal_bytes=wal_bytes,
        backup_upload_enabled=upload_expected,
        last_backup_uploaded_at=None if uploader is None else uploader.last_upload_at,
        backup_baseline_at=first_ok_backup_at,
        last_backup_status=None if last_backup is None else last_backup.status,
        last_backup_kind=None if last_backup is None else last_backup.kind,
        last_backup_finished_at=None if last_backup is None else last_backup.finished_at,
        failed_notifications=failed_notifications,
    )


# ---------------------------------------------------------------------------------------------
# Database reads
# ---------------------------------------------------------------------------------------------


async def count_failed_notifications(session: AsyncSession, *, since: int) -> int:
    """Notifications in status ``failed`` whose last attempt began at or after ``since``.

    A plain ``COUNT(*)``: unlike ``outbox.recent_failures`` it is not capped at 50. The attempt
    time is ``claimed_at`` (``created_at`` when a row failed without ever being claimed).
    """
    attempted = func.coalesce(Notification.claimed_at, Notification.created_at)
    total = await session.scalar(
        select(func.count())
        .select_from(Notification)
        .where(Notification.status == "failed", attempted >= since)
    )
    return int(total or 0)


async def _last_backup(session: AsyncSession) -> LastBackup | None:
    row = (
        await session.execute(
            select(Backup.kind, Backup.status, Backup.finished_at)
            .where(
                Backup.finished_at.is_not(None),
                Backup.status.in_((BackupStatus.OK.value, BackupStatus.FAILED.value)),
            )
            .order_by(Backup.finished_at.desc(), Backup.id.desc())
            .limit(1)
        )
    ).first()
    if row is None or row.finished_at is None:
        return None
    return LastBackup(kind=row.kind, status=row.status, finished_at=int(row.finished_at))


async def _first_ok_backup_at(session: AsyncSession) -> int | None:
    value = await session.scalar(
        select(func.min(Backup.finished_at)).where(Backup.status == BackupStatus.OK.value)
    )
    return None if value is None else int(value)


# ---------------------------------------------------------------------------------------------
# The store the alerting loop reads
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class HostSnapshot:
    """One observation of the host: the facts, when they were gathered, and a counter.

    ``generation`` grows by one with every :meth:`HostFactsStore.publish`; the alerting loop keeps
    the last generation it judged, so an observation is never counted twice.
    """

    facts: HostFacts
    gathered_at: int
    generation: int


class HostFactsStore:
    """Holds the latest :class:`HostSnapshot` (in memory, one writer, any number of readers)."""

    def __init__(self) -> None:
        self._latest: HostSnapshot | None = None
        self._generation = 0

    def publish(self, facts: HostFacts, now: int) -> HostSnapshot:
        self._generation += 1
        self._latest = HostSnapshot(facts=facts, gathered_at=now, generation=self._generation)
        return self._latest

    def latest(self) -> HostSnapshot | None:
        """The newest snapshot, or ``None`` before the first gather."""
        return self._latest


# ---------------------------------------------------------------------------------------------
# The gatherer
# ---------------------------------------------------------------------------------------------

DiskUsageFn = Callable[[Path], DiskUsage]


def system_disk_usage(path: Path) -> DiskUsage:
    usage = shutil.disk_usage(path)
    return DiskUsage(total=usage.total, free=usage.free)


def _wal_size(db_path: Path) -> int | None:
    wal = db_path.with_name(db_path.name + "-wal")
    try:
        return wal.stat().st_size
    except FileNotFoundError:
        return 0
    except OSError as exc:
        log.warning("cannot stat the WAL file (%s)", type(exc).__name__)
        return None


class HostInfo:
    """Gathers :class:`HostFacts` and publishes them to a :class:`HostFactsStore`.

    ``state_dir`` is where the free space is measured, ``db_path`` locates the ``-wal`` file,
    ``upload_status_path`` is the uploader's ``last.json`` and ``bucket_configured`` the default of
    "are uploads expected". ``disk_usage`` is injectable for tests.
    """

    def __init__(
        self,
        sessionmaker: async_sessionmaker[AsyncSession],
        clock: Clock,
        *,
        state_dir: Path,
        db_path: Path,
        upload_status_path: Path,
        bucket_configured: bool,
        store: HostFactsStore | None = None,
        disk_usage: DiskUsageFn = system_disk_usage,
        failed_window_s: int = NOTIFY_FAILED_WINDOW_S,
    ) -> None:
        self._sm = sessionmaker
        self._clock = clock
        self._state_dir = state_dir
        self._db_path = db_path
        self._upload_status_path = upload_status_path
        self._bucket_configured = bucket_configured
        self._store = store if store is not None else HostFactsStore()
        self._disk_usage = disk_usage
        self._failed_window_s = failed_window_s
        #: The last ``backup.upload_enabled`` value that was read; a busy database must not make
        #: the operator's choice fall back to the bucket default.
        self._last_setting: object = None

    @property
    def store(self) -> HostFactsStore:
        return self._store

    async def _disk(self) -> DiskUsage | None:
        try:
            return await asyncio.to_thread(self._disk_usage, self._state_dir)
        except OSError as exc:
            log.warning("cannot measure the free disk space (%s)", type(exc).__name__)
            return None

    async def _from_database(
        self, now: int
    ) -> tuple[LastBackup | None, int | None, bool, int | None]:
        """``(last backup, first ok backup, uploads expected, failed notifications)``.

        A busy database must not blank the disk and WAL facts or crash the loop: the
        database-derived values are then unknown (``None``) and the rules stay undecided. The
        "uploads are expected" flag keeps its last known value (the bucket default before the
        first successful read), so a locked database never switches ``backup_stale`` on or off.
        """
        try:
            async with read_session(self._sm) as session:
                last = await _last_backup(session)
                first_ok = await _first_ok_backup_at(session)
                setting = await read_setting(session, UPLOAD_ENABLED_KEY)
                failed = await count_failed_notifications(
                    session, since=now - self._failed_window_s
                )
        except TRANSIENT_DB_ERRORS as exc:
            log.warning("hostinfo: database busy (%s); backup facts unknown", type(exc).__name__)
            expected = upload_enabled(self._last_setting, bucket_configured=self._bucket_configured)
            return None, None, expected, None
        self._last_setting = setting
        return (
            last,
            first_ok,
            upload_enabled(setting, bucket_configured=self._bucket_configured),
            failed,
        )

    async def gather(self) -> HostFacts:
        """Collect the facts now (no publishing)."""
        now = self._clock.now()
        disk = await self._disk()
        wal = await asyncio.to_thread(_wal_size, self._db_path)
        uploader = await asyncio.to_thread(read_uploader_status, self._upload_status_path)
        last_backup, first_ok, expected, failed = await self._from_database(now)
        return build_host_facts(
            disk=disk,
            wal_bytes=wal,
            last_backup=last_backup,
            first_ok_backup_at=first_ok,
            uploader=uploader,
            upload_expected=expected,
            failed_notifications=failed,
        )

    async def step(self) -> HostSnapshot:
        """One loop iteration: gather and publish."""
        facts = await self.gather()
        return self._store.publish(facts, self._clock.now())
