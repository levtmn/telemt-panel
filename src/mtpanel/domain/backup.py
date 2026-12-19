"""Backups of the panel database: snapshot, compress, encrypt, rotate, verify, restore (design 13).

Pipeline of :func:`create_backup`
---------------------------------
1. A ``backups`` row is inserted with ``status='running'`` (and committed at once: the long work
   below holds no write transaction, so web and worker keep writing).
2. ``VACUUM INTO`` takes a consistent snapshot into a private (``0700``) work directory under
   ``paths.state_dir``. The live file is never copied byte for byte (a copy of a WAL database
   taken while it is written can be torn). ``PRAGMA integrity_check`` and ``PRAGMA
   foreign_key_check`` must both come back clean, otherwise the backup *fails* (a later restore
   of a damaged snapshot would be discovered only on the worst day); row counts of every table are
   collected.
3. The snapshot is streamed through zstd and age (to *all* ``backup.age_recipients``) into
   ``<backups_dir>/.<name>.part``, fsynced, and published without overwriting by a hard link to
   ``<kind>-<UTC yyyymmddThhmmssZ>.sqlite.zst.age`` (mode ``0640``; the directory is
   ``2750 mtpanel:mtpanel-upload`` in production, so ``mtpanel-upload`` can read it). The upload
   script only looks at ``*.age``, so it never sees the ``.part`` file.
4. The row becomes ``ok`` (path, size, sha256 of the encrypted file, ``row_counts_json``) or
   ``failed`` (a redacted, truncated error). Both write an audit row.
5. The work directory and the ``.part`` file are removed on every path (success, failure,
   cancellation of the awaiting task: the cleanup lives in the worker thread itself).

Encryption policy
-----------------
A backup holds every user secret, so it is **never written unencrypted into the backups
directory**. With no recipients configured :func:`create_backup` refuses (``NoRecipientsError``,
recorded as a ``failed`` row so the ``backup_failed`` alert fires) and a malformed recipient is
an error too (never a silent fallback to plaintext). One exception, decided here because the
design is silent: ``kind='pre_upgrade'`` (taken by ``upgrade.sh`` right before a migration) must
not block an upgrade on a box that has no age key yet, so it may be written *zstd-compressed but
unencrypted* to ``<state_dir>/snapshots/pre_upgrade-<ts>.sqlite.zst`` (directory ``0700``, file
``0600``). That directory is outside ``backups_dir``, the file has no ``.age`` name, so the
uploader never reads or sends it; the CLI warns loudly. With recipients configured,
``pre_upgrade`` is encrypted like everything else.

Retention
---------
:func:`apply_retention` keeps the newest ``backup.hourly_keep`` hourly files, ``daily`` files
younger than ``backup.keep_local_days`` days and the newest 5 ``pre_upgrade`` files. It deletes only
regular files (never symlinks) whose *name* matches this module's scheme, that live in the
managed directory (the name, not the stored path, decides: ``backups.local_path`` is never trusted
as a path) and that a ``backups`` row of the same kind records as ``ok``. The newest ``ok`` backup
of each kind is never deleted, however old. Hostconf archives (written by a shell script, not
recorded in the table) are never touched. Retention also marks ``running`` rows older than six
hours as failed and removes work directories, ``.part`` files and staged restore databases
(``.<db>.restore-*``) abandoned by a killed process.

Restore
-------
:func:`restore_backup` decrypts into a *staging file next to the target*, checks it, marks the
snapshot's ``running`` rows as failed, enters safe mode (:mod:`mtpanel.domain.restore`) and only
then publishes the staged file to the target path: the target path never holds a restored
database that is not in safe mode. Stop every ``mtpanel-*`` unit before replacing a live database.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import os
import re
import secrets
import shutil
import sqlite3
import stat
import tempfile
import threading
from collections.abc import Mapping, Sequence
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, BinaryIO, Final, Literal

import pyrage
import zstandard
from pyrage import x25519
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.config import Settings
from mtpanel.db import maintenance
from mtpanel.db.engine import (
    assert_not_in_write_tx,
    make_engine,
    make_sessionmaker,
    read_session,
    write_tx,
)
from mtpanel.db.enums import BackupKind, BackupStatus
from mtpanel.db.models import Backup
from mtpanel.domain import audit
from mtpanel.domain import restore as restore_state
from mtpanel.redact import redact_text
from mtpanel.timeutil import Clock, SystemClock, msk_day

__all__ = [
    "AGE_MAGIC",
    "BackupError",
    "BackupIntegrityError",
    "BackupResult",
    "DecryptionError",
    "InvalidBackupFileError",
    "InvalidRecipientError",
    "NoRecipientsError",
    "RestoreResult",
    "RetentionResult",
    "TargetExistsError",
    "VerifyResult",
    "apply_retention",
    "backup_filename",
    "choose_kind",
    "create_backup",
    "list_backups",
    "load_identities",
    "parse_backup_filename",
    "parse_identities",
    "parse_recipients",
    "private_snapshots_dir",
    "restore_backup",
    "row_counts",
    "verify_backup",
]

logger = logging.getLogger(__name__)

# --- file layout ------------------------------------------------------------------------------

#: First bytes of a binary age file; also what ``deploy/control/upload.sh`` checks before uploading.
AGE_MAGIC: Final = b"age-encryption.org/v1"
_ZSTD_MAGIC: Final = b"\x28\xb5\x2f\xfd"

#: Backups directory: ``2750 mtpanel:mtpanel-upload`` in production (design 1.2), files ``0640``.
BACKUPS_DIR_MODE: Final = 0o750
BACKUP_FILE_MODE: Final = 0o640
#: Private directory and files (work directories, unencrypted pre-upgrade snapshots).
PRIVATE_DIR_MODE: Final = 0o700
PRIVATE_FILE_MODE: Final = 0o600

#: Directory (under ``state_dir``) of unencrypted ``pre_upgrade`` snapshots (see module docstring).
SNAPSHOTS_DIRNAME: Final = "snapshots"
WORKDIR_PREFIX: Final = ".backup-"

#: How many ``pre_upgrade`` backups are kept (the design puts them outside the hourly rotation).
PRE_UPGRADE_KEEP: Final = 5
#: A ``running`` row or a work directory older than this was abandoned by a dead process.
STALE_AFTER_S: Final = 6 * 3600

#: zstd level: strong enough for a SQLite file, light on the shared-core e2-small VM.
ZSTD_LEVEL: Final = 8
_CHUNK: Final = 1024 * 1024
_ERROR_MAX_CHARS: Final = 500

_STAMP_FORMAT: Final = "%Y%m%dT%H%M%SZ"
_NAME_RE: Final = re.compile(
    r"(?P<kind>hourly|daily|pre_upgrade)-"
    r"(?P<y>[0-9]{4})(?P<mo>[0-9]{2})(?P<d>[0-9]{2})T"
    r"(?P<h>[0-9]{2})(?P<mi>[0-9]{2})(?P<s>[0-9]{2})Z"
    r"\.sqlite\.zst(?P<age>\.age)?",
    re.ASCII,
)
_PART_RE: Final = re.compile(
    r"\.(?:hourly|daily|pre_upgrade)-[0-9]{8}T[0-9]{6}Z\.sqlite\.zst(?:\.age)?\.part",
    re.ASCII,
)
#: Same shape hostconf.sh validates for ``age_recipients`` (X25519 public keys only).
_RECIPIENT_RE: Final = re.compile(r"age1[a-z0-9]{58}", re.ASCII)
_IDENTITY_PREFIX: Final = "AGE-SECRET-KEY-1"

_MANAGED_KINDS: Final = (
    BackupKind.HOURLY.value,
    BackupKind.DAILY.value,
    BackupKind.PRE_UPGRADE.value,
)


# --- errors -----------------------------------------------------------------------------------


class BackupError(Exception):
    """A backup, verification or restore failed. ``backup_id`` is the ``backups`` row, if any."""

    def __init__(self, message: str, *, backup_id: int | None = None) -> None:
        super().__init__(message)
        self.backup_id = backup_id


class NoRecipientsError(BackupError):
    """``backup.age_recipients`` is empty and the kind may not be written unencrypted."""


class InvalidRecipientError(BackupError):
    """A configured recipient is not an age X25519 public key."""


class DecryptionError(BackupError):
    """The file could not be decrypted: wrong identity, truncated or tampered ciphertext."""


class InvalidBackupFileError(BackupError):
    """The file is not a backup this module wrote (bad magic, bad zstd stream, not a database)."""


class BackupIntegrityError(BackupError):
    """``integrity_check`` / ``foreign_key_check`` of a snapshot or restored database failed."""


class TargetExistsError(BackupError):
    """Restore target (or a stale ``-wal`` / ``-shm`` / ``-journal``) exists, ``replace`` is off."""


class _PartInUseError(BackupError):
    """The hidden ``.part`` file of this very backup name exists: another process is writing it."""


# --- results ----------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class BackupResult:
    """A finished backup (``backups.status == 'ok'``)."""

    backup_id: int
    kind: str
    path: Path
    size_bytes: int
    sha256: str  # of the file as written (the encrypted file when ``encrypted``)
    row_counts: Mapping[str, int]
    encrypted: bool
    started_at: int
    finished_at: int


@dataclass(frozen=True, slots=True)
class VerifyResult:
    """What :func:`verify_backup` found in a healthy backup."""

    row_counts: Mapping[str, int]
    schema_revision: str | None  # alembic revision of the snapshot, ``None`` if unversioned
    encrypted: bool
    db_size_bytes: int


@dataclass(frozen=True, slots=True)
class RestoreResult:
    """A restored database that is in safe mode."""

    target: Path
    moved_aside: tuple[Path, ...]  # old database (+ -wal/-shm/-journal) if ``replace`` was used
    row_counts: Mapping[str, int]
    schema_revision: str | None
    backup_taken_at: int | None
    safe_mode: restore_state.SafeModeInfo


@dataclass(frozen=True, slots=True)
class RetentionResult:
    """What :func:`apply_retention` did."""

    deleted: tuple[str, ...]  # file names removed
    failed: tuple[tuple[str, str], ...]  # (file name, error) that could not be removed
    kept: int  # managed, recorded files left on disk
    stale_running_marked: int
    stale_temp_removed: int


# --- names ------------------------------------------------------------------------------------


def _stamp(ts: int) -> str:
    return datetime.fromtimestamp(ts, UTC).strftime(_STAMP_FORMAT)


def backup_filename(kind: str, ts: int, *, encrypted: bool = True) -> str:
    """``<kind>-<UTC yyyymmddThhmmssZ>.sqlite.zst[.age]`` (kind: hourly, daily, pre_upgrade)."""
    if kind not in _MANAGED_KINDS:
        raise ValueError(f"no file name scheme for backup kind {kind!r}")
    return f"{kind}-{_stamp(ts)}.sqlite.zst{'.age' if encrypted else ''}"


def parse_backup_filename(name: str) -> tuple[str, int, bool] | None:
    """``(kind, epoch, encrypted)`` of a name written by :func:`backup_filename`, else ``None``."""
    match = _NAME_RE.fullmatch(name)
    if match is None:
        return None
    try:
        moment = datetime(
            int(match["y"]),
            int(match["mo"]),
            int(match["d"]),
            int(match["h"]),
            int(match["mi"]),
            int(match["s"]),
            tzinfo=UTC,
        )
    except ValueError:
        return None
    return match["kind"], int(moment.timestamp()), match["age"] is not None


def private_snapshots_dir(settings: Settings) -> Path:
    """Where unencrypted ``pre_upgrade`` snapshots go (never the backups directory)."""
    return settings.paths.state_dir / SNAPSHOTS_DIRNAME


# --- age helpers ------------------------------------------------------------------------------


def parse_recipients(values: Sequence[str]) -> list[Any]:
    """age X25519 public keys (``age1...``) as pyrage recipients; duplicates are dropped.

    Anything else (an SSH key, a private key pasted by mistake, a typo) raises
    :class:`InvalidRecipientError` naming only the position, never the value.
    """
    recipients: list[Any] = []
    seen: set[str] = set()
    for index, raw in enumerate(values, start=1):
        text = raw.strip() if isinstance(raw, str) else ""
        if _RECIPIENT_RE.fullmatch(text) is None:
            raise InvalidRecipientError(
                f"backup.age_recipients[{index}] is not an age X25519 public key (age1...)"
            )
        if text in seen:
            continue
        seen.add(text)
        try:
            recipient: Any = x25519.Recipient.from_str(text)
        except pyrage.RecipientError as exc:
            raise InvalidRecipientError(
                f"backup.age_recipients[{index}] is not a valid age public key: {exc}"
            ) from exc
        recipients.append(recipient)
    return recipients


def parse_identities(text: str) -> list[Any]:
    """age X25519 identities from the text of an identity file (``age-keygen`` output).

    Blank lines and ``#`` comments are skipped, and so is a UTF-8 byte order mark (a key file that
    went through a Windows editor must not be the thing that blocks a disaster recovery). Nothing
    here echoes key material in errors.
    """
    identities: list[Any] = []
    for line in text.removeprefix("\ufeff").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not stripped.startswith(_IDENTITY_PREFIX):
            raise BackupError("identity file contains a line that is not an age secret key")
        try:
            identity: Any = x25519.Identity.from_str(stripped)
        except pyrage.IdentityError as exc:
            raise BackupError(f"identity file contains an invalid age secret key: {exc}") from exc
        identities.append(identity)
    if not identities:
        raise BackupError("identity file contains no age secret key")
    return identities


def load_identities(source: str | os.PathLike[str] | Sequence[Any]) -> list[Any]:
    """Identities from a file path, or pass-through of an already parsed sequence."""
    if isinstance(source, str | os.PathLike):
        try:
            text = Path(source).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise BackupError(f"cannot read identity file {os.fspath(source)!r}: {exc}") from exc
        return parse_identities(text)
    identities = list(source)
    if not identities:
        raise BackupError("no age identity given")
    return identities


# --- low-level file helpers -------------------------------------------------------------------


def _fsync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _ensure_dir(path: Path, mode: int, *, private: bool) -> None:
    """Create ``path`` with ``mode`` if missing; a private directory must not be open to others."""
    created = not path.exists()
    path.mkdir(parents=True, exist_ok=True, mode=mode)
    if created:
        os.chmod(path, mode)  # mkdir's mode is masked by the umask
    if private:
        info = os.lstat(path)
        if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o077:
            raise BackupError(f"{path} must be a private directory (mode 0700)")


class _HashingWriter:
    """File-like sink that hashes every byte it forwards (what pyrage writes is what we hash)."""

    def __init__(self, out: BinaryIO, digest: Any) -> None:
        self._out = out
        self._digest = digest
        self.size = 0

    def write(self, data: bytes) -> int:
        self._out.write(data)
        self._digest.update(data)
        self.size += len(data)
        return len(data)

    def flush(self) -> None:
        self._out.flush()


class _ZstdSink:
    """File-like sink that decompresses what is written and insists on one complete frame."""

    def __init__(self, out: BinaryIO) -> None:
        self._out = out
        self._dobj = zstandard.ZstdDecompressor().decompressobj()

    def write(self, data: bytes) -> int:
        if data:
            self._out.write(self._dobj.decompress(data))
        return len(data)

    def flush(self) -> None:
        self._out.flush()

    def finish(self) -> None:
        if not self._dobj.eof:
            raise InvalidBackupFileError("compressed stream is truncated")
        if self._dobj.unused_data:
            raise InvalidBackupFileError("unexpected data after the compressed stream")


def row_counts(db_path: str | os.PathLike[str]) -> dict[str, int]:
    """``{table: row count}`` of every table of a SQLite file (``sqlite_*`` internals excluded)."""
    with closing(sqlite3.connect(db_path, isolation_level=None)) as conn:
        tables = [
            str(row[0])
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' "
                "AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' ORDER BY name"
            )
        ]
        counts: dict[str, int] = {}
        for table in tables:
            quoted = '"' + table.replace('"', '""') + '"'
            counts[table] = int(conn.execute(f"SELECT count(*) FROM {quoted}").fetchone()[0])
    return counts


def _schema_revision(db_path: Path) -> str | None:
    with closing(sqlite3.connect(db_path, isolation_level=None)) as conn:
        try:
            row = conn.execute("SELECT version_num FROM alembic_version").fetchone()
        except sqlite3.OperationalError:
            return None
    return None if row is None else str(row[0])


def _check_database(path: Path) -> dict[str, int]:
    """Row counts of ``path``; :class:`BackupIntegrityError` unless it is a healthy database.

    ``integrity_check`` and ``foreign_key_check`` must both be clean. A file without a single
    table also fails: SQLite calls an empty (or zero-byte) file a perfectly healthy database, so
    without this a backup of nothing would "verify" and a restore would produce an unusable file.
    """
    try:
        problems = maintenance.integrity_check(path)
        violations = maintenance.foreign_key_check(path)
        counts = row_counts(path)
    except sqlite3.DatabaseError as exc:
        raise BackupIntegrityError(f"not a usable SQLite database: {exc}") from exc
    if problems:
        shown = "; ".join(problems[:3])
        raise BackupIntegrityError(f"integrity_check reported {len(problems)} problem(s): {shown}")
    if violations:
        raise BackupIntegrityError(f"foreign_key_check reported {len(violations)} violation(s)")
    if not counts:
        raise BackupIntegrityError("the database holds no tables")
    return counts


# --- create -----------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Job:
    db_path: Path
    workdir_root: Path
    out_dir: Path
    name: str
    recipients: list[Any] | None
    file_mode: int
    private_out: bool


@dataclass(frozen=True, slots=True)
class _Artifact:
    path: Path
    size_bytes: int
    sha256: str
    row_counts: dict[str, int]
    encrypted: bool


def _write_artifact(snapshot: Path, part: Path, job: _Job) -> tuple[str, int]:
    """Stream ``snapshot`` through zstd (and age) into ``part``; returns ``(sha256, size)``."""
    digest = hashlib.sha256()
    try:
        fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, job.file_mode)
    except FileExistsError as exc:
        raise _PartInUseError(
            f"{part.name} exists: another backup process is writing the same file; "
            "refusing to touch it"
        ) from exc
    with os.fdopen(fd, "wb") as out:
        os.fchmod(out.fileno(), job.file_mode)  # the umask may have removed bits
        sink = _HashingWriter(out, digest)
        compressor = zstandard.ZstdCompressor(level=ZSTD_LEVEL, write_checksum=True)
        with snapshot.open("rb") as src, compressor.stream_reader(src, closefd=False) as stream:
            if job.recipients is not None:
                pyrage.encrypt_io(stream, sink, job.recipients)
            else:
                shutil.copyfileobj(stream, sink, _CHUNK)
        out.flush()
        os.fsync(out.fileno())
    return digest.hexdigest(), sink.size


def _raise_if_cancelled(cancelled: threading.Event) -> None:
    if cancelled.is_set():
        raise BackupError("backup cancelled")


def _build_artifact(job: _Job, cancelled: threading.Event) -> _Artifact:
    """Everything that touches plaintext, in one synchronous function that cleans up after itself.

    It runs in a worker thread. Because the cleanup is *inside* it, a cancelled caller cannot
    leave the snapshot behind: the thread finishes (or fails) and removes its own files. The
    ``cancelled`` event is set when the awaiting task is cancelled; the thread then stops before
    the next expensive step and before publishing, so no finished-but-unrecorded file appears
    (only a cancellation that arrives after the atomic publish cannot be taken back).
    """
    final = job.out_dir / job.name
    part = job.out_dir / f".{job.name}.part"
    published = False
    part_owned = False  # only a ``.part`` file this call created may be removed by it
    workdir: Path | None = None
    try:
        if os.path.lexists(final):
            raise BackupError(f"backup file {job.name} already exists; refusing to overwrite it")
        workdir = Path(tempfile.mkdtemp(prefix=WORKDIR_PREFIX, dir=job.workdir_root))
        snapshot = maintenance.vacuum_into(job.db_path, workdir / "snapshot.sqlite")
        _raise_if_cancelled(cancelled)
        counts = _check_database(snapshot)
        _ensure_dir(
            job.out_dir,
            PRIVATE_DIR_MODE if job.private_out else BACKUPS_DIR_MODE,
            private=job.private_out,
        )
        part_owned = True
        try:
            sha256, size = _write_artifact(snapshot, part, job)
        except _PartInUseError:
            part_owned = False  # the file belongs to a concurrent backup: leave it alone
            raise
        _raise_if_cancelled(cancelled)
        try:
            os.link(part, final)  # atomic and never overwrites (rename() would)
        except FileExistsError as exc:
            raise BackupError(
                f"backup file {job.name} already exists; refusing to overwrite it"
            ) from exc
        published = True
        os.unlink(part)
        part_owned = False  # a concurrent backup of the same name may create it again now
        _fsync_dir(job.out_dir)
        published = False  # from here on nothing below may delete the finished file
        return _Artifact(
            path=final,
            size_bytes=size,
            sha256=sha256,
            row_counts=counts,
            encrypted=job.recipients is not None,
        )
    except BaseException:
        if published:
            with contextlib.suppress(OSError):
                final.unlink()
        raise
    finally:
        if part_owned:
            with contextlib.suppress(OSError):
                part.unlink()
        if workdir is not None:
            shutil.rmtree(workdir, ignore_errors=True)


def _check_kind(kind: str) -> str:
    try:
        value = BackupKind(kind).value
    except ValueError:
        raise ValueError(f"unknown backup kind {kind!r}") from None
    if value == BackupKind.HOSTCONF.value:
        raise ValueError(
            "hostconf archives are produced by deploy/control/hostconf.sh, not by create_backup"
        )
    return value


def _encryption_plan(settings: Settings, kind: str) -> list[Any] | None:
    """Recipients to encrypt to, or ``None`` for the one allowed unencrypted case (pre_upgrade)."""
    configured = settings.backup.age_recipients
    if configured:
        return parse_recipients(configured)
    if kind == BackupKind.PRE_UPGRADE.value:
        return None
    raise NoRecipientsError(
        "backup.age_recipients is empty: refusing to write an unencrypted backup "
        "(generate a key with 'mtpanel backup keygen' and put its public key into mtpanel.toml)"
    )


def _error_text(exc: BaseException) -> str:
    text = str(exc) or type(exc).__name__
    if not isinstance(exc, BackupError):
        text = f"{type(exc).__name__}: {text}"
    return redact_text(text)[:_ERROR_MAX_CHARS]


async def _mark_failed(
    sm: async_sessionmaker[AsyncSession],
    backup_id: int,
    exc: BaseException,
    *,
    clock: Clock,
    actor: str,
) -> None:
    """Best effort: a failure to record a failure must not hide the original error."""
    message = _error_text(exc)
    try:
        async with write_tx(sm) as session:
            row = await session.get(Backup, backup_id)
            if row is None:
                return
            now = clock.now()
            row.status = BackupStatus.FAILED.value
            row.finished_at = now
            row.error = message
            row.local_path = None
            row.integrity_ok = False if isinstance(exc, BackupIntegrityError) else None
            await audit.record(
                session,
                actor=actor,
                action="backup.failed",
                entity_type="backup",
                entity_id=backup_id,
                summary=f"Не удалось создать резервную копию ({row.kind}): {message}",
                diff={"kind": row.kind, "error": message},
                now=now,
            )
    except Exception:
        logger.exception("could not record the failure of backup %s", backup_id)


async def create_backup(
    settings: Settings,
    *,
    kind: str,
    clock: Clock,
    sessionmaker: async_sessionmaker[AsyncSession] | None = None,
    actor: str = "cli",
) -> BackupResult:
    """Create one backup file and record it in ``backups``; see the module docstring.

    ``kind`` is ``hourly``, ``daily`` or ``pre_upgrade`` (``hostconf`` is a recognised value of the
    table but its archives come from ``deploy/control/hostconf.sh``; passing it raises
    ``ValueError``, as does an unknown kind). Without ``sessionmaker`` the function opens (and
    disposes) its own engine on ``settings.paths.db_path``. Any failure after the ``running`` row
    exists is recorded as ``failed`` and re-raised as :class:`BackupError` (``backup_id`` set);
    a missing database raises before anything is recorded.
    """
    assert_not_in_write_tx("creating a backup")
    value = _check_kind(kind)
    engine = None
    if sessionmaker is None:
        engine = make_engine(settings.paths.db_path)
        sessionmaker = make_sessionmaker(engine)
    try:
        started_at = clock.now()
        async with write_tx(sessionmaker) as session:
            row = Backup(kind=value, started_at=started_at, status=BackupStatus.RUNNING.value)
            session.add(row)
            await session.flush()
            backup_id = row.id
        try:
            recipients = _encryption_plan(settings, value)
            encrypted = recipients is not None
            job = _Job(
                db_path=settings.paths.db_path,
                workdir_root=settings.paths.state_dir,
                out_dir=settings.paths.backups_dir
                if encrypted
                else private_snapshots_dir(settings),
                name=backup_filename(value, started_at, encrypted=encrypted),
                recipients=recipients,
                file_mode=BACKUP_FILE_MODE if encrypted else PRIVATE_FILE_MODE,
                private_out=not encrypted,
            )
            # No write transaction is open here: web and worker keep writing during the snapshot.
            cancelled = threading.Event()
            try:
                artifact = await asyncio.to_thread(_build_artifact, job, cancelled)
            except asyncio.CancelledError:
                cancelled.set()  # the thread cleans up after itself and must not publish
                raise
        except Exception as exc:
            await _mark_failed(sessionmaker, backup_id, exc, clock=clock, actor=actor)
            if isinstance(exc, BackupError):
                exc.backup_id = backup_id
                raise
            raise BackupError(_error_text(exc), backup_id=backup_id) from exc
        finished_at = clock.now()
        try:
            async with write_tx(sessionmaker) as session:
                done = await session.get(Backup, backup_id)
                if done is None:  # pragma: no cover - the row was committed above
                    raise BackupError("backups row vanished", backup_id=backup_id)
                done.status = BackupStatus.OK.value
                done.finished_at = finished_at
                done.local_path = os.fspath(artifact.path)
                done.size_bytes = artifact.size_bytes
                done.sha256 = artifact.sha256
                done.integrity_ok = True
                done.row_counts_json = json.dumps(
                    artifact.row_counts, sort_keys=True, separators=(",", ":")
                )
                done.error = None
                await audit.record(
                    session,
                    actor=actor,
                    action="backup.create",
                    entity_type="backup",
                    entity_id=backup_id,
                    summary=f"Создана резервная копия ({value}): {artifact.path.name}",
                    diff={
                        "kind": value,
                        "file": artifact.path.name,
                        "size_bytes": artifact.size_bytes,
                        "sha256_fp": artifact.sha256[:12],
                        "encrypted": artifact.encrypted,
                    },
                    now=finished_at,
                )
        except Exception as exc:
            # The file is not recorded as ok: do not leave an orphan the retention never sees.
            with contextlib.suppress(OSError):
                artifact.path.unlink()
            await _mark_failed(sessionmaker, backup_id, exc, clock=clock, actor=actor)
            raise BackupError(_error_text(exc), backup_id=backup_id) from exc
        return BackupResult(
            backup_id=backup_id,
            kind=value,
            path=artifact.path,
            size_bytes=artifact.size_bytes,
            sha256=artifact.sha256,
            row_counts=dict(artifact.row_counts),
            encrypted=artifact.encrypted,
            started_at=started_at,
            finished_at=finished_at,
        )
    finally:
        if engine is not None:
            await engine.dispose()


async def choose_kind(
    sessionmaker: async_sessionmaker[AsyncSession], *, clock: Clock
) -> Literal["hourly", "daily"]:
    """``daily`` for the first backup of each Moscow calendar day, ``hourly`` otherwise.

    The hourly timer runs ``mtpanel backup create`` without a kind (``auto``); this is what makes
    the "14 daily" of the retention policy exist at all. The day is the Moscow day of the newest
    ``ok`` daily backup, so a failed daily is retried on the next run.
    """
    async with read_session(sessionmaker) as session:
        last = (
            await session.execute(
                select(func.max(Backup.started_at)).where(
                    Backup.kind == BackupKind.DAILY.value, Backup.status == BackupStatus.OK.value
                )
            )
        ).scalar_one()
    if last is not None and msk_day(last) == msk_day(clock.now()):
        return "hourly"
    return "daily"


async def list_backups(session: AsyncSession, *, limit: int = 50) -> list[Backup]:
    """The newest ``limit`` rows of ``backups``, newest first."""
    result = await session.execute(
        select(Backup).order_by(Backup.started_at.desc(), Backup.id.desc()).limit(max(1, limit))
    )
    return list(result.scalars())


# --- retention --------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Entry:
    backup_id: int
    kind: str
    started_at: int
    path: Path

    @property
    def name(self) -> str:
        return self.path.name


def _local_file(settings: Settings, name: str) -> Path | None:
    """The managed path a file *name* maps to, or ``None`` if it is not one of ours."""
    match = _NAME_RE.fullmatch(name)
    if match is None:
        return None
    if match["age"]:
        return settings.paths.backups_dir / name
    if match["kind"] != BackupKind.PRE_UPGRADE.value:
        return None  # only pre_upgrade may exist unencrypted
    return private_snapshots_dir(settings) / name


def _is_regular_file(path: Path) -> bool:
    try:
        return stat.S_ISREG(os.lstat(path).st_mode)
    except OSError:
        return False


def _select_expired(
    entries: Sequence[_Entry], *, hourly_keep: int, keep_local_days: int, now: int
) -> list[_Entry]:
    """Entries to delete; the newest entry of each kind is always kept (see module docstring)."""
    expired: list[_Entry] = []
    cutoff = now - max(0, keep_local_days) * 86400
    for kind in _MANAGED_KINDS:
        group = sorted(
            (e for e in entries if e.kind == kind),
            key=lambda e: (e.started_at, e.backup_id),
            reverse=True,
        )
        for index, entry in enumerate(group):
            if index == 0:
                continue  # never delete the newest
            if kind == BackupKind.HOURLY.value:
                drop = index >= max(0, hourly_keep)
            elif kind == BackupKind.DAILY.value:
                drop = entry.started_at < cutoff
            else:
                drop = index >= PRE_UPGRADE_KEEP
            if drop:
                expired.append(entry)
    return expired


def _sweep_stale_files(settings: Settings, *, now: int) -> int:
    """Remove work directories, ``.part`` files and staged restores abandoned by a dead process.

    A killed ``backup create`` leaves its plaintext snapshot in ``.backup-*`` and a half-written
    ``.part``; a killed ``backup restore`` leaves the decrypted database as ``.<db>.restore-*`` in
    the database's directory. All of them are private (``0700`` / ``0600``) and only removed once
    older than six hours, so a live run is never touched.
    """
    removed = 0
    uid = os.geteuid()
    state_dir = settings.paths.state_dir
    staged_re = re.compile(
        rf"\.{re.escape(settings.paths.db_path.name)}\.restore-[0-9a-f]{{12}}"
        r"(?:-wal|-shm|-journal)?",
        re.ASCII,
    )
    with contextlib.suppress(OSError), os.scandir(settings.paths.db_path.parent) as it:
        for entry in it:
            if staged_re.fullmatch(entry.name) is None:
                continue
            info = entry.stat(follow_symlinks=False)
            if (
                stat.S_ISREG(info.st_mode)
                and info.st_uid == uid
                and now - info.st_mtime > STALE_AFTER_S
            ):
                with contextlib.suppress(OSError):
                    os.unlink(entry.path)
                    removed += 1
    with contextlib.suppress(OSError), os.scandir(state_dir) as it:
        for entry in it:
            if not entry.name.startswith(WORKDIR_PREFIX):
                continue
            info = entry.stat(follow_symlinks=False)
            if (
                stat.S_ISDIR(info.st_mode)
                and info.st_uid == uid
                and now - info.st_mtime > STALE_AFTER_S
            ):
                shutil.rmtree(entry.path, ignore_errors=True)
                removed += 1
    for directory in (settings.paths.backups_dir, private_snapshots_dir(settings)):
        with contextlib.suppress(OSError), os.scandir(directory) as it:
            for entry in it:
                if _PART_RE.fullmatch(entry.name) is None:
                    continue
                info = entry.stat(follow_symlinks=False)
                if (
                    stat.S_ISREG(info.st_mode)
                    and info.st_uid == uid
                    and now - info.st_mtime > STALE_AFTER_S
                ):
                    with contextlib.suppress(OSError):
                        os.unlink(entry.path)
                        removed += 1
    return removed


async def apply_retention(
    settings: Settings,
    *,
    clock: Clock,
    sessionmaker: async_sessionmaker[AsyncSession] | None = None,
    actor: str = "cli",
) -> RetentionResult:
    """Delete expired backup files, then housekeep stale state; see the module docstring.

    Files are removed first, then the rows are updated (``local_path`` becomes ``NULL``; the row
    stays as history, including ``uploaded_at`` / ``gcs_uri``). A file that cannot be removed is
    reported in ``failed`` and its row is left unchanged. No database lock is held while files are
    deleted.
    """
    assert_not_in_write_tx("applying backup retention")
    engine = None
    if sessionmaker is None:
        engine = make_engine(settings.paths.db_path)
        sessionmaker = make_sessionmaker(engine)
    try:
        now = clock.now()
        async with read_session(sessionmaker) as session:
            rows = (
                (
                    await session.execute(
                        select(Backup).where(
                            Backup.status == BackupStatus.OK.value,
                            Backup.kind.in_(_MANAGED_KINDS),
                            Backup.local_path.is_not(None),
                        )
                    )
                )
                .scalars()
                .all()
            )
        entries: list[_Entry] = []
        for row in rows:
            name = Path(row.local_path or "").name
            managed = _local_file(settings, name)
            parsed = parse_backup_filename(name)
            if managed is None or parsed is None or parsed[0] != row.kind:
                continue  # not our naming scheme (or a row of another kind): never touched
            if _is_regular_file(managed):
                entries.append(
                    _Entry(backup_id=row.id, kind=row.kind, started_at=row.started_at, path=managed)
                )
        expired = _select_expired(
            entries,
            hourly_keep=settings.backup.hourly_keep,
            keep_local_days=settings.backup.keep_local_days,
            now=now,
        )
        removed: list[_Entry] = []
        failed: list[tuple[str, str]] = []
        for entry in expired:
            try:
                await asyncio.to_thread(entry.path.unlink)
            except FileNotFoundError:
                removed.append(entry)  # already gone: only the row needs updating
            except OSError as exc:
                failed.append((entry.name, redact_text(str(exc))[:_ERROR_MAX_CHARS]))
            else:
                removed.append(entry)
        stale_temp = await asyncio.to_thread(_sweep_stale_files, settings, now=now)
        async with write_tx(sessionmaker) as session:
            if removed:
                await session.execute(
                    update(Backup)
                    .where(Backup.id.in_([e.backup_id for e in removed]))
                    .values(local_path=None)
                )
            stale_rows = await session.execute(
                update(Backup)
                .where(
                    Backup.status == BackupStatus.RUNNING.value,
                    Backup.started_at < now - STALE_AFTER_S,
                )
                .values(
                    status=BackupStatus.FAILED.value,
                    finished_at=now,
                    error="interrupted: the backup process died before finishing",
                )
            )
            stale_running = int(stale_rows.rowcount or 0)  # type: ignore[attr-defined]
            if removed or failed or stale_running or stale_temp:
                await audit.record(
                    session,
                    actor=actor,
                    action="backup.retention",
                    summary=(
                        f"Ротация резервных копий: удалено {len(removed)}, "
                        f"не удалось удалить {len(failed)}"
                    ),
                    diff={
                        "deleted": sorted(e.name for e in removed),
                        "failed": [name for name, _ in failed],
                        "stale_running_marked": stale_running,
                        "stale_temp_removed": stale_temp,
                    },
                    now=now,
                )
        return RetentionResult(
            deleted=tuple(sorted(e.name for e in removed)),
            failed=tuple(failed),
            kept=len(entries) - len(removed),
            stale_running_marked=stale_running,
            stale_temp_removed=stale_temp,
        )
    finally:
        if engine is not None:
            await engine.dispose()


# --- verify and restore -----------------------------------------------------------------------


def _decrypt_to_database(source: Path, identities: Sequence[Any] | None, dest: Path) -> bool:
    """Decrypt (if encrypted) and decompress ``source`` into the new file ``dest`` (mode 0600).

    Returns whether the source was age-encrypted. ``dest`` is created exclusively and fsynced;
    the caller owns its removal on failure. Nothing here trusts the output until the caller has
    run the integrity check: age authenticates chunk by chunk, so a truncated file leaves partial
    plaintext behind before the error is raised.
    """
    try:
        fin = source.open("rb")
    except OSError as exc:
        raise InvalidBackupFileError(f"cannot read {source}: {exc}") from exc
    with fin:
        head = fin.read(len(AGE_MAGIC))
        fin.seek(0)
        encrypted = head == AGE_MAGIC
        if not encrypted and head[:4] != _ZSTD_MAGIC:
            raise InvalidBackupFileError(f"{source.name} is neither an age file nor a zstd file")
        if encrypted and not identities:
            raise DecryptionError("the backup is encrypted: an age identity file is required")
        fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, PRIVATE_FILE_MODE)
        with os.fdopen(fd, "wb") as out:
            sink = _ZstdSink(out)
            try:
                if encrypted:
                    pyrage.decrypt_io(fin, sink, list(identities or ()))
                else:
                    shutil.copyfileobj(fin, sink, _CHUNK)
                sink.finish()
            except pyrage.DecryptError as exc:
                raise DecryptionError(f"cannot decrypt {source.name}: {exc}") from exc
            except zstandard.ZstdError as exc:
                raise InvalidBackupFileError(
                    f"{source.name} holds a corrupt zstd stream: {exc}"
                ) from exc
            except OSError as exc:
                # pyrage reports a failed age chunk (truncated or tampered ciphertext) as a bare
                # OSError('decryption error') without an errno; real I/O errors carry one.
                if exc.errno is None and str(exc) == "decryption error":
                    raise DecryptionError(
                        f"{source.name} is corrupt or has been tampered with"
                    ) from exc
                raise
            out.flush()
            os.fsync(out.fileno())
    return encrypted


def verify_backup(
    path: str | os.PathLike[str],
    identity_file: str | os.PathLike[str] | Sequence[Any] | None = None,
    *,
    tmp_dir: str | os.PathLike[str] | None = None,
) -> VerifyResult:
    """Decrypt and decompress ``path`` into a private temp file and check the database in it.

    ``identity_file`` is an age identity file (or already parsed identities); it may be ``None``
    only for an unencrypted ``pre_upgrade`` snapshot. Raises :class:`DecryptionError` (wrong key,
    corruption), :class:`InvalidBackupFileError` or :class:`BackupIntegrityError`; a normal return
    means the backup restores to a healthy database. The temp directory (``tmp_dir`` or the system
    default) is removed on every path.
    """
    source = Path(path)
    identities = None if identity_file is None else load_identities(identity_file)
    workdir = Path(tempfile.mkdtemp(prefix=".backup-verify-", dir=tmp_dir))
    try:
        dest = workdir / "database.sqlite"
        encrypted = _decrypt_to_database(source, identities, dest)
        counts = _check_database(dest)
        return VerifyResult(
            row_counts=counts,
            schema_revision=_schema_revision(dest),
            encrypted=encrypted,
            db_size_bytes=dest.stat().st_size,
        )
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def _taken_at_from_name(name: str) -> int | None:
    parsed = parse_backup_filename(name)
    return None if parsed is None else parsed[1]


def _prepare_staged(source: Path, identities: Sequence[Any] | None, staged: Path) -> dict[str, int]:
    _decrypt_to_database(source, identities, staged)
    return _check_database(staged)


def _finalize_single_file(staged: Path) -> None:
    """Fold the WAL into the main file, drop the sidecars, fix the mode and flush to disk."""
    with closing(sqlite3.connect(staged, isolation_level=None)) as conn:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        mode = str(conn.execute("PRAGMA journal_mode = DELETE").fetchone()[0]).lower()
    if mode != "delete":
        raise BackupError(f"could not switch the restored database to a single file ({mode})")
    for suffix in _SIDECAR_SUFFIXES[1:]:
        if os.path.lexists(_named(staged, suffix)):
            raise BackupError(f"restored database still has a {suffix} file")
    os.chmod(staged, BACKUP_FILE_MODE)
    fd = os.open(staged, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


#: Files SQLite pairs with a database by name. A stale one next to a *new* database file would be
#: applied to it (a ``-wal`` is replayed, a hot ``-journal`` is rolled back into it), so all of them
#: count as "the old database" when a restore is about to publish a file.
_SIDECAR_SUFFIXES: Final = ("", "-wal", "-shm", "-journal")


def _named(target: Path, kind: str, tag: str = "") -> Path:
    """``<target name><tag><kind>``: sidecar ``kind`` of ``target`` (or of its aside ``tag``)."""
    return target.with_name(f"{target.name}{tag}{kind}")


def _sidecars(target: Path) -> list[Path]:
    return [_named(target, kind) for kind in _SIDECAR_SUFFIXES]


def _move_aside(target: Path, *, stamp: str) -> list[tuple[Path, Path]]:
    """Rename the database and its sidecars to ``<name>.pre-restore-<stamp>[-n]<sidecar kind>``.

    The sidecar kind goes *after* the tag (``mtpanel.db.pre-restore-X-wal``), so that the renamed
    files pair up exactly as SQLite expects (``<database>-wal``): opening the moved-aside database
    replays its own WAL and shows the last commits. ``<name>-wal.pre-restore-X`` would strand
    them under a name no SQLite ever looks for.
    """
    existing = [kind for kind in _SIDECAR_SUFFIXES if os.path.lexists(_named(target, kind))]
    tag = f".pre-restore-{stamp}"
    counter = 0
    # Any of the four names being taken makes the tag unusable: a stale ``X-wal`` of an earlier
    # aside must never be paired with a new ``X`` main file.
    while any(os.path.lexists(_named(target, kind, tag)) for kind in _SIDECAR_SUFFIXES):
        counter += 1
        tag = f".pre-restore-{stamp}-{counter}"
    moved: list[tuple[Path, Path]] = []
    try:
        for kind in existing:
            original = _named(target, kind)
            aside = _named(target, kind, tag)
            os.rename(original, aside)
            moved.append((original, aside))
    except OSError:
        _undo_aside(moved)
        raise
    return moved


def _undo_aside(moved: Sequence[tuple[Path, Path]]) -> None:
    for original, aside in reversed(moved):
        with contextlib.suppress(OSError):
            os.rename(aside, original)


def _prepare_target(target: Path, *, replace: bool) -> None:
    """Refuse a target that would be overwritten, and make sure its directory exists."""
    if not replace:
        for candidate in _sidecars(target):
            if os.path.lexists(candidate):
                raise TargetExistsError(
                    f"{candidate} already exists; use replace to move it aside "
                    "(the old database is renamed, never deleted)"
                )
    elif os.path.lexists(target) and not target.is_file():
        raise TargetExistsError(f"{target} exists and is not a regular file")
    target.parent.mkdir(parents=True, exist_ok=True, mode=BACKUPS_DIR_MODE)


async def restore_backup(
    path: str | os.PathLike[str],
    identity_file: str | os.PathLike[str] | Sequence[Any] | None,
    target_db_path: str | os.PathLike[str],
    *,
    replace: bool = False,
    clock: Clock | None = None,
    actor: str = "cli",
) -> RestoreResult:
    """Restore ``path`` to ``target_db_path`` and put the restored database into safe mode.

    * Without ``replace`` the target must not exist (nor a stale ``-wal`` / ``-shm`` /
      ``-journal`` that SQLite would apply to the new file): :class:`TargetExistsError`. With
      ``replace`` the old database and its sidecars are first renamed to
      ``<name>.pre-restore-<UTC stamp>`` (``...-wal`` etc. after the tag, so the moved files
      still open as one database); nothing is deleted.
    * The backup is decrypted into a staging file next to the target (same filesystem, mode 0600),
      checked (``integrity_check`` + ``foreign_key_check``), the ``running`` rows that the
      snapshot caught are marked failed, ``restore.enter_safe_mode`` is called on it, the WAL is
      folded away and the mode becomes ``0640``; only then is it linked to the target path. Any
      failure removes the staging file and, with ``replace``, puts the old database back.
    * The ``backup_taken_at`` of the safe-mode record comes from the backup's file name.

    Stop every ``mtpanel-*`` unit before replacing a live database. The restored database keeps
    the schema revision of the backup: run ``mtpanel db upgrade`` if it is behind.
    """
    source = Path(path)
    target = Path(target_db_path)
    clock = SystemClock() if clock is None else clock
    identities = None if identity_file is None else load_identities(identity_file)
    _prepare_target(target, replace=replace)
    staged = target.with_name(f".{target.name}.restore-{secrets.token_hex(6)}")
    moved: list[tuple[Path, Path]] = []
    try:
        summary_counts = await asyncio.to_thread(_prepare_staged, source, identities, staged)
        revision = await asyncio.to_thread(_schema_revision, staged)
        taken_at = _taken_at_from_name(source.name)
        now = clock.now()
        engine = make_engine(staged)
        try:
            sm = make_sessionmaker(engine)
            async with write_tx(sm) as session:
                if taken_at is None:
                    taken_at = (
                        await session.execute(
                            select(func.max(Backup.started_at)).where(
                                Backup.status == BackupStatus.RUNNING.value
                            )
                        )
                    ).scalar_one()
                await session.execute(
                    update(Backup)
                    .where(Backup.status == BackupStatus.RUNNING.value)
                    .values(
                        status=BackupStatus.FAILED.value,
                        finished_at=now,
                        error="in progress when this snapshot was taken",
                    )
                )
                info = await restore_state.enter_safe_mode(
                    session,
                    actor=actor,
                    source=f"backup:{source.name}",
                    backup_taken_at=taken_at,
                    now=now,
                )
                await audit.record(
                    session,
                    actor=actor,
                    action="backup.restore",
                    summary=f"База восстановлена из резервной копии {source.name}",
                    diff={"file": source.name, "backup_taken_at": taken_at},
                    now=now,
                )
        finally:
            await engine.dispose()
        await asyncio.to_thread(_finalize_single_file, staged)
        if replace:
            moved = await asyncio.to_thread(_move_aside, target, stamp=_stamp(now))
        try:
            os.link(staged, target)  # never overwrites: a racing creator makes this fail
        except FileExistsError as exc:
            raise TargetExistsError(
                f"{target} appeared while restoring; nothing was replaced"
            ) from exc
        moved_paths = tuple(aside for _, aside in moved)
        moved = []  # published: the old files stay where they were moved to
        try:
            _fsync_dir(target.parent)
        except OSError:  # the restored file is in place; a failed directory sync is not fatal
            logger.warning("could not fsync %s after the restore", target.parent)
        return RestoreResult(
            target=target,
            moved_aside=moved_paths,
            row_counts=summary_counts,
            schema_revision=revision,
            backup_taken_at=taken_at,
            safe_mode=info,
        )
    except BaseException:
        _undo_aside(moved)
        raise
    finally:
        for leftover in _sidecars(staged):
            with contextlib.suppress(OSError):
                leftover.unlink()
