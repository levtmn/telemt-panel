"""Download, verify and store telemt release binaries (design 10.4 "Releases", 11.7).

The only thing this module ever downloads is::

    https://github.com/telemt/telemt/releases/download/<ver>/telemt-<arch>-linux-musl.tar.gz
    https://github.com/telemt/telemt/releases/download/<ver>/telemt-<arch>-linux-musl.tar.gz.sha256

``<ver>`` matches ``^[0-9]+\\.[0-9]+\\.[0-9]+$`` and ``<arch>`` is ``x86_64`` or ``aarch64``;
nothing else (no user-supplied URL) can reach the network layer.

Network rules (:class:`ReleaseFetcher`)
---------------------------------------
* Redirects are followed manually. Every hop (the first URL included) must be ``https``, on port
  443 (or none), without user info, with a host in :data:`ALLOWED_HOSTS`. At most
  :data:`MAX_REDIRECTS` redirects are followed; a redirect to an IP literal or to any other host
  is refused because the host is not in the allowlist.
* The archive is capped at :data:`MAX_ARCHIVE_BYTES` *while streaming* (raw bytes: the transfer
  encoding is pinned to ``identity`` and the body is never decompressed by the HTTP layer). Going
  over the cap aborts the transfer and deletes the partial file; exactly the cap is accepted.
* There are connect/read timeouts and one overall deadline.

Verification
------------
The archive sha256 is computed while streaming and must equal the one in the ``.sha256`` file AND
the one in ``deploy/telemt-releases.lock`` (see :func:`parse_lock`). A version that is not in the
lock needs ``confirm_unlisted=<sha>`` equal to the computed hash; without it
:class:`UnlistedRelease` carries ``version`` and ``sha`` for the confirmation screen. Pinning a
version in the UI is the admin's confirmation, so the UI passes the sha it showed.

Lock file format (one entry per line, ``#`` starts a comment line, blank lines are ignored)::

    <version> <asset> <tar_sha256>
    0.0.0 telemt-x86_64-linux-musl.tar.gz 0000...(64 lowercase hex)...

Extraction
----------
The archive must hold exactly one member, a regular file named ``telemt`` (a leading ``./`` is
tolerated). Anything else (a second member, directories, symlinks, hard links, devices, sparse
files, ``../x``, absolute names, a member larger than :data:`MAX_BINARY_BYTES`) is refused. The
member is read from a *decompressed-size-capped* stream, so a gzip bomb stops at the cap. The
binary is stored under ``<releases_dir>/<ver>/<arch>-<tar_sha[:16]>/telemt`` (the hash is part of
the path, so a different archive for the same version can never overwrite a stored binary).

Database
--------
:func:`record_release` writes ``telemt_releases`` and never commits. A different hash for an
existing ``(version, asset)`` raises :class:`ReleaseHashChanged`; the caller raises the alert.

Nothing here logs or raises with anything secret: messages hold versions, asset names, hashes and
exception class names only.
"""

from __future__ import annotations

import asyncio
import contextlib
import gzip
import hashlib
import hmac
import os
import re
import tarfile
import tempfile
from collections.abc import AsyncIterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any, BinaryIO, Final, cast

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from mtpanel.db.models.nodes import TelemtRelease

__all__ = [
    "ALLOWED_HOSTS",
    "ARCHES",
    "MAX_ARCHIVE_BYTES",
    "MAX_BINARY_BYTES",
    "MAX_REDIRECTS",
    "ArchiveError",
    "FetchedRelease",
    "LockError",
    "ReleaseDownloadError",
    "ReleaseError",
    "ReleaseFetcher",
    "ReleaseHashChanged",
    "ReleaseLock",
    "ReleaseVerifyError",
    "UnlistedRelease",
    "asset_name",
    "extract_binary",
    "load_lock",
    "parse_lock",
    "parse_sha256_file",
    "record_release",
    "release_url",
    "sha256_file",
]

ARCHES: Final = ("x86_64", "aarch64")
ALLOWED_HOSTS: Final = frozenset(
    {"github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com"}
)
MAX_REDIRECTS: Final = 5
MAX_ARCHIVE_BYTES: Final = 64 * 1024 * 1024
#: The put-binary verb of the node helper accepts at most 64 MB, so a bigger binary is useless.
MAX_BINARY_BYTES: Final = 64 * 1024 * 1024
#: The archive holds exactly one member; this is the cap on members inspected.
MAX_TAR_MEMBERS: Final = 1
MAX_SHA_FILE_BYTES: Final = 4096
BINARY_NAME: Final = "telemt"

_BASE_URL: Final = "https://github.com/telemt/telemt/releases/download"
_VERSION_RE: Final = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
_SHA_RE: Final = re.compile(r"[0-9a-f]{64}")
_REDIRECT_CODES: Final = frozenset({301, 302, 303, 307, 308})
_CHUNK: Final = 64 * 1024
#: Extra decompressed bytes allowed besides the binary itself (tar headers and padding).
_TAR_OVERHEAD: Final = 1024 * 1024


class ReleaseError(Exception):
    """Base class of every error of this module."""


class ReleaseDownloadError(ReleaseError):
    """The transfer failed or broke a network rule (redirect, size, timeout, status)."""


class ReleaseVerifyError(ReleaseError):
    """A hash did not match (archive vs ``.sha256`` or vs the repository lock)."""


class ArchiveError(ReleaseError):
    """The archive is not the expected single-binary tarball."""


class LockError(ReleaseError):
    """``deploy/telemt-releases.lock`` is malformed."""


class UnlistedRelease(ReleaseError):
    """The version is not in the lock; the admin must confirm ``sha`` (``confirm_unlisted``)."""

    def __init__(self, version: str, sha: str, asset: str = "") -> None:
        super().__init__(f"release {version} is not in the lock file (tar sha256 {sha})")
        self.version = version
        self.sha = sha
        self.asset = asset


class ReleaseHashChanged(ReleaseError):
    """A stored ``(version, asset)`` came back with a different hash: raise an alert."""

    def __init__(self, version: str, asset: str, old_sha: str, new_sha: str) -> None:
        super().__init__(
            f"release {version} {asset} changed: stored sha256 {old_sha}, now {new_sha}"
        )
        self.version = version
        self.asset = asset
        self.old_sha = old_sha
        self.new_sha = new_sha


# ---------------------------------------------------------------------------
# Names, URLs, lock file
# ---------------------------------------------------------------------------


def _check_version(version: object) -> str:
    if not isinstance(version, str) or _VERSION_RE.fullmatch(version) is None:
        raise ValueError("version must look like 1.2.3")
    return version


def _check_arch(arch: object) -> str:
    if not isinstance(arch, str) or arch not in ARCHES:
        raise ValueError(f"arch must be one of {', '.join(ARCHES)}")
    return arch


def asset_name(arch: str) -> str:
    """The release asset of an architecture: ``telemt-<arch>-linux-musl.tar.gz``."""
    return f"telemt-{_check_arch(arch)}-linux-musl.tar.gz"


def release_url(version: str, arch: str, *, sha256_file: bool = False) -> str:
    """The one allowed download URL of the archive (or of its ``.sha256``)."""
    url = f"{_BASE_URL}/{_check_version(version)}/{asset_name(arch)}"
    return url + ".sha256" if sha256_file else url


_ASSETS: Final = frozenset(asset_name(a) for a in ARCHES)


@dataclass(frozen=True, slots=True)
class ReleaseLock:
    """The parsed lock file: ``(version, asset)`` -> archive sha256."""

    entries: Mapping[tuple[str, str], str]

    def get(self, version: str, asset: str) -> str | None:
        return self.entries.get((version, asset))


def parse_lock(text: str) -> ReleaseLock:
    """Parse the lock file text (format in the module docstring).

    Strict: three whitespace-separated fields, a valid version, a known asset, a lowercase
    64-hex sha, no duplicate ``(version, asset)``. Anything else raises :class:`LockError` (the
    line number is in the message, the content is not).
    """
    entries: dict[tuple[str, str], str] = {}
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 3:
            raise LockError(f"lock file line {number}: expected '<version> <asset> <sha256>'")
        version, asset, sha = parts
        if _VERSION_RE.fullmatch(version) is None:
            raise LockError(f"lock file line {number}: bad version")
        if asset not in _ASSETS:
            raise LockError(f"lock file line {number}: unknown asset")
        if _SHA_RE.fullmatch(sha) is None:
            raise LockError(f"lock file line {number}: sha256 must be 64 lowercase hex digits")
        if (version, asset) in entries:
            raise LockError(f"lock file line {number}: duplicate entry")
        entries[(version, asset)] = sha
    return ReleaseLock(entries)


def load_lock(path: Path) -> ReleaseLock:
    """Read and parse a lock file; a missing file is an empty lock only if it does not exist."""
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return ReleaseLock({})
    except (OSError, UnicodeDecodeError) as exc:
        raise LockError(f"cannot read the lock file ({type(exc).__name__})") from None
    return parse_lock(text)


def parse_sha256_file(data: bytes, asset: str) -> str:
    """The hash in a ``.sha256`` file: ``<hex>`` or ``<hex>  <asset>`` (``sha256sum`` output).

    A file name, when present, must be the asset (a leading ``*`` or ``./`` is tolerated).
    """
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        raise ReleaseVerifyError("the .sha256 file is not ASCII") from None
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if len(lines) != 1:
        raise ReleaseVerifyError("the .sha256 file must hold exactly one line")
    parts = lines[0].split()
    if len(parts) not in (1, 2):
        raise ReleaseVerifyError("the .sha256 file has an unexpected shape")
    sha = parts[0].lower()
    if _SHA_RE.fullmatch(sha) is None:
        raise ReleaseVerifyError("the .sha256 file does not start with a sha256")
    if len(parts) == 2:
        name = parts[1].removeprefix("*").removeprefix("./")
        if name != asset:
            raise ReleaseVerifyError("the .sha256 file names a different asset")
    return sha


def sha256_file(path: Path) -> str:
    """sha256 hex of a file (read in chunks)."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


# ---------------------------------------------------------------------------
# Safe extraction
# ---------------------------------------------------------------------------


class _CappedReader:
    """A read-only file object that refuses to produce more than ``limit`` bytes."""

    def __init__(self, raw: gzip.GzipFile, limit: int) -> None:
        self._raw = raw
        self._left = limit

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            size = _CHUNK
        data = self._raw.read(size)
        self._left -= len(data)
        if self._left < 0:
            raise ArchiveError("the archive expands beyond the allowed size")
        return data


def extract_binary(archive: Path, dest: Path, *, max_bytes: int = MAX_BINARY_BYTES) -> str:
    """Extract the single member ``telemt`` of ``archive`` to the file ``dest``; return its sha256.

    ``dest`` is created exclusively (mode 0700) and removed again on any error. See the module
    docstring for the accepted archive shape.
    """
    try:
        _extract(archive, dest, max_bytes)
    except BaseException:
        with contextlib.suppress(OSError):
            dest.unlink()
        raise
    return sha256_file(dest)


def _extract(archive: Path, dest: Path, max_bytes: int) -> None:
    try:
        with (
            archive.open("rb") as raw,
            gzip.GzipFile(fileobj=raw, mode="rb") as unzipped,
            tarfile.open(
                fileobj=cast(Any, _CappedReader(unzipped, max_bytes + _TAR_OVERHEAD)),
                mode="r|",
            ) as tar,
        ):
            count = 0
            for member in tar:
                count += 1
                if count > MAX_TAR_MEMBERS:
                    raise ArchiveError("the archive must hold exactly one member")
                _check_member(member, max_bytes)
                src = tar.extractfile(member)
                if src is None:
                    raise ArchiveError("the archive member cannot be read")
                _copy(src, dest, member.size)
            if count != MAX_TAR_MEMBERS:
                raise ArchiveError("the archive must hold exactly one member")
    except ArchiveError:
        raise
    except (tarfile.TarError, gzip.BadGzipFile, EOFError, OSError, UnicodeError) as exc:
        raise ArchiveError(f"the archive is damaged or unreadable ({type(exc).__name__})") from None


def _check_member(member: tarfile.TarInfo, max_bytes: int) -> None:
    name = member.name
    if name not in (BINARY_NAME, f"./{BINARY_NAME}"):
        raise ArchiveError("the archive member has an unexpected name")
    if not member.isreg() or member.issparse():
        raise ArchiveError("the archive member is not a regular file")
    if member.size <= 0:
        raise ArchiveError("the archive member is empty")
    if member.size > max_bytes:
        raise ArchiveError("the archive member is larger than the allowed size")


def _copy(src: IO[bytes], dest: Path, size: int) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o700)
    written = 0
    with os.fdopen(fd, "wb") as out:
        while chunk := src.read(_CHUNK):
            written += len(chunk)
            if written > size:
                raise ArchiveError("the archive member is longer than its header says")
            out.write(chunk)
        out.flush()
        os.fsync(out.fileno())
    if written != size:
        raise ArchiveError("the archive member is shorter than its header says")


# ---------------------------------------------------------------------------
# Fetcher
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class FetchedRelease:
    """A verified, extracted release (everything :func:`record_release` needs)."""

    version: str
    arch: str
    asset: str
    tar_sha256: str
    bin_sha256: str
    size_bytes: int
    local_path: Path
    in_repo_lock: bool


class ReleaseFetcher:
    """Downloads and verifies telemt releases (see the module docstring).

    ``transport`` is injectable (``httpx.MockTransport`` in tests); the default is the real one.
    """

    def __init__(
        self,
        releases_dir: Path,
        lock: ReleaseLock,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        max_archive_bytes: int = MAX_ARCHIVE_BYTES,
        max_binary_bytes: int = MAX_BINARY_BYTES,
        max_redirects: int = MAX_REDIRECTS,
        connect_timeout_s: float = 10.0,
        read_timeout_s: float = 30.0,
        total_timeout_s: float = 600.0,
    ) -> None:
        self._dir = releases_dir
        self._lock = lock
        self._transport = transport
        self._max_archive = max_archive_bytes
        self._max_binary = max_binary_bytes
        self._max_redirects = max_redirects
        self._timeout = httpx.Timeout(
            connect=connect_timeout_s, read=read_timeout_s, write=read_timeout_s, pool=10.0
        )
        self._total = total_timeout_s

    # -- network ------------------------------------------------------------

    @staticmethod
    def _check_hop(url: httpx.URL) -> None:
        if url.scheme != "https":
            raise ReleaseDownloadError("a redirect leaves https")
        if url.userinfo:
            raise ReleaseDownloadError("a redirect carries credentials")
        if url.port not in (None, 443):
            raise ReleaseDownloadError("a redirect uses a non-standard port")
        if url.host not in ALLOWED_HOSTS:
            raise ReleaseDownloadError("a redirect leaves the allowed hosts")

    @contextlib.asynccontextmanager
    async def _open(self, client: httpx.AsyncClient, first: str) -> AsyncIterator[httpx.Response]:
        """Follow allowed redirects; yield the final 200 response (still streaming)."""
        url = httpx.URL(first)
        for hop in range(self._max_redirects + 1):
            self._check_hop(url)
            request = client.build_request(
                "GET", url, headers={"Accept-Encoding": "identity", "User-Agent": "mtpanel"}
            )
            response = await client.send(request, stream=True, follow_redirects=False)
            try:
                if response.status_code == 200:
                    yield response
                    return
                if response.status_code not in _REDIRECT_CODES:
                    raise ReleaseDownloadError(f"unexpected HTTP status {response.status_code}")
                if hop == self._max_redirects:
                    raise ReleaseDownloadError("too many redirects")
                location = response.headers.get("location")
                if not location:
                    raise ReleaseDownloadError("a redirect without a Location header")
                try:
                    url = url.join(location)
                except httpx.InvalidURL:
                    raise ReleaseDownloadError("a redirect to an invalid URL") from None
            finally:
                await response.aclose()

    async def _get_to(self, client: httpx.AsyncClient, url: str, cap: int, out: BinaryIO) -> str:
        """Stream ``url`` into ``out`` (at most ``cap`` raw bytes); return the body sha256."""
        digest = hashlib.sha256()
        total = 0
        async with self._open(client, url) as response:
            declared = response.headers.get("content-length")
            if declared is not None and declared.isdigit() and int(declared) > cap:
                raise ReleaseDownloadError("the download is larger than the allowed size")
            async for chunk in response.aiter_raw():
                total += len(chunk)
                if total > cap:
                    raise ReleaseDownloadError("the download is larger than the allowed size")
                digest.update(chunk)
                out.write(chunk)
        return digest.hexdigest()

    async def _download(self, client: httpx.AsyncClient, url: str, cap: int, dest: Path) -> str:
        try:
            with _open_write(dest) as out:
                return await self._get_to(client, url, cap, out)
        except BaseException:
            _unlink(dest)
            raise

    # -- public -------------------------------------------------------------

    async def fetch(
        self, version: str, arch: str, *, confirm_unlisted: str | None = None
    ) -> FetchedRelease:
        """Download, verify, extract and store ``version`` for ``arch``.

        Raises :class:`UnlistedRelease` (version not in the lock and ``confirm_unlisted`` is not
        the computed archive hash), :class:`ReleaseVerifyError`, :class:`ReleaseDownloadError`,
        :class:`ArchiveError`; ``ValueError`` for a bad version or arch.
        """
        _check_version(version)
        asset = asset_name(arch)
        self._dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        scratch = Path(tempfile.mkdtemp(prefix=".fetch-", dir=self._dir))
        try:
            try:
                async with (
                    asyncio.timeout(self._total),
                    httpx.AsyncClient(
                        transport=self._transport,
                        timeout=self._timeout,
                        follow_redirects=False,
                    ) as client,
                ):
                    sha_path = scratch / "archive.sha256"
                    await self._download(
                        client,
                        release_url(version, arch, sha256_file=True),
                        MAX_SHA_FILE_BYTES,
                        sha_path,
                    )
                    archive = scratch / "archive.tar.gz"
                    tar_sha = await self._download(
                        client, release_url(version, arch), self._max_archive, archive
                    )
            except TimeoutError:
                raise ReleaseDownloadError("the download timed out") from None
            except httpx.HTTPError as exc:
                raise ReleaseDownloadError(f"the download failed ({type(exc).__name__})") from None
            return self._finish(version, arch, asset, scratch, tar_sha, confirm_unlisted)
        finally:
            _rmtree(scratch)

    def _finish(
        self,
        version: str,
        arch: str,
        asset: str,
        scratch: Path,
        tar_sha: str,
        confirm_unlisted: str | None,
    ) -> FetchedRelease:
        listed = parse_sha256_file((scratch / "archive.sha256").read_bytes(), asset)
        if not hmac.compare_digest(listed, tar_sha):
            raise ReleaseVerifyError(
                f"the archive sha256 {tar_sha} differs from the .sha256 file ({listed})"
            )
        locked = self._lock.get(version, asset)
        if locked is not None:
            if not hmac.compare_digest(locked, tar_sha):
                raise ReleaseVerifyError(
                    f"the archive sha256 {tar_sha} differs from the lock file ({locked})"
                )
        elif confirm_unlisted is None or not hmac.compare_digest(
            confirm_unlisted.strip().lower(), tar_sha
        ):
            raise UnlistedRelease(version, tar_sha, asset)
        staged = scratch / BINARY_NAME
        bin_sha = extract_binary(scratch / "archive.tar.gz", staged, max_bytes=self._max_binary)
        final_dir = self._dir / version / f"{arch}-{tar_sha[:16]}"
        final_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        final = final_dir / BINARY_NAME
        size = staged.stat().st_size
        os.replace(staged, final)
        return FetchedRelease(
            version=version,
            arch=arch,
            asset=asset,
            tar_sha256=tar_sha,
            bin_sha256=bin_sha,
            size_bytes=size,
            local_path=final,
            in_repo_lock=locked is not None,
        )


def _open_write(path: Path) -> BinaryIO:
    return path.open("wb")


def _unlink(path: Path) -> None:
    with contextlib.suppress(OSError):
        path.unlink()


def _rmtree(path: Path) -> None:
    for child in path.iterdir() if path.exists() else ():
        with contextlib.suppress(OSError):
            child.unlink()
    with contextlib.suppress(OSError):
        path.rmdir()


# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------


async def record_release(
    session: AsyncSession,
    *,
    version: str,
    asset: str,
    tar_sha256: str,
    bin_sha256: str,
    size_bytes: int,
    local_path: str,
    in_repo_lock: bool,
    now: int,
) -> TelemtRelease:
    """Write the ``telemt_releases`` row of a fetched release (never commits).

    First download: inserts the row. Same hashes again: returns the stored row (its
    ``in_repo_lock`` may only go from false to true). A different archive or binary hash for an
    existing ``(version, asset)`` raises :class:`ReleaseHashChanged` and changes nothing: the
    caller raises the alert.
    """
    _check_version(version)
    if asset not in _ASSETS:
        raise ValueError("unknown release asset")
    for sha in (tar_sha256, bin_sha256):
        if _SHA_RE.fullmatch(sha) is None:
            raise ValueError("sha256 must be 64 lowercase hex digits")
    existing = await session.get(TelemtRelease, (version, asset))
    if existing is not None:
        if existing.tar_sha256 != tar_sha256:
            raise ReleaseHashChanged(version, asset, existing.tar_sha256, tar_sha256)
        if existing.bin_sha256 != bin_sha256:
            raise ReleaseHashChanged(version, asset, existing.bin_sha256, bin_sha256)
        if in_repo_lock and not existing.in_repo_lock:
            existing.in_repo_lock = True
            await session.flush()
        return existing
    row = TelemtRelease(
        version=version,
        asset=asset,
        tar_sha256=tar_sha256,
        bin_sha256=bin_sha256,
        size_bytes=size_bytes,
        local_path=local_path,
        in_repo_lock=in_repo_lock,
        downloaded_at=now,
    )
    session.add(row)
    await session.flush()
    return row
