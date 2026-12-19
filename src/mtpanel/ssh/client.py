"""``NodeSsh``: a typed client for the ``mtpanel-node`` helper over a pinned, key-only SSH link.

Security properties (design 10.1, 10.2, 11.7):

* the host key comes ONLY from the pin stored for the node (``known_hosts=import_known_hosts``);
  there is no trust on first use, no ``~/.ssh/config``, no agent, no password, no
  keyboard-interactive, no host-based auth, and ``client_keys`` holds only the node's own key;
* algorithms are restricted to modern ones (curve25519 key exchange, AEAD ciphers, ETM MACs,
  no compression, the pinned host key types);
* the node address must lie inside the AWG subnet (:func:`mtpanel.ssh.args.check_awg_ip`);
* every command string is ``shlex.join`` of a FIXED verb name and arguments that already passed
  the helper's own patterns; no argument value is ever interpolated into a shell string;
* uploads are size-capped, hashed locally and refused on a sha256 mismatch before one byte is sent;
* the private key, the uploaded bytes and the rejected values are never part of a message, a
  ``repr`` or a log record.

One :class:`NodeSsh` serialises its commands (one channel at a time); :mod:`mtpanel.ssh.pool`
adds the per-node and global limits.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import logging
import math
import shlex
import socket
import tempfile
from collections.abc import AsyncIterable, Collection, Iterator, Sequence
from dataclasses import dataclass
from typing import IO, TYPE_CHECKING, Any, Final, NoReturn

import asyncssh

from mtpanel.channels import scrub_text
from mtpanel.crypto import SecretBox
from mtpanel.ssh import args as _args
from mtpanel.ssh.errors import (
    AuthFailed,
    HostKeyMismatch,
    InvalidArgument,
    ProtocolError,
    RemoteRefused,
    RemoteTimeout,
    SshError,
    Unreachable,
)
from mtpanel.ssh.hostkey import PinnedHostKeys, parse_pinned_host_keys
from mtpanel.ssh.keys import load_ed25519_key, ssh_key_context
from mtpanel.ssh.results import (
    ActionResult,
    ActivateResult,
    ConfigText,
    Facts,
    FirewallResult,
    InstallUnitResult,
    JournalResult,
    PutBinaryResult,
    PutFileResult,
    ServiceStatus,
    parse_action,
    parse_activate,
    parse_facts,
    parse_firewall,
    parse_install_unit,
    parse_journal,
    parse_put_binary,
    parse_put_file,
    parse_read_config,
    parse_status,
)

if TYPE_CHECKING:
    from types import TracebackType

__all__ = ["NodeSsh", "SshLimits", "StdinData"]

logger = logging.getLogger(__name__)

StdinData = bytes | bytearray | memoryview | AsyncIterable[bytes]

_CHUNK: Final = 64 * 1024
_STDOUT_CAP: Final = 2 * 1024 * 1024
_READ_CONFIG_CAP: Final = 9 * 1024 * 1024
_STDERR_KEEP: Final = 2048
_STDERR_TOTAL_CAP: Final = 4 * 1024 * 1024
_STDERR_MESSAGE_CHARS: Final = 300
_SPOOL_MEMORY: Final = 1024 * 1024

# Modern algorithms only (OpenSSH >= 7.x on the node supports all of these).
_KEX_ALGS: Final = ("curve25519-sha256", "curve25519-sha256@libssh.org")
_ENC_ALGS: Final = (
    "chacha20-poly1305@openssh.com",
    "aes256-gcm@openssh.com",
    "aes128-gcm@openssh.com",
)
_MAC_ALGS: Final = ("hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com")
_CLIENT_SIG_ALGS: Final = ("ssh-ed25519",)


@dataclass(frozen=True)
class SshLimits:
    """Timeouts in seconds. ``stall_timeout``: no upload progress for this long aborts it."""

    connect_timeout: float = 10.0
    login_timeout: float = 15.0
    command_timeout: float = 60.0
    service_timeout: float = 120.0
    upload_timeout: float = 300.0
    stall_timeout: float = 30.0
    keepalive_interval: float = 15.0
    keepalive_count_max: int = 3

    def __post_init__(self) -> None:
        for name in (
            "connect_timeout",
            "login_timeout",
            "command_timeout",
            "service_timeout",
            "upload_timeout",
            "stall_timeout",
            "keepalive_interval",
        ):
            value = getattr(self, name)
            if not isinstance(value, int | float) or not math.isfinite(value) or value <= 0:
                raise ValueError(f"{name} must be a positive finite number")
        if self.keepalive_count_max < 1:
            raise ValueError("keepalive_count_max must be at least 1")


@dataclass
class _Upload:
    """A verified upload: size and sha known, content replayable in chunks."""

    size: int
    data: bytes | None = None
    spool: IO[bytes] | None = None

    def close(self) -> None:
        if self.spool is not None:
            self.spool.close()
            self.spool = None

    def chunks(self) -> Iterator[bytes]:
        if self.data is not None:
            view = memoryview(self.data)
            for start in range(0, len(view), _CHUNK):
                yield bytes(view[start : start + _CHUNK])
        elif self.spool is not None:
            self.spool.seek(0)
            while True:
                block = self.spool.read(_CHUNK)
                if not block:
                    break
                yield block


@dataclass
class _RawResult:
    exit_status: int
    stdout: bytes
    stderr_tail: bytes


async def _prepare_upload(data: StdinData, sha: str, limit: int, *, spool_to_disk: bool) -> _Upload:
    """Collect, size-check and hash ``data``; compare with ``sha`` BEFORE anything is sent.

    ``bytes`` are used as they are. An async iterable is drained into memory (config/access: the
    bytes may be secret and never touch the disk) or, for the binary, into an anonymous
    temporary file (mode 0600, deleted on close) so a 64 MiB stream needs no 64 MiB buffer.
    """
    digest = hashlib.sha256()
    if isinstance(data, bytes | bytearray | memoryview):
        raw = bytes(data)
        _args.check_upload_size(len(raw), limit)
        digest.update(raw)
        if digest.hexdigest() != sha:
            raise InvalidArgument("the data does not match the given sha256")
        return _Upload(size=len(raw), data=raw)
    if not isinstance(data, AsyncIterable):
        raise InvalidArgument("the upload must be bytes or an async iterable of bytes")
    total = 0
    parts: list[bytes] = []
    spool: IO[bytes] | None = None
    if spool_to_disk:
        spool = tempfile.SpooledTemporaryFile(max_size=_SPOOL_MEMORY)  # noqa: SIM115
    try:
        async for chunk in data:
            if not isinstance(chunk, bytes | bytearray | memoryview):
                raise InvalidArgument("the upload stream must yield bytes")
            block = bytes(chunk)
            total += len(block)
            if total >= limit:
                raise InvalidArgument("the upload exceeds the size limit")
            digest.update(block)
            if spool is not None:
                spool.write(block)
            else:
                parts.append(block)
        _args.check_upload_size(total, limit)
        if digest.hexdigest() != sha:
            raise InvalidArgument("the data does not match the given sha256")
    except BaseException:
        if spool is not None:
            spool.close()
        raise
    if spool is not None:
        return _Upload(size=total, spool=spool)
    return _Upload(size=total, data=b"".join(parts))


def _reraise_transport(exc: BaseException, pinned: PinnedHostKeys | None = None) -> NoReturn:
    """Map an asyncssh/OS failure to the taxonomy. Never forwards the original text."""
    if isinstance(exc, asyncssh.HostKeyNotVerifiable):
        raise HostKeyMismatch(pinned.fingerprint if pinned else None) from None
    if isinstance(exc, asyncssh.KeyExchangeFailed):
        # The node offers no host key type we pinned: same operational meaning as a mismatch.
        raise HostKeyMismatch(pinned.fingerprint if pinned else None) from None
    if isinstance(exc, asyncssh.PermissionDenied):
        raise AuthFailed("the node rejected our SSH key") from None
    if isinstance(exc, TimeoutError):
        raise Unreachable("the SSH connection timed out") from None
    if isinstance(
        exc, asyncssh.ConnectionLost | asyncssh.DisconnectError | asyncssh.ChannelOpenError
    ):
        raise Unreachable("the SSH connection was lost or refused") from None
    if isinstance(exc, OSError):
        raise Unreachable("the node cannot be reached over TCP") from None
    if isinstance(exc, asyncssh.Error):
        raise Unreachable("the SSH session failed") from None
    raise exc


class NodeSsh:
    """Async context manager around one pinned SSH connection to one node."""

    __slots__ = (
        "_cmd_lock",
        "_conn",
        "_host",
        "_key_id",
        "_key_pem",
        "_limits",
        "_node_id",
        "_pinned_text",
        "_port",
        "_user",
    )

    def __init__(
        self,
        *,
        node_id: int,
        awg_ip: str,
        ssh_port: int,
        ssh_user: str,
        private_key: bytes | str,
        pinned_host_key: str | None,
        awg_subnet: ipaddress.IPv4Network | Sequence[ipaddress.IPv4Network],
        reserved_ips: Collection[ipaddress.IPv4Address] = (),
        limits: SshLimits | None = None,
    ) -> None:
        self._node_id = node_id
        self._host = _args.check_awg_ip(awg_ip, awg_subnet, reserved_ips)
        self._port = _args.check_port(ssh_port, "ssh port")
        self._user = _args.check_ssh_user(ssh_user)
        self._key_pem = private_key
        self._key_id: str | None = None
        self._pinned_text = pinned_host_key
        self._limits = limits or SshLimits()
        self._conn: asyncssh.SSHClientConnection | None = None
        self._cmd_lock = asyncio.Lock()

    @classmethod
    def from_rows(
        cls,
        node: Any,
        key: Any,
        *,
        box: SecretBox,
        awg_subnet: ipaddress.IPv4Network | Sequence[ipaddress.IPv4Network],
        reserved_ips: Collection[ipaddress.IPv4Address] = (),
        limits: SshLimits | None = None,
    ) -> NodeSsh:
        """Build from a ``Node`` and its ``SshKey`` row (duck-typed; decrypts the key here).

        A key that cannot be decrypted raises :class:`AuthFailed` without detail.
        """
        from mtpanel.crypto import CryptoError

        try:
            pem = box.open(key.private_key_enc, ssh_key_context(key.id))
        except CryptoError:
            raise AuthFailed("the stored SSH private key cannot be decrypted") from None
        return cls(
            node_id=node.id,
            awg_ip=node.awg_ip,
            ssh_port=node.ssh_port,
            ssh_user=node.ssh_user,
            private_key=pem,
            pinned_host_key=node.ssh_host_key,
            awg_subnet=awg_subnet,
            reserved_ips=reserved_ips,
            limits=limits,
        )

    def __repr__(self) -> str:
        return f"NodeSsh(node_id={self._node_id}, host={self._host}, port={self._port})"

    def __reduce__(self) -> NoReturn:
        raise TypeError("NodeSsh holds a private key and cannot be pickled")

    # ------------------------------------------------------------------------------ identity
    @property
    def node_id(self) -> int:
        return self._node_id

    @property
    def identity(self) -> tuple[str, int, str, str, str]:
        """Digests of what defines the link; a pooled connection is reused only when equal.

        The key is identified by its public fingerprint (a re-encoded copy of the same key is the
        same link); an unparsable key falls back to a digest of its text.
        """
        key_id = self._key_id
        if key_id is None:
            try:
                key_id = load_ed25519_key(self._key_pem).get_fingerprint()
            except AuthFailed:
                raw = self._key_pem if isinstance(self._key_pem, bytes) else self._key_pem.encode()
                key_id = "raw:" + hashlib.sha256(raw).hexdigest()
            self._key_id = key_id
        pin = (self._pinned_text or "").encode()
        return (
            self._host,
            self._port,
            self._user,
            key_id,
            hashlib.sha256(b"pin\x00" + pin).hexdigest(),
        )

    @property
    def is_connected(self) -> bool:
        conn = self._conn
        return conn is not None and not conn.is_closed()

    # ----------------------------------------------------------------------------- lifecycle
    async def __aenter__(self) -> NodeSsh:
        await self.connect()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def connect(self) -> None:
        """Open the connection (no-op when open). Refuses without a usable pinned host key."""
        if self.is_connected:
            return
        self._drop()
        pinned = parse_pinned_host_keys(self._pinned_text, host=self._host, port=self._port)
        key = load_ed25519_key(self._key_pem)
        lim = self._limits
        try:
            async with asyncio.timeout(lim.connect_timeout + lim.login_timeout + 5):
                self._conn = await asyncssh.connect(
                    self._host,
                    self._port,
                    username=self._user,
                    known_hosts=asyncssh.import_known_hosts(pinned.known_hosts_text),
                    client_keys=[key],
                    config=None,
                    agent_path=None,
                    agent_forwarding=False,
                    password=None,
                    passphrase=None,
                    public_key_auth=True,
                    password_auth=False,
                    kbdint_auth=False,
                    gss_auth=False,
                    host_based_auth=False,
                    preferred_auth=["publickey"],
                    client_host_keys=None,
                    x509_trusted_certs=None,
                    x509_trusted_cert_paths=None,
                    kex_algs=list(_KEX_ALGS),
                    encryption_algs=list(_ENC_ALGS),
                    mac_algs=list(_MAC_ALGS),
                    compression_algs=None,
                    server_host_key_algs=list(pinned.algorithms),
                    signature_algs=list(_CLIENT_SIG_ALGS),
                    family=socket.AF_INET,
                    connect_timeout=lim.connect_timeout,
                    login_timeout=lim.login_timeout,
                    keepalive_interval=lim.keepalive_interval,
                    keepalive_count_max=lim.keepalive_count_max,
                    tcp_keepalive=True,
                )
        except asyncio.CancelledError:
            raise
        except SshError:
            raise
        except Exception as exc:
            _reraise_transport(exc, pinned)

    def _drop(self) -> None:
        conn, self._conn = self._conn, None
        if conn is not None:
            conn.abort()

    def close_nowait(self) -> asyncssh.SSHClientConnection | None:
        """Start a graceful close and return the connection so the caller can await it."""
        conn, self._conn = self._conn, None
        if conn is not None:
            conn.close()
        return conn

    async def aclose(self) -> None:
        conn = self.close_nowait()
        if conn is not None:
            try:
                await asyncio.wait_for(conn.wait_closed(), 5)
            except (TimeoutError, asyncssh.Error, OSError):
                conn.abort()

    # --------------------------------------------------------------------------------- engine
    async def _run(
        self,
        argv: Sequence[str],
        *,
        limit_s: float,
        upload: _Upload | None = None,
        stdout_cap: int = _STDOUT_CAP,
    ) -> _RawResult:
        async with self._cmd_lock:
            await self.connect()
            conn = self._conn
            if conn is None:  # connect() succeeded, so this is a race with close
                raise Unreachable("the SSH connection was closed")
            command = shlex.join(argv)
            try:
                async with asyncio.timeout(limit_s) as scope:
                    return await self._exchange(conn, command, upload, stdout_cap)
            except TimeoutError:
                self._drop()
                if scope.expired():
                    raise RemoteTimeout("the node did not finish the command in time") from None
                raise RemoteTimeout("the upload stopped making progress") from None
            except asyncio.CancelledError:
                self._drop()  # the remote state is unknown: never reuse this channel
                raise
            except SshError:
                self._drop()
                raise
            except Exception as exc:
                self._drop()
                _reraise_transport(exc)

    async def _exchange(
        self,
        conn: asyncssh.SSHClientConnection,
        command: str,
        upload: _Upload | None,
        stdout_cap: int,
    ) -> _RawResult:
        proc = await conn.create_process(command, encoding=None, request_pty=False)
        out = bytearray()
        err_tail = bytearray()
        stall = self._limits.stall_timeout

        async def read_stdout() -> None:
            while True:
                block = await proc.stdout.read(_CHUNK)
                if not block:
                    return
                out.extend(block)
                if len(out) > stdout_cap:
                    raise ProtocolError("the node produced too much output")

        async def read_stderr() -> None:
            total = 0
            while True:
                block = await proc.stderr.read(_CHUNK)
                if not block:
                    return
                total += len(block)
                if total > _STDERR_TOTAL_CAP:
                    raise ProtocolError("the node produced too much error output")
                err_tail.extend(block)
                del err_tail[:-_STDERR_KEEP]

        async def write_stdin() -> None:
            if upload is None:
                return
            try:
                for chunk in upload.chunks():
                    proc.stdin.write(chunk)
                    await asyncio.wait_for(proc.stdin.drain(), stall)
                proc.stdin.write_eof()
            except (BrokenPipeError, ConnectionError, asyncssh.Error):
                # The helper may refuse and exit before reading everything; its exit status
                # (read below) is the truth. A dead link shows up there as a missing status.
                return
            except TimeoutError:
                raise RemoteTimeout("the upload stopped making progress") from None

        tasks = [asyncio.ensure_future(read_stdout()), asyncio.ensure_future(read_stderr())]
        if upload is not None:
            tasks.append(asyncio.ensure_future(write_stdin()))
        else:
            proc.stdin.write_eof()
        try:
            await asyncio.gather(*tasks)
            await proc.wait(check=False)
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            if proc.exit_status is None:
                proc.close()
        status = proc.exit_status
        if status is None:
            raise Unreachable("the SSH connection ended without an exit status")
        return _RawResult(status, bytes(out), bytes(err_tail))

    @staticmethod
    def _stdout_text(raw: _RawResult, verb: str) -> str:
        if raw.exit_status != 0:
            message = scrub_text(
                raw.stderr_tail.decode("utf-8", "replace"), limit=_STDERR_MESSAGE_CHARS
            )
            raise RemoteRefused(raw.exit_status, message)
        try:
            return raw.stdout.decode("utf-8")
        except UnicodeDecodeError:
            raise ProtocolError(f"{verb}: the output is not valid UTF-8") from None

    async def _simple(self, argv: Sequence[str], *, limit_s: float | None = None) -> str:
        raw = await self._run(argv, limit_s=limit_s or self._limits.command_timeout)
        return self._stdout_text(raw, argv[0])

    # --------------------------------------------------------------------------- read verbs
    async def facts(self) -> Facts:
        return parse_facts(await self._simple(["facts"]))

    async def status(self) -> ServiceStatus:
        return parse_status(await self._simple(["status"]))

    async def read_config(self) -> ConfigText:
        raw = await self._run(
            ["read-config"], limit_s=self._limits.command_timeout, stdout_cap=_READ_CONFIG_CAP
        )
        return parse_read_config(self._stdout_text(raw, "read-config"))

    async def journal(self, n: int) -> JournalResult:
        count = _args.check_journal_lines(n)
        text = await self._simple(["journal", str(count)])
        return parse_journal(text, limit=count)

    # -------------------------------------------------------------------------- upload verbs
    async def put_binary(self, version: str, sha: str, data: StdinData) -> PutBinaryResult:
        ver = _args.check_version(version)
        digest = _args.check_sha(sha)
        upload = await _prepare_upload(data, digest, _args.MAX_BINARY_BYTES, spool_to_disk=True)
        try:
            raw = await self._run(
                ["put-binary", ver, digest], limit_s=self._limits.upload_timeout, upload=upload
            )
        finally:
            upload.close()
        return parse_put_binary(self._stdout_text(raw, "put-binary"), version=ver, sha=digest)

    async def _put_text(self, verb: str, sha: str, data: StdinData) -> PutFileResult:
        digest = _args.check_sha(sha)
        upload = await _prepare_upload(data, digest, _args.MAX_TEXT_BYTES, spool_to_disk=False)
        raw = await self._run([verb, digest], limit_s=self._limits.command_timeout, upload=upload)
        return parse_put_file(self._stdout_text(raw, verb), verb=verb, sha=digest)

    async def put_config(self, sha: str, data: StdinData) -> PutFileResult:
        return await self._put_text("put-config", sha, data)

    async def put_access(self, sha: str, data: StdinData) -> PutFileResult:
        return await self._put_text("put-access", sha, data)

    # ------------------------------------------------------------------ state-changing verbs
    async def install_unit(self) -> InstallUnitResult:
        return parse_install_unit(
            await self._simple(["install-unit"], limit_s=self._limits.service_timeout)
        )

    async def activate(self, version: str) -> ActivateResult:
        ver = _args.check_version(version)
        text = await self._simple(["activate", ver], limit_s=self._limits.service_timeout)
        return parse_activate(text, version=ver)

    async def _systemctl(self, action: str) -> ActionResult:
        text = await self._simple([action], limit_s=self._limits.service_timeout)
        return parse_action(text, expected=f"ok {action}")

    async def start(self) -> ActionResult:
        return await self._systemctl("start")

    async def stop(self) -> ActionResult:
        return await self._systemctl("stop")

    async def restart(self) -> ActionResult:
        return await self._systemctl("restart")

    async def enable(self) -> ActionResult:
        return await self._systemctl("enable")

    async def disable(self) -> ActionResult:
        return await self._systemctl("disable")

    async def rollback_config(self) -> ActionResult:
        text = await self._simple(["rollback-config"], limit_s=self._limits.service_timeout)
        return parse_action(text, expected="ok rollback-config")

    async def apply_firewall(
        self, listen_port: int, mirror_port: int, mirror_ips: Collection[str] = ()
    ) -> FirewallResult:
        listen = _args.check_port(listen_port, "listen port")
        mirror = _args.check_port(mirror_port, "mirror port")
        ips = _args.check_mirror_ips(mirror_ips)
        argv = ["apply-firewall", "--listen-port", str(listen), "--mirror-port", str(mirror)]
        for ip in ips:
            argv += ["--mirror-ip", ip]
        text = await self._simple(argv, limit_s=self._limits.service_timeout)
        return parse_firewall(
            text, listen_port=listen, mirror_port=mirror, mirror_ip_count=len(ips)
        )
