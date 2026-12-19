"""An in-process asyncssh server that plays the node: pinned host key, one authorised client key,
and a Python fake of ``mtpanel-node`` that validates arguments like the real helper and exits with
the same codes. It records every command line and the length/sha of every stdin."""

# ruff: noqa: E501

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import shlex
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

import asyncssh

LOCALHOST = "127.0.0.1"
SHA_A = "a" * 64
FAKE_SECRET = "00112233445566778899aabbccddeeff"

_RAW_RE = re.compile(r"[\x20-\x7e]{1,8192}")
_TOKEN_RE = re.compile(r"[A-Za-z0-9._:-]{1,64}")
_VERSION_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+", re.ASCII)
_SHA_RE = re.compile(r"[0-9a-f]{64}", re.ASCII)
_PORT_RE = re.compile(r"[1-9][0-9]{0,4}", re.ASCII)
_JOURNAL_RE = re.compile(r"[1-9][0-9]{0,2}", re.ASCII)

MAX_BINARY = 64 * 1024 * 1024
MAX_TEXT = 1024 * 1024


@dataclass
class Recorded:
    command: str
    stdin_len: int
    stdin_sha: str
    user: str


@dataclass
class Response:
    """Override the answer of a verb."""

    exit: int = 0
    stdout: str = ""
    stderr: str = ""
    delay: float = 0.0


class _Refuse(Exception):
    def __init__(self, code: int, message: str) -> None:
        self.code = code
        self.message = message


STDIN_VERBS = {"put-binary": MAX_BINARY, "put-config": MAX_TEXT, "put-access": MAX_TEXT}


class FakeHelper:
    """Enough of ``mtpanel-node`` for the client contract: same validation, codes and output."""

    def __init__(self) -> None:
        self.config: bytes | None = None
        self.prev: bytes | None = None
        self.access: bytes | None = None
        self.versions: dict[str, str] = {}
        self.current: str | None = None
        self.state = "inactive"

    # -- parsing, same rules as resolve_command / the _args_* parsers --------------------------
    def parse(self, raw: str) -> tuple[str, dict[str, Any]]:
        if not _RAW_RE.fullmatch(raw):
            raise _Refuse(2, "refused: the command has invalid characters or a bad length")
        try:
            tokens = shlex.split(raw)
        except ValueError:
            raise _Refuse(2, "refused: the command cannot be parsed") from None
        if not tokens or len(tokens) > 160:
            raise _Refuse(2, "refused: bad command")
        for token in tokens:
            if not _TOKEN_RE.fullmatch(token):
                raise _Refuse(2, "refused: an argument has invalid characters or a bad length")
        verb, args = tokens[0], tokens[1:]
        simple = {"facts", "read-config", "install-unit", "status", "rollback-config"}
        simple |= {"start", "stop", "restart", "enable", "disable"}
        if verb in simple:
            if args:
                raise _Refuse(2, "refused: this verb takes no arguments")
            return verb, {}
        if verb == "put-binary":
            if len(args) != 2 or not _VERSION_RE.fullmatch(args[0]) or len(args[0]) > 32:
                raise _Refuse(2, "refused: bad version")
            if not _SHA_RE.fullmatch(args[1]):
                raise _Refuse(2, "refused: bad sha256")
            return verb, {"version": args[0], "sha": args[1]}
        if verb in ("put-config", "put-access"):
            if len(args) != 1 or not _SHA_RE.fullmatch(args[0]):
                raise _Refuse(2, "refused: bad sha256")
            return verb, {"sha": args[0]}
        if verb == "activate":
            if len(args) != 1 or not _VERSION_RE.fullmatch(args[0]) or len(args[0]) > 32:
                raise _Refuse(2, "refused: bad version")
            return verb, {"version": args[0]}
        if verb == "journal":
            if len(args) != 1 or not _JOURNAL_RE.fullmatch(args[0]) or int(args[0]) > 500:
                raise _Refuse(2, "refused: expected a line count from 1 to 500")
            return verb, {"lines": int(args[0])}
        if verb == "apply-firewall":
            return verb, self._firewall_args(args)
        raise _Refuse(2, "refused: unknown verb")

    @staticmethod
    def _firewall_args(args: list[str]) -> dict[str, Any]:
        import ipaddress

        listen: int | None = None
        mirror: int | None = None
        ips: list[str] = []
        i = 0
        while i < len(args):
            flag = args[i]
            if flag not in ("--listen-port", "--mirror-port", "--mirror-ip") or i + 1 >= len(args):
                raise _Refuse(2, "refused: bad apply-firewall arguments")
            value = args[i + 1]
            i += 2
            if flag == "--mirror-ip":
                if "%" in value or "/" in value:
                    raise _Refuse(2, "refused: bad IP address")
                try:
                    ip = ipaddress.ip_address(value)
                except ValueError:
                    raise _Refuse(2, "refused: bad IP address") from None
                if ip.is_unspecified or ip.is_loopback or ip.is_multicast:
                    raise _Refuse(2, "refused: the mirror IP must be a routable unicast address")
                if len(ips) >= 64:
                    raise _Refuse(2, "refused: too many mirror IPs")
                ips.append(str(ip))
                continue
            if not _PORT_RE.fullmatch(value) or not 1 <= int(value) <= 65535:
                raise _Refuse(2, "refused: bad port")
            if flag == "--listen-port":
                if listen is not None:
                    raise _Refuse(2, "refused: bad apply-firewall arguments")
                listen = int(value)
            else:
                if mirror is not None:
                    raise _Refuse(2, "refused: bad apply-firewall arguments")
                mirror = int(value)
        if listen is None or mirror is None:
            raise _Refuse(2, "refused: --listen-port and --mirror-port are required")
        return {"listen": listen, "mirror": mirror, "ips": list(dict.fromkeys(ips))}

    # -- execution ----------------------------------------------------------------------------
    def run(self, verb: str, args: dict[str, Any], stdin: bytes) -> str:
        """Return stdout or raise _Refuse. ``stdin`` is already length-checked by the server."""
        if verb == "facts":
            return json.dumps(self._facts(), sort_keys=True, separators=(",", ":")) + "\n"
        if verb == "status":
            return (
                json.dumps(
                    {
                        "unit": "telemt.service",
                        "LoadState": "loaded",
                        "ActiveState": self.state,
                        "SubState": "running" if self.state == "active" else "dead",
                        "UnitFileState": "enabled",
                        "MainPID": 1234 if self.state == "active" else 0,
                        "NRestarts": 0,
                        "ExecMainStatus": 0,
                        "ActiveEnterTimestamp": "Mon 2026-11-09 10:00:00 UTC",
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                )
                + "\n"
            )
        if verb == "put-binary":
            self._check_stdin(stdin, MAX_BINARY, args["sha"])
            self.versions[args["version"]] = args["sha"]
            return f"ok put-binary {args['version']} {args['sha']}\nversion: telemt {args['version']}\n"
        if verb in ("put-config", "put-access"):
            self._check_stdin(stdin, MAX_TEXT, args["sha"])
            if verb == "put-access":
                if self.state == "active":
                    raise _Refuse(3, "refused: telemt.service is active")
                self.access = stdin
                return f"ok put-access {args['sha']}\n"
            if self.config == stdin:
                return f"ok put-config {args['sha']} unchanged\n"
            self.prev, self.config = self.config, stdin
            return f"ok put-config {args['sha']}\n"
        if verb == "read-config":
            if self.config is None:
                raise _Refuse(3, "no telemt config found")
            return self.config.decode("utf-8", "replace")
        if verb == "install-unit":
            return "ok install-unit\nwritten: telemt.service,mtpanel-expire.timer\n"
        if verb == "activate":
            if args["version"] not in self.versions:
                raise _Refuse(3, "that version is not installed")
            previous, self.current = self.current, args["version"]
            self.state = "active"
            return f"ok activate {args['version']} previous={previous or 'none'} pruned=none\n"
        if verb in ("start", "restart"):
            self.state = "active"
            return f"ok {verb}\n"
        if verb in ("stop",):
            self.state = "inactive"
            return "ok stop\n"
        if verb in ("enable", "disable"):
            return f"ok {verb}\n"
        if verb == "rollback-config":
            if self.prev is None:
                raise _Refuse(3, "there is no previous config to roll back to")
            self.config = self.prev
            return "ok rollback-config\n"
        if verb == "apply-firewall":
            return f"ok apply-firewall listen={args['listen']} mirror={args['mirror']} ips={len(args['ips'])}\n"
        if verb == "journal":
            return "".join(
                f"2026-11-09T10:00:{i % 60:02d} telemt[1]: line {i}\n" for i in range(args["lines"])
            )
        raise _Refuse(2, "refused: unknown verb")

    @staticmethod
    def _check_stdin(data: bytes, limit: int, sha: str) -> None:
        if not data:
            raise _Refuse(4, "empty input")
        if len(data) > limit:
            raise _Refuse(4, "input exceeds the size limit")
        if hashlib.sha256(data).hexdigest() != sha:
            raise _Refuse(4, "sha256 mismatch: nothing was written")

    def _facts(self) -> dict[str, Any]:
        def sha(b: bytes | None) -> str | None:
            return hashlib.sha256(b).hexdigest() if b is not None else None

        return {
            "helper_version": "1.0.0",
            "arch": "x86_64",
            "kernel": "6.1.0",
            "systemd_version": 252,
            "listening_ports": [22, 443],
            "firewall": {"ufw": {"installed": False, "active": False, "rules": []}},
            "telemt_unit": {"known": True, "active_state": self.state},
            "telemt": {
                "layout": "managed" if self.config is not None else "none",
                "current_version": self.current,
                "versions": sorted(self.versions),
                "config_sha256": sha(self.config),
                "config_prev_sha256": sha(self.prev),
                "access_sha256": sha(self.access),
                "legacy_config_sha256": None,
            },
            "sudo": {"present": True},
        }


class _AuthServer(asyncssh.SSHServer):
    """Offers publickey, password and keyboard-interactive; records every attempt."""

    def __init__(self, node: FakeNodeServer) -> None:
        self._node = node
        self._user = ""

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        self._node.connections += 1
        self._node.conns.append(conn)

    def begin_auth(self, username: str) -> bool:
        self._user = username
        self._node.usernames.append(username)
        return True

    def public_key_auth_supported(self) -> bool:
        return True

    def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
        self._node.auth_attempts.append("publickey")
        ok = self._node.authorized is not None and key.get_fingerprint() == self._node.authorized
        return ok and username == self._node.expect_user

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        self._node.auth_attempts.append("password")
        return False

    def kbdint_auth_supported(self) -> bool:
        return True

    def get_kbdint_challenge(self, username: str, lang: str, submethods: str) -> Any:
        self._node.auth_attempts.append("keyboard-interactive")
        return False


@dataclass
class FakeNodeServer:
    """The server handle the tests drive."""

    host_key: asyncssh.SSHKey
    authorized: str | None  # fingerprint of the client key that may log in
    expect_user: str = "mtpanel"
    helper: FakeHelper = field(default_factory=FakeHelper)
    commands: list[Recorded] = field(default_factory=list)
    auth_attempts: list[str] = field(default_factory=list)
    usernames: list[str] = field(default_factory=list)
    connections: int = 0
    conns: list[Any] = field(default_factory=list)
    overrides: dict[str, Response] = field(default_factory=dict)
    stall_after: int | None = None  # stop reading stdin after this many bytes (never finish)
    hang: bool = False  # never answer a command
    on_command: Callable[[str], Awaitable[None]] | None = None
    delegate: Callable[[str, bytes], tuple[int, bytes, bytes]] | None = None  # real helper
    skip_stdin: set[str] = field(default_factory=set)  # verbs answered without reading stdin
    in_flight: int = 0
    max_in_flight: int = 0
    port: int = 0
    _server: asyncssh.SSHAcceptor | None = None

    @property
    def pinned(self) -> str:
        """The key as bootstrap would print it (a bare public key line)."""
        return self.host_key.export_public_key().decode().strip()

    @property
    def command_lines(self) -> list[str]:
        return [c.command for c in self.commands]

    async def handle(self, process: asyncssh.SSHServerProcess[bytes]) -> None:
        raw = process.command or ""
        self.in_flight += 1
        self.max_in_flight = max(self.max_in_flight, self.in_flight)
        try:
            if self.on_command is not None:
                await self.on_command(raw)
            if self.hang:
                await asyncio.sleep(3600)
            if self.delegate is not None:
                await self._delegate(raw, process)
                return
            stdin = b""
            verb: str | None = None
            try:
                verb, args = self.helper.parse(raw)
            except _Refuse as exc:
                self._record(raw, b"", process)
                self._finish(process, exc.code, "", f"mtpanel-node: {exc.message}\n")
                return
            limit = STDIN_VERBS.get(verb)
            if verb == "put-access" and self.helper.state == "active":
                self._record(raw, b"", process)  # refused before reading, like the helper
                self._finish(process, 3, "", "mtpanel-node: refused: telemt.service is active\n")
                return
            if limit is not None and verb not in self.skip_stdin:
                stdin = await self._read_stdin(process, limit)
            override = self.overrides.get(verb)
            self._record(raw, stdin, process)
            if override is not None:
                if override.delay:
                    await asyncio.sleep(override.delay)
                self._finish(process, override.exit, override.stdout, override.stderr)
                return
            try:
                out = self.helper.run(verb, args, stdin)
            except _Refuse as exc:
                self._finish(process, exc.code, "", f"mtpanel-node: {exc.message}\n")
                return
            self._finish(process, 0, out, "")
        finally:
            self.in_flight -= 1

    async def _delegate(self, raw: str, process: asyncssh.SSHServerProcess[bytes]) -> None:
        assert self.delegate is not None
        stdin = await process.stdin.read(MAX_BINARY + 1)
        self._record(raw, stdin, process)
        code, out, err = await asyncio.to_thread(self.delegate, raw, stdin)
        process.stdout.write(out)
        process.stderr.write(err)
        process.exit(code)

    async def _read_stdin(self, process: asyncssh.SSHServerProcess[bytes], limit: int) -> bytes:
        chunks: list[bytes] = []
        total = 0
        while True:
            block = await process.stdin.read(65536)
            if not block:
                break
            chunks.append(block)
            total += len(block)
            if self.stall_after is not None and total >= self.stall_after:
                await asyncio.sleep(3600)
            if total > limit:
                break  # like the helper: reject as soon as the cap is crossed
        return b"".join(chunks)

    def _record(self, raw: str, stdin: bytes, process: asyncssh.SSHServerProcess[bytes]) -> None:
        self.commands.append(
            Recorded(raw, len(stdin), hashlib.sha256(stdin).hexdigest(), self.expect_user)
        )

    @staticmethod
    def _finish(process: asyncssh.SSHServerProcess[bytes], code: int, out: str, err: str) -> None:
        if out:
            process.stdout.write(out.encode())
        if err:
            process.stderr.write(err.encode())
        process.exit(code)

    async def start(self, *, window: int | None = None) -> None:
        extra: dict[str, Any] = {}
        if window is not None:
            extra["window"] = window
        self._server = await asyncssh.listen(
            LOCALHOST,
            0,
            server_factory=lambda: _AuthServer(self),
            server_host_keys=[self.host_key],
            process_factory=self.handle,
            encoding=None,
            line_editor=False,
            allow_scp=False,
            **extra,
        )
        self.port = self._server.get_port()

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
