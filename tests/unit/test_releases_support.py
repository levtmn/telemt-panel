"""Helpers of the release tests: in-memory tarballs and a fake GitHub (no network)."""

from __future__ import annotations

import gzip
import hashlib
import io
import tarfile
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

import httpx

from mtpanel.telemt.releases import ReleaseFetcher, ReleaseLock, asset_name, release_url

BIN = b"\x7fELF fake telemt binary " + bytes(range(256)) * 4
VERSION = "3.5.11"
ARCH = "x86_64"
ASSET = asset_name(ARCH)


def ok(data: bytes, **headers: str) -> httpx.Response:
    """A 200 response whose body is a real (not yet consumed) stream, like a network one."""
    return httpx.Response(200, headers=headers, stream=httpx.ByteStream(data))


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_tar(*members: tuple[str, bytes | None, dict[str, object]]) -> bytes:
    """A tar.gz of ``(name, data, attrs)``; ``attrs`` may hold type/linkname/size/mode."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        for name, data, attrs in members:
            info = tarfile.TarInfo(name)
            info.mode = cast(int, attrs.get("mode", 0o755))
            info.type = cast(bytes, attrs.get("type", tarfile.REGTYPE))
            if "linkname" in attrs:
                info.linkname = str(attrs["linkname"])
            if data is not None:
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
            else:
                tar.addfile(info)
    return gzip.compress(raw.getvalue(), mtime=0)


def good_tar(binary: bytes = BIN, name: str = "telemt") -> bytes:
    return make_tar((name, binary, {}))


@dataclass
class FakeGithub:
    """Serves release URLs and arbitrary extra routes through ``httpx.MockTransport``."""

    routes: dict[str, Callable[[httpx.Request], httpx.Response]] = field(default_factory=dict)
    requested: list[str] = field(default_factory=list)

    def serve_release(
        self,
        archive: bytes,
        *,
        version: str = VERSION,
        arch: str = ARCH,
        sha_text: str | None = None,
    ) -> None:
        text = sha_text if sha_text is not None else f"{sha(archive)}  {asset_name(arch)}\n"
        self.routes[release_url(version, arch)] = lambda _r: ok(archive)
        self.routes[release_url(version, arch, sha256_file=True)] = lambda _r: ok(text.encode())

    def redirect(self, src: str, dst: str, code: int = 302) -> None:
        self.routes[src] = lambda _r: httpx.Response(code, headers={"Location": dst})

    def handler(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        self.requested.append(url)
        route = self.routes.get(url)
        if route is None:
            return httpx.Response(404)
        return route(request)

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handler)

    def hosts(self) -> set[str]:
        return {httpx.URL(u).host for u in self.requested}


def lock_for(archive: bytes, *, version: str = VERSION, arch: str = ARCH) -> ReleaseLock:
    return ReleaseLock({(version, asset_name(arch)): sha(archive)})


def fetcher(site: FakeGithub, releases_dir: Path, lock: ReleaseLock, **kw: Any) -> ReleaseFetcher:
    return ReleaseFetcher(releases_dir, lock, transport=site.transport, **kw)


class EndlessStream(httpx.AsyncByteStream):
    """A body that never ends; counts the bytes the consumer pulled."""

    def __init__(self, chunk: int = 1000) -> None:
        self.chunk = chunk
        self.sent = 0

    async def __aiter__(self) -> AsyncIterator[bytes]:
        while True:
            self.sent += self.chunk
            yield b"\0" * self.chunk
