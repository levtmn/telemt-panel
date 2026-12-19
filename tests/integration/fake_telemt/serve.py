"""Serve a fake telemt application over a real TCP socket (uvicorn on 127.0.0.1).

For the few tests that must exercise real ``httpx`` behaviour the in-process transport cannot:
read timeouts, refused connections, ``Connection: close``, environment proxies. Only the HTTP-level
failure rules are faithful here (connection-level rules raise inside the ASGI app and surface as a
500); to simulate a dead host stop the server.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import uvicorn

from tests.integration.fake_telemt.failures import ASGIApp

__all__ = ["serve"]


@asynccontextmanager
async def serve(app: ASGIApp, *, host: str = "127.0.0.1") -> AsyncIterator[str]:
    """Run ``app`` on an ephemeral port; yields its ``http://host:port`` base URL."""
    config = uvicorn.Config(
        app,
        host=host,
        port=0,
        log_config=None,  # uvicorn would otherwise replace the process-wide logging set-up
        log_level="critical",  # a hung request cancelled at shutdown logs a traceback otherwise
        access_log=False,
        lifespan="off",
        timeout_graceful_shutdown=1,
    )
    server = uvicorn.Server(config)
    task = asyncio.create_task(server.serve())
    try:
        for _ in range(500):
            if server.started or task.done():
                break
            await asyncio.sleep(0.01)
        if not server.started:
            raise RuntimeError("fake telemt server did not start")
        port = server.servers[0].sockets[0].getsockname()[1]
        yield f"http://{host}:{port}"
    finally:
        server.should_exit = True
        await task
