"""``GET /healthz`` and ``GET /``."""

from __future__ import annotations

import logging

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy import text

from mtpanel.db.engine import read_session
from mtpanel.web.deps import get_sessionmaker, public

__all__ = ["router"]

logger = logging.getLogger("mtpanel.web.health")

router = APIRouter()


@router.get("/healthz")
@public
async def healthz(request: Request) -> JSONResponse:
    """Liveness plus one trivial DB read. Behind the IP allowlist; no versions, no data."""
    try:
        async with read_session(get_sessionmaker(request)) as session:
            await session.execute(text("SELECT 1"))
    except Exception:
        logger.exception("health check: database read failed")
        return JSONResponse({"status": "error"}, status_code=503)
    return JSONResponse({"status": "ok"})


@router.get("/")
@public
async def index(request: Request) -> RedirectResponse:
    """``303`` to the first sidebar entry (which enforces login itself) or ``/healthz``."""
    nav = request.app.state.nav
    return RedirectResponse(nav[0].href if nav else "/healthz", status_code=303)
