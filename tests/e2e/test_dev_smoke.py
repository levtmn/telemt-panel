"""HTTP-level smoke test of a running dev panel (run by deploy/dev/verify.sh on the dev VM).

It needs a server: set MTPANEL_E2E_BASE_URL (verify.sh does, after starting the dev server).
Without it the tests are skipped. They only use anonymous requests, so they need no credentials.
"""

from __future__ import annotations

import os

import httpx
import pytest

pytestmark = pytest.mark.e2e

BASE = os.environ.get("MTPANEL_E2E_BASE_URL")


@pytest.fixture(scope="module")
def client() -> httpx.Client:
    if not BASE:
        pytest.skip("MTPANEL_E2E_BASE_URL is not set (no dev server)")
    with httpx.Client(base_url=BASE, follow_redirects=False, timeout=10) as c:
        yield c


def test_health_is_up_and_minimal(client: httpx.Client) -> None:
    r = client.get("/healthz")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


def test_login_page_is_served_with_the_security_headers(client: httpx.Client) -> None:
    r = client.get("/login")
    assert r.status_code == 200
    assert "Войти" in r.text
    assert "default-src 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["cache-control"] == "no-store"
    assert "server" not in {k.lower() for k in r.headers}, "uvicorn needs --no-server-header"


def test_everything_else_requires_a_session(client: httpx.Client) -> None:
    for path in ("/users", "/overview", "/audit", "/servers"):
        r = client.get(path)
        assert r.status_code in (303, 401), (path, r.status_code)
        assert "/login" in r.headers.get("location", "/login")


def test_unknown_route_is_a_bare_404(client: httpx.Client) -> None:
    r = client.get("/definitely-not-here")
    assert r.status_code == 404
    assert r.text == "Not Found"


def test_foreign_client_address_gets_the_same_404(client: httpx.Client) -> None:
    """In dev the allowlist is loopback only; a forwarded foreign address must look like any 404."""
    r = client.get("/login", headers={"X-Forwarded-For": "203.0.113.9"})
    assert r.status_code == 404
    assert r.text == "Not Found"


def test_post_without_csrf_is_refused(client: httpx.Client) -> None:
    r = client.post("/login", data={"username": "x", "password": "y"})
    assert r.status_code in (400, 403)


def test_docs_and_openapi_are_not_exposed(client: httpx.Client) -> None:
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404
