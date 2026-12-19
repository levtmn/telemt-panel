"""The panel under a path prefix (``base_url = https://host/<prefix>``, ``mtpanel.web.prefix``).

Found on the first real deployment (2026-11-14): the owner's host serves several sites under one
name, so the panel must work at ``https://manage.example/<random path>/``.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from pydantic import ValidationError
from starlette.testclient import TestClient

from mtpanel.config import Settings
from mtpanel.web.app import create_app
from mtpanel.web.prefix import PathPrefixMiddleware, add_prefix, rewrite_html
from mtpanel.web.session import anon_csrf_cookie_name, cookie_path, session_cookie_name

PREFIX = "/adm4t7k2mw"
XFF = {"X-Forwarded-For": "203.0.113.10"}


def _settings(tmp_path: Path, base_url: str) -> Settings:
    return Settings.model_validate(
        {
            "env": "prod",
            "base_url": base_url,
            "paths": {"state_dir": str(tmp_path), "run_dir": str(tmp_path)},
            "access": {"allowed_admin_ips": ["203.0.113.10/32"]},
        }
    )


@pytest.fixture
def client(tmp_path: Path, sessionmaker) -> TestClient:  # type: ignore[no-untyped-def]
    app = create_app(
        _settings(tmp_path, f"https://manage.example{PREFIX}"), sessionmaker=sessionmaker
    )
    return TestClient(app, base_url="https://manage.example", follow_redirects=False)


def test_requests_outside_the_prefix_get_the_canonical_404(client: TestClient) -> None:
    for path in ("/", "/login", "/healthz", "/static/app.css", PREFIX + "x/login", "/adm4t7k2m"):
        response = client.get(path, headers=XFF)
        assert response.status_code == 404, path
    # and it is the same answer a foreign address gets inside the prefix
    foreign = client.get(PREFIX + "/login", headers={"X-Forwarded-For": "198.51.100.7"})
    assert foreign.status_code == 404
    assert foreign.content == client.get("/login", headers=XFF).content


def test_pages_under_the_prefix_work_and_every_link_carries_it(client: TestClient) -> None:
    response = client.get(PREFIX + "/login", headers=XFF)
    assert response.status_code == 200
    html = response.text
    assert int(response.headers["content-length"]) == len(response.content)
    urls = re.findall(r'(?:href|src|action|formaction|hx-get|hx-post)="(/[^"]*)"', html)
    assert urls, "the login page has links"
    assert all(u.startswith(PREFIX + "/") for u in urls), urls
    assert f'action="{PREFIX}/login"' in html
    # static files are served under the prefix too
    css = next(u for u in urls if u.endswith(".css"))
    assert client.get(css, headers=XFF).status_code == 200
    assert client.get(PREFIX + "/healthz", headers=XFF).status_code == 200


def test_redirects_carry_the_prefix_and_the_bare_prefix_is_the_root(client: TestClient) -> None:
    for path in (PREFIX, PREFIX + "/", PREFIX + "/users"):
        response = client.get(path, headers=XFF)
        assert response.status_code == 303, path
        # "/" goes to the overview, a protected page to the login: both inside the prefix
        assert response.headers["location"].startswith(PREFIX + "/"), path
    assert (
        client.get(PREFIX + "/users", headers=XFF).headers["location"].startswith(PREFIX + "/login")
    )


def test_cookies_are_scoped_to_the_prefix(client: TestClient, tmp_path: Path) -> None:
    response = client.get(PREFIX + "/login", headers=XFF)
    cookie = response.headers["set-cookie"]
    assert cookie.startswith("__Secure-mtp_csrf=")
    assert f"Path={PREFIX};" in cookie + ";"
    assert "Secure" in cookie
    assert "Domain" not in cookie

    prefixed = _settings(tmp_path, f"https://manage.example{PREFIX}/")
    assert prefixed.path_prefix == PREFIX
    assert cookie_path(prefixed) == PREFIX
    assert session_cookie_name(prefixed) == "__Secure-mtp_sid"
    plain = _settings(tmp_path, "https://panel.example")
    assert plain.path_prefix == ""
    assert cookie_path(plain) == "/"
    assert session_cookie_name(plain) == "__Host-mtp_sid"
    assert anon_csrf_cookie_name(plain) == "__Host-mtp_csrf"


def test_without_a_prefix_nothing_changes(tmp_path: Path, sessionmaker) -> None:  # type: ignore[no-untyped-def]
    app = create_app(_settings(tmp_path, "https://panel.example"), sessionmaker=sessionmaker)
    client = TestClient(app, base_url="https://panel.example", follow_redirects=False)
    response = client.get("/login", headers=XFF)
    assert response.status_code == 200
    assert 'action="/login"' in response.text
    assert response.headers["set-cookie"].startswith("__Host-mtp_csrf=")
    assert client.get(PREFIX + "/login", headers=XFF).status_code == 404


@pytest.mark.parametrize(
    "base_url",
    [
        "https://h/a/../b",
        "https://h/.",
        "https://h/a b",
        "https://h/a?x=1",
        "https://h/a#f",
        "https://u:p@h/a",
        "https://h/a/b/c/d/e",
        "https://h/a%2Fb",
        'https://h/a"b',
        "https://h/" + "a" * 65,
    ],
)
def test_unsafe_prefixes_are_refused_at_start(tmp_path: Path, base_url: str) -> None:
    with pytest.raises(ValidationError):
        _settings(tmp_path, base_url)


def test_accepted_prefixes(tmp_path: Path) -> None:
    for url, prefix in [
        ("https://h", ""),
        ("https://h/", ""),
        ("https://h/a", "/a"),
        ("https://h/a/b.c_d~e-f/", "/a/b.c_d~e-f"),
    ]:
        assert _settings(tmp_path, url).path_prefix == prefix


def test_rewrite_touches_only_root_relative_url_attributes() -> None:
    body = (
        b'<a href="/users">x</a><a href="//evil.example/x">y</a><a href="https://e.example/">z</a>'
        b'<form action="/login"><button formaction="/logout"></button></form>'
        b'<div hx-get="/overview/live" data-url="/stats.json?x=1" data-chart-url="/a"></div>'
        b"<a href='/single'>s</a><span data-xhref=\"/no\">t</span><p>href=&#34;/escaped</p>"
        b'<img src="/static/a.png"><a href="#top">u</a><a href="relative">v</a>'
    )
    out = rewrite_html("/p", body).decode()
    assert 'href="/p/users"' in out
    assert 'href="//evil.example/x"' in out
    assert 'href="https://e.example/"' in out
    assert 'action="/p/login"' in out
    assert 'formaction="/p/logout"' in out
    assert 'hx-get="/p/overview/live"' in out
    assert 'data-url="/p/stats.json?x=1"' in out
    assert 'data-chart-url="/p/a"' in out
    assert "href='/p/single'" in out
    assert 'data-xhref="/no"' in out
    assert "href=&#34;/escaped" in out
    assert 'src="/p/static/a.png"' in out
    assert 'href="#top"' in out
    assert 'href="relative"' in out


def test_add_prefix() -> None:
    assert add_prefix("/p", "/login?next=%2Fusers") == "/p/login?next=%2Fusers"
    assert add_prefix("/p", "//evil.example") == "//evil.example"
    assert add_prefix("/p", "https://x.example/a") == "https://x.example/a"
    assert add_prefix("/p", "") == ""


def test_the_middleware_refuses_a_bad_prefix() -> None:
    for bad in ("", "/", "p", "/p/", "/..", "/a//b"):
        with pytest.raises(ValueError, match="prefix"):
            PathPrefixMiddleware(lambda *_: None, prefix=bad)  # type: ignore[arg-type]
