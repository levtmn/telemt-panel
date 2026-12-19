"""The favicon set (release 2026-11-19, item 5): files, head links, prefix rewrite, CSP."""

# ruff: noqa: PT018

from __future__ import annotations

import hashlib
import re
import struct
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from mtpanel.config import Settings
from mtpanel.web.app import create_app

STATIC = Path(__file__).resolve().parents[2] / "src" / "mtpanel" / "web" / "static"
PREFIX = "/adm4t7k2mw"
XFF = {"X-Forwarded-For": "203.0.113.10"}
SOURCE_SHA256 = "89de1d1b42343990343706abbf1c2f3e4d6954fc2372cc312b3545bd2f7f90bb"

#: file -> (width, height, PNG colour type: 6 = RGBA, 2 = RGB)
ICONS = {
    "favicon.png": (100, 100, 6),
    "favicon-32.png": (32, 32, 6),
    "favicon-dark.png": (100, 100, 6),
    "favicon-dark-32.png": (32, 32, 6),
    "apple-touch-icon.png": (180, 180, 2),
}


def png_header(path: Path) -> tuple[int, int, int]:
    data = path.read_bytes()[:26]
    assert data[:8] == b"\x89PNG\r\n\x1a\n", path.name
    assert data[12:16] == b"IHDR"
    width, height = struct.unpack(">II", data[16:24])
    return width, height, data[25]


@pytest.mark.parametrize("name", sorted(ICONS))
def test_the_icon_files_exist_with_the_right_size(name: str) -> None:
    assert png_header(STATIC / name) == ICONS[name]


def test_the_owner_icon_is_kept_byte_for_byte_and_the_source_is_gone() -> None:
    assert hashlib.sha256((STATIC / "favicon.png").read_bytes()).hexdigest() == SOURCE_SHA256
    assert not (STATIC / "favicon-source.png").exists()


def _client(tmp_path: Path, sessionmaker, base_url: str) -> TestClient:  # type: ignore[no-untyped-def]
    settings = Settings.model_validate(
        {
            "env": "prod",
            "base_url": base_url,
            "paths": {"state_dir": str(tmp_path), "run_dir": str(tmp_path)},
            "access": {"allowed_admin_ips": ["203.0.113.10/32"]},
        }
    )
    app = create_app(settings, sessionmaker=sessionmaker)
    return TestClient(app, base_url="https://manage.example", follow_redirects=False)


def icon_links(html: str) -> list[dict[str, str]]:
    links = []
    for tag in re.findall(r"<link\b[^>]*>", html):
        attrs = dict(re.findall(r'([\w-]+)="([^"]*)"', tag))
        if "icon" in attrs.get("rel", ""):
            links.append(attrs)
    return links


@pytest.mark.parametrize("prefix", ["", PREFIX])
def test_the_head_links_the_icons_and_they_are_served(
    tmp_path: Path,
    sessionmaker,  # type: ignore[no-untyped-def]
    prefix: str,
) -> None:
    client = _client(tmp_path, sessionmaker, f"https://manage.example{prefix}")
    response = client.get(f"{prefix}/login", headers=XFF)
    assert response.status_code == 200
    html = response.text
    assert 'href="data:,"' not in html
    links = icon_links(html)
    by_href = {link["href"]: link for link in links}
    expected = {
        f"{prefix}/static/favicon-32.png": "(prefers-color-scheme: light)",
        f"{prefix}/static/favicon.png": "(prefers-color-scheme: light)",
        f"{prefix}/static/favicon-dark-32.png": "(prefers-color-scheme: dark)",
        f"{prefix}/static/favicon-dark.png": "(prefers-color-scheme: dark)",
    }
    for href, media in expected.items():
        assert by_href[href]["rel"] == "icon" and by_href[href]["media"] == media, href
        assert by_href[href]["type"] == "image/png"
    apple = by_href[f"{prefix}/static/apple-touch-icon.png"]
    assert apple["rel"] == "apple-touch-icon" and apple["sizes"] == "180x180"
    for href in by_href:
        served = client.get(href, headers=XFF)
        assert served.status_code == 200, href
        assert served.headers["content-type"] == "image/png"
        assert served.content == (STATIC / href.rsplit("/", 1)[1]).read_bytes()


def test_the_csp_allows_same_origin_images(tmp_path: Path, sessionmaker) -> None:  # type: ignore[no-untyped-def]
    client = _client(tmp_path, sessionmaker, "https://manage.example")
    csp = client.get("/login", headers=XFF).headers["content-security-policy"]
    img_src = next(d for d in csp.split(";") if d.strip().startswith("img-src"))
    assert "'self'" in img_src.split()
