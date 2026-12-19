# ruff: noqa: PT018  (``assert x is not None and x.y`` is the narrowing idiom used throughout)
"""Vendored static assets are pinned by SHA-256 (design 11.7) and ``scripts/vendor_static.py``.

No network: downloads are monkeypatched.
"""

from __future__ import annotations

import hashlib
import importlib.util
import re
import shutil
import sys
from pathlib import Path
from types import ModuleType

import pytest

from mtpanel.web.templating import STATIC_DIR

ROOT = Path(__file__).resolve().parents[2]
VENDOR = STATIC_DIR / "vendor"


def load_script() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "vendor_static", ROOT / "scripts" / "vendor_static.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["vendor_static"] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def vs() -> ModuleType:
    return load_script()


def sums_of(directory: Path) -> dict[str, str]:
    lines = (directory / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
    return {line.split("  ", 1)[1]: line.split("  ", 1)[0] for line in lines if line.strip()}


# --- the committed files ------------------------------------------------------------------------


def test_every_vendored_file_matches_sha256sums() -> None:
    expected = sums_of(VENDOR)
    assert expected, "SHA256SUMS is empty"
    for name, digest in expected.items():
        actual = hashlib.sha256((VENDOR / name).read_bytes()).hexdigest()
        assert actual == digest, f"{name} does not match SHA256SUMS"


def test_sha256sums_lists_exactly_the_vendored_files() -> None:
    present = {p.name for p in VENDOR.iterdir() if p.is_file() and p.name != "SHA256SUMS"}
    assert present == set(sums_of(VENDOR))
    assert {
        "htmx.min.js",
        "bootstrap.min.css",
        "bootstrap.bundle.min.js",
        "uPlot.iife.min.js",
        "uPlot.min.css",
    } <= present


def test_sha256sums_is_in_sha256sum_format() -> None:
    for line in (VENDOR / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        assert re.fullmatch(r"[0-9a-f]{64}  [A-Za-z0-9._-]+", line), line


def test_the_script_verifies_the_committed_directory(vs: ModuleType) -> None:
    assert vs.verify_dir(VENDOR) == []


def test_vendored_versions_are_the_pinned_ones(vs: ModuleType) -> None:
    htmx = (VENDOR / "htmx.min.js").read_text(encoding="utf-8")
    assert f'version:"{vs.HTMX_VERSION}"' in htmx
    assert vs.HTMX_VERSION.startswith("2.0.")
    bootstrap = (VENDOR / "bootstrap.min.css").read_text(encoding="utf-8")
    assert f"v{vs.BOOTSTRAP_VERSION}" in bootstrap[:300]
    assert vs.BOOTSTRAP_VERSION.startswith("5.3.")
    uplot = (VENDOR / "uPlot.iife.min.js").read_text(encoding="utf-8")
    assert f"(v{vs.UPLOT_VERSION})" in uplot[:200]
    assert vs.UPLOT_VERSION.startswith("1.6.")


def test_vendored_files_are_real_library_builds() -> None:
    assert (VENDOR / "htmx.min.js").stat().st_size > 30_000
    assert (VENDOR / "bootstrap.min.css").stat().st_size > 100_000
    assert (VENDOR / "bootstrap.bundle.min.js").stat().st_size > 50_000
    assert (VENDOR / "uPlot.iife.min.js").stat().st_size > 30_000
    assert "var uPlot" in (VENDOR / "uPlot.iife.min.js").read_text(encoding="utf-8")[:400]


# --- project styles -----------------------------------------------------------------------------


def test_app_css_is_self_contained_dark_aware_and_responsive() -> None:
    css = (STATIC_DIR / "app.css").read_text(encoding="utf-8")
    assert len(css) > 1000
    assert "prefers-color-scheme: dark" in css
    assert 'data-bs-theme="dark"' in css
    assert re.search(r"@media \(max-width: *\d", css), "needs a phone-width layout"
    assert not re.search(r"https?://|@import|url\(", css), "app.css must not load other origins"


# --- the vendoring script -----------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "http://cdn.jsdelivr.net/npm/htmx.org@2.0.11/dist/htmx.min.js",  # not https
        "https://evil.example/npm/htmx.org@2.0.11/dist/htmx.min.js",
        "https://cdn.jsdelivr.net/npm/htmx.org@latest/dist/htmx.min.js",  # not pinned
        "https://cdn.jsdelivr.net/npm/htmx.org@2.0/dist/htmx.min.js",  # range
        "https://cdn.jsdelivr.net/npm/htmx.org@^2.0.11/dist/htmx.min.js",
        "https://cdn.jsdelivr.net/npm/htmx.org/dist/htmx.min.js",  # no version at all
        "https://cdn.jsdelivr.net/npm/htmx.org@2.0.11/../../x",
        "https://cdn.jsdelivr.net/gh/user/repo@1.2.3/x.js",
        "file:///etc/passwd",
    ],
)
def test_script_refuses_unpinned_or_foreign_urls(vs: ModuleType, url: str) -> None:
    with pytest.raises(vs.VendorError):
        vs.check_url(url)


def test_script_accepts_the_pinned_urls(vs: ModuleType) -> None:
    for asset in vs.ASSETS:
        vs.check_url(asset.url)
    vs.check_url("https://unpkg.com/htmx.org@2.0.11/dist/htmx.min.js")
    vs.check_url("https://cdn.jsdelivr.net/npm/@scope/pkg@1.2.3/dist/x.js")


def test_all_assets_come_from_the_expected_cdn_paths(vs: ModuleType) -> None:
    names = {a.name for a in vs.ASSETS}
    assert len(names) == len(vs.ASSETS)
    assert all(a.url.startswith("https://cdn.jsdelivr.net/npm/") for a in vs.ASSETS)


def test_parse_and_render_sums_roundtrip(vs: ModuleType) -> None:
    sums = {"b.js": "b" * 64, "a.css": "a" * 64}
    text = vs.render_sums(sums)
    assert text == f"{'a' * 64}  a.css\n{'b' * 64}  b.js\n"
    assert vs.parse_sums(text) == sums
    assert vs.parse_sums("# comment\n\n" + text) == sums


@pytest.mark.parametrize(
    "bad",
    ["nothex  a.js", f"{'a' * 63}  a.js", f"{'a' * 64} a.js", f"{'A' * 64}  a.js", f"{'a' * 64}  "],
)
def test_parse_sums_rejects_malformed_lines(vs: ModuleType, bad: str) -> None:
    with pytest.raises(vs.VendorError):
        vs.parse_sums(bad + "\n")


def copy_vendor(tmp_path: Path) -> Path:
    target = tmp_path / "vendor"
    shutil.copytree(VENDOR, target)
    return target


def test_verify_dir_detects_tampering_extras_and_missing_files(
    vs: ModuleType, tmp_path: Path
) -> None:
    target = copy_vendor(tmp_path)
    assert vs.verify_dir(target) == []
    with (target / "htmx.min.js").open("ab") as fh:
        fh.write(b"\n/* injected */")
    assert vs.verify_dir(target) == ["htmx.min.js: SHA-256 mismatch"]
    (target / "extra.js").write_text("alert(1)", encoding="utf-8")
    assert "extra.js: not listed in SHA256SUMS" in vs.verify_dir(target)
    (target / "uPlot.min.css").unlink()
    assert "uPlot.min.css: listed in SHA256SUMS but missing" in vs.verify_dir(target)
    (target / "SHA256SUMS").unlink()
    assert vs.verify_dir(target) == [f"SHA256SUMS is missing in {target}"]


def fake_fetch(vs: ModuleType, payloads: dict[str, bytes]) -> object:
    def fetch(url: str) -> bytes:
        vs.check_url(url)
        return payloads[url]

    return fetch


def test_run_writes_files_and_sums(
    vs: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payloads = {a.url: f"content of {a.name}".encode() for a in vs.ASSETS}
    monkeypatch.setattr(vs, "fetch", fake_fetch(vs, payloads))
    target = tmp_path / "vendor"
    sums = vs.run(target, vs.ASSETS, update=False)
    assert set(sums) == {a.name for a in vs.ASSETS}
    assert vs.verify_dir(target) == []
    assert (target / "htmx.min.js").read_bytes() == b"content of htmx.min.js"


def test_run_refuses_bytes_that_differ_from_the_pinned_sums(
    vs: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payloads = {a.url: f"content of {a.name}".encode() for a in vs.ASSETS}
    monkeypatch.setattr(vs, "fetch", fake_fetch(vs, payloads))
    target = tmp_path / "vendor"
    vs.run(target, vs.ASSETS, update=False)
    before = {p.name: p.read_bytes() for p in target.iterdir()}

    tampered = dict(payloads)
    tampered[vs.ASSETS[0].url] = b"tampered upstream"
    monkeypatch.setattr(vs, "fetch", fake_fetch(vs, tampered))
    with pytest.raises(vs.VendorError, match="pinned SHA-256"):
        vs.run(target, vs.ASSETS, update=False)
    assert {p.name: p.read_bytes() for p in target.iterdir()} == before  # nothing was touched

    vs.run(target, vs.ASSETS, update=True)  # the explicit way to accept new bytes
    assert (target / vs.ASSETS[0].name).read_bytes() == b"tampered upstream"
    assert vs.verify_dir(target) == []


def test_run_is_all_or_nothing_when_a_download_fails(
    vs: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []

    def flaky(url: str) -> bytes:
        calls.append(url)
        if len(calls) == 3:
            raise vs.VendorError("network down")
        return b"x"

    monkeypatch.setattr(vs, "fetch", flaky)
    target = tmp_path / "vendor"
    with pytest.raises(vs.VendorError, match="network down"):
        vs.run(target, vs.ASSETS, update=True)
    assert not target.exists() or not any(target.iterdir())


def test_main_check_mode_needs_no_network(
    vs: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert vs.main(["--check"]) == 0
    broken = copy_vendor(tmp_path)
    (broken / "htmx.min.js").write_bytes(b"nope")
    assert vs.main(["--check", "--dir", str(broken)]) == 1
    assert "htmx.min.js: SHA-256 mismatch" in capsys.readouterr().err


def test_main_reports_download_errors(
    vs: ModuleType,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def down(url: str) -> bytes:
        raise vs.VendorError(f"download failed for {url}")

    monkeypatch.setattr(vs, "fetch", down)
    assert vs.main(["--update", "--dir", str(tmp_path / "v")]) == 1
    assert "download failed" in capsys.readouterr().err
