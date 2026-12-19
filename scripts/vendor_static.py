#!/usr/bin/env python3
"""Vendor the front-end libraries into ``src/mtpanel/web/static/vendor/`` (design 11.7).

The panel serves htmx, Bootstrap and uPlot from its own origin (CSP ``script-src 'self'``), so the
files are downloaded once, pinned by SHA-256 and committed. Run it from the repository root::

    python scripts/vendor_static.py            # fetch + verify against SHA256SUMS (if present)
    python scripts/vendor_static.py --update   # fetch and (re)write SHA256SUMS
    python scripts/vendor_static.py --check    # verify the committed files only (no network)

Only the standard library is used. Supply-chain rules:

* downloads are limited to ``https://cdn.jsdelivr.net/npm/`` and ``https://unpkg.com/`` URLs with
  an exact ``name@x.y.z`` version (no ranges, no ``latest``);
* when ``SHA256SUMS`` already exists the downloaded bytes must match it, otherwise the script
  refuses to touch anything (``--update`` is the explicit way to accept new bytes);
* ``SHA256SUMS`` is in ``sha256sum`` format, so ``cd vendor && sha256sum -c SHA256SUMS`` works.

``tests/unit/test_web_static.py`` verifies every vendored file against ``SHA256SUMS``.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Final

ROOT: Final = Path(__file__).resolve().parent.parent
VENDOR_DIR: Final = ROOT / "src" / "mtpanel" / "web" / "static" / "vendor"
SUMS_NAME: Final = "SHA256SUMS"

ALLOWED_PREFIXES: Final = ("https://cdn.jsdelivr.net/npm/", "https://unpkg.com/")
MAX_BYTES: Final = 8 * 1024 * 1024
TIMEOUT_S: Final = 60


@dataclass(frozen=True)
class Asset:
    """One vendored file: where it comes from and the name it gets under ``vendor/``."""

    name: str
    url: str


HTMX_VERSION: Final = "2.0.11"
BOOTSTRAP_VERSION: Final = "5.3.8"
UPLOT_VERSION: Final = "1.6.32"

ASSETS: Final = (
    Asset("htmx.min.js", f"https://cdn.jsdelivr.net/npm/htmx.org@{HTMX_VERSION}/dist/htmx.min.js"),
    Asset(
        "bootstrap.min.css",
        f"https://cdn.jsdelivr.net/npm/bootstrap@{BOOTSTRAP_VERSION}/dist/css/bootstrap.min.css",
    ),
    Asset(
        "bootstrap.bundle.min.js",
        f"https://cdn.jsdelivr.net/npm/bootstrap@{BOOTSTRAP_VERSION}/dist/js/bootstrap.bundle.min.js",
    ),
    Asset(
        "uPlot.iife.min.js",
        f"https://cdn.jsdelivr.net/npm/uplot@{UPLOT_VERSION}/dist/uPlot.iife.min.js",
    ),
    Asset(
        "uPlot.min.css", f"https://cdn.jsdelivr.net/npm/uplot@{UPLOT_VERSION}/dist/uPlot.min.css"
    ),
)


class VendorError(Exception):
    """A download or verification problem; the message is safe to print."""


_URL_RE: Final = re.compile(
    r"https://(?:cdn\.jsdelivr\.net/npm|unpkg\.com)/(?:@[a-z0-9._-]+/)?[a-z0-9._-]+"
    r"@[0-9]+\.[0-9]+\.[0-9]+/[A-Za-z0-9._/-]+"
)


def check_url(url: str) -> None:
    """Refuse anything but an https URL on an allowed CDN with an exact ``name@x.y.z`` version."""
    if not url.startswith(ALLOWED_PREFIXES):
        raise VendorError(f"refusing to fetch {url}: only {', '.join(ALLOWED_PREFIXES)}")
    if _URL_RE.fullmatch(url) is None or ".." in url:
        raise VendorError(f"refusing to fetch {url}: expected <package>@<exact x.y.z>/<path>")


def fetch(url: str) -> bytes:
    """Download ``url`` (size-capped); raises :class:`VendorError` on any failure."""
    check_url(url)
    request = urllib.request.Request(url, headers={"User-Agent": "mtpanel-vendor-static/1"})  # noqa: S310
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_S) as response:  # noqa: S310
            data: bytes = response.read(MAX_BYTES + 1)
    except OSError as exc:
        raise VendorError(f"download failed for {url}: {exc}") from exc
    if not data:
        raise VendorError(f"empty response for {url}")
    if len(data) > MAX_BYTES:
        raise VendorError(f"response for {url} is larger than {MAX_BYTES} bytes")
    return data


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_sums(text: str) -> dict[str, str]:
    """Parse ``sha256sum`` output (``<hex>  <name>``) into ``{name: hex}``."""
    result: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        digest, _, name = line.partition("  ")
        name = name.lstrip("*").strip()
        if len(digest) != 64 or not name or any(c not in "0123456789abcdef" for c in digest):
            raise VendorError(f"malformed {SUMS_NAME} line: {raw!r}")
        result[name] = digest
    return result


def render_sums(sums: dict[str, str]) -> str:
    return "".join(f"{digest}  {name}\n" for name, digest in sorted(sums.items()))


def verify_dir(vendor_dir: Path) -> list[str]:
    """Problems found when comparing ``vendor_dir`` with its ``SHA256SUMS`` (empty = fine)."""
    sums_path = vendor_dir / SUMS_NAME
    if not sums_path.is_file():
        return [f"{SUMS_NAME} is missing in {vendor_dir}"]
    expected = parse_sums(sums_path.read_text(encoding="utf-8"))
    problems: list[str] = []
    present = {p.name for p in vendor_dir.iterdir() if p.is_file() and p.name != SUMS_NAME}
    for name in sorted(present - expected.keys()):
        problems.append(f"{name}: not listed in {SUMS_NAME}")
    for name, digest in sorted(expected.items()):
        path = vendor_dir / name
        if not path.is_file():
            problems.append(f"{name}: listed in {SUMS_NAME} but missing")
        elif sha256_hex(path.read_bytes()) != digest:
            problems.append(f"{name}: SHA-256 mismatch")
    return problems


def run(vendor_dir: Path, assets: tuple[Asset, ...], *, update: bool) -> dict[str, str]:
    """Download ``assets`` into ``vendor_dir``; returns the new ``{name: sha256}`` mapping.

    Nothing is written unless every download succeeded and (without ``update``) matched the
    existing ``SHA256SUMS``.
    """
    sums_path = vendor_dir / SUMS_NAME
    pinned = parse_sums(sums_path.read_text(encoding="utf-8")) if sums_path.is_file() else {}
    downloaded: dict[str, bytes] = {}
    for asset in assets:
        downloaded[asset.name] = fetch(asset.url)
    sums = {name: sha256_hex(data) for name, data in downloaded.items()}
    if pinned and not update:
        for name, digest in sums.items():
            if name in pinned and pinned[name] != digest:
                raise VendorError(
                    f"{name}: downloaded bytes differ from the pinned SHA-256; "
                    "re-run with --update only if the version was bumped on purpose"
                )
    vendor_dir.mkdir(parents=True, exist_ok=True)
    for name, data in downloaded.items():
        (vendor_dir / name).write_bytes(data)
    (vendor_dir / SUMS_NAME).write_text(render_sums(sums), encoding="utf-8")
    return sums


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0] if __doc__ else None)
    parser.add_argument("--update", action="store_true", help="accept new bytes (rewrite sums)")
    parser.add_argument("--check", action="store_true", help="verify committed files, no network")
    parser.add_argument("--dir", type=Path, default=VENDOR_DIR, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    try:
        if args.check:
            problems = verify_dir(args.dir)
            for problem in problems:
                print(problem, file=sys.stderr)
            return 1 if problems else 0
        sums = run(args.dir, ASSETS, update=args.update)
    except VendorError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    for name, digest in sorted(sums.items()):
        print(f"{digest}  {name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
