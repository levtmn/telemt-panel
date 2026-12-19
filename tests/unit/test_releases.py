"""telemt release download, verification and extraction (design 10.4), without any network."""

from __future__ import annotations

import asyncio
import gzip
import io
import itertools
import logging
import tarfile
from pathlib import Path

import httpx
import pytest

from mtpanel.telemt.releases import (
    ALLOWED_HOSTS,
    ArchiveError,
    LockError,
    ReleaseDownloadError,
    ReleaseLock,
    ReleaseVerifyError,
    UnlistedRelease,
    asset_name,
    extract_binary,
    load_lock,
    parse_lock,
    parse_sha256_file,
    release_url,
    sha256_file,
)
from tests.unit.test_releases_support import (
    ARCH,
    ASSET,
    BIN,
    VERSION,
    EndlessStream,
    FakeGithub,
    fetcher,
    good_tar,
    lock_for,
    make_tar,
    ok,
    sha,
)

URL = release_url(VERSION, ARCH)
SHA_URL = release_url(VERSION, ARCH, sha256_file=True)
GOOD = good_tar()


def _site(archive: bytes = GOOD) -> FakeGithub:
    site = FakeGithub()
    site.serve_release(archive)
    return site


def _leftovers(releases: Path) -> list[str]:
    return sorted(p.name for p in releases.iterdir()) if releases.exists() else []


# --------------------------------------------------------------------------- names and urls


def test_release_url_is_the_only_shape() -> None:
    assert URL == (
        "https://github.com/telemt/telemt/releases/download/3.5.11/telemt-x86_64-linux-musl.tar.gz"
    )
    assert SHA_URL == URL + ".sha256"
    assert asset_name("aarch64") == "telemt-aarch64-linux-musl.tar.gz"


@pytest.mark.parametrize(
    "version",
    ["1.0;rm -rf /", "1.2", "1.2.3.4", "v1.2.3", "1.2.3\n", "", "a.b.c", "1.2.3/../x", "1.2.3 "],
)
def test_bad_versions_are_rejected(version: str) -> None:
    with pytest.raises(ValueError, match="version"):
        release_url(version, ARCH)


@pytest.mark.parametrize("arch", ["arm64", "x86_64;ls", "", "X86_64", "i386"])
def test_bad_arch_is_rejected(arch: str) -> None:
    with pytest.raises(ValueError, match="arch"):
        asset_name(arch)


@pytest.mark.parametrize("version", ["0.0.0", "3.5.11", "10.20.300"])
def test_good_versions_are_accepted(version: str) -> None:
    assert release_url(version, "aarch64").startswith(
        f"https://github.com/telemt/telemt/releases/download/{version}/"
    )


async def test_fetch_rejects_bad_input_before_any_request(tmp_path: Path) -> None:
    site = _site()
    f = fetcher(site, tmp_path / "rel", lock_for(GOOD))
    with pytest.raises(ValueError, match="version"):
        await f.fetch("1.0;rm -rf /", ARCH)
    with pytest.raises(ValueError, match="arch"):
        await f.fetch(VERSION, "mips")
    assert site.requested == []


# --------------------------------------------------------------------------- lock file


def test_parse_lock_format() -> None:
    sha_a, sha_b = "a" * 64, "b" * 64
    text = (
        "# header line\n\n"
        f"3.5.11 telemt-x86_64-linux-musl.tar.gz {sha_a}\n"
        f"  3.5.11\ttelemt-aarch64-linux-musl.tar.gz   {sha_b}  \n"
    )
    lock = parse_lock(text)
    assert lock.get("3.5.11", "telemt-x86_64-linux-musl.tar.gz") == sha_a
    assert lock.get("3.5.11", "telemt-aarch64-linux-musl.tar.gz") == sha_b
    assert lock.get("3.5.12", "telemt-x86_64-linux-musl.tar.gz") is None
    assert parse_lock("# only a header\n").entries == {}


@pytest.mark.parametrize(
    "line",
    [
        "3.5.11 telemt-x86_64-linux-musl.tar.gz",  # two fields
        f"3.5.11 telemt-x86_64-linux-musl.tar.gz {'a' * 64} extra",  # four fields
        f"3.5 telemt-x86_64-linux-musl.tar.gz {'a' * 64}",  # bad version
        f"3.5.11 telemt-mips-linux-musl.tar.gz {'a' * 64}",  # unknown asset
        f"3.5.11 telemt-x86_64-linux-musl.tar.gz {'A' * 64}",  # uppercase
        f"3.5.11 telemt-x86_64-linux-musl.tar.gz {'a' * 63}",  # short
        f"3.5.11 telemt-x86_64-linux-musl.tar.gz {'g' * 64}",  # not hex
    ],
)
def test_parse_lock_rejects_malformed_lines(line: str) -> None:
    with pytest.raises(LockError):
        parse_lock(line + "\n")


def test_parse_lock_rejects_duplicates_even_if_equal() -> None:
    line = f"3.5.11 telemt-x86_64-linux-musl.tar.gz {'a' * 64}\n"
    with pytest.raises(LockError):
        parse_lock(line + line)


def test_lock_error_does_not_echo_the_line() -> None:
    with pytest.raises(LockError) as exc:
        parse_lock("secret-looking-token-00112233445566778899aabbccddeeff\n")
    assert "00112233" not in str(exc.value)
    assert "line 1" in str(exc.value)


def test_load_lock(tmp_path: Path) -> None:
    assert load_lock(tmp_path / "missing").entries == {}
    path = tmp_path / "lock"
    path.write_text(f"3.5.11 {ASSET} {'c' * 64}\n", encoding="utf-8")
    assert load_lock(path).get("3.5.11", ASSET) == "c" * 64
    path.write_bytes(b"\xff\xfe")
    with pytest.raises(LockError):
        load_lock(path)


def test_the_shipped_lock_file_parses() -> None:
    path = Path(__file__).resolve().parents[2] / "deploy" / "telemt-releases.lock"
    assert path.is_file()
    load_lock(path)


# --------------------------------------------------------------------------- .sha256 file


@pytest.mark.parametrize(
    "data",
    [
        f"{'a' * 64}\n",
        f"{'a' * 64}  {ASSET}\n",
        f"{'a' * 64} *{ASSET}\n",
        f"{'A' * 64}  ./{ASSET}\r\n",
    ],
)
def test_sha256_file_accepts_known_shapes(data: str) -> None:
    assert parse_sha256_file(data.encode(), ASSET) == "a" * 64


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"\n",
        f"{'a' * 63}\n".encode(),
        f"{'a' * 64}  other.tar.gz\n".encode(),
        f"{'a' * 64}\n{'b' * 64}\n".encode(),
        f"{'a' * 64} x y\n".encode(),
        b"\xff" * 64,
        b"not a hash\n",
    ],
)
def test_sha256_file_rejects_the_rest(data: bytes) -> None:
    with pytest.raises(ReleaseVerifyError):
        parse_sha256_file(data, ASSET)


# --------------------------------------------------------------------------- happy path


async def test_fetch_listed_release(tmp_path: Path) -> None:
    site = _site()
    rel = tmp_path / "rel"
    got = await fetcher(site, rel, lock_for(GOOD)).fetch(VERSION, ARCH)
    assert got.version == VERSION
    assert got.arch == ARCH
    assert got.asset == ASSET
    assert got.tar_sha256 == sha(GOOD)
    assert got.bin_sha256 == sha(BIN) == sha256_file(got.local_path)
    assert got.size_bytes == len(BIN)
    assert got.in_repo_lock is True
    assert got.local_path == rel / VERSION / f"{ARCH}-{sha(GOOD)[:16]}" / "telemt"
    assert got.local_path.read_bytes() == BIN
    assert got.local_path.stat().st_mode & 0o777 == 0o700
    assert sorted(site.requested) == sorted([URL, SHA_URL])
    assert _leftovers(rel) == [VERSION]  # no scratch directory left behind


async def test_fetch_is_repeatable(tmp_path: Path) -> None:
    site = _site()
    f = fetcher(site, tmp_path / "rel", lock_for(GOOD))
    first = await f.fetch(VERSION, ARCH)
    second = await f.fetch(VERSION, ARCH)
    assert first == second


async def test_fetch_aarch64_uses_its_own_asset(tmp_path: Path) -> None:
    site = FakeGithub()
    site.serve_release(GOOD, arch="aarch64")
    got = await fetcher(site, tmp_path / "rel", lock_for(GOOD, arch="aarch64")).fetch(
        VERSION, "aarch64"
    )
    assert got.asset == "telemt-aarch64-linux-musl.tar.gz"
    assert all("aarch64" in u for u in site.requested)


async def test_a_lock_entry_for_the_other_arch_does_not_count(tmp_path: Path) -> None:
    site = FakeGithub()
    site.serve_release(GOOD, arch="aarch64")
    other = lock_for(GOOD, arch="x86_64")
    with pytest.raises(UnlistedRelease):
        await fetcher(site, tmp_path / "rel", other).fetch(VERSION, "aarch64")


# --------------------------------------------------------------------------- redirects


@pytest.mark.parametrize("host", sorted(ALLOWED_HOSTS))
async def test_redirect_to_each_allowed_host(tmp_path: Path, host: str) -> None:
    site = _site()
    final = f"https://{host}/blob/telemt.tar.gz?sig=abc"
    site.routes[final] = site.routes.pop(URL)
    site.redirect(URL, final)
    got = await fetcher(site, tmp_path / "rel", lock_for(GOOD)).fetch(VERSION, ARCH)
    assert got.tar_sha256 == sha(GOOD)
    assert host in site.hosts()


async def test_relative_redirect_stays_on_the_same_host(tmp_path: Path) -> None:
    site = _site()
    site.routes["https://github.com/dl/real.tar.gz"] = site.routes.pop(URL)
    site.redirect(URL, "/dl/real.tar.gz", 301)
    await fetcher(site, tmp_path / "rel", lock_for(GOOD)).fetch(VERSION, ARCH)


@pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
async def test_all_redirect_codes_are_followed(tmp_path: Path, code: int) -> None:
    site = _site()
    site.routes["https://objects.githubusercontent.com/x"] = site.routes.pop(URL)
    site.redirect(URL, "https://objects.githubusercontent.com/x", code)
    await fetcher(site, tmp_path / "rel", lock_for(GOOD)).fetch(VERSION, ARCH)


@pytest.mark.parametrize(
    "target",
    [
        "http://objects.githubusercontent.com/x",  # downgrade to http
        "http://github.com/x",
        "https://evil.example.com/x",  # other host
        "https://github.com.evil.example.com/x",  # look-alike suffix
        "https://evilgithub.com/x",
        "https://objects.githubusercontent.com.evil.example.com/x",
        "https://githubusercontent.com/x",  # parent domain is not allowed
        "https://raw.githubusercontent.com/x",  # sibling host is not allowed
        "https://140.82.112.3/x",  # IPv4 literal
        "https://[2606:50c0:8000::154]/x",  # IPv6 literal
        "https://127.0.0.1/x",
        "https://user:pw@github.com/x",  # user info
        "https://github.com:8443/x",  # port
        "ftp://github.com/x",
        "file:///etc/passwd",
        "//evil.example.com/x",  # scheme-relative to another host
    ],
)
async def test_redirect_allowlist_rejects(tmp_path: Path, target: str) -> None:
    site = _site()
    site.redirect(URL, target)
    rel = tmp_path / "rel"
    with pytest.raises(ReleaseDownloadError):
        await fetcher(site, rel, lock_for(GOOD)).fetch(VERSION, ARCH)
    assert site.requested.count(target) == 0  # the bad hop was never requested
    assert _leftovers(rel) == []


async def test_redirect_to_the_first_party_is_allowed_with_default_port(tmp_path: Path) -> None:
    site = _site()
    site.routes["https://github.com/x"] = lambda _r: ok(GOOD)
    site.redirect(URL, "https://github.com:443/x")
    # the port 443 is normalised away by httpx; the request still goes to the allowed host
    await fetcher(site, tmp_path / "rel", lock_for(GOOD)).fetch(VERSION, ARCH)


def _chain(site: FakeGithub, redirects: int) -> None:
    """``URL`` redirects ``redirects`` times through allowed hosts, then serves the archive."""
    hops = [URL] + [
        f"https://objects.githubusercontent.com/hop{i}" for i in range(1, redirects + 1)
    ]
    for src, dst in itertools.pairwise(hops):
        site.redirect(src, dst)
    site.routes[hops[-1]] = lambda _r: ok(GOOD)


async def test_five_redirects_are_followed(tmp_path: Path) -> None:
    site = FakeGithub()
    site.routes[SHA_URL] = lambda _r: ok(f"{sha(GOOD)}\n".encode())
    _chain(site, 5)
    await fetcher(site, tmp_path / "rel", lock_for(GOOD)).fetch(VERSION, ARCH)


async def test_the_sixth_redirect_is_refused(tmp_path: Path) -> None:
    site = FakeGithub()
    site.routes[SHA_URL] = lambda _r: ok(f"{sha(GOOD)}\n".encode())
    _chain(site, 6)
    rel = tmp_path / "rel"
    with pytest.raises(ReleaseDownloadError, match="too many redirects"):
        await fetcher(site, rel, lock_for(GOOD)).fetch(VERSION, ARCH)
    assert "https://objects.githubusercontent.com/hop6" not in site.requested
    assert _leftovers(rel) == []


async def test_redirect_limit_is_configurable_and_exact(tmp_path: Path) -> None:
    site = FakeGithub()
    site.routes[SHA_URL] = lambda _r: ok(f"{sha(GOOD)}\n".encode())
    _chain(site, 2)
    await fetcher(site, tmp_path / "a", lock_for(GOOD), max_redirects=2).fetch(VERSION, ARCH)
    with pytest.raises(ReleaseDownloadError, match="too many"):
        await fetcher(site, tmp_path / "b", lock_for(GOOD), max_redirects=1).fetch(VERSION, ARCH)


async def test_redirect_loop_ends(tmp_path: Path) -> None:
    site = FakeGithub()
    site.routes[SHA_URL] = lambda _r: ok(f"{sha(GOOD)}\n".encode())
    site.redirect(URL, URL)
    with pytest.raises(ReleaseDownloadError, match="too many"):
        await fetcher(site, tmp_path / "rel", lock_for(GOOD)).fetch(VERSION, ARCH)
    assert site.requested.count(URL) == 6


async def test_redirect_without_location(tmp_path: Path) -> None:
    site = _site()
    site.routes[URL] = lambda _r: httpx.Response(302)
    with pytest.raises(ReleaseDownloadError, match="Location"):
        await fetcher(site, tmp_path / "rel", lock_for(GOOD)).fetch(VERSION, ARCH)


@pytest.mark.parametrize("status", [204, 304, 400, 403, 404, 429, 500, 503])
async def test_unexpected_status(tmp_path: Path, status: int) -> None:
    site = _site()
    site.routes[URL] = lambda _r: httpx.Response(status)
    with pytest.raises(ReleaseDownloadError, match=f"status {status}"):
        await fetcher(site, tmp_path / "rel", lock_for(GOOD)).fetch(VERSION, ARCH)


async def test_the_sha_file_is_fetched_under_the_same_rules(tmp_path: Path) -> None:
    site = _site()
    site.redirect(SHA_URL, "https://evil.example.com/x.sha256")
    with pytest.raises(ReleaseDownloadError):
        await fetcher(site, tmp_path / "rel", lock_for(GOOD)).fetch(VERSION, ARCH)
    assert site.hosts() == {"github.com"}


async def test_redirect_urls_with_tokens_never_reach_errors_or_logs(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    token = "X-Amz-Signature=00112233445566778899aabbccddeeff"
    site = _site()
    final = f"https://objects.githubusercontent.com/x?{token}"
    site.routes[final] = lambda _r: httpx.Response(500)
    site.redirect(URL, final)
    # the application runs httpx at WARNING (logging_setup.NOISY_LOGGERS); httpx logs full URLs
    # at INFO, signed redirect URLs included
    logging.getLogger("httpx").setLevel(logging.WARNING)
    caplog.set_level(logging.DEBUG)
    with pytest.raises(ReleaseDownloadError) as exc:
        await fetcher(site, tmp_path / "rel", lock_for(GOOD)).fetch(VERSION, ARCH)
    assert "00112233" not in str(exc.value)
    assert "00112233" not in repr(exc.value)
    assert "00112233" not in caplog.text
    site2 = _site()
    site2.redirect(URL, f"https://evil.example.com/x?{token}")
    with pytest.raises(ReleaseDownloadError) as exc2:
        await fetcher(site2, tmp_path / "rel2", lock_for(GOOD)).fetch(VERSION, ARCH)
    assert "00112233" not in str(exc2.value)


# --------------------------------------------------------------------------- size cap


async def test_size_cap_exact_boundary(tmp_path: Path) -> None:
    site = _site()
    n = len(GOOD)
    got = await fetcher(site, tmp_path / "ok", lock_for(GOOD), max_archive_bytes=n).fetch(
        VERSION, ARCH
    )
    assert got.tar_sha256 == sha(GOOD)
    rel = tmp_path / "over"
    with pytest.raises(ReleaseDownloadError, match="larger"):
        await fetcher(site, rel, lock_for(GOOD), max_archive_bytes=n - 1).fetch(VERSION, ARCH)
    assert _leftovers(rel) == []


async def test_size_cap_counts_streamed_bytes_not_the_header(tmp_path: Path) -> None:
    site = _site()
    stream = EndlessStream(1000)
    site.routes[URL] = lambda _r: httpx.Response(200, stream=stream)
    cap = 10_000
    with pytest.raises(ReleaseDownloadError, match="larger"):
        await fetcher(site, tmp_path / "rel", lock_for(GOOD), max_archive_bytes=cap).fetch(
            VERSION, ARCH
        )
    assert cap < stream.sent <= cap + 2000  # aborted right after crossing the cap


async def test_a_lying_content_length_does_not_help(tmp_path: Path) -> None:
    site = _site()
    # claims 5 bytes, sends the endless stream
    stream = EndlessStream(1000)
    site.routes[URL] = lambda _r: httpx.Response(
        200, headers={"Content-Length": "5"}, stream=stream
    )
    with pytest.raises((ReleaseDownloadError, httpx.HTTPError)):
        await fetcher(site, tmp_path / "rel", lock_for(GOOD), max_archive_bytes=4000).fetch(
            VERSION, ARCH
        )
    assert stream.sent <= 6000


async def test_declared_oversize_aborts_before_reading(tmp_path: Path) -> None:
    site = _site()
    stream = EndlessStream(1000)
    site.routes[URL] = lambda _r: httpx.Response(
        200, headers={"Content-Length": str(10**9)}, stream=stream
    )
    with pytest.raises(ReleaseDownloadError, match="larger"):
        await fetcher(site, tmp_path / "rel", lock_for(GOOD)).fetch(VERSION, ARCH)
    assert stream.sent == 0


async def test_default_cap_is_64_mib() -> None:
    from mtpanel.telemt.releases import MAX_ARCHIVE_BYTES, MAX_BINARY_BYTES, MAX_REDIRECTS

    assert MAX_ARCHIVE_BYTES == 64 * 1024 * 1024
    assert MAX_BINARY_BYTES == 64 * 1024 * 1024
    assert MAX_REDIRECTS == 5


async def test_an_oversized_sha_file_is_refused(tmp_path: Path) -> None:
    site = _site()
    site.routes[SHA_URL] = lambda _r: ok(b"a" * 4097)
    with pytest.raises(ReleaseDownloadError, match="larger"):
        await fetcher(site, tmp_path / "rel", lock_for(GOOD)).fetch(VERSION, ARCH)
    site.routes[SHA_URL] = lambda _r: ok(f"{sha(GOOD)}  {ASSET}\n".encode().ljust(4096, b"\n"))
    await fetcher(site, tmp_path / "rel", lock_for(GOOD)).fetch(VERSION, ARCH)


async def test_content_encoding_is_not_decoded(tmp_path: Path) -> None:
    """The archive is hashed as sent, whatever ``Content-Encoding`` claims."""
    site = _site()
    site.routes[URL] = lambda _r: ok(GOOD, **{"Content-Encoding": "gzip"})
    got = await fetcher(site, tmp_path / "rel", lock_for(GOOD)).fetch(VERSION, ARCH)
    assert got.tar_sha256 == sha(GOOD)


async def test_identity_encoding_is_requested(tmp_path: Path) -> None:
    seen: list[httpx.Request] = []
    site = _site()
    inner = site.routes[URL]

    def spy(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return inner(request)

    site.routes[URL] = spy
    await fetcher(site, tmp_path / "rel", lock_for(GOOD)).fetch(VERSION, ARCH)
    assert seen[0].headers["accept-encoding"] == "identity"
    assert "authorization" not in seen[0].headers
    assert "cookie" not in seen[0].headers


# --------------------------------------------------------------------------- hash checks


async def test_archive_differs_from_sha256_file(tmp_path: Path) -> None:
    site = FakeGithub()
    site.serve_release(GOOD, sha_text=f"{'0' * 64}  {ASSET}\n")
    rel = tmp_path / "rel"
    with pytest.raises(ReleaseVerifyError, match=r"\.sha256 file"):
        await fetcher(site, rel, lock_for(GOOD)).fetch(VERSION, ARCH)
    assert _leftovers(rel) == []


async def test_archive_differs_from_lock(tmp_path: Path) -> None:
    site = _site()
    bad_lock = ReleaseLock({(VERSION, ASSET): "1" * 64})
    rel = tmp_path / "rel"
    with pytest.raises(ReleaseVerifyError, match="lock file"):
        await fetcher(site, rel, bad_lock).fetch(VERSION, ARCH)
    assert _leftovers(rel) == []


async def test_a_confirmation_cannot_override_a_lock_mismatch(tmp_path: Path) -> None:
    site = _site()
    bad_lock = ReleaseLock({(VERSION, ASSET): "1" * 64})
    with pytest.raises(ReleaseVerifyError):
        await fetcher(site, tmp_path / "rel", bad_lock).fetch(
            VERSION, ARCH, confirm_unlisted=sha(GOOD)
        )


async def test_sha_file_and_lock_agree_but_archive_is_swapped(tmp_path: Path) -> None:
    other = good_tar(b"other binary")
    site = FakeGithub()
    site.serve_release(other, sha_text=f"{sha(GOOD)}  {ASSET}\n")
    with pytest.raises(ReleaseVerifyError):
        await fetcher(site, tmp_path / "rel", lock_for(GOOD)).fetch(VERSION, ARCH)


async def test_sha_file_for_another_asset_is_refused(tmp_path: Path) -> None:
    site = FakeGithub()
    site.serve_release(GOOD, sha_text=f"{sha(GOOD)}  telemt-aarch64-linux-musl.tar.gz\n")
    with pytest.raises(ReleaseVerifyError, match="different asset"):
        await fetcher(site, tmp_path / "rel", lock_for(GOOD)).fetch(VERSION, ARCH)


# --------------------------------------------------------------------------- unlisted


async def test_unlisted_release_needs_confirmation(tmp_path: Path) -> None:
    site = _site()
    rel = tmp_path / "rel"
    with pytest.raises(UnlistedRelease) as exc:
        await fetcher(site, rel, ReleaseLock({})).fetch(VERSION, ARCH)
    assert exc.value.version == VERSION
    assert exc.value.sha == sha(GOOD)
    assert exc.value.asset == ASSET
    assert sha(GOOD) in str(exc.value)
    assert _leftovers(rel) == []  # nothing is stored before the confirmation


@pytest.mark.parametrize("confirm", ["", "0" * 64, sha(GOOD)[:-1], sha(GOOD) + "0", sha(b"x")])
async def test_wrong_confirmation_is_refused(tmp_path: Path, confirm: str) -> None:
    site = _site()
    with pytest.raises(UnlistedRelease):
        await fetcher(site, tmp_path / "rel", ReleaseLock({})).fetch(
            VERSION, ARCH, confirm_unlisted=confirm
        )


async def test_right_confirmation_installs_and_marks_unlisted(tmp_path: Path) -> None:
    site = _site()
    f = fetcher(site, tmp_path / "rel", ReleaseLock({}))
    got = await f.fetch(VERSION, ARCH, confirm_unlisted=sha(GOOD))
    assert got.in_repo_lock is False
    assert got.local_path.read_bytes() == BIN
    # the confirmation tolerates case and surrounding blanks (copied from the UI)
    again = await f.fetch(VERSION, ARCH, confirm_unlisted=f" {sha(GOOD).upper()}\n")
    assert again.tar_sha256 == sha(GOOD)


async def test_confirmation_is_ignored_for_a_listed_release(tmp_path: Path) -> None:
    site = _site()
    got = await fetcher(site, tmp_path / "rel", lock_for(GOOD)).fetch(
        VERSION, ARCH, confirm_unlisted="0" * 64
    )
    assert got.in_repo_lock is True


async def test_confirmation_does_not_skip_the_sha_file_check(tmp_path: Path) -> None:
    site = FakeGithub()
    site.serve_release(GOOD, sha_text=f"{'0' * 64}\n")
    with pytest.raises(ReleaseVerifyError):
        await fetcher(site, tmp_path / "rel", ReleaseLock({})).fetch(
            VERSION, ARCH, confirm_unlisted=sha(GOOD)
        )


# --------------------------------------------------------------------------- hostile tarballs


def _file(name: str, data: bytes = BIN) -> tuple[str, bytes | None, dict[str, object]]:
    return (name, data, {})


HOSTILE: dict[str, bytes] = {
    "dotdot": make_tar(_file("../telemt")),
    "dotdot_inner": make_tar(_file("x/../../telemt")),
    "absolute": make_tar(_file("/telemt")),
    "absolute_etc": make_tar(_file("/etc/telemt")),
    "subdir": make_tar(_file("bin/telemt")),
    "wrong_name": make_tar(_file("telemt2")),
    "case": make_tar(_file("Telemt")),
    "trailing_slash": make_tar(_file("telemt/")),
    "symlink": make_tar(("telemt", None, {"type": tarfile.SYMTYPE, "linkname": "/etc/passwd"})),
    "hardlink": make_tar(("telemt", None, {"type": tarfile.LNKTYPE, "linkname": "/etc/shadow"})),
    "sparse": make_tar(("telemt", BIN, {"type": tarfile.GNUTYPE_SPARSE})),
    "directory": make_tar(("telemt", None, {"type": tarfile.DIRTYPE})),
    "fifo": make_tar(("telemt", None, {"type": tarfile.FIFOTYPE})),
    "chardev": make_tar(("telemt", None, {"type": tarfile.CHRTYPE})),
    "blockdev": make_tar(("telemt", None, {"type": tarfile.BLKTYPE})),
    "second_member": make_tar(_file("telemt"), _file("extra")),
    "second_same_name": make_tar(_file("telemt"), _file("telemt", b"evil")),
    "first_symlink_then_file": make_tar(
        ("link", None, {"type": tarfile.SYMTYPE, "linkname": "telemt"}), _file("telemt")
    ),
    "dir_then_file": make_tar(("./", None, {"type": tarfile.DIRTYPE}), _file("telemt")),
    "empty_member": make_tar(_file("telemt", b"")),
    "no_members": make_tar(),
}


@pytest.mark.parametrize("case", sorted(HOSTILE))
def test_hostile_archives_are_refused(tmp_path: Path, case: str) -> None:
    archive = tmp_path / "a.tar.gz"
    archive.write_bytes(HOSTILE[case])
    dest = tmp_path / "out" / "telemt"
    with pytest.raises(ArchiveError):
        extract_binary(archive, dest)
    assert not dest.exists()
    # nothing was written anywhere else either (no traversal)
    assert not (tmp_path / "telemt").exists()
    assert not (tmp_path.parent / "telemt").exists()


@pytest.mark.parametrize("case", sorted(HOSTILE))
async def test_hostile_archives_are_refused_end_to_end(tmp_path: Path, case: str) -> None:
    archive = HOSTILE[case]
    site = _site(archive)
    rel = tmp_path / "rel"
    with pytest.raises(ArchiveError):
        await fetcher(site, rel, lock_for(archive)).fetch(VERSION, ARCH)
    assert _leftovers(rel) == []  # no scratch, no stored binary


def test_dot_slash_member_is_accepted(tmp_path: Path) -> None:
    archive = tmp_path / "a.tar.gz"
    archive.write_bytes(good_tar(name="./telemt"))
    dest = tmp_path / "telemt"
    assert extract_binary(archive, dest) == sha(BIN)
    assert dest.read_bytes() == BIN
    assert dest.stat().st_mode & 0o777 == 0o700


def test_the_member_mode_from_the_tar_is_ignored(tmp_path: Path) -> None:
    archive = tmp_path / "a.tar.gz"
    archive.write_bytes(make_tar(("telemt", BIN, {"mode": 0o4777})))
    dest = tmp_path / "telemt"
    extract_binary(archive, dest)
    assert dest.stat().st_mode & 0o7777 == 0o700


def test_member_size_boundary(tmp_path: Path) -> None:
    data = b"x" * 1000
    archive = tmp_path / "a.tar.gz"
    archive.write_bytes(good_tar(data))
    assert extract_binary(archive, tmp_path / "ok", max_bytes=1000) == sha(data)
    with pytest.raises(ArchiveError, match="larger"):
        extract_binary(archive, tmp_path / "big", max_bytes=999)
    assert not (tmp_path / "big").exists()


def test_a_huge_member_is_refused_by_header_before_reading(tmp_path: Path) -> None:
    """A header that claims 8 GiB (the data is absent) is refused without reading anything."""
    archive = tmp_path / "a.tar.gz"
    info = tarfile.TarInfo("telemt")
    info.size = 8 * 1024**3
    header = info.tobuf(tarfile.GNU_FORMAT)
    archive.write_bytes(gzip.compress(header))
    with pytest.raises(ArchiveError, match="larger"):
        extract_binary(archive, tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_a_gzip_bomb_stops_at_the_cap(tmp_path: Path) -> None:
    """A second member with a huge zero payload is refused without inflating it."""
    big = b"\0" * (6 * 1024 * 1024)
    archive = tmp_path / "a.tar.gz"
    archive.write_bytes(make_tar(_file("telemt", b"small binary"), _file("bomb", big)))
    with pytest.raises(ArchiveError):
        extract_binary(archive, tmp_path / "out", max_bytes=1024)
    assert not (tmp_path / "out").exists()


def test_decompressed_stream_cap(tmp_path: Path) -> None:
    """A PAX header that inflates far beyond the cap is refused (the cap is on the stream)."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        info = tarfile.TarInfo("telemt")
        info.size = 5
        info.pax_headers = {"comment": "A" * (4 * 1024 * 1024)}
        tar.addfile(info, io.BytesIO(b"hello"))
    archive = tmp_path / "a.tar.gz"
    archive.write_bytes(gzip.compress(raw.getvalue()))
    assert len(archive.read_bytes()) < 100_000  # a bomb: tiny on the wire
    with pytest.raises(ArchiveError, match="expands"):
        extract_binary(archive, tmp_path / "out", max_bytes=100)
    assert not (tmp_path / "out").exists()
    # the same archive is fine when the cap leaves room for it
    assert extract_binary(archive, tmp_path / "ok", max_bytes=8 * 1024 * 1024) == sha(b"hello")


@pytest.mark.parametrize(
    "payload",
    [b"", b"not gzip at all", b"\x1f\x8b\x08\x00garbage", GOOD[: len(GOOD) // 2]],
    ids=["empty", "text", "bad_gzip", "truncated"],
)
def test_damaged_archives(tmp_path: Path, payload: bytes) -> None:
    archive = tmp_path / "a.tar.gz"
    archive.write_bytes(payload)
    with pytest.raises(ArchiveError):
        extract_binary(archive, tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_truncated_member_data(tmp_path: Path) -> None:
    raw = gzip.decompress(good_tar(b"y" * 4000))
    archive = tmp_path / "a.tar.gz"
    archive.write_bytes(gzip.compress(raw[: 512 + 1000]))  # header + part of the data
    with pytest.raises(ArchiveError):
        extract_binary(archive, tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_extract_will_not_follow_a_symlink_at_the_destination(tmp_path: Path) -> None:
    victim = tmp_path / "victim"
    victim.write_text("keep")
    dest = tmp_path / "telemt"
    dest.symlink_to(victim)
    archive = tmp_path / "a.tar.gz"
    archive.write_bytes(GOOD)
    with pytest.raises(ArchiveError):
        extract_binary(archive, dest)
    assert victim.read_text() == "keep"


def test_archive_error_messages_carry_no_member_content(tmp_path: Path) -> None:
    secret = "00112233445566778899aabbccddeeff"
    archive = tmp_path / "a.tar.gz"
    archive.write_bytes(make_tar(_file(f"../{secret}")))
    with pytest.raises(ArchiveError) as exc:
        extract_binary(archive, tmp_path / "out")
    assert secret not in str(exc.value)


# --------------------------------------------------------------------------- transport failures


async def test_transport_errors_become_download_errors(tmp_path: Path) -> None:
    def boom(_r: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connect failed for token=00112233445566778899aabbccddeeff")

    transport = httpx.MockTransport(boom)
    from mtpanel.telemt.releases import ReleaseFetcher

    f = ReleaseFetcher(tmp_path / "rel", lock_for(GOOD), transport=transport)
    with pytest.raises(ReleaseDownloadError) as exc:
        await f.fetch(VERSION, ARCH)
    assert "ConnectError" in str(exc.value)
    assert "00112233" not in str(exc.value)


async def test_overall_timeout(tmp_path: Path) -> None:
    async def slow(_r: httpx.Request) -> httpx.Response:
        await asyncio.sleep(5)
        return ok(GOOD)

    from mtpanel.telemt.releases import ReleaseFetcher

    f = ReleaseFetcher(
        tmp_path / "rel", lock_for(GOOD), transport=httpx.MockTransport(slow), total_timeout_s=0.05
    )
    with pytest.raises(ReleaseDownloadError, match="timed out"):
        await f.fetch(VERSION, ARCH)
    assert _leftovers(tmp_path / "rel") == []


def test_sha256_file(tmp_path: Path) -> None:
    path = tmp_path / "f"
    path.write_bytes(b"abc" * 100_000)
    assert sha256_file(path) == sha(b"abc" * 100_000)
