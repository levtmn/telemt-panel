"""The generated install.sh, executed for real against a fake node (design 10.4 "install.sh")."""

# ruff: noqa: PT018

from __future__ import annotations

import hashlib
import io
import tarfile
from pathlib import Path

import pytest

from tests.unit.test_provision_support import (
    API_AUTH,
    FAKE_ASSETS,
    PROBE_SECRET,
    ROOT_TOML,
    USER_SECRET,
    users_access,
)

from .conftest import NodeEnv, assert_no_secrets, dl_script, make_node, make_release_tar

BIN_BODY = "#!/bin/sh\necho 'telemt 3.5.11'\n"
URL_X86 = (
    "https://github.com/telemt/telemt/releases/download/3.5.11/telemt-x86_64-linux-musl.tar.gz"
)


class Installed:
    """A node plus a release archive the fake curl serves."""

    def __init__(self, node: NodeEnv, tmp_path: Path, *, body: str | None = None) -> None:
        self.node = node
        self.tar = tmp_path / "release.tar.gz"
        self.sha = make_release_tar(self.tar, body=body)
        self.script_args: dict[str, object] = {"tar_sha256": {"x86_64": self.sha}}
        self.serve()
        node.extra_env["TMPDIR"] = str(tmp_path / "tmp")
        (tmp_path / "tmp").mkdir()

    def serve(self, *lines: str) -> None:
        dl_script(self.node, list(lines) or [f"200 {self.tar}"])

    def render(self, **kw: object):  # type: ignore[no-untyped-def]
        return self.node.install(**{**self.script_args, **kw})

    def run(self, *args: str, **kw: object):  # type: ignore[no-untyped-def]
        return self.node.run(self.render(**kw), *args)

    def downloads(self) -> list[str]:
        return [c for c in self.node.tool_calls("curl") if "-w %{http_code}" in c]


@pytest.fixture
def inst(node: NodeEnv, tmp_path: Path) -> Installed:
    return Installed(node, tmp_path)


def test_clean_install_builds_the_whole_node(inst: Installed) -> None:
    n = inst.node
    res = inst.run()
    assert res.returncode == 0, res.stderr
    layout = {
        "opt/telemt/versions/3.5.11": "755 root:root",
        "opt/telemt/versions/3.5.11/telemt": "755 root:root",
        "etc/telemt/telemt.toml": "640 root:telemt",
        "etc/telemt/access/access.toml": "600 telemt:telemt",
        "etc/telemt/telemt.toml.lock": "600 telemt:telemt",
        "etc/systemd/system/telemt.service": "644 root:root",
        "etc/systemd/system/mtpanel-nft.service": "644 root:root",
        "etc/systemd/system/mtpanel-expire.service": "644 root:root",
        "etc/systemd/system/mtpanel-expire.timer": "644 root:root",
        "etc/mtpanel-node/nft.conf": "600 root:root",
        "usr/local/sbin/mtpanel-node": "755 root:root",
        "home/mtpanel/.ssh/authorized_keys": "644 root:root",
    }
    for rel, expected in layout.items():
        assert n.meta(n.p(rel)) == expected, rel
    assert n.p("etc/telemt/telemt.toml").read_text() == ROOT_TOML
    assert n.p("opt/telemt/versions/3.5.11/telemt").read_text() == BIN_BODY
    assert (n.p("opt/telemt/current")).is_symlink()
    assert (n.p("opt/telemt/current")).readlink() == Path("versions/3.5.11")
    assert n.leftovers() == []


def test_access_toml_holds_only_the_probe_by_default(inst: Installed) -> None:
    inst.run()
    access = inst.node.p("etc/telemt/access/access.toml").read_text()
    assert f'_probe = "{PROBE_SECRET}"' in access
    assert access.count("[access.") == 8
    assert "alice" not in access


def test_units_and_firewall_come_from_the_shipped_texts(inst: Installed) -> None:
    n = inst.node
    inst.run()
    for name in (
        "telemt.service",
        "mtpanel-nft.service",
        "mtpanel-expire.service",
        "mtpanel-expire.timer",
    ):
        assert n.p(f"etc/systemd/system/{name}").read_text() == FAKE_ASSETS.units[name]
    nft = n.p("etc/mtpanel-node/nft.conf").read_text()
    assert nft.startswith("# mtpanel node firewall") and "table inet mtpanel {}" in nft
    assert 'tcp dport 9091 iifname "awg0" ip saddr != 10.66.0.1 drop' in nft


def test_services_are_started_in_a_sane_order(inst: Installed) -> None:
    inst.run()
    calls = [
        c
        for c in inst.node.tool_calls("systemctl")
        if "is-active" not in c and "is-enabled" not in c
    ]
    seq = [c for c in calls if "journald" not in c]
    assert seq == [
        "systemctl daemon-reload",
        "systemctl enable mtpanel-nft.service",
        "systemctl restart mtpanel-nft.service",
        "systemctl enable mtpanel-expire.timer",
        "systemctl start mtpanel-expire.timer",
        "systemctl enable telemt.service",
        "systemctl start telemt.service",
    ]


def test_the_download_uses_the_fixed_url_with_https_only(inst: Installed) -> None:
    inst.run()
    (call,) = inst.downloads()
    assert call.endswith(f"-- {URL_X86}")
    assert "--proto =https" in call and "--tlsv1.2" in call
    assert "--max-filesize 67108864" in call
    assert " -L" not in call  # redirects are followed by hand, every hop checked


def test_health_check_sends_the_key_through_stdin_only(inst: Installed) -> None:
    res = inst.run()
    assert res.returncode == 0
    assert (
        inst.node.state / "curl.stdin"
    ).read_text().strip() == f'header = "Authorization: {API_AUTH}"'
    assert "telemt answers on 127.0.0.1:9091" in res.stdout
    health = [c for c in inst.node.tool_calls("curl") if "/v1/health" in c]
    assert health and all(API_AUTH not in c for c in health)  # never on the command line


def test_no_secret_reaches_stdout_stderr_or_the_call_log(inst: Installed) -> None:
    res = inst.run()
    log = inst.node.log.read_text()
    # the log of the FAKE tools echoes argv only; no secret may be among the arguments
    assert_no_secrets(res.stdout, res.stderr, log)


def test_the_output_prints_the_host_key_and_what_changed(inst: Installed) -> None:
    res = inst.run()
    assert "host_key: ssh-ed25519 " in res.stdout
    assert "helper_version: 9.8.7" in res.stdout
    assert "started telemt" in res.stdout and "created /etc/telemt/telemt.toml" in res.stdout


# ---------------------------------------------------------------------------
# idempotence and access.toml
# ---------------------------------------------------------------------------


def test_second_run_changes_nothing_downloads_nothing_restarts_nothing(inst: Installed) -> None:
    assert inst.run().returncode == 0
    before = inst.node.snapshot()
    inst.node.log.write_text("")
    res = inst.run()
    assert res.returncode == 0, res.stderr
    assert "nothing changed" in res.stdout
    assert inst.node.snapshot() == before
    assert inst.downloads() == []
    calls = inst.node.tool_calls("systemctl")
    assert not [
        c
        for c in calls
        if " restart " in c or " start " in c or " enable " in c or "daemon-reload" in c
    ]
    assert inst.node.leftovers() == []


def test_an_existing_access_toml_is_never_touched(inst: Installed) -> None:
    n = inst.node
    inst.run()
    access = n.p("etc/telemt/access/access.toml")
    live = users_access(("_probe", PROBE_SECRET), ("alice", USER_SECRET))
    access.write_text(live)
    access.chmod(0o600)
    before_meta = n.meta(access)
    res = inst.run()
    assert res.returncode == 0
    assert access.read_text() == live
    assert n.meta(access) == before_meta
    assert "left untouched" in res.stdout


def test_an_access_toml_present_before_the_first_install_survives_it(inst: Installed) -> None:
    n = inst.node
    access = n.p("etc/telemt/access/access.toml")
    access.parent.mkdir(parents=True)
    live = users_access(("bob", USER_SECRET))
    access.write_text(live)
    res = inst.run()
    assert res.returncode == 0
    assert access.read_text() == live
    assert "left untouched" in res.stdout


def test_a_missing_access_toml_is_not_written_while_telemt_runs(inst: Installed) -> None:
    n = inst.node
    inst.run()
    access = n.p("etc/telemt/access/access.toml")
    access.unlink()
    res = inst.run()
    assert res.returncode == 0
    assert not access.exists()
    assert "not writing it while telemt runs" in res.stderr


def test_include_users_embeds_the_given_access_file(inst: Installed) -> None:
    live = users_access(("_probe", PROBE_SECRET), ("alice", USER_SECRET))
    res = inst.run(access_toml=live, include_users=True)
    assert res.returncode == 0, res.stderr
    assert inst.node.p("etc/telemt/access/access.toml").read_text() == live


def test_changed_config_is_replaced_keeps_a_copy_and_restarts(inst: Installed) -> None:
    n = inst.node
    inst.run()
    n.log.write_text("")
    new = ROOT_TOML.replace("max_connections = 1000", "max_connections = 2000")
    res = inst.run(telemt_toml=new)
    assert res.returncode == 0, res.stderr
    cfg = n.p("etc/telemt/telemt.toml")
    assert cfg.read_text() == new
    assert (cfg.parent / "telemt.toml.prev").read_text() == ROOT_TOML
    assert n.meta(cfg.parent / "telemt.toml.prev") == "640 root:telemt"
    assert "systemctl restart telemt.service" in n.calls()
    assert "restarted telemt" in res.stdout


def test_a_different_current_link_is_left_alone(inst: Installed) -> None:
    n = inst.node
    cur = n.p("opt/telemt/current")
    cur.parent.mkdir(parents=True)
    (cur.parent / "versions" / "3.4.0").mkdir(parents=True)
    cur.symlink_to("versions/3.4.0")
    res = inst.run()
    assert res.returncode == 0, res.stderr
    assert cur.readlink() == Path("versions/3.4.0")
    assert "left as it is" in res.stdout


def test_a_current_that_is_not_a_symlink_is_an_error(inst: Installed) -> None:
    cur = inst.node.p("opt/telemt/current")
    cur.parent.mkdir(parents=True)
    cur.mkdir()
    assert inst.run().returncode == 1


# ---------------------------------------------------------------------------
# download and archive verification
# ---------------------------------------------------------------------------


def test_wrong_archive_digest_installs_nothing(inst: Installed) -> None:
    n = inst.node
    res = inst.run(tar_sha256={"x86_64": "0" * 64})
    assert res.returncode == 1
    assert "is not the pinned one" in res.stderr
    assert not n.p("opt/telemt/versions/3.5.11/telemt").exists()
    assert not n.p("opt/telemt/current").exists()
    assert not n.p("etc/telemt/telemt.toml").exists()
    assert not any("telemt.service" in c and "start" in c for c in n.calls())
    assert list((Path(n.extra_env["TMPDIR"])).iterdir()) == []  # the work directory is gone


@pytest.mark.parametrize(
    "target",
    [
        "https://evil.example.com/telemt.tar.gz",
        "https://evil.com/telemt.tar.gz",
        "https://example.org/x",
        "https://localhost/x",
        "https://127.0.0.1/x",
        "https://169.254.169.254/latest/meta-data/",
        "https://[::1]/x",
        "https://github.io/x",
        "https://github.com.evil.example.com/x",
        "https://github.com@evil.example.com/x",
        "https://evil.example.com/github.com/x",
        "http://github.com/telemt/x",
        "ftp://github.com/x",
        "https://objects.githubusercontent.com.evil.com/x",
        "https://githubusercontent.com/x",
        "https://api.github.com/x",
        "https://github.com:8443/x",
        "https://user@github.com/x",
        "//github.com/x",
        "/relative/path",
        "",
    ],
)
def test_redirects_to_other_hosts_are_refused(inst: Installed, target: str) -> None:
    inst.serve(f"302 {target}")
    res = inst.run()
    assert res.returncode == 1
    assert "not allowed" in res.stderr or "HTTP status" in res.stderr or "failed" in res.stderr
    assert len(inst.downloads()) == 1  # the second hop was never requested
    assert not inst.node.p("opt/telemt/versions/3.5.11/telemt").exists()


@pytest.mark.parametrize(
    "target",
    [
        "https://github.com/telemt/telemt/releases/download/3.5.11/x?token=a&b=c%20d",
        "https://objects.githubusercontent.com/github-production-release-asset/1?X-Amz-Signature=abc",
        "https://release-assets.githubusercontent.com/github-production-release-asset/2",
        "https://github.com",
    ],
)
def test_redirects_to_the_release_hosts_are_followed(inst: Installed, target: str) -> None:
    inst.serve(f"302 {target}", f"200 {inst.tar}")
    if target == "https://github.com":  # a bare host with no path is allowed by the pattern
        pass
    res = inst.run()
    assert res.returncode == 0, res.stderr
    urls = [c.rsplit("-- ", 1)[1] for c in inst.downloads()]
    assert urls == [URL_X86, target]


def test_chained_redirects_up_to_five_hops(inst: Installed) -> None:
    hop = "https://objects.githubusercontent.com/x"
    inst.serve(*[f"302 {hop}"] * 5, f"200 {inst.tar}")
    assert inst.run().returncode == 0
    assert len(inst.downloads()) == 6


def test_six_redirects_are_too_many(inst: Installed) -> None:
    hop = "https://objects.githubusercontent.com/x"
    inst.serve(*[f"302 {hop}"] * 7, f"200 {inst.tar}")
    res = inst.run()
    assert res.returncode == 1
    assert "too many redirects" in res.stderr


@pytest.mark.parametrize("code", ["404", "403", "500", "204", "304"])
def test_http_errors_fail_the_install(inst: Installed, code: str) -> None:
    inst.serve(f"{code} -")
    res = inst.run()
    assert res.returncode == 1
    assert f"HTTP status {code}" in res.stderr


def test_curl_failure_fails_the_install(inst: Installed) -> None:
    inst.node.extra_env["FAKE_FAIL"] = "curl:*releases/download*"
    res = inst.run()
    assert res.returncode == 1
    assert "download of the telemt release failed" in res.stderr


def add(
    tar: tarfile.TarFile,
    name: str,
    data: bytes = b"x",
    *,
    kind: bytes = tarfile.REGTYPE,
    link: str = "",
) -> None:
    info = tarfile.TarInfo(name)
    info.type = kind
    info.mode = 0o755
    info.linkname = link
    info.size = len(data) if kind == tarfile.REGTYPE else 0
    tar.addfile(info, io.BytesIO(data) if kind == tarfile.REGTYPE else None)


def serve_custom(inst: Installed, build) -> None:  # type: ignore[no-untyped-def]
    path = inst.tar.parent / "custom.tar.gz"
    with tarfile.open(path, "w:gz") as tar:
        build(tar)
    sha = hashlib.sha256(path.read_bytes()).hexdigest()
    inst.script_args["tar_sha256"] = {"x86_64": sha}
    inst.serve(f"200 {path}")


@pytest.mark.parametrize(
    "members",
    [
        ["../telemt"],
        ["/etc/telemt"],
        ["a/../../telemt"],
        ["telemt", "other/telemt"],
        ["readme.txt"],
        [],
    ],
)
def test_bad_archive_layouts_are_refused(inst: Installed, members: list[str]) -> None:
    def build(tar: tarfile.TarFile) -> None:
        for name in members:
            add(tar, name, BIN_BODY.encode())

    serve_custom(inst, build)
    res = inst.run()
    assert res.returncode == 1
    assert not inst.node.p("opt/telemt/versions/3.5.11/telemt").exists()
    assert "telemt archive" in res.stderr


def test_an_unsafe_name_next_to_a_good_binary_is_still_refused(inst: Installed) -> None:
    def build(tar: tarfile.TarFile) -> None:
        add(tar, "telemt", BIN_BODY.encode())
        add(tar, "../evil", b"x")

    serve_custom(inst, build)
    res = inst.run()
    assert res.returncode == 1
    assert "unsafe member name" in res.stderr


def test_a_symlink_called_telemt_is_refused(inst: Installed) -> None:
    def build(tar: tarfile.TarFile) -> None:
        add(tar, "telemt", kind=tarfile.SYMTYPE, link="/bin/sh")

    serve_custom(inst, build)
    res = inst.run()
    assert res.returncode == 1
    assert "not a regular file" in res.stderr


def test_the_binary_may_sit_in_a_subdirectory(inst: Installed) -> None:
    def build(tar: tarfile.TarFile) -> None:
        add(tar, "telemt-x86_64", kind=tarfile.DIRTYPE)
        add(tar, "telemt-x86_64/telemt", BIN_BODY.encode())
        add(tar, "telemt-x86_64/README", b"hi")

    serve_custom(inst, build)
    assert inst.run().returncode == 0
    assert inst.node.p("opt/telemt/versions/3.5.11/telemt").read_text() == BIN_BODY


def test_a_binary_that_does_not_run_as_telemt_is_removed(tmp_path: Path, node: NodeEnv) -> None:
    inst = Installed(node, tmp_path, body="#!/bin/sh\nexit 3\n")
    res = inst.run()
    assert res.returncode == 1
    assert "does not run" in res.stderr
    assert not node.p("opt/telemt/versions/3.5.11/telemt").exists()
    assert not node.p("opt/telemt/current").exists()


def test_the_binary_is_run_as_telemt_with_a_time_limit(inst: Installed) -> None:
    inst.run()
    calls = inst.node.tool_calls("runuser")
    assert calls
    assert all(
        c.startswith("runuser -u telemt -- timeout 10 ") and c.endswith("--version") for c in calls
    )


# ---------------------------------------------------------------------------
# architectures
# ---------------------------------------------------------------------------


def test_aarch64_hosts_download_the_aarch64_asset(inst: Installed) -> None:
    inst.node.extra_env["FAKE_MACHINE"] = "aarch64"
    res = inst.run(tar_sha256={"x86_64": "1" * 64, "aarch64": inst.sha})
    assert res.returncode == 0, res.stderr
    (call,) = inst.downloads()
    assert call.endswith("telemt-aarch64-linux-musl.tar.gz")


def test_a_host_without_a_matching_digest_is_refused_before_any_change(inst: Installed) -> None:
    inst.node.extra_env["FAKE_MACHINE"] = "aarch64"
    before = inst.node.snapshot()
    res = inst.run()
    assert res.returncode == 2
    assert "no checksum for the architecture aarch64" in res.stderr
    assert inst.node.snapshot() == before


@pytest.mark.parametrize("machine", ["riscv64", "armv7l", "i686", "ppc64le"])
def test_unsupported_architectures_are_refused(inst: Installed, machine: str) -> None:
    inst.node.extra_env["FAKE_MACHINE"] = machine
    res = inst.run()
    assert res.returncode == 2
    assert "unsupported CPU architecture" in res.stderr


# ---------------------------------------------------------------------------
# refusals and health
# ---------------------------------------------------------------------------


def test_a_foreign_telemt_unit_is_refused(inst: Installed) -> None:
    n = inst.node
    unit = n.p("etc/systemd/system/telemt.service")
    unit.parent.mkdir(parents=True)
    unit.write_text("[Service]\nExecStart=/usr/local/bin/telemt /etc/telemt.toml\n")
    before = n.snapshot()
    res = inst.run()
    assert res.returncode == 2
    assert "cutover" in res.stderr and "Nothing was changed" in res.stderr
    assert n.snapshot() == before


def test_a_managed_telemt_unit_is_updated(inst: Installed) -> None:
    n = inst.node
    unit = n.p("etc/systemd/system/telemt.service")
    unit.parent.mkdir(parents=True)
    unit.write_text("# Managed by mtpanel-node install-unit; old\n[Service]\nExecStart=/old\n")
    assert inst.run().returncode == 0
    assert unit.read_text() == FAKE_ASSETS.units["telemt.service"]


def test_a_symlinked_telemt_unit_is_refused(inst: Installed) -> None:
    n = inst.node
    unit = n.p("etc/systemd/system/telemt.service")
    unit.parent.mkdir(parents=True)
    target = n.root.parent / "unit-target"
    target.write_text("x")
    unit.symlink_to(target)
    assert inst.run().returncode == 2
    assert target.read_text() == "x"


def test_active_ufw_must_allow_the_proxy_port(inst: Installed) -> None:
    inst.node.extra_env["FAKE_UFW_STATUS"] = "Status: active\n22/tcp   ALLOW   Anywhere"
    res = inst.run()
    assert res.returncode == 2
    assert "443" in res.stderr and not inst.node.p("etc/telemt").exists()


def test_with_mirrors_the_mirror_port_must_be_open_too(inst: Installed) -> None:
    inst.node.extra_env["FAKE_UFW_STATUS"] = "Status: active\n443/tcp   ALLOW   Anywhere"
    res = inst.run(mirror_cidrs=("198.51.100.4",), mirror_port=8443)
    assert res.returncode == 2
    assert "port(s) 8443" in res.stderr


def test_the_mirror_rules_reach_the_firewall_file(inst: Installed) -> None:
    res = inst.run(mirror_cidrs=("198.51.100.4",), mirror_port=8443)
    assert res.returncode == 0, res.stderr
    nft = inst.node.p("etc/mtpanel-node/nft.conf").read_text()
    assert "tcp dport 8443 ip saddr != { 198.51.100.4 } drop" in nft


def test_unhealthy_telemt_exits_with_4_and_keeps_the_files(inst: Installed) -> None:
    inst.node.extra_env["FAKE_HEALTH_FAIL"] = "1"
    res = inst.run()
    assert res.returncode == 4
    assert "did not answer GET /v1/health" in res.stderr
    assert inst.node.p("etc/telemt/telemt.toml").exists()
    assert len([c for c in inst.node.tool_calls("curl") if "/v1/health" in c]) == 60
    assert_no_secrets(res.stdout, res.stderr, inst.node.log.read_text())


def test_failing_systemctl_start_is_reported(inst: Installed) -> None:
    inst.node.extra_env["FAKE_FAIL"] = "systemctl:start telemt.service"
    res = inst.run()
    assert res.returncode == 1
    assert "cannot start telemt.service" in res.stderr


def test_check_mode_changes_nothing(inst: Installed) -> None:
    before = inst.node.snapshot()
    res = inst.run("--check")
    assert res.returncode == 0, res.stderr
    assert "nothing was changed" in res.stdout
    assert inst.node.snapshot() == before
    assert inst.downloads() == []
    assert inst.node.tool_calls("useradd") == []


def test_install_conflicting_authorized_keys_stops_before_any_change(inst: Installed) -> None:
    from tests.unit.test_provision_support import make_key

    n = inst.node
    n.extra_env["FAKE_USERS"] = "telemt mtpanel"
    keys = n.authorized_keys
    keys.parent.mkdir(parents=True)
    keys.write_text(make_key(seed=50, comment="other@host") + "\n")
    before = n.snapshot()
    res = inst.run()
    assert res.returncode == 3
    assert n.snapshot() == before
    assert inst.downloads() == []


def test_self_delete_after_success_only(inst: Installed, tmp_path: Path) -> None:
    script = inst.node.script_file(inst.render())
    assert inst.node.run(script, "--self-delete").returncode == 0
    assert not script.exists()
    other = make_node(tmp_path / "second")
    inst2 = Installed(other, tmp_path / "second")
    other.extra_env["FAKE_HEALTH_FAIL"] = "1"
    script2 = other.script_file(inst2.render())
    assert other.run(script2, "--self-delete").returncode == 4
    assert script2.exists()


def test_the_secret_bearing_script_is_not_a_world_readable_artifact_here(inst: Installed) -> None:
    # the test harness itself writes it 0600, like the CLI does
    path = inst.node.script_file(inst.render())
    assert path.stat().st_mode & 0o777 == 0o600
