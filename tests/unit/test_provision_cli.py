"""``mtpanel provision``: bootstrap-script / install-script (files, audit, no secrets)."""

# ruff: noqa: E501, PT018

from __future__ import annotations

import asyncio
import json
import sqlite3
import stat
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import update
from typer.testing import CliRunner

from mtpanel.cli import app as root_app
from mtpanel.cli_cmds import provision as provision_cmd
from mtpanel.config import Settings
from mtpanel.db.engine import make_engine, make_sessionmaker, write_tx
from mtpanel.db.models import Node, Setting, SshKey, TelemtRelease, User
from mtpanel.domain import nodes as nodes_domain
from mtpanel.timeutil import FakeClock
from tests.unit.test_provision_support import (
    API_AUTH,
    HUB,
    PROBE_SECRET,
    ROOT_TOML,
    SSH_KEY,
    TAR_SHA,
    TAR_SHA_ARM,
    USER_SECRET,
    VERSION,
    make_key,
    users_access,
)

runner = CliRunner()
NOW = 1_800_000_000
DB_KEY = make_key(seed=5, comment="db-key@control")


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(provision_cmd, "_clock", lambda: FakeClock(NOW))
    monkeypatch.delenv("MTPANEL_CONFIG", raising=False)


async def _seed(db: Path, *, key: bool, probe: bool, releases: bool, pinned: bool) -> None:
    engine = make_engine(db)
    try:
        async with write_tx(make_sessionmaker(engine)) as s:
            node = await nodes_domain.create_node(
                s,
                actor="cli",
                settings=Settings(env="dev"),
                clock=FakeClock(NOW),
                name="node-a",
                public_ipv4="8.8.8.8",
                awg_ip="10.66.0.11",
                tls_domain="a.example.com",
            )
            if key:
                row = SshKey(
                    name="panel",
                    public_key=DB_KEY,
                    private_key_enc=b"x",
                    created_at=1,
                    retired_at=None,
                )
                s.add(row)
                await s.flush()
                await s.execute(update(Node).where(Node.id == node.id).values(ssh_key_id=row.id))
            if probe:
                s.add(
                    User(
                        username="_probe",
                        display_name="probe",
                        secret=PROBE_SECRET,
                        status="active",
                        is_system=True,
                        notify_email=False,
                        notify_telegram=False,
                        rev=1,
                        expiry_nonstandard=False,
                        created_at=1,
                        updated_at=1,
                    )
                )
            if pinned:
                s.add(
                    Setting(
                        key="telemt.pinned_version", value_json=json.dumps(VERSION), updated_at=1
                    )
                )
            if releases:
                for arch, sha in (("x86_64", TAR_SHA), ("aarch64", TAR_SHA_ARM)):
                    s.add(
                        TelemtRelease(
                            version=VERSION,
                            asset=f"telemt-{arch}-linux-musl.tar.gz",
                            tar_sha256=sha,
                            bin_sha256="ef" * 32,
                            size_bytes=10,
                            local_path="/x",
                            in_repo_lock=True,
                            downloaded_at=1,
                        )
                    )
    finally:
        await engine.dispose()


@pytest.fixture
def seeded(migrated_db_path: Path) -> Path:
    asyncio.run(_seed(migrated_db_path, key=True, probe=True, releases=True, pinned=True))
    return migrated_db_path


@pytest.fixture
def bare(tmp_path_factory: pytest.TempPathFactory, migrated_db_path: Path) -> Path:
    asyncio.run(_seed(migrated_db_path, key=False, probe=False, releases=False, pinned=False))
    return migrated_db_path


@pytest.fixture
def files(tmp_path: Path) -> dict[str, Path]:
    toml = tmp_path / "telemt.toml"
    toml.write_text(ROOT_TOML)
    key = tmp_path / "panel.pub"
    key.write_text(SSH_KEY + "\n")
    probe = tmp_path / "probe.secret"
    probe.write_text(PROBE_SECRET + "\n")
    return {"toml": toml, "key": key, "probe": probe, "out": tmp_path / "out.sh"}


def invoke(*args: str | Path, app: Any = provision_cmd.app) -> Any:
    return runner.invoke(app, [str(a) for a in args])


def out_of(result: Any) -> str:
    return str(result.stdout) + str(result.stderr)


def rows(db: Path, sql: str) -> list[tuple[Any, ...]]:
    conn = sqlite3.connect(db)
    try:
        return conn.execute(sql).fetchall()
    finally:
        conn.close()


def audit_diffs(db: Path, action: str) -> list[dict[str, Any]]:
    return [
        json.loads(r[0])
        for r in rows(db, f"select diff_json from audit_log where action='{action}'")
    ]


def mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


# ---------------------------------------------------------------------------
# registration
# ---------------------------------------------------------------------------


def test_the_group_is_registered_under_provision() -> None:
    res = runner.invoke(root_app, ["provision", "--help"])
    assert res.exit_code == 0
    assert "bootstrap-script" in res.stdout and "install-script" in res.stdout


def test_the_node_group_is_untouched() -> None:
    res = runner.invoke(root_app, ["node", "--help"])
    assert res.exit_code == 0
    assert "bootstrap-script" not in res.stdout  # the registry group keeps its own commands


# ---------------------------------------------------------------------------
# bootstrap-script
# ---------------------------------------------------------------------------


def test_bootstrap_to_a_private_file(seeded: Path, files: dict[str, Path]) -> None:
    res = invoke("bootstrap-script", "node-a", "--db", seeded, "--out", files["out"])
    assert res.exit_code == 0, out_of(res)
    text = files["out"].read_text()
    assert mode(files["out"]) == 0o600
    assert text.startswith("#!/usr/bin/env bash\n")
    # the node's own key from the panel, the hub from the settings default
    assert (
        f'restrict,from="{HUB}",command="sudo -n /usr/local/sbin/mtpanel-node --ssh" {DB_KEY}'
        in text
    )
    assert "readonly FW_PORTS='443 8443'\n" in text
    assert "readonly NODE_NAME=node-a\n" in text
    assert "script sha256: " in res.stdout and "helper: version " in res.stdout
    assert "script written to" in res.stdout
    assert "BEFORE the first connection" in res.stdout


def test_bootstrap_prints_the_script_when_asked_or_piped(seeded: Path) -> None:
    res = invoke("bootstrap-script", "node-a", "--db", seeded)  # CliRunner: stdout is not a tty
    assert res.exit_code == 0, out_of(res)
    assert res.stdout.startswith("#!/usr/bin/env bash\n")
    assert "script sha256" in res.stderr  # the summary goes to stderr, the script stays clean
    assert "script sha256" not in res.stdout
    explicit = invoke("bootstrap-script", "node-a", "--db", seeded, "--stdout")
    assert explicit.stdout == res.stdout


def test_bootstrap_out_and_stdout_are_exclusive(seeded: Path, files: dict[str, Path]) -> None:
    res = invoke("bootstrap-script", "node-a", "--db", seeded, "--out", files["out"], "--stdout")
    assert res.exit_code == 2
    assert not files["out"].exists()


def test_bootstrap_needs_a_key_from_somewhere(bare: Path, files: dict[str, Path]) -> None:
    res = invoke("bootstrap-script", "node-a", "--db", bare, "--out", files["out"])
    assert res.exit_code == 2
    assert "--ssh-public-key-file" in res.stderr
    assert not files["out"].exists()


def test_bootstrap_key_file_overrides_the_database(seeded: Path, files: dict[str, Path]) -> None:
    res = invoke(
        "bootstrap-script", "node-a", "--db", seeded, "--out", files["out"],
        "--ssh-public-key-file", files["key"],
    )  # fmt: skip
    assert res.exit_code == 0, out_of(res)
    text = files["out"].read_text()
    assert SSH_KEY in text and DB_KEY not in text


def test_bootstrap_retired_keys_are_not_used(seeded: Path, files: dict[str, Path]) -> None:
    async def retire() -> None:
        engine = make_engine(seeded)
        try:
            async with write_tx(make_sessionmaker(engine)) as s:
                await s.execute(update(SshKey).values(retired_at=5))
        finally:
            await engine.dispose()

    asyncio.run(retire())
    res = invoke("bootstrap-script", "node-a", "--db", seeded, "--out", files["out"])
    assert res.exit_code == 2


@pytest.mark.parametrize(
    "content",
    [
        'command="id" ' + SSH_KEY,
        SSH_KEY + "\n" + SSH_KEY,
        "ssh-rsa AAAAB3NzaC1yc2E x",
        "-----BEGIN OPENSSH PRIVATE KEY-----\nSECRETKEYMATERIAL\n-----END OPENSSH PRIVATE KEY-----",
        "",
    ],
)
def test_bootstrap_refuses_bad_key_files(
    seeded: Path, files: dict[str, Path], content: str
) -> None:
    files["key"].write_text(content)
    res = invoke(
        "bootstrap-script", "node-a", "--db", seeded, "--out", files["out"],
        "--ssh-public-key-file", files["key"],
    )  # fmt: skip
    assert res.exit_code == 1
    assert "cannot build the script" in res.stderr
    assert "SECRETKEYMATERIAL" not in out_of(res)
    assert not files["out"].exists()


@pytest.mark.parametrize("hub", ["10.66.0.1\nx", "not-an-ip", "10.66.0.0/24", "::1"])
def test_bootstrap_refuses_a_bad_hub(seeded: Path, files: dict[str, Path], hub: str) -> None:
    res = invoke(
        "bootstrap-script", "node-a", "--db", seeded, "--out", files["out"], "--hub-awg-ip", hub
    )
    assert res.exit_code == 1
    assert not files["out"].exists()


def test_bootstrap_hub_override(seeded: Path, files: dict[str, Path]) -> None:
    res = invoke(
        "bootstrap-script",
        "node-a",
        "--db",
        seeded,
        "--out",
        files["out"],
        "--hub-awg-ip",
        "10.66.0.2",
    )
    assert res.exit_code == 0, out_of(res)
    assert 'from="10.66.0.2"' in files["out"].read_text()


def test_bootstrap_never_overwrites_without_force(seeded: Path, files: dict[str, Path]) -> None:
    files["out"].write_text("precious")
    res = invoke("bootstrap-script", "node-a", "--db", seeded, "--out", files["out"])
    assert res.exit_code == 1
    assert files["out"].read_text() == "precious"
    res = invoke("bootstrap-script", "node-a", "--db", seeded, "--out", files["out"], "--force")
    assert res.exit_code == 0
    assert files["out"].read_text().startswith("#!/usr/bin/env bash")
    assert mode(files["out"]) == 0o600


@pytest.mark.parametrize("ref", ["nope", "999", ""])
def test_bootstrap_unknown_node(seeded: Path, files: dict[str, Path], ref: str) -> None:
    res = invoke("bootstrap-script", ref, "--db", seeded, "--out", files["out"])
    assert res.exit_code != 0
    assert not files["out"].exists()


def test_bootstrap_by_numeric_id(seeded: Path, files: dict[str, Path]) -> None:
    res = invoke("bootstrap-script", "1", "--db", seeded, "--out", files["out"])
    assert res.exit_code == 0, out_of(res)


def test_bootstrap_audit_row_has_digests_and_no_key(seeded: Path, files: dict[str, Path]) -> None:
    invoke("bootstrap-script", "node-a", "--db", seeded, "--out", files["out"])
    (diff,) = audit_diffs(seeded, "provision.bootstrap_script_generated")
    assert diff["node"] == "node-a"
    assert diff["hub_awg_ip"] == HUB
    assert diff["script_sha256"].count("-") == 3  # grouped: the scrubber masks a 32+ hex run
    assert "AAAA" not in json.dumps(diff)
    assert rows(seeded, "select actor from audit_log where action like 'provision.%'") == [("cli",)]


def test_bootstrap_output_has_no_secret(seeded: Path, files: dict[str, Path]) -> None:
    res = invoke("bootstrap-script", "node-a", "--db", seeded, "--out", files["out"])
    for secret in (API_AUTH, PROBE_SECRET, USER_SECRET):
        assert secret not in out_of(res) and secret not in files["out"].read_text()


# ---------------------------------------------------------------------------
# install-script
# ---------------------------------------------------------------------------


def test_install_refuses_the_terminal_and_the_pipe_without_a_decision(
    seeded: Path, files: dict[str, Path]
) -> None:
    res = invoke("install-script", "node-a", "--db", seeded, "--telemt-toml", files["toml"])
    assert res.exit_code == 2
    assert "contains secrets" in res.stderr
    assert res.stdout == ""


def test_install_out_and_stdout_are_exclusive(seeded: Path, files: dict[str, Path]) -> None:
    res = invoke(
        "install-script", "node-a", "--db", seeded, "--telemt-toml", files["toml"],
        "--out", files["out"], "--stdout",
    )  # fmt: skip
    assert res.exit_code == 2


def test_install_to_a_private_file_from_the_database(seeded: Path, files: dict[str, Path]) -> None:
    res = invoke(
        "install-script",
        "node-a",
        "--db",
        seeded,
        "--telemt-toml",
        files["toml"],
        "--out",
        files["out"],
    )
    assert res.exit_code == 0, out_of(res)
    text = files["out"].read_text()
    assert mode(files["out"]) == 0o600
    assert f"readonly TELEMT_VERSION={VERSION}\n" in text
    assert f"readonly ASSET_SHAS=(aarch64:{TAR_SHA_ARM} x86_64:{TAR_SHA})\n" in text
    assert f'_probe = "{PROBE_SECRET}"' in text
    assert "alice" not in text
    assert API_AUTH in text  # the file holds it ...
    out = out_of(res)
    for secret in (API_AUTH, PROBE_SECRET):
        assert secret not in out  # ... the terminal never sees it
    assert "CONTAINS SECRETS" in res.stdout
    assert f"telemt {VERSION} for aarch64, x86_64" in res.stdout


def test_install_stdout_must_be_explicit_and_keeps_the_summary_on_stderr(
    seeded: Path, files: dict[str, Path]
) -> None:
    res = invoke(
        "install-script", "node-a", "--db", seeded, "--telemt-toml", files["toml"], "--stdout"
    )
    assert res.exit_code == 0, out_of(res)
    assert res.stdout.startswith("#!/usr/bin/env bash\n")
    assert PROBE_SECRET in res.stdout  # explicit request
    assert PROBE_SECRET not in res.stderr and API_AUTH not in res.stderr
    assert "warning: the script contains the API key" in res.stderr


def test_install_explicit_version_and_digest_win(bare: Path, files: dict[str, Path]) -> None:
    res = invoke(
        "install-script", "node-a", "--db", bare, "--telemt-toml", files["toml"], "--out", files["out"],
        "--ssh-public-key-file", files["key"], "--probe-secret-file", files["probe"],
        "--version", "9.9.9", "--sha256", f"x86_64={TAR_SHA}",
    )  # fmt: skip
    assert res.exit_code == 0, out_of(res)
    text = files["out"].read_text()
    assert "readonly TELEMT_VERSION=9.9.9\n" in text
    assert f"readonly ASSET_SHAS=(x86_64:{TAR_SHA})\n" in text


def test_install_explicit_digest_overrides_the_table(seeded: Path, files: dict[str, Path]) -> None:
    other = "12" * 32
    res = invoke(
        "install-script", "node-a", "--db", seeded, "--telemt-toml", files["toml"], "--out", files["out"],
        "--sha256", f"x86_64={other}",
    )  # fmt: skip
    assert res.exit_code == 0, out_of(res)
    assert f"x86_64:{other}" in files["out"].read_text()
    assert f"aarch64:{TAR_SHA_ARM}" in files["out"].read_text()


@pytest.mark.parametrize(
    "entry",
    [
        "x86_64",
        "x86_64=abc",
        "i386=" + "a" * 64,
        "x86_64=" + "A" * 64,
        "x86_64=" + "a" * 64 + ";id",
    ],
)
def test_install_bad_digest_entries(seeded: Path, files: dict[str, Path], entry: str) -> None:
    res = invoke(
        "install-script", "node-a", "--db", seeded, "--telemt-toml", files["toml"], "--out", files["out"],
        "--sha256", entry,
    )  # fmt: skip
    assert res.exit_code == 2
    assert not files["out"].exists()


def test_install_without_a_version_or_digest(bare: Path, files: dict[str, Path]) -> None:
    base = ["install-script", "node-a", "--db", bare, "--telemt-toml", files["toml"], "--out", files["out"],
            "--ssh-public-key-file", files["key"], "--probe-secret-file", files["probe"]]  # fmt: skip
    res = invoke(*base)
    assert res.exit_code == 2 and "no telemt version" in res.stderr
    res = invoke(*base, "--version", VERSION)
    assert res.exit_code == 2 and "no archive digest" in res.stderr
    assert not files["out"].exists()


@pytest.mark.parametrize("with_digest", [True, False])
def test_install_hostile_version_is_refused(
    seeded: Path, files: dict[str, Path], with_digest: bool
) -> None:
    extra = ["--sha256", f"x86_64={TAR_SHA}"] if with_digest else []
    res = invoke(
        "install-script", "node-a", "--db", seeded, "--telemt-toml", files["toml"], "--out", files["out"],
        "--version", "1.0;rm -rf /", *extra,
    )  # fmt: skip
    assert res.exit_code == (1 if with_digest else 2)
    assert not files["out"].exists()
    assert rows(seeded, "select count(*) from audit_log where action like 'provision.%'") == [(0,)]


def test_install_needs_the_probe_secret(bare: Path, files: dict[str, Path]) -> None:
    res = invoke(
        "install-script", "node-a", "--db", bare, "--telemt-toml", files["toml"], "--out", files["out"],
        "--ssh-public-key-file", files["key"], "--version", VERSION, "--sha256", f"x86_64={TAR_SHA}",
    )  # fmt: skip
    assert res.exit_code == 2 and "_probe" in res.stderr


def test_install_probe_secret_file_must_be_a_secret(bare: Path, files: dict[str, Path]) -> None:
    files["probe"].write_text("nothex\n")
    res = invoke(
        "install-script", "node-a", "--db", bare, "--telemt-toml", files["toml"], "--out", files["out"],
        "--ssh-public-key-file", files["key"], "--probe-secret-file", files["probe"],
        "--version", VERSION, "--sha256", f"x86_64={TAR_SHA}",
    )  # fmt: skip
    assert res.exit_code == 2
    assert not files["out"].exists()


def test_install_include_users_embeds_the_file_and_warns(
    seeded: Path, files: dict[str, Path], tmp_path: Path
) -> None:
    access = tmp_path / "access.toml"
    access.write_text(users_access(("_probe", PROBE_SECRET), ("alice", USER_SECRET)))
    res = invoke(
        "install-script", "node-a", "--db", seeded, "--telemt-toml", files["toml"], "--out", files["out"],
        "--include-users", access,
    )  # fmt: skip
    assert res.exit_code == 0, out_of(res)
    assert 'alice = "' + USER_SECRET + '"' in files["out"].read_text()
    assert "WARNING: the script carries the secrets of the users" in res.stdout
    assert "users in the access file: 2" in res.stdout
    assert USER_SECRET not in out_of(res)
    (diff,) = audit_diffs(seeded, "provision.install_script_generated")
    assert diff["include_users"] is True and diff["users"] == 2


def test_install_include_users_must_be_a_complete_access_file(
    seeded: Path, files: dict[str, Path], tmp_path: Path
) -> None:
    access = tmp_path / "access.toml"
    access.write_text('[access.users]\nalice = "' + USER_SECRET + '"\n')
    res = invoke(
        "install-script", "node-a", "--db", seeded, "--telemt-toml", files["toml"], "--out", files["out"],
        "--include-users", access,
    )  # fmt: skip
    assert res.exit_code == 1
    assert USER_SECRET not in out_of(res)
    assert not files["out"].exists()


@pytest.mark.parametrize(
    "bad",
    [
        "# a comment first\n" + ROOT_TOML,
        ROOT_TOML.replace('include = "access/access.toml"', 'include = "x"'),
        ROOT_TOML.replace("[server.api]", "[server.nope]"),
    ],
)
def test_install_refuses_a_bad_config_without_echoing_it(
    seeded: Path, files: dict[str, Path], bad: str
) -> None:
    files["toml"].write_text(bad)
    res = invoke(
        "install-script",
        "node-a",
        "--db",
        seeded,
        "--telemt-toml",
        files["toml"],
        "--out",
        files["out"],
    )
    assert res.exit_code == 1
    assert "cannot build the script" in res.stderr
    assert API_AUTH not in out_of(res)
    assert not files["out"].exists()


def test_install_missing_config_file(seeded: Path, files: dict[str, Path]) -> None:
    res = invoke(
        "install-script",
        "node-a",
        "--db",
        seeded,
        "--telemt-toml",
        files["toml"].with_name("nope.toml"),
        "--out",
        files["out"],
    )
    assert res.exit_code == 2


def test_install_mirrors_reach_the_firewall_and_the_port_check(
    seeded: Path, files: dict[str, Path]
) -> None:
    async def add_mirror() -> None:
        from mtpanel.domain import entry_points as eps

        engine = make_engine(seeded)
        try:
            async with write_tx(make_sessionmaker(engine)) as s:
                await eps.create_entry_point(
                    s,
                    actor="cli",
                    node_id=1,
                    kind="mirror",
                    label="m0",
                    host="m0.example.net",
                    tls_domain="a.example.com",
                    mirror_source_ip="198.51.100.4",
                    clock=FakeClock(NOW),
                )
        finally:
            await engine.dispose()

    asyncio.run(add_mirror())
    res = invoke(
        "install-script",
        "node-a",
        "--db",
        seeded,
        "--telemt-toml",
        files["toml"],
        "--out",
        files["out"],
    )
    assert res.exit_code == 0, out_of(res)
    text = files["out"].read_text()
    assert "tcp dport 8443 ip saddr != { 198.51.100.4 } drop" in text
    assert "readonly FW_PORTS='443 8443'\n" in text


def test_install_audit_row_has_no_secret(seeded: Path, files: dict[str, Path]) -> None:
    invoke(
        "install-script",
        "node-a",
        "--db",
        seeded,
        "--telemt-toml",
        files["toml"],
        "--out",
        files["out"],
    )
    (diff,) = audit_diffs(seeded, "provision.install_script_generated")
    text = json.dumps(diff)
    for secret in (API_AUTH, PROBE_SECRET):
        assert secret not in text
    assert (
        diff["telemt_version"] == VERSION and diff["include_users"] is False and diff["users"] == 1
    )
    assert rows(seeded, "select count(*) from audit_log where action like 'provision.%'") == [(1,)]


def test_install_never_overwrites_without_force(seeded: Path, files: dict[str, Path]) -> None:
    files["out"].write_text("precious")
    res = invoke(
        "install-script",
        "node-a",
        "--db",
        seeded,
        "--telemt-toml",
        files["toml"],
        "--out",
        files["out"],
    )
    assert res.exit_code == 1
    assert files["out"].read_text() == "precious"


def test_install_failed_audit_removes_the_secret_bearing_file(
    seeded: Path, files: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    async def boom(*a: object, **k: object) -> None:
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(provision_cmd, "_audit", boom)
    res = invoke(
        "install-script",
        "node-a",
        "--db",
        seeded,
        "--telemt-toml",
        files["toml"],
        "--out",
        files["out"],
    )
    assert res.exit_code == 1
    assert "script was not kept" in res.stderr
    assert not files["out"].exists()
