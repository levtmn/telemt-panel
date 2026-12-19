"""``mtpanel shadow script`` / ``mirror``: node lookup, output rules, audit row, no secrets."""

from __future__ import annotations

import asyncio
import os
import sqlite3
import stat
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from mtpanel.cli import app as main_app
from mtpanel.cli_cmds import shadow as shadow_cmd
from mtpanel.db.engine import make_engine, make_sessionmaker, write_tx
from mtpanel.domain import entry_points as eps
from mtpanel.domain import nodes as nodes_domain
from mtpanel.shadow.patch import patch_telemt_toml
from mtpanel.timeutil import FakeClock
from tests.unit.test_shadow_support import HUB, LEGACY, MIRROR, SECRET, SECRET_2

runner = CliRunner()
NOW = 1_800_000_000


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(shadow_cmd, "_clock", lambda: FakeClock(NOW))
    monkeypatch.delenv("MTPANEL_CONFIG", raising=False)


async def _seed(db: Path, mirrors: tuple[str, ...], **node_kw: Any) -> int:
    engine = make_engine(db)
    try:
        async with write_tx(make_sessionmaker(engine)) as s:
            from mtpanel.config import Settings

            params: dict[str, Any] = {
                "name": "node-a",
                "public_ipv4": "8.8.8.8",
                "awg_ip": "10.66.0.11",
                "tls_domain": "a.example.com",
            }
            params.update(node_kw)
            node = await nodes_domain.create_node(
                s,
                actor="cli",
                settings=params.pop("settings", Settings(env="dev")),
                clock=FakeClock(NOW),
                **params,
            )
            await eps.create_entry_point(
                s,
                actor="cli",
                node_id=node.id,
                kind="direct",
                label="direct",
                host="8.8.8.8",
                tls_domain="a.example.com",
                clock=FakeClock(NOW),
            )
            for i, ip in enumerate(mirrors):
                await eps.create_entry_point(
                    s,
                    actor="cli",
                    node_id=node.id,
                    kind="mirror",
                    label=f"m{i}",
                    host=f"m{i}.example.net",
                    tls_domain="a.example.com",
                    mirror_source_ip=ip,
                    clock=FakeClock(NOW),
                )
            return int(node.id)
    finally:
        await engine.dispose()


@pytest.fixture
def seeded(migrated_db_path: Path) -> Path:
    asyncio.run(_seed(migrated_db_path, (MIRROR,)))
    return migrated_db_path


@pytest.fixture
def toml(tmp_path: Path) -> Path:
    path = tmp_path / "telemt.toml"
    path.write_bytes(LEGACY.encode())
    return path


def invoke(*args: str | Path) -> Any:
    return runner.invoke(shadow_cmd.app, [str(a) for a in args])


def rows(db: Path, sql: str) -> list[tuple[Any, ...]]:
    conn = sqlite3.connect(db)
    try:
        return conn.execute(sql).fetchall()
    finally:
        conn.close()


def out_of(result: Any) -> str:
    return str(result.stdout) + str(result.stderr)


# ---------------------------------------------------------------------------
# script
# ---------------------------------------------------------------------------


def test_script_is_written_with_mode_0600_and_the_report_has_no_secret(
    seeded: Path, toml: Path, tmp_path: Path
) -> None:
    out = tmp_path / "legacy-shadow.sh"
    r = invoke("script", "node-a", "--db", seeded, "--telemt-toml", toml, "--out", out)
    assert r.exit_code == 0, out_of(r)
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    text = out.read_text()
    assert text.startswith("#!/usr/bin/env bash\n")
    expected = patch_telemt_toml(
        LEGACY, hub_awg_ip=HUB, mirror_source_ips=[MIRROR], mirror_listen_port=8443
    )
    assert expected.old_sha256 in r.stdout
    assert expected.new_sha256 in r.stdout
    assert f"readonly OLD_SHA={expected.old_sha256}" in text
    assert SECRET not in out_of(r)
    assert SECRET_2 not in out_of(r)
    assert "alice" not in out_of(r)
    assert "CONTAINS USER SECRETS" in r.stdout
    assert f"mirror source IPs: {MIRROR}" in r.stdout


def test_the_node_alias_produces_the_same_script_as_shadow_script(
    seeded: Path, toml: Path, tmp_path: Path
) -> None:
    """Design 12.2 names `mtpanel node legacy-shadow-script`; both names run one implementation."""
    direct = tmp_path / "direct.sh"
    alias = tmp_path / "alias.sh"
    a = invoke("script", "node-a", "--db", seeded, "--telemt-toml", toml, "--out", direct)
    assert a.exit_code == 0, out_of(a)
    b = runner.invoke(
        main_app,
        [
            *("node", "legacy-shadow-script", "node-a", "--db", str(seeded)),
            *("--telemt-toml", str(toml), "--out", str(alias)),
        ],
    )
    assert b.exit_code == 0, out_of(b)
    # the generated script embeds a timestamp-free body for the same inputs
    assert alias.read_text() == direct.read_text()
    assert stat.S_IMODE(alias.stat().st_mode) == 0o600


def test_node_can_be_named_by_id(seeded: Path, toml: Path, tmp_path: Path) -> None:
    r = invoke("script", "1", "--db", seeded, "--telemt-toml", toml, "--out", tmp_path / "s.sh")
    assert r.exit_code == 0, out_of(r)
    assert "node: node-a (id 1)" in r.stdout


def test_hub_address_comes_from_the_settings_and_can_be_overridden(
    seeded: Path, toml: Path, tmp_path: Path
) -> None:
    out = tmp_path / "s.sh"
    r = invoke(
        "script",
        "node-a",
        "--db",
        seeded,
        "--telemt-toml",
        toml,
        "--out",
        out,
        "--hub-awg-ip",
        "10.66.0.77",
    )
    assert r.exit_code == 0
    assert "hub 10.66.0.77" in r.stdout
    expected = patch_telemt_toml(
        LEGACY, hub_awg_ip="10.66.0.77", mirror_source_ips=[MIRROR], mirror_listen_port=8443
    )
    assert expected.new_sha256 in r.stdout
    default = invoke(
        "script", "node-a", "--db", seeded, "--telemt-toml", toml, "--out", tmp_path / "t.sh"
    )
    assert "hub 10.66.0.1" in default.stdout


def test_hub_address_from_a_settings_file(seeded: Path, toml: Path, tmp_path: Path) -> None:
    cfg = tmp_path / "mtpanel.toml"
    cfg.write_text('env = "dev"\n[net]\nhub_awg_ip = "10.66.0.9"\n')
    r = invoke(
        "script",
        "node-a",
        "--db",
        seeded,
        "--config",
        cfg,
        "--telemt-toml",
        toml,
        "--out",
        tmp_path / "s.sh",
    )
    assert r.exit_code == 0, out_of(r)
    assert "hub 10.66.0.9" in r.stdout


def test_units_are_passed_and_the_default_start_order_is_the_reverse(
    seeded: Path, toml: Path, tmp_path: Path
) -> None:
    out = tmp_path / "s.sh"
    r = invoke(
        "script",
        "node-a",
        "--db",
        seeded,
        "--telemt-toml",
        toml,
        "--out",
        out,
        "--stop-unit",
        "old.timer",
        "--stop-unit",
        "old.service",
    )
    assert r.exit_code == 0
    text = out.read_text()
    assert "STOP_UNITS=(old.timer old.service)" in text
    assert "START_UNITS=(old.service old.timer)" in text


def test_explicit_start_units(seeded: Path, toml: Path, tmp_path: Path) -> None:
    out = tmp_path / "s.sh"
    r = invoke(
        "script",
        "node-a",
        "--db",
        seeded,
        "--telemt-toml",
        toml,
        "--out",
        out,
        "--stop-unit",
        "a.timer",
        "--stop-unit",
        "b.service",
        "--start-unit",
        "b.service",
    )
    assert r.exit_code == 0
    assert "START_UNITS=(b.service)" in out.read_text()
    assert "never started again by the script: a.timer" in r.stdout


def test_bad_unit_name_is_refused(seeded: Path, toml: Path, tmp_path: Path) -> None:
    out = tmp_path / "s.sh"
    r = invoke(
        "script",
        "node-a",
        "--db",
        seeded,
        "--telemt-toml",
        toml,
        "--out",
        out,
        "--stop-unit",
        "a;b",
    )
    assert r.exit_code == 1
    assert "valid systemd unit name" in r.stderr
    assert not out.exists()
    assert rows(
        seeded, "SELECT count(*) FROM audit_log WHERE action='shadow.script_generated'"
    ) == [(0,)]


def test_vacuum_flag(seeded: Path, toml: Path, tmp_path: Path) -> None:
    out = tmp_path / "s.sh"
    r = invoke(
        "script", "node-a", "--db", seeded, "--telemt-toml", toml, "--out", out, "--vacuum-journal"
    )
    assert r.exit_code == 0
    assert "readonly VACUUM_JOURNAL=1" in out.read_text()
    assert "deletes ALL journal history" in r.stdout


def test_node_ports_and_mirrors_come_from_the_database(
    migrated_db_path: Path, toml: Path, tmp_path: Path
) -> None:
    asyncio.run(
        _seed(
            migrated_db_path,
            (MIRROR, "198.51.100.1"),
            mirror_listen_port=9443,
            api_port=19091,
            listen_port=444,
        )
    )
    text = LEGACY.replace("9091", "19091").replace("port = 443", "port = 444")
    toml.write_text(text)
    out = tmp_path / "s.sh"
    r = invoke("script", "node-a", "--db", migrated_db_path, "--telemt-toml", toml, "--out", out)
    assert r.exit_code == 0, out_of(r)
    expected = patch_telemt_toml(
        text,
        hub_awg_ip=HUB,
        mirror_source_ips=[MIRROR, "198.51.100.1"],
        mirror_listen_port=9443,
        api_port=19091,
    )
    assert expected.new_sha256 in r.stdout
    assert "tcp dport 9443 ip saddr != { 203.0.113.7, 198.51.100.1 } drop" in out.read_text()
    assert "readonly API_PORT=19091" in out.read_text()


def test_node_without_mirrors(migrated_db_path: Path, toml: Path, tmp_path: Path) -> None:
    asyncio.run(_seed(migrated_db_path, ()))
    r = invoke(
        "script",
        "node-a",
        "--db",
        migrated_db_path,
        "--telemt-toml",
        toml,
        "--out",
        tmp_path / "s.sh",
    )
    assert r.exit_code == 0
    assert "mirror source IPs: none" in r.stdout
    assert "no mirror entry points" in r.stdout


def test_retired_mirrors_are_ignored(migrated_db_path: Path, toml: Path, tmp_path: Path) -> None:
    asyncio.run(_seed(migrated_db_path, (MIRROR,)))
    conn = sqlite3.connect(migrated_db_path)
    conn.execute("UPDATE entry_points SET retired_at = 1 WHERE kind = 'mirror'")
    conn.commit()
    conn.close()
    r = invoke(
        "script",
        "node-a",
        "--db",
        migrated_db_path,
        "--telemt-toml",
        toml,
        "--out",
        tmp_path / "s.sh",
    )
    assert "mirror source IPs: none" in r.stdout


def test_audit_row_holds_the_node_and_the_digests_only(
    seeded: Path, toml: Path, tmp_path: Path
) -> None:
    r = invoke(
        "script", "node-a", "--db", seeded, "--telemt-toml", toml, "--out", tmp_path / "s.sh"
    )
    assert r.exit_code == 0
    ((actor, action, entity, entity_id, summary, diff, at),) = rows(
        seeded,
        "SELECT actor, action, entity_type, entity_id, summary, diff_json, at FROM audit_log "
        "WHERE action = 'shadow.script_generated'",
    )
    assert (actor, action, entity, entity_id, at) == (
        "cli",
        "shadow.script_generated",
        "node",
        1,
        NOW,
    )
    assert "node-a" in summary
    import json

    data = json.loads(diff)
    assert sorted(data) == ["new_sha256", "node", "old_sha256"]
    expected = patch_telemt_toml(
        LEGACY, hub_awg_ip=HUB, mirror_source_ips=[MIRROR], mirror_listen_port=8443
    )
    assert data["old_sha256"].replace("-", "") == expected.old_sha256
    assert data["new_sha256"].replace("-", "") == expected.new_sha256
    assert SECRET not in diff + summary
    assert "***" not in diff


def test_existing_output_is_not_overwritten_without_force(
    seeded: Path, toml: Path, tmp_path: Path
) -> None:
    out = tmp_path / "s.sh"
    out.write_text("precious")
    r = invoke("script", "node-a", "--db", seeded, "--telemt-toml", toml, "--out", out)
    assert r.exit_code == 1
    assert "refusing to overwrite" in r.stderr
    assert out.read_text() == "precious"
    assert rows(
        seeded, "SELECT count(*) FROM audit_log WHERE action='shadow.script_generated'"
    ) == [(0,)]


def test_force_replaces_the_file_atomically_with_mode_0600(
    seeded: Path, toml: Path, tmp_path: Path
) -> None:
    out = tmp_path / "s.sh"
    out.write_text("old")
    out.chmod(0o644)
    r = invoke("script", "node-a", "--db", seeded, "--telemt-toml", toml, "--out", out, "--force")
    assert r.exit_code == 0
    assert out.read_text().startswith("#!/usr/bin/env bash")
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    assert list(tmp_path.glob(".s.sh.*")) == []


def test_out_may_be_a_dangling_symlink_only_with_force(
    seeded: Path, toml: Path, tmp_path: Path
) -> None:
    out = tmp_path / "s.sh"
    out.symlink_to(tmp_path / "nowhere")
    r = invoke("script", "node-a", "--db", seeded, "--telemt-toml", toml, "--out", out)
    assert r.exit_code == 1
    assert not (tmp_path / "nowhere").exists()


def test_out_that_is_a_directory_is_refused(seeded: Path, toml: Path, tmp_path: Path) -> None:
    r = invoke("script", "node-a", "--db", seeded, "--telemt-toml", toml, "--out", tmp_path)
    assert r.exit_code == 2
    assert "is a directory" in r.stderr


def test_unwritable_output_directory(seeded: Path, toml: Path, tmp_path: Path) -> None:
    r = invoke(
        "script",
        "node-a",
        "--db",
        seeded,
        "--telemt-toml",
        toml,
        "--out",
        tmp_path / "nope" / "s.sh",
    )
    assert r.exit_code == 2
    assert "cannot write" in r.stderr
    assert rows(
        seeded, "SELECT count(*) FROM audit_log WHERE action='shadow.script_generated'"
    ) == [(0,)]


def test_stdout_option_prints_the_script_and_the_report_goes_to_stderr(
    seeded: Path, toml: Path
) -> None:
    r = invoke("script", "node-a", "--db", seeded, "--telemt-toml", toml, "--stdout")
    assert r.exit_code == 0
    assert r.stdout.startswith("#!/usr/bin/env bash\n")
    assert "old sha256" not in r.stdout
    assert "old sha256" in r.stderr


def test_a_terminal_is_refused_without_stdout(
    seeded: Path, toml: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sys.stdout.isatty", lambda: True, raising=False)

    class Tty:
        def isatty(self) -> bool:
            return True

    monkeypatch.setattr(shadow_cmd.sys, "stdout", Tty())
    with pytest.raises(shadow_cmd.typer.Exit) as exc:
        shadow_cmd.run_script_command(node_ref="node-a", telemt_toml=toml, db=seeded)
    assert exc.value.exit_code == 2


def test_a_terminal_is_allowed_with_stdout(
    seeded: Path, toml: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    class Tty:
        def isatty(self) -> bool:
            return True

        def write(self, s: str) -> int:
            return len(s)

        def flush(self) -> None:
            pass

    monkeypatch.setattr(shadow_cmd.sys, "stdout", Tty())
    shadow_cmd.run_script_command(node_ref="node-a", telemt_toml=toml, db=seeded, to_stdout=True)


def test_piped_stdout_without_flags_prints_the_script(seeded: Path, toml: Path) -> None:
    r = invoke("script", "node-a", "--db", seeded, "--telemt-toml", toml)
    assert r.exit_code == 0
    assert r.stdout.startswith("#!/usr/bin/env bash\n")


def test_out_and_stdout_conflict(seeded: Path, toml: Path, tmp_path: Path) -> None:
    r = invoke(
        "script",
        "node-a",
        "--db",
        seeded,
        "--telemt-toml",
        toml,
        "--out",
        tmp_path / "s.sh",
        "--stdout",
    )
    assert r.exit_code == 2


def test_unknown_node(seeded: Path, toml: Path, tmp_path: Path) -> None:
    r = invoke("script", "nope", "--db", seeded, "--telemt-toml", toml, "--out", tmp_path / "s.sh")
    assert r.exit_code == 1
    assert "no node 'nope'" in r.stderr
    r = invoke("script", "99", "--db", seeded, "--telemt-toml", toml, "--out", tmp_path / "s.sh")
    assert r.exit_code == 1


def test_removed_node_is_refused(seeded: Path, toml: Path, tmp_path: Path) -> None:
    conn = sqlite3.connect(seeded)
    conn.execute("UPDATE nodes SET status = 'removed'")
    conn.commit()
    conn.close()
    r = invoke(
        "script", "node-a", "--db", seeded, "--telemt-toml", toml, "--out", tmp_path / "s.sh"
    )
    assert r.exit_code == 1
    assert "removed" in r.stderr


def test_missing_telemt_copy(seeded: Path, tmp_path: Path) -> None:
    r = invoke(
        "script",
        "node-a",
        "--db",
        seeded,
        "--telemt-toml",
        tmp_path / "missing.toml",
        "--out",
        tmp_path / "s.sh",
    )
    assert r.exit_code == 2
    assert "cannot read" in r.stderr


def test_telemt_copy_that_is_not_utf8(seeded: Path, tmp_path: Path) -> None:
    bad = tmp_path / "bad.toml"
    bad.write_bytes(b"[server]\nx = \xff\xfe\n")
    r = invoke("script", "node-a", "--db", seeded, "--telemt-toml", bad, "--out", tmp_path / "s.sh")
    assert r.exit_code == 2
    assert "not valid UTF-8" in r.stderr


def test_telemt_copy_over_8_mib(seeded: Path, tmp_path: Path) -> None:
    big = tmp_path / "big.toml"
    big.write_bytes(b"#" * (8 * 1024 * 1024 + 1))
    r = invoke("script", "node-a", "--db", seeded, "--telemt-toml", big, "--out", tmp_path / "s.sh")
    assert r.exit_code == 2
    assert "larger than 8 MiB" in r.stderr


def test_unpatchable_file_exit_1_and_nothing_written(seeded: Path, tmp_path: Path) -> None:
    bad = tmp_path / "bad.toml"
    bad.write_text(LEGACY.replace("[server.api]\n", f'[server.api]\nauth_header = "{SECRET}"\n'))
    out = tmp_path / "s.sh"
    r = invoke("script", "node-a", "--db", seeded, "--telemt-toml", bad, "--out", out)
    assert r.exit_code == 1
    assert "auth_header is already set" in r.stderr
    assert SECRET not in out_of(r)
    assert not out.exists()
    assert rows(
        seeded, "SELECT count(*) FROM audit_log WHERE action='shadow.script_generated'"
    ) == [(0,)]


def test_invalid_toml_message_has_no_content(seeded: Path, tmp_path: Path) -> None:
    bad = tmp_path / "bad.toml"
    bad.write_text(f'[access.users]\nalice = "{SECRET}\n')
    r = invoke("script", "node-a", "--db", seeded, "--telemt-toml", bad, "--out", tmp_path / "s.sh")
    assert r.exit_code == 1
    assert SECRET not in out_of(r)


def test_missing_database(tmp_path: Path, toml: Path) -> None:
    r = invoke(
        "script",
        "node-a",
        "--db",
        tmp_path / "none.db",
        "--telemt-toml",
        toml,
        "--out",
        tmp_path / "s.sh",
    )
    assert r.exit_code == 1
    assert "cannot read the database" in r.stderr


def test_command_is_registered_in_the_main_cli() -> None:
    r = runner.invoke(main_app, ["shadow", "--help"])
    assert r.exit_code == 0
    assert "script" in r.stdout
    assert "mirror" in r.stdout


def test_script_help_names_the_options() -> None:
    r = runner.invoke(main_app, ["shadow", "script", "--help"])
    for opt in (
        "--telemt-toml",
        "--stop-unit",
        "--start-unit",
        "--vacuum-journal",
        "--out",
        "--force",
        "--stdout",
    ):
        assert opt in r.stdout, opt


# ---------------------------------------------------------------------------
# mirror
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["haproxy", "nginx"])
def test_mirror_prints_the_example(seeded: Path, kind: str) -> None:
    r = invoke("mirror", "node-a", "--db", seeded, "--kind", kind)
    assert r.exit_code == 0, out_of(r)
    assert "8.8.8.8:8443" in r.stdout
    assert (
        ("send-proxy-v2" in r.stdout) if kind == "haproxy" else ("proxy_protocol on;" in r.stdout)
    )


def test_mirror_listen_port_option(seeded: Path) -> None:
    r = invoke("mirror", "node-a", "--db", seeded, "--kind", "nginx", "--listen-port", "4443")
    assert "listen 4443 so_keepalive=30s:15s:4;" in r.stdout


def test_mirror_unknown_kind_and_node(seeded: Path) -> None:
    assert invoke("mirror", "node-a", "--db", seeded, "--kind", "caddy").exit_code == 2
    r = invoke("mirror", "ghost", "--db", seeded, "--kind", "nginx")
    assert r.exit_code == 1
    assert "no node 'ghost'" in r.stderr


def test_mirror_bad_listen_port(seeded: Path) -> None:
    r = invoke("mirror", "node-a", "--db", seeded, "--kind", "nginx", "--listen-port", "0")
    assert r.exit_code == 1
    assert "listen_port" in r.stderr


def test_the_umask_does_not_loosen_the_output(seeded: Path, toml: Path, tmp_path: Path) -> None:
    old = os.umask(0)
    try:
        out = tmp_path / "s.sh"
        invoke("script", "node-a", "--db", seeded, "--telemt-toml", toml, "--out", out)
        assert stat.S_IMODE(out.stat().st_mode) == 0o600
    finally:
        os.umask(old)


def test_telemt_copy_size_boundary_is_inclusive(
    seeded: Path, toml: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    size = toml.stat().st_size
    monkeypatch.setattr(shadow_cmd, "MAX_CONFIG_BYTES", size)
    assert (
        invoke(
            "script", "node-a", "--db", seeded, "--telemt-toml", toml, "--out", tmp_path / "a.sh"
        ).exit_code
        == 0
    )
    monkeypatch.setattr(shadow_cmd, "MAX_CONFIG_BYTES", size - 1)
    r = invoke(
        "script", "node-a", "--db", seeded, "--telemt-toml", toml, "--out", tmp_path / "b.sh"
    )
    assert r.exit_code == 2
    assert "larger than 8 MiB" in r.stderr


def test_a_failing_audit_write_removes_the_script(
    seeded: Path, toml: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def boom(*args: Any, **kwargs: Any) -> None:
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(shadow_cmd, "_record", boom)
    out = tmp_path / "s.sh"
    r = invoke("script", "node-a", "--db", seeded, "--telemt-toml", toml, "--out", out)
    assert r.exit_code == 1
    assert "audit" in r.stderr
    assert not out.exists()


# ---------------------------------------------------------------------------
# per-node panel address and the loopback node
# ---------------------------------------------------------------------------


def _config_with_tunnels(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    config = tmp_path / "mtpanel.toml"
    config.write_text('env = "dev"\n[net]\nawg_subnets = ["10.99.3.0/24"]\n')
    monkeypatch.setenv("MTPANEL_CONFIG", str(config))
    from mtpanel.config import load_settings

    return load_settings()


@pytest.mark.parametrize(
    ("node_kw", "expected"),
    [
        ({"awg_ip": "10.99.3.1", "panel_ip": "10.99.3.222"}, "10.99.3.222"),
        ({"awg_ip": "10.99.3.1"}, "10.66.0.1"),  # no panel_ip: the hub address
        ({"awg_ip": "127.0.0.1"}, "127.0.0.1"),
    ],
)
def test_script_uses_the_panel_address_of_the_node(
    migrated_db_path: Path,
    tmp_path: Path,
    toml: Path,
    monkeypatch: pytest.MonkeyPatch,
    node_kw: dict[str, str],
    expected: str,
) -> None:
    settings = _config_with_tunnels(tmp_path, monkeypatch)
    asyncio.run(_seed(migrated_db_path, (MIRROR,), settings=settings, **node_kw))
    out = tmp_path / "legacy-shadow.sh"
    r = invoke("script", "node-a", "--db", migrated_db_path, "--telemt-toml", toml, "--out", out)
    assert r.exit_code == 0, out_of(r)
    want = patch_telemt_toml(
        LEGACY, hub_awg_ip=expected, mirror_source_ips=[MIRROR], mirror_listen_port=8443
    )
    assert f"readonly NEW_SHA={want.new_sha256}" in out.read_text()


def test_hub_awg_ip_option_still_overrides_the_node_address(
    migrated_db_path: Path, tmp_path: Path, toml: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _config_with_tunnels(tmp_path, monkeypatch)
    asyncio.run(
        _seed(
            migrated_db_path,
            (MIRROR,),
            settings=settings,
            awg_ip="10.99.3.1",
            panel_ip="10.99.3.222",
        )
    )
    out = tmp_path / "s.sh"
    r = invoke(
        "script", "node-a", "--db", migrated_db_path, "--telemt-toml", toml, "--out", out,
        "--hub-awg-ip", "10.99.3.77",
    )  # fmt: skip
    assert r.exit_code == 0, out_of(r)
    want = patch_telemt_toml(
        LEGACY, hub_awg_ip="10.99.3.77", mirror_source_ips=[MIRROR], mirror_listen_port=8443
    )
    assert f"readonly NEW_SHA={want.new_sha256}" in out.read_text()


def _set_backend(db: Path, host: str | None, port: int | None, *, label: str = "m0") -> None:
    conn = sqlite3.connect(db)
    try:
        conn.execute(
            "UPDATE entry_points SET backend_host = ?, backend_port = ? WHERE label = ?",
            (host, port, label),
        )
        conn.commit()
    finally:
        conn.close()


def test_mirror_example_uses_the_tunnel_backend_of_the_mirror(seeded: Path) -> None:
    _set_backend(seeded, "10.66.0.11", 8444)
    r = invoke("mirror", "node-a", "--db", seeded, "--kind", "haproxy")
    assert r.exit_code == 0, out_of(r)
    assert "server node 10.66.0.11:8444 send-proxy-v2 check check-send-proxy" in r.stdout
    assert "8.8.8.8" not in r.stdout
    n = invoke("mirror", "node-a", "--db", seeded, "--kind", "nginx", "--entry", "2")
    assert "proxy_pass 10.66.0.11:8444;" in n.stdout


def test_mirror_example_default_backend_without_overrides(seeded: Path) -> None:
    r = invoke("mirror", "node-a", "--db", seeded, "--kind", "nginx")
    assert "proxy_pass 8.8.8.8:8443;" in r.stdout


def test_mirror_example_needs_a_choice_when_backends_differ(seeded: Path) -> None:
    asyncio.run(_add_second_mirror(seeded))
    _set_backend(seeded, "10.66.0.11", 8444)
    r = invoke("mirror", "node-a", "--db", seeded, "--kind", "nginx")
    assert r.exit_code == 1
    assert "--entry" in r.stderr
    picked = invoke("mirror", "node-a", "--db", seeded, "--kind", "nginx", "--entry", "3")
    assert "proxy_pass 8.8.8.8:8443;" in picked.stdout


def test_mirror_example_unknown_entry(seeded: Path) -> None:
    r = invoke("mirror", "node-a", "--db", seeded, "--kind", "nginx", "--entry", "1")  # direct
    assert r.exit_code == 1
    assert "no live mirror entry point 1" in r.stderr


async def _add_second_mirror(db: Path) -> None:
    engine = make_engine(db)
    try:
        async with write_tx(make_sessionmaker(engine)) as s:
            await eps.create_entry_point(
                s,
                actor="cli",
                node_id=1,
                kind="mirror",
                label="m9",
                host="m9.example.net",
                tls_domain="a.example.com",
                mirror_source_ip="198.51.100.77",
                clock=FakeClock(NOW),
            )
    finally:
        await engine.dispose()
