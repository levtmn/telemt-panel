"""``mtpanel cutover``: script / export-legacy / rollback-script (files, audit, no secrets)."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import stat
import tomllib
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from mtpanel.cli_cmds import cutover as cutover_cmd
from mtpanel.config import Settings
from mtpanel.db.engine import make_engine, make_sessionmaker, write_tx
from mtpanel.db.models import User
from mtpanel.domain import nodes as nodes_domain
from mtpanel.timeutil import FakeClock
from tests.unit.test_cutover_support import (
    API_AUTH,
    HUB,
    LEGACY,
    SECRET,
    SECRET_2,
    SECRET_3,
    SSH_KEY,
)

runner = CliRunner()
NOW = 1_800_000_000


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cutover_cmd, "_clock", lambda: FakeClock(NOW))
    monkeypatch.delenv("MTPANEL_CONFIG", raising=False)
    monkeypatch.setenv(
        "MTPANEL_NODE_ASSETS_DIR", str(Path(__file__).parents[2] / "deploy" / "node")
    )


async def _seed(db: Path) -> None:
    engine = make_engine(db)
    try:
        async with write_tx(make_sessionmaker(engine)) as s:
            await nodes_domain.create_node(
                s,
                actor="cli",
                settings=Settings(env="dev"),
                clock=FakeClock(NOW),
                name="node-a",
                public_ipv4="8.8.8.8",
                awg_ip="10.66.0.11",
                tls_domain="a.example.com",
            )
            for i, (name, secret) in enumerate([("alice", SECRET), ("bob", SECRET_2)]):
                s.add(
                    User(
                        username=name,
                        display_name=name,
                        secret=secret,
                        status="active",
                        is_system=False,
                        notify_email=True,
                        notify_telegram=True,
                        rev=1,
                        expiry_nonstandard=False,
                        created_at=1,
                        updated_at=1,
                        expires_at=NOW + 86400 * (i + 1),
                    )
                )
    finally:
        await engine.dispose()


@pytest.fixture
def seeded(migrated_db_path: Path) -> Path:
    asyncio.run(_seed(migrated_db_path))
    return migrated_db_path


@pytest.fixture
def files(tmp_path: Path) -> dict[str, Path]:
    toml = tmp_path / "telemt.toml"
    toml.write_bytes(LEGACY.encode())
    auth = tmp_path / "node.auth"
    auth.write_text(API_AUTH + "\n")
    key = tmp_path / "panel.pub"
    key.write_text(SSH_KEY + "\n")
    return {"toml": toml, "auth": auth, "key": key}


def invoke(*args: str | Path) -> Any:
    return runner.invoke(cutover_cmd.app, [str(a) for a in args])


def out_of(result: Any) -> str:
    return str(result.stdout) + str(result.stderr)


def rows(db: Path, sql: str) -> list[tuple[Any, ...]]:
    conn = sqlite3.connect(db)
    try:
        return conn.execute(sql).fetchall()
    finally:
        conn.close()


def script_args(seeded: Path, files: dict[str, Path], *extra: str | Path) -> list[str | Path]:
    return [
        "script",
        "node-a",
        "--db",
        seeded,
        "--telemt-toml",
        files["toml"],
        "--api-auth-file",
        files["auth"],
        "--ssh-public-key-file",
        files["key"],
        "--telemt-bin",
        "/usr/local/bin/telemt",
        "--hub-awg-ip",
        HUB,
        *extra,
    ]


def test_script_written_0600_report_has_no_secret(
    seeded: Path, files: dict[str, Path], tmp_path: Path
) -> None:
    out = tmp_path / "cutover.sh"
    r = invoke(*script_args(seeded, files, "--out", out, "--stop-unit", "old.service"))
    assert r.exit_code == 0, out_of(r)
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    text = out.read_text()
    assert text.startswith("#!/usr/bin/env bash\n")
    assert "THIS FILE CONTAINS USER SECRETS" in text
    for secret in (SECRET, SECRET_2, API_AUTH):
        assert secret not in out_of(r)
    assert "users moved to access/access.toml: 2" in out_of(r)
    assert rows(seeded, "select action from audit_log where action like 'cutover.%'") == [
        ("cutover.script_generated",)
    ]
    diff = rows(seeded, "select diff_json from audit_log where action='cutover.script_generated'")
    assert SECRET not in str(diff)
    assert API_AUTH not in str(diff)


def test_script_requires_api_auth_file_and_says_how(
    seeded: Path, files: dict[str, Path], tmp_path: Path
) -> None:
    args = list(script_args(seeded, files, "--out", tmp_path / "x.sh"))
    i = args.index("--api-auth-file")
    del args[i : i + 2]
    r = invoke(*args)
    assert r.exit_code == 2
    assert "set-api-auth" in out_of(r)
    assert not (tmp_path / "x.sh").exists()


def test_script_refuses_overwrite_without_force(
    seeded: Path, files: dict[str, Path], tmp_path: Path
) -> None:
    out = tmp_path / "c.sh"
    out.write_text("old")
    r = invoke(*script_args(seeded, files, "--out", out))
    assert r.exit_code == 1
    assert out.read_text() == "old"
    assert invoke(*script_args(seeded, files, "--out", out, "--force")).exit_code == 0
    assert stat.S_IMODE(out.stat().st_mode) == 0o600


def test_script_refuses_terminal_and_both_outputs(
    seeded: Path, files: dict[str, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    r = invoke(*script_args(seeded, files, "--out", tmp_path / "a", "--stdout"))
    assert r.exit_code == 2

    class Tty:
        def isatty(self) -> bool:
            return True

    monkeypatch.setattr(cutover_cmd.sys, "stdout", Tty())
    with pytest.raises(cutover_cmd.typer.Exit) as exc:
        cutover_cmd._refuse_tty(None, False)
    assert exc.value.exit_code == 2
    cutover_cmd._refuse_tty(None, True)  # --stdout is explicit consent


def test_script_unknown_node(seeded: Path, files: dict[str, Path], tmp_path: Path) -> None:
    args = script_args(seeded, files, "--out", tmp_path / "a")
    args[1] = "nope"
    r = invoke(*args)
    assert r.exit_code == 1
    assert "no node" in out_of(r)


def test_script_bad_toml_is_a_clean_error_without_secrets(
    seeded: Path, files: dict[str, Path], tmp_path: Path
) -> None:
    files["toml"].write_text(f'include = "x"\n[server]\nport=1\nk = "{SECRET}"\n')
    r = invoke(*script_args(seeded, files, "--out", tmp_path / "a"))
    assert r.exit_code == 1
    assert SECRET not in out_of(r)
    assert not (tmp_path / "a").exists()


def test_script_bad_api_key_file(seeded: Path, files: dict[str, Path], tmp_path: Path) -> None:
    files["auth"].write_text("short\n")
    r = invoke(*script_args(seeded, files, "--out", tmp_path / "a"))
    assert r.exit_code == 1
    assert "short" not in out_of(r)


def test_export_legacy_writes_files_and_prints_counts_only(seeded: Path, tmp_path: Path) -> None:
    out = tmp_path / "export"
    r = invoke("export-legacy", "--db", seeded, "--out", out)
    assert r.exit_code == 0, out_of(r)
    assert "exported 2 users" in out_of(r)
    for secret in (SECRET, SECRET_2):
        assert secret not in out_of(r)
    for name in ("access.toml", "users_meta.json"):
        assert stat.S_IMODE((out / name).stat().st_mode) == 0o600
    data = tomllib.loads((out / "access.toml").read_text())
    assert data["access"]["users"] == {"alice": SECRET, "bob": SECRET_2}
    assert set(json.loads((out / "users_meta.json").read_text())["users"]) == {"alice", "bob"}
    again = invoke("export-legacy", "--db", seeded, "--out", out)
    assert again.exit_code == 1
    assert invoke("export-legacy", "--db", seeded, "--out", out, "--force").exit_code == 0


def test_rollback_script_command(seeded: Path, files: dict[str, Path], tmp_path: Path) -> None:
    out = tmp_path / "rb.sh"
    r = invoke(
        "rollback-script",
        "node-a",
        "--db",
        seeded,
        "--legacy-file",
        files["toml"],
        "--start-unit",
        "old.service",
        "--out",
        out,
    )
    assert r.exit_code == 0, out_of(r)
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    assert SECRET_3 not in out.read_text()
    assert SECRET not in out_of(r)
    assert rows(seeded, "select action from audit_log where action like 'cutover.rollback%'")


def _script_without_hub(seeded: Path, files: dict[str, Path], out: Path, *extra: str) -> Any:
    args = script_args(seeded, files, "--out", out, *extra)
    i = args.index("--hub-awg-ip")
    del args[i : i + 2]
    return invoke(*args)


@pytest.mark.parametrize(
    ("panel_ip", "expected"),
    [("10.66.0.55", "10.66.0.55"), (None, HUB), ("127.0.0.1", "127.0.0.1")],
)
def test_script_uses_the_panel_address_of_the_node(
    seeded: Path, files: dict[str, Path], tmp_path: Path, panel_ip: str | None, expected: str
) -> None:
    conn = sqlite3.connect(seeded)
    if panel_ip == "127.0.0.1":
        conn.execute("UPDATE nodes SET awg_ip = '127.0.0.1'")
    conn.execute("UPDATE nodes SET panel_ip = ?", (panel_ip,))
    conn.commit()
    conn.close()
    implicit = tmp_path / "implicit.sh"
    assert _script_without_hub(seeded, files, implicit).exit_code == 0
    explicit = tmp_path / "explicit.sh"
    r = invoke(*script_args(seeded, files, "--out", explicit))
    assert r.exit_code == 0, out_of(r)  # explicit --hub-awg-ip HUB overrides the node
    expected_out = tmp_path / "expected.sh"
    args = script_args(seeded, files, "--out", expected_out)
    args[args.index("--hub-awg-ip") + 1] = expected
    assert invoke(*args).exit_code == 0
    assert implicit.read_text() == expected_out.read_text()
    assert (explicit.read_text() == implicit.read_text()) is (expected == HUB)
