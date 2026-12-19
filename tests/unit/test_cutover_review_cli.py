"""Review of ``mtpanel cutover``: the key in the script must be the key the panel holds."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from mtpanel.cli_cmds import cutover as cutover_cmd
from mtpanel.crypto import SecretBox
from mtpanel.db.engine import make_engine, make_sessionmaker, write_tx
from mtpanel.domain import nodes as nodes_domain
from mtpanel.timeutil import FakeClock
from tests.unit import test_cutover_cli as base
from tests.unit.test_cutover_support import API_AUTH, LEGACY, SSH_KEY

NOW = base.NOW
invoke = base.invoke
out_of = base.out_of
script_args = base.script_args

KEY_BYTES = bytes(range(32))
OTHER_AUTH = "Qm9-obviously-fake-second-header-2"


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cutover_cmd, "_clock", lambda: FakeClock(NOW))
    monkeypatch.delenv("MTPANEL_CONFIG", raising=False)
    monkeypatch.setenv(
        "MTPANEL_NODE_ASSETS_DIR", str(Path(__file__).parents[2] / "deploy" / "node")
    )


@pytest.fixture
def seeded(migrated_db_path: Path) -> Path:
    asyncio.run(base._seed(migrated_db_path))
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


@pytest.fixture
def master_key(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    key_file = tmp_path / "master.key"
    key_file.write_bytes(KEY_BYTES)
    key_file.chmod(0o600)
    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    monkeypatch.setenv("MTPANEL_MASTER_KEY_FILE", str(key_file))


def _store_key(db: Path, value: str) -> None:
    async def run() -> None:
        engine = make_engine(db)
        try:
            async with write_tx(make_sessionmaker(engine)) as s:
                node = await nodes_domain.get_node_by_name(s, "node-a")
                assert node is not None
                await nodes_domain.set_api_auth(
                    s,
                    node.id,
                    value,
                    box=SecretBox(KEY_BYTES),
                    actor="cli",
                    clock=FakeClock(NOW),
                )
        finally:
            await engine.dispose()

    asyncio.run(run())


def test_script_refuses_a_key_that_is_not_the_stored_one(
    seeded: Path, files: dict[str, Path], tmp_path: Path, master_key: None
) -> None:
    _store_key(seeded, OTHER_AUTH)
    out = tmp_path / "x.sh"
    r = invoke(*script_args(seeded, files, "--out", out))
    assert r.exit_code == 2, out_of(r)
    assert "not the key stored" in out_of(r)
    assert not out.exists()
    assert API_AUTH not in out_of(r)
    assert OTHER_AUTH not in out_of(r)


def test_script_accepts_the_stored_key_without_warning(
    seeded: Path, files: dict[str, Path], tmp_path: Path, master_key: None
) -> None:
    _store_key(seeded, API_AUTH)
    r = invoke(*script_args(seeded, files, "--out", tmp_path / "x.sh"))
    assert r.exit_code == 0, out_of(r)
    assert "no API key stored" not in out_of(r)
    assert "could not verify" not in out_of(r)


def test_script_warns_when_the_panel_has_no_key(
    seeded: Path, files: dict[str, Path], tmp_path: Path, master_key: None
) -> None:
    r = invoke(*script_args(seeded, files, "--out", tmp_path / "x.sh"))
    assert r.exit_code == 0, out_of(r)
    assert "no API key stored" in out_of(r)


def test_script_warns_when_the_master_key_is_unavailable(
    seeded: Path, files: dict[str, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    monkeypatch.delenv("MTPANEL_MASTER_KEY_FILE", raising=False)
    # a key is stored (with a key we then hide); only the presence flag is read first
    key_file = tmp_path / "k"
    key_file.write_bytes(KEY_BYTES)
    monkeypatch.setenv("MTPANEL_MASTER_KEY_FILE", str(key_file))
    _store_key(seeded, API_AUTH)
    monkeypatch.delenv("MTPANEL_MASTER_KEY_FILE")
    r = invoke(*script_args(seeded, files, "--out", tmp_path / "x.sh"))
    assert r.exit_code == 0, out_of(r)
    assert "could not verify" in out_of(r)


def test_export_legacy_without_force_does_not_leave_a_half_export(
    seeded: Path, tmp_path: Path
) -> None:
    out = tmp_path / "export"
    out.mkdir()
    (out / "users_meta.json").write_text("{}")  # only the second file exists
    r = invoke("export-legacy", "--db", seeded, "--out", out)
    assert r.exit_code == 1, out_of(r)
    assert not (out / "access.toml").exists()
    assert (out / "users_meta.json").read_text() == "{}"
