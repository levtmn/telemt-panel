"""``mtpanel worker``: the CLI around the runtime (run, once, the ``python -m`` entry point)."""

from __future__ import annotations

import importlib.util
import json
import os
import re
import signal
import sqlite3
import threading
from pathlib import Path

import pytest
from typer.testing import CliRunner

from mtpanel.cli import app
from mtpanel.cli_cmds import worker as worker_cli
from mtpanel.worker.runtime import WorkerLock
from tests.unit.test_worker_runtime_support import FAKE_SECRET, FAKE_TOKEN

runner = CliRunner()
ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def config_file(migrated_db_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A valid dev config whose state directory holds the migrated database, plus a master key."""
    run_dir = migrated_db_path.parent / "run"
    run_dir.mkdir()
    path = migrated_db_path.parent / "mtpanel.toml"
    path.write_text(
        "\n".join(
            [
                'env = "dev"',
                "[paths]",
                f'state_dir = "{migrated_db_path.parent}"',
                f'run_dir = "{run_dir}"',
                f'upload_dir = "{migrated_db_path.parent / "upload"}"',
                "[telegram]",
                "admin_chat_id = 123456789",
                "",
            ]
        ),
        encoding="utf-8",
    )
    key = migrated_db_path.parent / "master.key"
    key.write_bytes(bytes(range(32)))
    key.chmod(0o600)
    monkeypatch.setenv("MTPANEL_MASTER_KEY_FILE", str(key))
    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    monkeypatch.delenv("NOTIFY_SOCKET", raising=False)
    monkeypatch.delenv("WATCHDOG_USEC", raising=False)
    return path


def test_worker_group_is_registered_with_both_commands() -> None:
    result = runner.invoke(app, ["worker", "--help"])
    assert result.exit_code == 0
    assert "run" in result.output
    assert "once" in result.output


def test_command_name_is_worker() -> None:
    assert worker_cli.COMMAND_NAME == "worker"


# ---------------------------------------------------------------------------------------------
# Start-up failures: a clear one-line message, exit status 1, no traceback, no secret
# ---------------------------------------------------------------------------------------------


def test_run_without_a_configuration_file_fails_clearly(tmp_path: Path) -> None:
    result = runner.invoke(app, ["worker", "run", "--config", str(tmp_path / "missing.toml")])
    assert result.exit_code == 1
    assert "configuration file not found" in result.output
    assert "Traceback" not in result.output


def test_run_with_an_invalid_configuration_fails_clearly(tmp_path: Path) -> None:
    path = tmp_path / "bad.toml"
    path.write_text('env = "prod"\nbase_url = "http://insecure"\n', encoding="utf-8")
    result = runner.invoke(app, ["worker", "run", "--config", str(path)])
    assert result.exit_code == 1
    assert "invalid configuration" in result.output


def test_run_without_a_master_key_fails_clearly(
    config_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("MTPANEL_MASTER_KEY_FILE", raising=False)
    result = runner.invoke(app, ["worker", "run", "--config", str(config_file)])
    assert result.exit_code == 1
    assert "no master key" in result.output
    assert "Traceback" not in result.output


def test_run_refuses_a_database_that_is_not_at_the_head_migration(
    config_file: Path, migrated_db_path: Path
) -> None:
    connection = sqlite3.connect(migrated_db_path)
    connection.execute("UPDATE alembic_version SET version_num = '0000_old'")
    connection.commit()
    connection.close()
    result = runner.invoke(app, ["worker", "run", "--config", str(config_file)])
    assert result.exit_code == 1
    assert "cannot start" in result.output
    assert "0000_old" in result.output
    assert "mtpanel db upgrade" in result.output


def test_run_refuses_a_missing_database(config_file: Path, migrated_db_path: Path) -> None:
    migrated_db_path.unlink()
    result = runner.invoke(app, ["worker", "run", "--config", str(config_file)])
    assert result.exit_code == 1
    assert "cannot start" in result.output
    assert "Traceback" not in result.output


def test_run_refuses_to_start_a_second_worker(config_file: Path, migrated_db_path: Path) -> None:
    lock = WorkerLock(migrated_db_path.parent / "run" / "worker.lock")
    lock.acquire()
    try:
        result = runner.invoke(app, ["worker", "run", "--config", str(config_file)])
    finally:
        lock.release()
    assert result.exit_code == 1
    assert "already running" in result.output


def test_startup_messages_never_contain_secrets(
    config_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MTPANEL_LOG_LEVEL", "DEBUG")
    timer = threading.Timer(1.5, lambda: os.kill(os.getpid(), signal.SIGTERM))
    timer.start()
    try:
        result = runner.invoke(app, ["worker", "run", "--config", str(config_file)])
    finally:
        timer.cancel()
    assert FAKE_TOKEN not in result.output
    assert FAKE_SECRET not in result.output
    assert bytes(range(32)).hex() not in result.output


# ---------------------------------------------------------------------------------------------
# run: SIGTERM ends it with status 0
# ---------------------------------------------------------------------------------------------


def test_run_stops_cleanly_on_sigterm_with_exit_status_zero(config_file: Path) -> None:
    timer = threading.Timer(2.0, lambda: os.kill(os.getpid(), signal.SIGTERM))
    timer.start()
    try:
        result = runner.invoke(app, ["worker", "run", "--config", str(config_file)])
    finally:
        timer.cancel()
    assert result.exit_code == 0, result.output
    assert "Traceback" not in result.output


def test_the_lock_is_released_after_a_clean_stop(config_file: Path, migrated_db_path: Path) -> None:
    timer = threading.Timer(2.0, lambda: os.kill(os.getpid(), signal.SIGTERM))
    timer.start()
    try:
        runner.invoke(app, ["worker", "run", "--config", str(config_file)])
    finally:
        timer.cancel()
    WorkerLock(migrated_db_path.parent / "run" / "worker.lock").acquire()


# ---------------------------------------------------------------------------------------------
# once
# ---------------------------------------------------------------------------------------------


def test_once_prints_a_json_summary_without_secrets(config_file: Path) -> None:
    result = runner.invoke(app, ["worker", "once", "--config", str(config_file)])
    assert result.exit_code == 0, result.output
    summary = json.loads(result.output)
    assert set(summary) == {"safe_mode", "ticks", "full"}
    assert summary["safe_mode"] is False
    assert len(summary["ticks"]) == 1
    assert summary["ticks"][0]["polled"] == []  # no node is configured
    assert summary["ticks"][0]["skipped"] == "no_nodes"
    assert summary["full"]["polled"] == []
    assert FAKE_TOKEN not in result.output


def test_once_does_not_take_the_worker_lock(config_file: Path, migrated_db_path: Path) -> None:
    lock = WorkerLock(migrated_db_path.parent / "run" / "worker.lock")
    lock.acquire()
    try:
        result = runner.invoke(app, ["worker", "once", "--config", str(config_file)])
    finally:
        lock.release()
    assert result.exit_code == 0, result.output


@pytest.mark.parametrize("ticks", ["0", "-1", "61", "x"])
def test_once_validates_the_tick_count(config_file: Path, ticks: str) -> None:
    result = runner.invoke(app, ["worker", "once", "--ticks", ticks, "--config", str(config_file)])
    assert result.exit_code == 2


def test_once_reports_a_database_at_the_wrong_revision(
    config_file: Path, migrated_db_path: Path
) -> None:
    connection = sqlite3.connect(migrated_db_path)
    connection.execute("UPDATE alembic_version SET version_num = '0000_old'")
    connection.commit()
    connection.close()
    result = runner.invoke(app, ["worker", "once", "--config", str(config_file)])
    assert result.exit_code == 1
    assert "0000_old" in result.output


# ---------------------------------------------------------------------------------------------
# The systemd entry point
# ---------------------------------------------------------------------------------------------


def test_the_unit_runs_python_dash_m_mtpanel_worker() -> None:
    unit = (ROOT / "deploy/control/systemd/mtpanel-worker.service").read_text(encoding="utf-8")
    match = re.search(r"^ExecStart=(.+)$", unit, re.MULTILINE)
    assert match is not None
    assert match.group(1).endswith("-m mtpanel.worker")
    assert "Type=notify" in unit
    assert "WatchdogSec=60" in unit


def test_main_is_the_entry_point_the_unit_needs() -> None:
    assert callable(worker_cli.main)


def test_python_dash_m_mtpanel_worker_has_an_entry_module() -> None:
    assert importlib.util.find_spec("mtpanel.worker.__main__") is not None


def test_main_refuses_to_run_as_root(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.delenv("MTPANEL_ALLOW_ROOT", raising=False)
    with pytest.raises(SystemExit) as info:
        worker_cli.main()
    assert info.value.code == 2


def test_main_runs_the_run_command_when_allowed(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(worker_cli, "app", lambda args: calls.append(list(args)))
    monkeypatch.setenv("MTPANEL_ALLOW_ROOT", "1")
    worker_cli.main()
    assert calls == [["run"]]
