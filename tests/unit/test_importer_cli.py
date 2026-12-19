"""``mtpanel import legacy``: options, exit codes, output and the no-secret rule."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest
import typer
import typer.main
from typer.testing import CliRunner

from mtpanel.cli import app as main_app
from mtpanel.cli_cmds import importer as importer_cmd
from mtpanel.timeutil import FakeClock
from tests.unit.test_importer_support import (
    EDGE_CONFIG,
    FIXTURES,
    NOW,
    SECRET_A,
    SECRET_B,
    assert_no_secrets,
    generated_users,
    telemt_text,
)

runner = CliRunner()
_REAL_CLOCK = importer_cmd._clock  # the autouse fixture below replaces the module attribute

TELEMT = FIXTURES / "telemt.toml"
META = FIXTURES / "users_meta.fixture.json"
LOG = FIXTURES / "notification_log.fixture.jsonl"
CONFIG = FIXTURES / "config.fixture.toml"
CLEAN_TELEMT = FIXTURES / "clean" / "telemt.toml"
CLEAN_META = FIXTURES / "clean" / "users_meta.fixture.json"


@pytest.fixture(autouse=True)
def _frozen_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(importer_cmd, "_clock", lambda: FakeClock(NOW))
    monkeypatch.delenv("MTPANEL_CONFIG", raising=False)


def _invoke(*args: str | Path) -> Any:
    return runner.invoke(importer_cmd.app, [str(a) for a in args])


def _legacy(db: Path, *extra: str | Path, clean: bool = False, config: bool = True) -> Any:
    args: list[str | Path] = ["legacy", "--db", db]
    args += ["--telemt-toml", CLEAN_TELEMT if clean else TELEMT]
    args += ["--users-meta", CLEAN_META if clean else META]
    if not clean:
        args += ["--notification-log", LOG]
    if config:
        args += ["--config", CONFIG]
    return _invoke(*args, *extra)


def _count(db: Path, table: str) -> int:
    conn = sqlite3.connect(db)
    try:
        return int(conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0])
    finally:
        conn.close()


def _out(result: Any) -> str:
    return str(result.stdout) + str(result.stderr)


def _edge_files(tmp_path: Path, users: str | None = None) -> list[str | Path]:
    telemt = tmp_path / "edge-telemt.toml"
    config = tmp_path / "edge-config.toml"
    telemt.write_text(
        users
        or telemt_text(
            {"alice": SECRET_A, "bob": SECRET_B},
            {"alice": "2026-06-30T20:59:00Z", "bob": "2026-07-31T20:59:00Z"},
        ),
        encoding="utf-8",
    )
    config.write_text(EDGE_CONFIG, encoding="utf-8")
    return ["--telemt-toml", telemt, "--config", config]


NODE_ARGS = (
    "--node-name",
    "edge",
    "--node-ips",
    "8.8.8.8, 8.8.4.4",
    "--node-awg-ip",
    "10.66.0.10",
)


# --- wiring --------------------------------------------------------------------------------


def test_the_command_is_registered_as_import_legacy() -> None:
    assert importer_cmd.COMMAND_NAME == "import"
    result = runner.invoke(main_app, ["import", "legacy", "--help"])
    assert result.exit_code == 0, result.output
    group: Any = typer.main.get_command(importer_cmd.app)
    command = group.commands["legacy"]
    options = {opt for param in command.params for opt in (*param.opts, *param.secondary_opts)}
    assert options >= {
        "--telemt-toml",
        "--users-meta",
        "--notification-log",
        "--config",
        "--sync",
        "--dry-run",
        "--json",
        "--db",
        "--node-name",
        "--node-ips",
        "--node-awg-ip",
        "--plan",
        "--allow-mass-delete",
        "--allow-managed-overwrite",
    }


def test_the_option_names_of_the_design_are_aliases(migrated_db_path: Path) -> None:
    result = _invoke(
        "legacy",
        "--db",
        migrated_db_path,
        "--telemt-toml",
        CLEAN_TELEMT,
        "--meta",
        CLEAN_META,
        "--notify-log",
        LOG,
        "--old-config",
        CONFIG,
    )
    assert result.exit_code == 0, _out(result)
    assert "notification log: 6 entries" in result.stdout
    assert "NOT REGISTERED" in result.stdout  # the config was read


def test_apply_is_the_design_name_of_sync(migrated_db_path: Path) -> None:
    args: list[str | Path] = [
        "--db",
        migrated_db_path,
        "--telemt-toml",
        CLEAN_TELEMT,
        "--config",
        CONFIG,
    ]
    result = _invoke("legacy", *args, "--apply")
    assert result.exit_code == 0, _out(result)
    assert "SYNC: applied in one transaction" in result.stdout
    assert _count(migrated_db_path, "users") == 6
    again = _invoke("legacy", *args, "--apply")
    assert "nothing to write" in again.stdout
    # the last of --apply / --dry-run wins, as for --sync
    flip = _invoke("legacy", *args, "--apply", "--dry-run")
    assert "DRY RUN" in flip.stdout


def test_the_group_without_arguments_shows_its_help() -> None:
    result = runner.invoke(importer_cmd.app, [])
    assert "legacy" in result.output


def test_the_telemt_file_is_required() -> None:
    result = _invoke("legacy")
    assert result.exit_code == 2
    assert "--telemt-toml" in _out(result)


# --- dry-run is the default ----------------------------------------------------------------


def test_the_default_mode_is_a_dry_run_that_writes_nothing(migrated_db_path: Path) -> None:
    plans_before = _count(migrated_db_path, "plans")
    result = _legacy(migrated_db_path)
    assert "DRY RUN: nothing was written" in result.stdout
    assert result.exit_code == 1  # the main fixture has users that must be skipped
    assert _count(migrated_db_path, "users") == 0
    assert _count(migrated_db_path, "audit_log") == 0
    assert _count(migrated_db_path, "plans") == plans_before  # the 'import' plan is not created
    assert "Result: ATTENTION NEEDED" in result.stdout
    assert "create" in result.stdout


def test_an_explicit_dry_run_flag_is_the_same(migrated_db_path: Path) -> None:
    default = _legacy(migrated_db_path)
    explicit = _legacy(migrated_db_path, "--dry-run")
    assert explicit.stdout == default.stdout
    assert explicit.exit_code == default.exit_code


def test_a_dry_run_of_clean_data_exits_zero(migrated_db_path: Path) -> None:
    result = _legacy(migrated_db_path, clean=True)
    assert result.exit_code == 0, _out(result)
    assert "Result: OK" in result.stdout
    assert _count(migrated_db_path, "users") == 0


def test_the_dry_run_report_lists_the_interesting_users(migrated_db_path: Path) -> None:
    out = _legacy(migrated_db_path).stdout
    assert "non-standard expiry" in out
    assert "carol: 2026-05-15 12:00:00 MSK" in out
    assert "dave" in out  # no expiry
    assert "Skipped users: 8" in out
    assert "differs only by case" in out
    assert "NOT REGISTERED" in out  # no --node-name given: the links are only reported


def test_json_output_is_valid_and_complete(migrated_db_path: Path) -> None:
    result = _legacy(migrated_db_path, "--json")
    report = json.loads(result.stdout)
    assert report["mode"] == "dry-run"
    assert report["exit_code"] == result.exit_code == 1
    assert report["counts"] == {"create": 9, "update": 0, "unchanged": 0, "skip": 8}
    assert report["generated_at"] == NOW
    assert len(report["users"]) == 17
    assert {u["username"] for u in report["users"] if u["action"] == "skip"} >= {"heidi", "Heidi"}
    assert report["link_verification"]["status"] == "pending"
    assert all(len(u["secret_fp"] or "") in (0, 16) for u in report["users"])


def test_missing_optional_files_are_tolerated(migrated_db_path: Path, tmp_path: Path) -> None:
    result = _invoke(
        "legacy",
        "--db",
        migrated_db_path,
        "--telemt-toml",
        CLEAN_TELEMT,
        "--users-meta",
        tmp_path / "no-such-meta.json",
        "--notification-log",
        tmp_path / "no-such-log.jsonl",
    )
    assert result.exit_code == 0, _out(result)
    assert "missing (treated as empty)" in result.stdout


# --- --sync --------------------------------------------------------------------------------


def test_sync_writes_in_one_go_and_exits_zero_on_clean_data(migrated_db_path: Path) -> None:
    result = _legacy(migrated_db_path, "--sync", clean=True)
    assert result.exit_code == 0, _out(result)
    assert "SYNC: applied in one transaction" in result.stdout
    assert "written: created 6" in result.stdout
    assert _count(migrated_db_path, "users") == 6
    assert _count(migrated_db_path, "subscription_periods") == 6


def test_a_second_sync_is_a_no_op(migrated_db_path: Path) -> None:
    _legacy(migrated_db_path, "--sync", clean=True)
    conn = sqlite3.connect(migrated_db_path)
    before = conn.execute("SELECT group_concat(updated_at || ':' || rev) FROM users").fetchone()
    conn.close()
    again = _legacy(migrated_db_path, "--sync", clean=True)
    assert again.exit_code == 0, _out(again)
    assert "written: created 0, updated 0, deleted 0" in again.stdout
    assert _count(migrated_db_path, "users") == 6
    assert _count(migrated_db_path, "audit_log") == 7  # 6 user.import + 1 import.legacy
    conn = sqlite3.connect(migrated_db_path)
    assert (
        conn.execute("SELECT group_concat(updated_at || ':' || rev) FROM users").fetchone()
        == before
    )
    conn.close()


def test_sync_of_data_with_invalid_users_applies_the_valid_ones_but_exits_one(
    migrated_db_path: Path,
) -> None:
    result = _legacy(migrated_db_path, "--sync")
    assert result.exit_code == 1
    assert "SYNC: applied in one transaction" in result.stdout
    assert _count(migrated_db_path, "users") == 9  # the skipped eight are not written


def test_sync_requires_the_config_file(migrated_db_path: Path) -> None:
    result = _legacy(migrated_db_path, "--sync", clean=True, config=False)
    assert result.exit_code == 2
    assert "--sync needs --config" in result.stderr
    assert _count(migrated_db_path, "users") == 0


def test_a_refused_sync_exits_one_and_says_why(migrated_db_path: Path, tmp_path: Path) -> None:
    telemt = tmp_path / "t.toml"
    telemt.write_text(
        "[access]\nuser_max_tcp_conns_global_each = 4\n" + telemt_text({"alice": SECRET_A}),
        encoding="utf-8",
    )
    result = _invoke(
        "legacy", "--db", migrated_db_path, "--telemt-toml", telemt, "--config", CONFIG, "--sync"
    )
    assert result.exit_code == 1
    assert "SYNC REFUSED: nothing was written" in result.stdout
    assert "Blocking problems" in result.stdout
    assert "sync refused: the plan has blocking problems" in result.stderr
    assert _count(migrated_db_path, "users") == 0


def test_a_failing_sync_reports_and_writes_nothing(
    migrated_db_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mtpanel.importer import runner as runner_mod
    from mtpanel.importer.apply import ImportApplyError

    async def broken(*args: Any, **kwargs: Any) -> Any:
        raise ImportApplyError("boom")

    monkeypatch.setattr(runner_mod, "apply_plan", broken)
    result = _legacy(migrated_db_path, "--sync", clean=True)
    assert result.exit_code == 1
    assert "sync failed, nothing was written: boom" in result.stderr
    assert _count(migrated_db_path, "users") == 0


def test_a_database_error_exits_one(
    migrated_db_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sqlalchemy.exc import OperationalError

    from mtpanel.importer import runner as runner_mod

    async def locked(*args: Any, **kwargs: Any) -> Any:
        raise OperationalError("SELECT", {}, Exception("database is locked"))

    monkeypatch.setattr(runner_mod, "load_db_state", locked)
    result = _legacy(migrated_db_path, clean=True)
    assert result.exit_code == 1
    assert "database error, nothing was written: OperationalError" in result.stderr


# --- entry points and nodes ----------------------------------------------------------------


def test_node_options_register_the_links_and_the_check_is_identical(
    migrated_db_path: Path, tmp_path: Path
) -> None:
    files = _edge_files(tmp_path)
    result = _invoke("legacy", "--db", migrated_db_path, *files, *NODE_ARGS, "--sync")
    assert result.exit_code == 0, _out(result)
    assert "2 of 2 identical" in result.stdout
    assert "result: IDENTICAL" in result.stdout
    assert "node edge: will be registered" in result.stdout or "node edge" in result.stdout
    assert _count(migrated_db_path, "nodes") == 1
    assert _count(migrated_db_path, "entry_points") == 2


def test_node_options_in_json(migrated_db_path: Path, tmp_path: Path) -> None:
    files = _edge_files(tmp_path)
    result = _invoke("legacy", "--db", migrated_db_path, *files, *NODE_ARGS, "--json")
    report = json.loads(result.stdout)
    assert report["link_verification"]["summary"] == "2 of 2 identical"
    assert report["node"]["action"] == "create"
    assert [e["action"] for e in report["entry_points"]] == ["create", "create"]
    assert _count(migrated_db_path, "nodes") == 0  # still a dry run


@pytest.mark.parametrize(
    "args",
    [("--node-name", "edge"), ("--node-ips", "8.8.8.8")],
)
def test_node_name_and_ips_must_come_together(
    migrated_db_path: Path, args: tuple[str, ...]
) -> None:
    result = _legacy(migrated_db_path, *args)
    assert result.exit_code == 2
    assert "--node-name and --node-ips must be given together" in result.stderr


def test_a_new_node_without_an_awg_address_is_a_blocker(
    migrated_db_path: Path, tmp_path: Path
) -> None:
    files = _edge_files(tmp_path)
    result = _invoke(
        "legacy", "--db", migrated_db_path, *files, "--node-name", "edge", "--node-ips", "8.8.8.8"
    )
    assert result.exit_code == 1
    assert "--node-awg-ip" in result.stdout


def test_an_unknown_plan_is_a_blocker(migrated_db_path: Path) -> None:
    result = _legacy(migrated_db_path, "--plan", "nope", clean=True)
    assert result.exit_code == 1
    assert "--plan nope: no such active plan" in result.stdout


# --- exit code 2: unreadable input ---------------------------------------------------------


def test_a_missing_telemt_file_exits_two(migrated_db_path: Path, tmp_path: Path) -> None:
    result = _invoke("legacy", "--db", migrated_db_path, "--telemt-toml", tmp_path / "nope.toml")
    assert result.exit_code == 2
    assert "file not found" in result.stderr
    assert result.stdout == ""


def test_invalid_toml_exits_two_without_echoing_the_content(
    migrated_db_path: Path, tmp_path: Path
) -> None:
    broken = tmp_path / "t.toml"
    broken.write_text(f'[access.users]\nalice = "{SECRET_A}\nbob = = 1\n', encoding="utf-8")
    result = _invoke("legacy", "--db", migrated_db_path, "--telemt-toml", broken)
    assert result.exit_code == 2
    assert "invalid TOML at line" in result.stderr
    assert SECRET_A not in _out(result)


@pytest.mark.parametrize(
    ("option", "body", "message"),
    [
        ("--users-meta", "{not json", "invalid JSON"),
        ("--users-meta", "[1, 2]", "top level must be a JSON object"),
        ("--config", '[[links]]\nlabel = "x"\nserver = "1.2.3.4"\n', "'domain' must be"),
        ("--config", "links = 5\n", "'links' must be an array of tables"),
    ],
)
def test_malformed_optional_files_exit_two(
    migrated_db_path: Path, tmp_path: Path, option: str, body: str, message: str
) -> None:
    bad = tmp_path / "bad"
    bad.write_text(body, encoding="utf-8")
    result = _invoke("legacy", "--db", migrated_db_path, "--telemt-toml", CLEAN_TELEMT, option, bad)
    assert result.exit_code == 2
    assert message in result.stderr


def test_a_given_but_missing_config_exits_two(migrated_db_path: Path, tmp_path: Path) -> None:
    result = _invoke(
        "legacy",
        "--db",
        migrated_db_path,
        "--telemt-toml",
        CLEAN_TELEMT,
        "--config",
        tmp_path / "no.toml",
    )
    assert result.exit_code == 2
    assert "file not found" in result.stderr


def test_a_missing_database_exits_two_and_is_not_created(tmp_path: Path) -> None:
    db = tmp_path / "state" / "mtpanel.db"
    result = _legacy(db, clean=True)
    assert result.exit_code == 2
    assert "cannot open the database" in result.stderr
    assert not db.exists()
    assert not db.parent.exists()


def test_an_empty_database_file_exits_two(tmp_path: Path) -> None:
    db = tmp_path / "empty.db"
    db.write_bytes(b"")
    result = _legacy(db, clean=True)
    assert result.exit_code == 2
    assert "cannot open the database" in result.stderr
    assert db.stat().st_size == 0


def test_an_unmigrated_database_is_an_error_not_a_crash(tmp_path: Path) -> None:
    db = tmp_path / "other.db"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE unrelated (x)")
    conn.commit()
    conn.close()
    result = _legacy(db, clean=True)
    assert result.exit_code == 1
    assert "database error" in result.stderr


def test_the_panel_settings_are_read_only_without_db(
    migrated_db_path: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MTPANEL_CONFIG", str(tmp_path / "no-settings.toml"))
    broken = _legacy(migrated_db_path, clean=True)
    assert broken.exit_code == 2
    assert "cannot load the panel settings" in broken.stderr

    state = tmp_path / "state"
    state.mkdir()
    migrated_db_path.rename(state / "mtpanel.db")
    settings_file = tmp_path / "mtpanel.toml"
    settings_file.write_text(f'env = "dev"\n[paths]\nstate_dir = "{state}"\n', encoding="utf-8")
    monkeypatch.setenv("MTPANEL_CONFIG", str(settings_file))
    result = _invoke(
        "legacy",
        "--telemt-toml",
        CLEAN_TELEMT,
        "--users-meta",
        CLEAN_META,
        "--sync",
        "--config",
        CONFIG,
    )
    assert result.exit_code == 0, _out(result)
    assert _count(state / "mtpanel.db", "users") == 6


def test_an_invalid_settings_file_exits_two(
    migrated_db_path: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings_file = tmp_path / "mtpanel.toml"
    settings_file.write_text('env = "nonsense"\n', encoding="utf-8")
    monkeypatch.setenv("MTPANEL_CONFIG", str(settings_file))
    result = _legacy(migrated_db_path, clean=True)
    assert result.exit_code == 2
    assert "cannot load the panel settings" in result.stderr


# --- the command touches only what it is given ---------------------------------------------


def _tree(root: Path) -> dict[str, tuple[int, int]]:
    return {
        str(p.relative_to(root)): (p.stat().st_size, p.stat().st_mtime_ns)
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def test_the_input_files_are_never_modified_and_nothing_is_created(
    migrated_db_path: Path, tmp_path: Path
) -> None:
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    # the fixtures carry a ".fixture" infix because .gitignore hides the real legacy file names
    for name, source in (
        ("telemt.toml", TELEMT),
        ("users_meta.json", META),
        ("notification_log.jsonl", LOG),
        ("config.toml", CONFIG),
    ):
        (inputs / name).write_bytes(source.read_bytes())
    before = _tree(inputs)
    for mode in ("--dry-run", "--sync"):
        _invoke(
            "legacy",
            "--db",
            migrated_db_path,
            "--telemt-toml",
            inputs / "telemt.toml",
            "--users-meta",
            inputs / "users_meta.json",
            "--notification-log",
            inputs / "notification_log.jsonl",
            "--config",
            inputs / "config.toml",
            mode,
        )
    assert _tree(inputs) == before


# --- the output never contains a secret ----------------------------------------------------


@pytest.mark.parametrize("extra", [(), ("--json",), ("--sync",), ("--sync", "--json")])
def test_no_output_contains_a_secret(migrated_db_path: Path, extra: tuple[str, ...]) -> None:
    result = _legacy(migrated_db_path, *extra)
    assert result.stdout
    assert_no_secrets(result.stdout, result.stderr)


def test_no_output_contains_a_secret_with_node_options_and_mismatches(
    migrated_db_path: Path, tmp_path: Path
) -> None:
    files = _edge_files(tmp_path)
    _invoke("legacy", "--db", migrated_db_path, *files, *NODE_ARGS, "--sync")
    conn = sqlite3.connect(migrated_db_path)
    # same identity (the domain compares case-insensitively) but other bytes in the link
    conn.execute("UPDATE entry_points SET tls_domain = upper(tls_domain) WHERE host = '8.8.8.8'")
    conn.commit()
    conn.close()
    result = _invoke("legacy", "--db", migrated_db_path, *files, *NODE_ARGS, "--sync")
    assert result.exit_code == 1
    assert "mismatch: user alice, link #1" in result.stdout
    assert "SYNC REFUSED" in result.stdout
    everything = result.stdout + result.stderr
    assert_no_secrets(everything)
    for secret in (SECRET_A, SECRET_B):
        assert secret not in everything
        assert "ee" + secret not in everything


def test_error_messages_never_contain_a_secret(migrated_db_path: Path, tmp_path: Path) -> None:
    bad = tmp_path / "bad.toml"
    bad.write_text(f'[access.users]\nalice = "{SECRET_A}"\nbroken = [\n', encoding="utf-8")
    result = _invoke("legacy", "--db", migrated_db_path, "--telemt-toml", bad)
    assert result.exit_code == 2
    assert_no_secrets(result.stdout, result.stderr)


def test_hostile_names_are_escaped_in_the_output(migrated_db_path: Path, tmp_path: Path) -> None:
    telemt = tmp_path / "t.toml"
    telemt.write_text(
        '[access.users]\n"bad\\u001b[31mname" = "00112233445566778899aabbccddeeff"\n',
        encoding="utf-8",
    )
    result = _invoke("legacy", "--db", migrated_db_path, "--telemt-toml", telemt)
    assert result.exit_code == 1
    assert "\x1b" not in result.stdout
    assert all(char == "\n" or " " <= char <= "~" for char in result.stdout)


# --- large input ---------------------------------------------------------------------------


def test_a_thousand_users_through_the_cli(migrated_db_path: Path, tmp_path: Path) -> None:
    import time

    # CPU time of this process, not wall time: a busy machine must not fail the test
    telemt, meta = generated_users(1000)
    (tmp_path / "t.toml").write_text(telemt, encoding="utf-8")
    (tmp_path / "m.json").write_text(meta, encoding="utf-8")
    started = time.process_time()
    result = _invoke(
        "legacy",
        "--db",
        migrated_db_path,
        "--telemt-toml",
        tmp_path / "t.toml",
        "--users-meta",
        tmp_path / "m.json",
        "--config",
        CONFIG,
        "--sync",
    )
    elapsed = time.process_time() - started
    assert result.exit_code == 0, _out(result)
    assert _count(migrated_db_path, "users") == 1000
    assert elapsed < 5.0, f"the CLI took {elapsed:.1f}s for 1000 users"
    # the text report stays short however many users there are
    assert len(result.stdout.splitlines()) < 100


# --- unexpected failures -------------------------------------------------------------------


def test_an_unexpected_error_is_reported_by_type_only(
    migrated_db_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mtpanel.importer import runner as runner_mod

    async def explode(*args: Any, **kwargs: Any) -> Any:
        raise ValueError(f"surprise with {SECRET_A} inside")

    monkeypatch.setattr(runner_mod, "load_db_state", explode)
    result = _legacy(migrated_db_path, clean=True)
    assert result.exit_code == 1
    assert "unexpected error, nothing was written: ValueError" in result.stderr
    assert SECRET_A not in _out(result)
    assert "Traceback" not in _out(result)


def test_a_runtime_error_after_the_database_was_opened_is_not_a_missing_database(
    migrated_db_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mtpanel.importer import runner as runner_mod

    async def explode(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("write_tx() is not re-entrant")

    monkeypatch.setattr(runner_mod, "load_db_state", explode)
    result = _legacy(migrated_db_path, clean=True)
    assert result.exit_code == 1
    assert "cannot open the database" not in result.stderr
    assert "unexpected error" in result.stderr


def test_the_default_clock_is_the_wall_clock() -> None:
    from mtpanel.timeutil import SystemClock

    assert isinstance(_REAL_CLOCK(), SystemClock)


# --- review round ----------------------------------------------------------------------------


def test_a_second_sync_says_in_its_report_that_it_wrote_nothing(migrated_db_path: Path) -> None:
    first = _legacy(migrated_db_path, "--sync", clean=True)
    assert "SYNC: applied in one transaction" in first.stdout
    again = _legacy(migrated_db_path, "--sync", clean=True)
    assert again.exit_code == 0, _out(again)
    assert "SYNC: nothing to write, the database already matches the legacy files" in again.stdout
    assert "nothing was written: the database already matches the legacy files" in again.stdout
    assert "Result: OK (nothing was written)" in again.stdout
    report = json.loads(_legacy(migrated_db_path, "--sync", "--json", clean=True).stdout)
    assert report["applied"]["changed"] is False
    assert report["pending_changes"] == 0
    assert _count(migrated_db_path, "audit_log") == 7  # still only the first run's rows


def test_a_dry_run_after_a_sync_says_there_is_nothing_to_change(migrated_db_path: Path) -> None:
    _legacy(migrated_db_path, "--sync", clean=True)
    result = _legacy(migrated_db_path, clean=True)
    assert result.exit_code == 0, _out(result)
    assert "nothing to change: the database already matches the legacy files" in result.stdout
    assert (
        json.loads(_legacy(migrated_db_path, "--json", clean=True).stdout)["pending_changes"] == 0
    )


def test_a_parser_bug_is_reported_by_type_only_with_exit_two(
    migrated_db_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def explode(*args: Any, **kwargs: Any) -> Any:
        raise KeyError(f"bug that quotes the file: {SECRET_A}")

    monkeypatch.setattr(importer_cmd, "load_legacy", explode)
    result = _legacy(migrated_db_path, clean=True)
    assert result.exit_code == 2
    assert "cannot read the legacy files: unexpected KeyError" in result.stderr
    assert SECRET_A not in _out(result)
    assert "Traceback" not in _out(result)
    assert _count(migrated_db_path, "users") == 0


def test_a_node_whose_port_clashes_is_refused_before_anything_is_written(
    migrated_db_path: Path, tmp_path: Path
) -> None:
    telemt = tmp_path / "t.toml"
    config = tmp_path / "c.toml"
    telemt.write_text(telemt_text({"alice": SECRET_A}), encoding="utf-8")
    config.write_text(
        '[[links]]\nlabel = "x"\nserver = "8.8.8.8"\ndomain = "a.example.com"\nport = 8443\n',
        encoding="utf-8",
    )
    args: list[str | Path] = ["--telemt-toml", telemt, "--config", config, *NODE_ARGS]
    dry = _invoke("legacy", "--db", migrated_db_path, *args)
    assert dry.exit_code == 1  # the dry-run predicts the refusal ...
    assert "link #1 uses port 8443" in dry.stdout
    sync = _invoke("legacy", "--db", migrated_db_path, *args, "--sync")
    assert sync.exit_code == 1  # ... and the sync does not even try
    assert "SYNC REFUSED" in sync.stdout
    assert "sync failed" not in _out(sync)
    assert (_count(migrated_db_path, "users"), _count(migrated_db_path, "nodes")) == (0, 0)


def test_the_hub_address_is_refused_as_the_awg_address_of_a_new_node(
    migrated_db_path: Path, tmp_path: Path
) -> None:
    files = _edge_files(tmp_path)
    args = ["--node-name", "edge", "--node-ips", "8.8.8.8, 8.8.4.4", "--node-awg-ip", "10.66.0.1"]
    result = _invoke("legacy", "--db", migrated_db_path, *files, *args, "--sync")
    assert result.exit_code == 1
    assert "10.66.0.1 is the network, broadcast, hub or probe address" in result.stdout
    assert _count(migrated_db_path, "nodes") == 0
