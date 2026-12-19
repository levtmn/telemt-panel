"""``mtpanel backup ...`` through the real Typer app: create, list, verify, retention, keygen,
restore and the safe-mode commands."""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from mtpanel import cli
from mtpanel.cli_cmds import backup as backup_cmd
from mtpanel.domain import backup as backup_domain
from mtpanel.domain import restore as restore_domain
from mtpanel.timeutil import FakeClock
from tests.unit.test_backup_support import (
    HOUR,
    SECRETS,
    START,
    BackupEnv,
    audit_rows,
    backup_rows,
    column_values,
    dir_contents,
    file_bytes,
    listing,
    make_env,
    make_key,
    mode_of,
    plant_backup,
    put,
    setting_value,
    table_checksums,
)

NOW = int(START.timestamp())
runner = CliRunner()


@pytest.fixture
def env(tmp_path: Path, migrated_db_path: Path) -> BackupEnv:
    return make_env(tmp_path, migrated_db_path)


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> FakeClock:
    """The CLI builds its own ``SystemClock``; tests swap in a fake one."""
    fake = FakeClock(START)
    monkeypatch.setattr(backup_cmd, "SystemClock", lambda: fake)
    return fake


def write_config(
    env: BackupEnv, *, recipients: list[str] | None = None, hourly_keep: int = 48
) -> Path:
    """A ``mtpanel.toml`` whose paths all live under ``tmp_path`` (so the DB is the fixture's)."""
    keys = [k.public for k in env.keys] if recipients is None else recipients
    config = env.tmp_path / "mtpanel.toml"
    config.write_text(
        "\n".join(
            [
                'env = "dev"',
                'base_url = "http://127.0.0.1:8000"',
                "[paths]",
                f"state_dir = {json.dumps(str(env.tmp_path))}",
                "[backup]",
                f"age_recipients = {json.dumps(keys)}",
                f"hourly_keep = {hourly_keep}",
                "keep_local_days = 14",
                "",
            ]
        ),
        encoding="utf-8",
    )
    return config


def run(*args: str, input_text: str | None = None) -> Any:
    """Invoke ``mtpanel backup <args>`` through the real, auto-discovering app."""
    return runner.invoke(cli.app, ["backup", *args], input=input_text)


def backup_files(env: BackupEnv) -> list[str]:
    return [n for n in listing(env.backups_dir) if n.endswith(".age")]


@pytest.fixture
def umask_zero() -> Iterator[None]:
    old = os.umask(0)
    try:
        yield
    finally:
        os.umask(old)


# --- registration -------------------------------------------------------------------------------


def test_backup_is_a_top_level_command_and_restore_lives_inside_it() -> None:
    top = runner.invoke(cli.app, ["--help"])
    assert top.exit_code == 0
    assert "backup" in top.stdout
    assert backup_cmd.COMMAND_NAME == "backup"

    group = run("--help")
    assert group.exit_code == 0
    for name in ("create", "list", "verify", "retention", "keygen", "restore", "safe-mode"):
        assert name in group.stdout, name

    # a second, top-level 'restore' command does not exist (the group hosts it)
    assert runner.invoke(cli.app, ["restore", "--help"]).exit_code == 2
    assert run("safe-mode", "--help").exit_code == 0
    for name in ("status", "leave"):
        assert name in run("safe-mode", "--help").stdout


def test_a_bare_group_prints_help() -> None:
    result = run()
    assert "Usage" in result.output
    assert "keygen" in result.output


# --- keygen -------------------------------------------------------------------------------------


def test_keygen_prints_only_the_public_key_and_writes_the_private_one(
    tmp_path: Path, umask_zero: None
) -> None:
    out = tmp_path / "keys" / "backup.key"
    make_dir_for(out)
    result = run("keygen", "--out", str(out))

    assert result.exit_code == 0, result.output
    public = result.stdout.strip()
    assert re.fullmatch(r"age1[a-z0-9]{58}", public)  # exactly one line, nothing else
    assert "AGE-SECRET-KEY" not in result.stdout
    assert "AGE-SECRET-KEY" not in result.stderr
    assert "offline" in result.stderr  # the warning about the private key
    assert mode_of(out) == 0o600  # even with umask 0
    [identity] = backup_domain.load_identities(out)
    assert str(identity.to_public()) == public


def make_dir_for(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)


def test_keygen_never_overwrites_a_key(tmp_path: Path) -> None:
    out = tmp_path / "backup.key"
    first = run("keygen", "--out", str(out))
    assert first.exit_code == 0
    before = out.read_bytes()
    second = run("keygen", "--out", str(out))
    assert second.exit_code == 1
    assert "refusing to overwrite" in second.stderr
    assert out.read_bytes() == before
    assert second.stdout == ""  # no public key of a key that was not written


def test_keygen_refuses_a_symlink_and_does_not_write_through_it(tmp_path: Path) -> None:
    victim = tmp_path / "victim"
    put(victim, b"keep me")
    link = tmp_path / "backup.key"
    link.symlink_to(victim)
    result = run("keygen", "--out", str(link))
    assert result.exit_code == 1
    assert victim.read_bytes() == b"keep me"


def test_keygen_reports_an_unwritable_target(tmp_path: Path) -> None:
    result = run("keygen", "--out", str(tmp_path / "missing-dir" / "backup.key"))
    assert result.exit_code == 1
    assert "cannot create" in result.stderr
    assert result.stdout == ""


def test_every_generated_key_is_different(tmp_path: Path) -> None:
    keys = {run("keygen", "--out", str(tmp_path / f"k{i}")).stdout.strip() for i in range(3)}
    assert len(keys) == 3


def test_keygen_requires_out() -> None:
    assert run("keygen").exit_code == 2


# --- create -------------------------------------------------------------------------------------


def test_create_writes_an_encrypted_backup_and_reports_it(env: BackupEnv, clock: FakeClock) -> None:
    config = write_config(env)
    result = run("create", "--config", str(config))

    assert result.exit_code == 0, result.output
    [name] = backup_files(env)
    path = env.backups_dir / name
    assert name == "daily-20261007T060000Z.sqlite.zst.age"  # first run of the Moscow day
    assert mode_of(path) == 0o640
    lines = result.stdout.splitlines()
    assert lines[0] == f"ok daily {path}"
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    assert f"sha256: {digest}" in result.stdout
    assert f"size: {path.stat().st_size} bytes" in result.stdout
    assert "tables:" in result.stdout
    [row] = backup_rows(env.db_path)
    assert row["status"] == "ok"
    assert row["sha256"] == digest
    assert backup_domain.verify_backup(path, env.key.identity_file).row_counts
    assert result.stderr == ""


def test_create_picks_daily_once_per_moscow_day_then_hourly(
    env: BackupEnv, clock: FakeClock
) -> None:
    config = write_config(env)
    first = run("create", "--config", str(config))
    clock.advance(HOUR)
    second = run("create", "--config", str(config))
    clock.advance(HOUR)
    third = run("create", "--config", str(config))
    assert [first.stdout.split()[1], second.stdout.split()[1], third.stdout.split()[1]] == [
        "daily",
        "hourly",
        "hourly",
    ]
    clock.advance(24 * HOUR)  # tomorrow in Moscow
    assert run("create", "--config", str(config)).stdout.split()[1] == "daily"


@pytest.mark.parametrize("kind", ["hourly", "daily", "pre_upgrade"])
def test_create_with_an_explicit_kind(env: BackupEnv, clock: FakeClock, kind: str) -> None:
    result = run("create", "--kind", kind, "--config", str(write_config(env)))
    assert result.exit_code == 0, result.output
    assert result.stdout.startswith(f"ok {kind} ")
    [name] = backup_files(env)
    assert name.startswith(f"{kind}-")


@pytest.mark.parametrize("kind", ["hostconf", "weekly", "AUTO", ""])
def test_create_rejects_other_kinds(env: BackupEnv, clock: FakeClock, kind: str) -> None:
    result = run("create", "--kind", kind, "--config", str(write_config(env)))
    assert result.exit_code == 2  # a usage error: nothing was attempted
    assert backup_rows(env.db_path) == []
    assert backup_files(env) == []


def test_create_without_recipients_fails_clearly_and_records_it(
    env: BackupEnv, clock: FakeClock
) -> None:
    result = run("create", "--kind", "hourly", "--config", str(write_config(env, recipients=[])))
    assert result.exit_code == 1
    assert "backup failed" in result.stderr
    assert "age_recipients" in result.stderr
    assert "keygen" in result.stderr  # tells the admin what to do
    assert result.stdout == ""
    [row] = backup_rows(env.db_path)
    assert row["status"] == "failed"
    assert backup_files(env) == []
    assert listing(env.tmp_path / "snapshots") == []  # nothing unencrypted was written either


def test_create_with_a_malformed_recipient_fails_and_writes_nothing(
    env: BackupEnv, clock: FakeClock
) -> None:
    config = write_config(env, recipients=["not-a-key"])
    result = run("create", "--kind", "hourly", "--config", str(config))
    assert result.exit_code == 1
    assert "age_recipients[1]" in result.stderr
    assert "not-a-key" not in result.stderr
    assert backup_files(env) == []


def test_pre_upgrade_without_recipients_is_local_unencrypted_and_loudly_warned(
    env: BackupEnv, clock: FakeClock
) -> None:
    config = write_config(env, recipients=[])
    result = run("create", "--kind", "pre_upgrade", "--config", str(config))
    assert result.exit_code == 0, result.output
    assert "UNENCRYPTED" in result.stderr
    assert "never uploaded" in result.stderr
    assert backup_files(env) == []  # nothing in the uploaded directory
    [name] = listing(env.snapshots_dir)
    assert name == "pre_upgrade-20261007T060000Z.sqlite.zst"
    assert mode_of(env.snapshots_dir / name) == 0o600
    assert mode_of(env.snapshots_dir) == 0o700


def test_create_applies_the_retention_afterwards(env: BackupEnv, clock: FakeClock) -> None:
    old = [plant_backup(env, kind="hourly", ts=NOW - i * HOUR) for i in range(1, 4)]
    config = write_config(env, hourly_keep=1)
    result = run("create", "--kind", "hourly", "--config", str(config))
    assert result.exit_code == 0, result.output
    assert "retention: removed 3 old backup(s)" in result.stdout
    assert all(path is not None and not path.exists() for _id, path in old)
    assert len(backup_files(env)) == 1


def test_no_retention_leaves_old_backups_alone(env: BackupEnv, clock: FakeClock) -> None:
    old = [plant_backup(env, kind="hourly", ts=NOW - i * HOUR) for i in range(1, 4)]
    config = write_config(env, hourly_keep=1)
    result = run("create", "--kind", "hourly", "--no-retention", "--config", str(config))
    assert result.exit_code == 0, result.output
    assert "retention:" not in result.stdout
    assert all(path is not None and path.exists() for _id, path in old)


def test_a_failing_retention_is_a_warning_and_not_a_failed_backup(
    env: BackupEnv, clock: FakeClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def broken(*_a: Any, **_k: Any) -> None:
        raise RuntimeError("retention exploded")

    monkeypatch.setattr(backup_domain, "apply_retention", broken)
    result = run("create", "--kind", "hourly", "--config", str(write_config(env)))
    assert result.exit_code == 0, result.output  # the upload that follows must still run
    assert "WARNING: retention failed: retention exploded" in result.stderr
    assert result.stdout.startswith("ok hourly ")
    assert backup_rows(env.db_path)[0]["status"] == "ok"


def test_retention_problems_are_reported_on_stderr_after_a_good_backup(
    env: BackupEnv, clock: FakeClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    plant_backup(env, kind="hourly", ts=NOW - HOUR)
    stuck = backup_domain.backup_filename("hourly", NOW - HOUR)
    real_unlink = Path.unlink

    def unlink(self: Path, missing_ok: bool = False) -> None:
        if self.name == stuck:
            raise PermissionError(1, "Operation not permitted")
        real_unlink(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", unlink)
    config = write_config(env, hourly_keep=1)
    result = run("create", "--kind", "hourly", "--config", str(config))
    assert result.exit_code == 0, result.output
    assert f"retention: could not remove {stuck}" in result.stderr


def test_create_with_a_missing_or_broken_config_fails_cleanly(
    env: BackupEnv, tmp_path: Path
) -> None:
    missing = run("create", "--config", str(tmp_path / "nope.toml"))
    assert missing.exit_code == 1
    assert "cannot load the panel config" in missing.stderr

    broken = put(tmp_path / "broken.toml", b"this is = = not toml")
    assert run("create", "--config", str(broken)).exit_code == 1

    invalid = put(tmp_path / "invalid.toml", b"[backup]\nhourly_keep = 'many'\n")
    result = run("create", "--config", str(invalid))
    assert result.exit_code == 1
    assert "cannot load the panel config" in result.stderr
    assert backup_files(env) == []


def test_create_honours_the_config_environment_variable(
    env: BackupEnv, clock: FakeClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MTPANEL_CONFIG", str(write_config(env)))
    result = run("create", "--kind", "hourly")
    assert result.exit_code == 0, result.output
    assert len(backup_files(env)) == 1


def test_create_without_a_database_fails_and_creates_none(tmp_path: Path, clock: FakeClock) -> None:
    env_missing = make_env(tmp_path, tmp_path / "mtpanel.db")  # the file never exists
    result = run("create", "--config", str(write_config(env_missing)))
    assert result.exit_code == 1
    assert "database not found" in result.stderr or "not initialized" in result.stderr
    assert not (tmp_path / "mtpanel.db").exists()
    assert not env_missing.backups_dir.exists()


def test_cli_output_never_contains_user_secrets_or_keys(env: BackupEnv, clock: FakeClock) -> None:
    config = write_config(env)
    outputs = [
        run("create", "--config", str(config)),
        run("list", "--config", str(config)),
    ]
    for result in outputs:
        text = result.stdout + result.stderr
        for secret in SECRETS:
            assert secret not in text
        assert env.key.secret not in text


# --- list ---------------------------------------------------------------------------------------


def test_list_of_an_empty_table(env: BackupEnv) -> None:
    result = run("list", "--config", str(write_config(env)))
    assert result.exit_code == 0
    assert result.stdout.strip() == "no backups recorded"


def test_list_shows_the_newest_rows_with_errors_and_file_names(
    env: BackupEnv, clock: FakeClock
) -> None:
    config = write_config(env)
    run("create", "--kind", "hourly", "--config", str(config))
    plant_backup(env, kind="daily", ts=NOW - 5 * HOUR, status="failed", with_file=False)
    result = run("list", "--config", str(config))
    assert result.exit_code == 0, result.output
    assert "id  kind" in result.stdout
    assert "hourly-20261007T060000Z.sqlite.zst.age" in result.stdout
    assert "failed" in result.stdout
    lines = [ln for ln in result.stdout.splitlines() if ln.strip()]
    assert lines[1].split()[1] == "hourly"  # newest first
    assert str(env.backups_dir) not in result.stdout  # file names only


def test_list_limit_and_db_option(env: BackupEnv, tmp_path: Path) -> None:
    for i in range(5):
        plant_backup(env, kind="hourly", ts=NOW - i * HOUR)
    result = run("list", "--limit", "2", "--db", str(env.db_path))
    assert result.exit_code == 0, result.output
    rows = [ln for ln in result.stdout.splitlines() if ln.strip().startswith(("1 ", "2 ", "3 "))]
    assert len(rows) == 2
    assert run("list", "--limit", "0", "--db", str(env.db_path)).exit_code == 2


def test_list_of_a_missing_database_fails_without_creating_it(tmp_path: Path) -> None:
    ghost = tmp_path / "ghost.db"
    result = run("list", "--db", str(ghost))
    assert result.exit_code == 1
    assert "cannot read the backups table" in result.stderr
    assert not ghost.exists()


# --- verify -------------------------------------------------------------------------------------


def test_verify_decrypts_and_prints_row_counts(env: BackupEnv, clock: FakeClock) -> None:
    run("create", "--kind", "hourly", "--config", str(write_config(env)))
    [name] = backup_files(env)
    result = run("verify", str(env.backups_dir / name), "--identity", str(env.key.identity_file))
    assert result.exit_code == 0, result.output
    assert f"ok: {name} decrypts and the database is healthy" in result.stdout
    assert "schema revision:" in result.stdout
    assert "  users: 0" in result.stdout
    assert "  settings:" in result.stdout
    assert env.key.secret not in result.stdout + result.stderr


def test_verify_reads_the_identity_from_stdin(env: BackupEnv, clock: FakeClock) -> None:
    run("create", "--kind", "hourly", "--config", str(write_config(env)))
    [name] = backup_files(env)
    result = run(
        "verify", str(env.backups_dir / name), "--identity", "-", input_text=env.key.secret + "\n"
    )
    assert result.exit_code == 0, result.output
    assert env.key.secret not in result.stdout + result.stderr


def test_verify_with_the_wrong_key_fails_cleanly(
    env: BackupEnv, clock: FakeClock, tmp_path: Path
) -> None:
    run("create", "--kind", "hourly", "--config", str(write_config(env)))
    [name] = backup_files(env)
    wrong = make_key(tmp_path / "wrong", "wrong.txt")
    result = run("verify", str(env.backups_dir / name), "--identity", str(wrong.identity_file))
    assert result.exit_code == 1
    assert "verification failed" in result.stderr
    assert "cannot decrypt" in result.stderr
    assert wrong.secret not in result.stdout + result.stderr
    assert result.stdout == ""


def test_verify_of_an_encrypted_backup_needs_an_identity(env: BackupEnv, clock: FakeClock) -> None:
    run("create", "--kind", "hourly", "--config", str(write_config(env)))
    [name] = backup_files(env)
    result = run("verify", str(env.backups_dir / name))
    assert result.exit_code == 1
    assert "identity" in result.stderr


def test_verify_of_a_damaged_backup_fails(env: BackupEnv, clock: FakeClock, tmp_path: Path) -> None:
    run("create", "--kind", "hourly", "--config", str(write_config(env)))
    [name] = backup_files(env)
    data = bytearray((env.backups_dir / name).read_bytes())
    data[len(data) // 2] ^= 0x01
    bad = put(tmp_path / "bad.sqlite.zst.age", bytes(data))
    result = run("verify", str(bad), "--identity", str(env.key.identity_file))
    assert result.exit_code == 1
    assert "verification failed" in result.stderr


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("", "no age secret key"),
        ("# only a comment\n", "no age secret key"),
        ("not a key\n", "not an age secret key"),
        ("AGE-SECRET-KEY-1" + "Q" * 58 + "\n", "invalid age secret key"),
    ],
)
def test_verify_with_a_bad_identity_file_does_not_echo_it(
    env: BackupEnv, clock: FakeClock, tmp_path: Path, content: str, message: str
) -> None:
    run("create", "--kind", "hourly", "--config", str(write_config(env)))
    [name] = backup_files(env)
    identity = put(tmp_path / "bad-identity.txt", content.encode())
    result = run("verify", str(env.backups_dir / name), "--identity", str(identity))
    assert result.exit_code == 1
    assert message in result.stderr
    assert content.strip() == "" or content.strip() not in result.stderr


def test_verify_with_a_missing_identity_file_or_backup(env: BackupEnv, tmp_path: Path) -> None:
    missing_identity = run("verify", str(tmp_path / "x.age"), "--identity", str(tmp_path / "nope"))
    assert missing_identity.exit_code == 1
    assert "cannot read identity file" in missing_identity.stderr
    missing_backup = run(
        "verify", str(tmp_path / "nope.sqlite.zst.age"), "--identity", str(env.key.identity_file)
    )
    assert missing_backup.exit_code == 1
    assert "cannot read" in missing_backup.stderr


def test_verify_leaves_no_plaintext_behind(
    env: BackupEnv, clock: FakeClock, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run("create", "--kind", "hourly", "--config", str(write_config(env)))
    [name] = backup_files(env)
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    monkeypatch.setattr("tempfile.tempdir", str(scratch))
    ok = run("verify", str(env.backups_dir / name), "--identity", str(env.key.identity_file))
    wrong = make_key(tmp_path / "wrong", "wrong.txt")
    bad = run("verify", str(env.backups_dir / name), "--identity", str(wrong.identity_file))
    assert (ok.exit_code, bad.exit_code) == (0, 1)
    assert listing(scratch) == []


# --- retention ----------------------------------------------------------------------------------


def test_retention_command_removes_expired_files(env: BackupEnv, clock: FakeClock) -> None:
    for i in range(5):
        plant_backup(env, kind="hourly", ts=NOW - i * HOUR)
    result = run("retention", "--config", str(write_config(env, hourly_keep=2)))
    assert result.exit_code == 0, result.output
    assert "removed 3 backup(s), kept 2" in result.stdout
    assert result.stdout.count("  removed hourly-") == 3
    assert len(backup_files(env)) == 2
    assert len(audit_rows(env.db_path, "backup.retention")) == 1


def test_retention_command_with_nothing_to_do(env: BackupEnv, clock: FakeClock) -> None:
    plant_backup(env, kind="hourly", ts=NOW)
    result = run("retention", "--config", str(write_config(env)))
    assert result.exit_code == 0
    assert "removed 0 backup(s), kept 1" in result.stdout


def test_retention_command_reports_stale_state(env: BackupEnv, clock: FakeClock) -> None:
    plant_backup(env, kind="hourly", ts=NOW - 7 * HOUR, status="running", with_file=False)
    result = run("retention", "--config", str(write_config(env)))
    assert result.exit_code == 0
    assert "marked 1 stale running row(s) as failed" in result.stdout


def test_retention_command_exits_1_when_a_file_cannot_be_removed(
    env: BackupEnv, clock: FakeClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    for i in range(3):
        plant_backup(env, kind="hourly", ts=NOW - i * HOUR)
    stuck = backup_domain.backup_filename("hourly", NOW - 2 * HOUR)
    real_unlink = Path.unlink

    def unlink(self: Path, missing_ok: bool = False) -> None:
        if self.name == stuck:
            raise PermissionError(1, "Operation not permitted")
        real_unlink(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", unlink)
    result = run("retention", "--config", str(write_config(env, hourly_keep=1)))
    assert result.exit_code == 1
    assert f"could not remove {stuck}" in result.stderr
    assert "removed 1 backup(s)" in result.stdout


# --- restore and safe mode --------------------------------------------------------------------


def make_backup(env: BackupEnv, clock: FakeClock) -> Path:
    result = run("create", "--kind", "hourly", "--config", str(write_config(env)))
    assert result.exit_code == 0, result.output
    [name] = backup_files(env)
    return env.backups_dir / name


def test_restore_round_trip_enters_safe_mode(env: BackupEnv, clock: FakeClock) -> None:
    source = make_backup(env, clock)
    target = env.tmp_path / "restored" / "mtpanel.db"
    clock.advance(600)

    result = run(
        "restore", str(source), "--identity", str(env.key.identity_file), "--to", str(target)
    )

    assert result.exit_code == 0, result.output
    assert f"restored {source.name} to {target}" in result.stdout
    assert "SAFE MODE IS ON" in result.stdout
    assert "backup taken at: 2026-10-07 06:00:00Z" in result.stdout
    assert "schema revision:" in result.stdout
    assert mode_of(target) == 0o640
    assert listing(target.parent) == ["mtpanel.db"]
    assert setting_value(target, restore_domain.SAFE_MODE_KEY) is not None
    assert (
        setting_value(env.db_path, restore_domain.SAFE_MODE_KEY) is None
    )  # the live DB is untouched
    assert audit_rows(target, "backup.restore")[0]["actor"] == "cli"


def test_restore_reads_the_identity_from_stdin(env: BackupEnv, clock: FakeClock) -> None:
    source = make_backup(env, clock)
    target = env.tmp_path / "out" / "mtpanel.db"
    result = run(
        "restore",
        str(source),
        "--identity",
        "-",
        "--to",
        str(target),
        input_text=env.key.secret + "\n",
    )
    assert result.exit_code == 0, result.output
    assert env.key.secret not in result.stdout + result.stderr
    assert target.is_file()


def test_restore_refuses_to_overwrite_and_replace_moves_the_old_file_aside(
    env: BackupEnv, clock: FakeClock
) -> None:
    source = make_backup(env, clock)
    target = put(env.tmp_path / "live" / "mtpanel.db", b"old live database")
    refused = run(
        "restore", str(source), "--identity", str(env.key.identity_file), "--to", str(target)
    )
    assert refused.exit_code == 1
    assert "restore failed" in refused.stderr
    assert "already exists" in refused.stderr
    assert file_bytes(target) == b"old live database"
    assert listing(target.parent) == ["mtpanel.db"]

    replaced = run(
        "restore",
        str(source),
        "--identity",
        str(env.key.identity_file),
        "--to",
        str(target),
        "--replace",
    )
    assert replaced.exit_code == 0, replaced.output
    aside = target.with_name("mtpanel.db.pre-restore-20261007T060000Z")
    assert f"old file moved aside: {aside}" in replaced.stdout
    assert file_bytes(aside) == b"old live database"
    assert setting_value(target, restore_domain.SAFE_MODE_KEY) is not None


def test_restore_with_the_wrong_key_changes_nothing(
    env: BackupEnv, clock: FakeClock, tmp_path: Path
) -> None:
    source = make_backup(env, clock)
    wrong = make_key(tmp_path / "wrong", "wrong.txt")
    target = put(env.tmp_path / "live" / "mtpanel.db", b"old live database")
    before = dir_contents(target.parent)
    result = run(
        "restore",
        str(source),
        "--identity",
        str(wrong.identity_file),
        "--to",
        str(target),
        "--replace",
    )
    assert result.exit_code == 1
    assert "restore failed" in result.stderr
    assert dir_contents(target.parent) == before  # nothing moved aside, no staging file
    assert wrong.secret not in result.stdout + result.stderr


def test_restore_requires_to(env: BackupEnv, clock: FakeClock) -> None:
    source = make_backup(env, clock)
    assert run("restore", str(source), "--identity", str(env.key.identity_file)).exit_code == 2


def test_restore_of_an_unencrypted_pre_upgrade_snapshot_needs_no_identity(
    env: BackupEnv, clock: FakeClock
) -> None:
    config = write_config(env, recipients=[])
    assert run("create", "--kind", "pre_upgrade", "--config", str(config)).exit_code == 0
    [name] = listing(env.snapshots_dir)
    target = env.tmp_path / "rollback" / "mtpanel.db"
    result = run("restore", str(env.snapshots_dir / name), "--to", str(target))
    assert result.exit_code == 0, result.output
    assert "SAFE MODE IS ON" in result.stdout


def test_safe_mode_status_leave_cycle(env: BackupEnv, clock: FakeClock) -> None:
    source = make_backup(env, clock)
    target = env.tmp_path / "restored" / "mtpanel.db"
    run("restore", str(source), "--identity", str(env.key.identity_file), "--to", str(target))

    off = run("safe-mode", "status", "--db", str(env.db_path))
    assert off.exit_code == 0
    assert off.stdout.strip() == "safe mode: off"

    on = run("safe-mode", "status", "--db", str(target))
    assert on.exit_code == 0, on.output
    assert "safe mode: ON" in on.stdout
    assert f"source: backup:{source.name}" in on.stdout
    assert "backup taken at: 2026-10-07 06:00:00Z" in on.stdout
    assert "entered at: 2026-10-07 06:00:00Z" in on.stdout

    clock.advance(3600)
    left = run("safe-mode", "leave", "--confirm", "I UNDERSTAND", "--db", str(target))
    assert left.exit_code == 0, left.output
    assert "safe mode: off" in left.stdout
    assert setting_value(target, restore_domain.SAFE_MODE_KEY) is None
    assert run("safe-mode", "status", "--db", str(target)).stdout.strip() == "safe mode: off"
    [entry] = audit_rows(target, "restore.safe_mode.leave")
    assert entry["actor"] == "cli"
    assert entry["at"] == NOW + 3600


@pytest.mark.parametrize(
    "phrase", ["", "i understand", "I UNDERSTAND ", " I UNDERSTAND", "yes", "I"]
)
def test_safe_mode_leave_needs_the_exact_phrase(
    env: BackupEnv, clock: FakeClock, phrase: str
) -> None:
    source = make_backup(env, clock)
    target = env.tmp_path / "restored" / "mtpanel.db"
    run("restore", str(source), "--identity", str(env.key.identity_file), "--to", str(target))
    result = run("safe-mode", "leave", "--confirm", phrase, "--db", str(target))
    assert result.exit_code == 1
    assert "cannot leave safe mode" in result.stderr
    assert "I UNDERSTAND" in result.stderr  # says which phrase is wanted
    assert setting_value(target, restore_domain.SAFE_MODE_KEY) is not None
    assert audit_rows(target, "restore.safe_mode.leave") == []


def test_safe_mode_leave_asks_for_the_phrase_when_it_is_not_given(
    env: BackupEnv, clock: FakeClock
) -> None:
    source = make_backup(env, clock)
    target = env.tmp_path / "restored" / "mtpanel.db"
    run("restore", str(source), "--identity", str(env.key.identity_file), "--to", str(target))

    wrong = run("safe-mode", "leave", "--db", str(target), input_text="no\n")
    assert wrong.exit_code == 1
    assert "reconciliation" in wrong.stderr  # the warning is shown before the prompt
    assert setting_value(target, restore_domain.SAFE_MODE_KEY) is not None

    right = run("safe-mode", "leave", "--db", str(target), input_text="I UNDERSTAND\n")
    assert right.exit_code == 0, right.output
    assert setting_value(target, restore_domain.SAFE_MODE_KEY) is None


def test_leaving_when_safe_mode_is_off_fails(env: BackupEnv, clock: FakeClock) -> None:
    result = run("safe-mode", "leave", "--confirm", "I UNDERSTAND", "--db", str(env.db_path))
    assert result.exit_code == 1
    assert "cannot leave safe mode" in result.stderr
    assert audit_rows(env.db_path, "restore.safe_mode.leave") == []


def test_safe_mode_commands_use_the_panel_config_database(env: BackupEnv, clock: FakeClock) -> None:
    config = write_config(env)
    assert run("safe-mode", "status", "--config", str(config)).stdout.strip() == "safe mode: off"
    # a second state directory holding a restored database (safe mode on), reached via its config
    source = make_backup(env, clock)
    other = env.tmp_path / "other"
    other.mkdir()
    run(
        "restore",
        str(source),
        "--identity",
        str(env.key.identity_file),
        "--to",
        str(other / "mtpanel.db"),
    )
    other_config = other / "mtpanel.toml"
    other_config.write_text(
        'env = "dev"\nbase_url = "http://127.0.0.1:8000"\n'
        f"[paths]\nstate_dir = {json.dumps(str(other))}\n",
        encoding="utf-8",
    )
    assert "safe mode: ON" in run("safe-mode", "status", "--config", str(other_config)).stdout
    assert run("safe-mode", "status", "--config", str(config)).stdout.strip() == "safe mode: off"


def test_safe_mode_commands_on_a_missing_database_fail_without_creating_it(
    tmp_path: Path,
) -> None:
    ghost = tmp_path / "ghost.db"
    status = run("safe-mode", "status", "--db", str(ghost))
    leave = run("safe-mode", "leave", "--confirm", "I UNDERSTAND", "--db", str(ghost))
    assert (status.exit_code, leave.exit_code) == (1, 1)
    assert not ghost.exists()


# --- the whole story ----------------------------------------------------------------------------


def test_keygen_create_verify_restore_end_to_end(
    env: BackupEnv, clock: FakeClock, tmp_path: Path
) -> None:
    identity = tmp_path / "offline" / "age.key"
    make_dir_for(identity)
    keygen = run("keygen", "--out", str(identity))
    public = keygen.stdout.strip()
    config = write_config(env, recipients=[public])
    before = table_checksums(env.db_path)

    assert run("create", "--kind", "daily", "--config", str(config)).exit_code == 0
    [name] = backup_files(env)
    path = env.backups_dir / name

    assert run("verify", str(path), "--identity", str(identity)).exit_code == 0
    # the generated public key is the only recipient: the test key cannot read it
    assert run("verify", str(path), "--identity", str(env.key.identity_file)).exit_code == 1

    target = tmp_path / "new-vm" / "mtpanel.db"
    restored = run("restore", str(path), "--identity", str(identity), "--to", str(target))
    assert restored.exit_code == 0, restored.output
    after = table_checksums(target)
    for table in set(before) - {"backups", "audit_log", "settings"}:
        assert after[table] == before[table], table
    assert column_values(target, "backups", "status") == ["failed"]  # caught mid-flight
