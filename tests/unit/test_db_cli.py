"""``mtpanel db``: upgrade (with pre-upgrade snapshot), current, check; plus snapshot helpers."""

from __future__ import annotations

import shutil
import sqlite3
import stat
import textwrap
from collections.abc import Callable
from pathlib import Path

import pytest
from typer.testing import CliRunner

from mtpanel.cli_cmds import db as db_cmd
from mtpanel.db import maintenance, migrate

runner = CliRunner()


def _invoke(*args: str) -> tuple[int, str]:
    result = runner.invoke(db_cmd.app, list(args))
    return result.exit_code, result.output


def _unversioned_db(path: Path) -> None:
    """A non-empty SQLite file without alembic_version (a database 'behind' every revision)."""
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE legacy_marker (x TEXT)")
    conn.execute("INSERT INTO legacy_marker VALUES ('keep me')")
    conn.commit()
    conn.close()


def test_command_name_and_subcommands() -> None:
    assert db_cmd.COMMAND_NAME == "db"
    code, output = _invoke("--help")
    assert code == 0
    for name in ("upgrade", "current", "check"):
        assert name in output


# --- upgrade ------------------------------------------------------------------------------


def test_upgrade_creates_a_missing_database(db_path: Path) -> None:
    code, output = _invoke("upgrade", "--db", str(db_path))
    assert code == 0, output
    assert "created" in output
    assert migrate.current_revision(db_path) == migrate.head_revision()
    conn = sqlite3.connect(db_path)
    try:
        assert conn.execute("PRAGMA auto_vacuum").fetchone()[0] == 2
    finally:
        conn.close()
    assert not (db_path.parent / "backups").exists()  # nothing to snapshot yet


def test_upgrade_creates_a_database_in_a_new_directory(tmp_path: Path) -> None:
    path = tmp_path / "state" / "mtpanel.db"
    code, output = _invoke("upgrade", "--db", str(path))
    assert code == 0, output
    assert path.is_file()


def test_upgrade_at_head_does_nothing_and_takes_no_snapshot(migrated_db_path: Path) -> None:
    before = sorted(p.name for p in migrated_db_path.parent.iterdir())
    code, output = _invoke("upgrade", "--db", str(migrated_db_path))
    assert code == 0, output
    assert "already at revision" in output
    assert sorted(p.name for p in migrated_db_path.parent.iterdir()) == before


def test_upgrade_snapshots_an_existing_database_before_migrating(db_path: Path) -> None:
    _unversioned_db(db_path)
    original_rows = maintenance.integrity_check(db_path)
    assert original_rows == []
    code, output = _invoke("upgrade", "--db", str(db_path))
    assert code == 0, output
    assert migrate.current_revision(db_path) == migrate.head_revision()

    snapshots = sorted((db_path.parent / "backups").glob("pre-upgrade-*.db"))
    assert len(snapshots) == 1
    snapshot = snapshots[0]
    assert snapshot.name.startswith("pre-upgrade-none-")
    assert str(snapshot) in output
    # the snapshot is the *old* database: it has the marker table and no migrated schema
    conn = sqlite3.connect(snapshot)
    try:
        assert conn.execute("SELECT x FROM legacy_marker").fetchall() == [("keep me",)]
        names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    finally:
        conn.close()
    assert "plans" not in names
    # the live database kept its data and gained the schema
    conn = sqlite3.connect(db_path)
    try:
        assert conn.execute("SELECT x FROM legacy_marker").fetchall() == [("keep me",)]
        assert conn.execute("SELECT count(*) FROM plans").fetchone() == (0,)
    finally:
        conn.close()


def test_the_snapshot_is_private(db_path: Path) -> None:
    _unversioned_db(db_path)
    assert _invoke("upgrade", "--db", str(db_path))[0] == 0
    backups = db_path.parent / "backups"
    (snapshot,) = backups.glob("pre-upgrade-*.db")
    assert stat.S_IMODE(snapshot.stat().st_mode) == 0o600
    assert stat.S_IMODE(backups.stat().st_mode) == 0o700


def test_backups_dir_can_be_overridden(db_path: Path, tmp_path: Path) -> None:
    _unversioned_db(db_path)
    target = tmp_path / "elsewhere"
    code, output = _invoke("upgrade", "--db", str(db_path), "--backups-dir", str(target))
    assert code == 0, output
    assert len(list(target.glob("pre-upgrade-*.db"))) == 1
    assert not (db_path.parent / "backups").exists()


def test_a_failed_migration_keeps_the_snapshot_and_the_database(db_path: Path) -> None:
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE plans (conflicting TEXT)")  # clashes with migration 0001
    conn.commit()
    conn.close()
    code, output = _invoke("upgrade", "--db", str(db_path))
    assert code == 1
    assert "upgrade failed" in output
    (snapshot,) = (db_path.parent / "backups").glob("pre-upgrade-*.db")
    assert f"pre-upgrade snapshot kept at {snapshot}" in output
    conn = sqlite3.connect(db_path)
    try:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert tables == {"plans"}  # DDL rolled back, no half-migrated schema
        assert [r[1] for r in conn.execute("PRAGMA table_info(plans)")] == ["conflicting"]
    finally:
        conn.close()


def test_upgrade_a_second_time_reports_up_to_date(db_path: Path) -> None:
    assert _invoke("upgrade", "--db", str(db_path))[0] == 0
    code, output = _invoke("upgrade", "--db", str(db_path))
    assert code == 0
    assert "already at revision" in output


# --- a real second migration, end to end --------------------------------------------------

_MIGRATION_HEADER = textwrap.dedent(
    """
    from __future__ import annotations

    import sqlalchemy as sa
    from alembic import op

    revision = "0010"
    down_revision = "0009"
    branch_labels = None
    depends_on = None


    def downgrade() -> None:
        raise NotImplementedError("forward-only")
    """
)

ADD_COLUMN = _MIGRATION_HEADER + textwrap.dedent(
    """

    def upgrade() -> None:
        with op.batch_alter_table("users") as batch:  # a copy-and-rename rebuild on SQLite
            batch.add_column(
                sa.Column("probe_flag", sa.Integer(), server_default=sa.text("0"), nullable=False)
            )
    """
)

FAIL_AFTER_DDL = _MIGRATION_HEADER + textwrap.dedent(
    """

    def upgrade() -> None:
        with op.batch_alter_table("users") as batch:
            batch.add_column(sa.Column("half_done", sa.Integer(), nullable=True))
        op.create_table("scratch", sa.Column("id", sa.Integer(), nullable=False))
        raise RuntimeError("boom after DDL")
    """
)


@pytest.fixture
def install_migration(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Callable[[str], None]:
    """Make ``0010`` (the given source) the new head, in a scratch copy of the migrations."""

    def install(source: str) -> None:
        scratch = tmp_path / "scratch-migrations"
        shutil.copytree(
            migrate.MIGRATIONS_DIR, scratch, ignore=shutil.ignore_patterns("__pycache__")
        )
        (scratch / "versions" / "0010_scratch.py").write_text(source)
        monkeypatch.setattr(migrate, "MIGRATIONS_DIR", scratch)

    return install


def _populate(path: Path) -> None:
    conn = sqlite3.connect(path)
    conn.execute(
        "INSERT INTO plans(code, name, kind, created_at, updated_at) VALUES ('p','P','paid',1,1)"
    )
    conn.execute(
        "INSERT INTO users(username, display_name, status, secret, plan_id, created_at, updated_at)"
        " VALUES ('u','U','active','00112233445566778899aabbccddeeff',1,1,1)"
    )
    conn.execute(
        "INSERT INTO payments(user_id, amount_minor, method, paid_on, source, status, created_at,"
        " created_by) VALUES (1, 100, 'cash', '2026-10-05', 'admin', 'verified', 1, 'cli')"
    )
    conn.commit()
    conn.close()


def _columns(path: Path, table: str) -> list[str]:
    conn = sqlite3.connect(path)
    try:
        return [row[1] for row in conn.execute(f"PRAGMA table_info({table})")]
    finally:
        conn.close()


def test_a_forward_migration_runs_through_the_cli_with_a_snapshot(
    migrated_db_path: Path, install_migration: Callable[[str], None]
) -> None:
    _populate(migrated_db_path)
    install_migration(ADD_COLUMN)
    assert migrate.pending_migrations(migrated_db_path)

    code, output = _invoke("upgrade", "--db", str(migrated_db_path))
    assert code == 0, output
    assert "upgraded 0009 -> 0010" in output
    migrate.assert_schema_at_head(migrated_db_path)
    assert _invoke("current", "--db", str(migrated_db_path))[1].strip() == "0010 (head)"

    assert "probe_flag" in _columns(migrated_db_path, "users")
    conn = sqlite3.connect(migrated_db_path)
    try:
        assert conn.execute("SELECT username, probe_flag, plan_id FROM users").fetchall() == [
            ("u", 0, 1)
        ]
        # the child table still points at the rebuilt parent and nothing is orphaned
        assert [row[2] for row in conn.execute("PRAGMA foreign_key_list(payments)")] == [
            "plans",
            "users",
        ]
        assert conn.execute("SELECT count(*) FROM payments").fetchone() == (1,)
        assert conn.execute("PRAGMA auto_vacuum").fetchone() == (2,)
        indexes = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='index'")}
        assert {"ix_users_plan", "ix_users_status_expires"} <= indexes
    finally:
        conn.close()
    assert maintenance.integrity_check(migrated_db_path) == []
    assert maintenance.foreign_key_check(migrated_db_path) == []

    # the pre-upgrade snapshot is the database as it was before the migration
    (snapshot,) = (migrated_db_path.parent / "backups").glob("pre-upgrade-0009-*.db")
    assert "probe_flag" not in _columns(snapshot, "users")
    assert migrate.current_revision(snapshot) == "0009"
    copy = sqlite3.connect(snapshot)
    try:
        assert copy.execute("SELECT username FROM users").fetchall() == [("u",)]
    finally:
        copy.close()


def test_a_migration_that_fails_after_ddl_leaves_the_database_at_the_old_revision(
    migrated_db_path: Path, install_migration: Callable[[str], None]
) -> None:
    _populate(migrated_db_path)
    before = _columns(migrated_db_path, "users")
    install_migration(FAIL_AFTER_DDL)

    code, output = _invoke("upgrade", "--db", str(migrated_db_path))
    assert code == 1
    assert "upgrade failed" in output
    assert "boom after DDL" in output
    (snapshot,) = (migrated_db_path.parent / "backups").glob("pre-upgrade-0009-*.db")
    assert f"pre-upgrade snapshot kept at {snapshot}" in output

    assert migrate.current_revision(migrated_db_path) == "0009"
    assert _columns(migrated_db_path, "users") == before  # the batch rebuild was rolled back
    conn = sqlite3.connect(migrated_db_path)
    try:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert "scratch" not in tables
        assert not any(name.startswith("_alembic_tmp") for name in tables)
        assert conn.execute("SELECT username FROM users").fetchall() == [("u",)]
    finally:
        conn.close()
    assert maintenance.integrity_check(migrated_db_path) == []
    assert maintenance.foreign_key_check(migrated_db_path) == []


# --- settings-driven paths ----------------------------------------------------------------


@pytest.fixture
def settings_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    state = tmp_path / "state"
    config = tmp_path / "mtpanel.toml"
    config.write_text(
        f'env = "dev"\nbase_url = "http://localhost"\n[paths]\nstate_dir = "{state}"\n'
    )
    monkeypatch.setenv("MTPANEL_CONFIG", str(config))
    return state


def test_paths_come_from_the_panel_settings_by_default(settings_file: Path) -> None:
    code, output = _invoke("upgrade")
    assert code == 0, output
    assert (settings_file / "mtpanel.db").is_file()
    code, output = _invoke("current")
    assert code == 0
    assert output.strip() == f"{migrate.head_revision()} (head)"
    code, output = _invoke("check")
    assert code == 0
    assert output.strip() == "ok"


def test_the_default_snapshot_dir_is_paths_backups_dir(settings_file: Path) -> None:
    settings_file.mkdir(parents=True)
    _unversioned_db(settings_file / "mtpanel.db")
    assert _invoke("upgrade")[0] == 0
    assert len(list((settings_file / "backups").glob("pre-upgrade-*.db"))) == 1


def test_a_missing_settings_file_is_reported_not_swallowed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MTPANEL_CONFIG", str(tmp_path / "missing.toml"))
    result = runner.invoke(db_cmd.app, ["current"])
    assert result.exit_code != 0


# --- current ------------------------------------------------------------------------------


def test_current_at_head(migrated_db_path: Path) -> None:
    code, output = _invoke("current", "--db", str(migrated_db_path))
    assert code == 0
    assert output.strip() == "0009 (head)"


def test_current_of_an_unversioned_database(db_path: Path) -> None:
    _unversioned_db(db_path)
    code, output = _invoke("current", "--db", str(db_path))
    assert code == 0
    assert output.strip() == "none (head is 0009)"


def test_current_of_an_outdated_database(migrated_db_path: Path) -> None:
    conn = sqlite3.connect(migrated_db_path)
    conn.execute("UPDATE alembic_version SET version_num = '0000'")
    conn.commit()
    conn.close()
    code, output = _invoke("current", "--db", str(migrated_db_path))
    assert code == 0
    assert output.strip() == "0000 (head is 0009)"


def test_current_of_a_missing_database_fails_without_creating_it(db_path: Path) -> None:
    code, output = _invoke("current", "--db", str(db_path))
    assert code == 1
    assert "cannot read" in output
    assert not db_path.exists()


# --- check --------------------------------------------------------------------------------


def test_check_passes_on_a_healthy_database(migrated_db_path: Path) -> None:
    code, output = _invoke("check", "--db", str(migrated_db_path))
    assert code == 0
    assert output.strip() == "ok"


def test_check_reports_foreign_key_violations(migrated_db_path: Path) -> None:
    conn = sqlite3.connect(migrated_db_path)
    conn.execute("PRAGMA foreign_keys = OFF")
    conn.execute(
        "INSERT INTO users(username, display_name, status, secret, plan_id, created_at, updated_at)"
        " VALUES ('orphan', 'Orphan', 'active', '00112233445566778899aabbccddeeff', 999, 1, 1)"
    )
    conn.commit()
    conn.close()
    code, output = _invoke("check", "--db", str(migrated_db_path))
    assert code == 1
    assert "foreign_key_check: users" in output
    assert "plans" in output


def test_check_reports_a_corrupt_file(migrated_db_path: Path) -> None:
    data = bytearray(migrated_db_path.read_bytes())
    data[100:400] = b"\xff" * 300  # smash the page header and the first cells
    migrated_db_path.write_bytes(bytes(data))
    code, output = _invoke("check", "--db", str(migrated_db_path))
    assert code == 1
    assert output.strip() != "ok"


def test_check_of_a_non_database_file(tmp_path: Path) -> None:
    path = tmp_path / "junk.db"
    path.write_bytes(b"this is not a database" * 100)
    code, output = _invoke("check", "--db", str(path))
    assert code == 1
    assert "check failed" in output


def test_check_of_a_missing_database(db_path: Path) -> None:
    code, output = _invoke("check", "--db", str(db_path))
    assert code == 1
    assert "check failed" in output
    assert not db_path.exists()


# --- maintenance helpers ------------------------------------------------------------------


def test_vacuum_into_produces_a_consistent_private_copy(
    migrated_db_path: Path, tmp_path: Path
) -> None:
    conn = sqlite3.connect(migrated_db_path)
    conn.execute(
        "INSERT INTO plans(code, name, kind, created_at, updated_at)"
        " VALUES ('p', 'P', 'paid', 1, 1)"
    )
    conn.commit()
    conn.close()
    dest = tmp_path / "snap" / "copy.db"
    assert maintenance.vacuum_into(migrated_db_path, dest) == dest
    assert stat.S_IMODE(dest.stat().st_mode) == 0o600
    assert maintenance.integrity_check(dest) == []
    copy = sqlite3.connect(dest)
    try:
        assert copy.execute("SELECT code FROM plans").fetchall() == [("p",)]
    finally:
        copy.close()
    assert migrate.current_revision(dest) == migrate.head_revision()


def test_vacuum_into_refuses_an_existing_target(migrated_db_path: Path, tmp_path: Path) -> None:
    dest = tmp_path / "copy.db"
    dest.write_bytes(b"precious")
    with pytest.raises(FileExistsError):
        maintenance.vacuum_into(migrated_db_path, dest)
    assert dest.read_bytes() == b"precious"


def test_a_failed_snapshot_leaves_no_partial_file(db_path: Path, tmp_path: Path) -> None:
    dest = tmp_path / "copy.db"
    with pytest.raises(FileNotFoundError):
        maintenance.vacuum_into(db_path, dest)  # source does not exist
    assert not dest.exists()


def test_integrity_and_fk_checks_need_an_existing_file(db_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        maintenance.integrity_check(db_path)
    with pytest.raises(FileNotFoundError):
        maintenance.foreign_key_check(db_path)
    assert not db_path.exists()
