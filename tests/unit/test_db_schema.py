"""Migrations: zero to head, model/migration agreement, integrity, forward-only, batch mode."""

from __future__ import annotations

import re
import sqlite3
import warnings
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy.dialects import sqlite as sqlite_dialect
from sqlalchemy.schema import CreateIndex, CreateTable

from mtpanel.db import maintenance, migrate
from mtpanel.db.base import NAMING_CONVENTION, Base
from mtpanel.db.engine import init_db, sync_engine
from mtpanel.db.models import __all__ as model_names

# Every table of design sections 4.1-4.5 (phase-2 tables of 4.6 are a later migration).
EXPECTED_TABLES = {
    # release 2026-11-19 (migration 0008)
    "announcements",
    # T16 (migration 0007)
    "trials",
    "trial_codes",
    # 4.1
    "settings",
    "admins",
    "admin_sessions",
    "login_attempts",
    "audit_log",
    # 4.2
    "plans",
    "users",
    "subscription_periods",
    "payments",
    "telegram_link_codes",
    # 4.3
    "ssh_keys",
    "nodes",
    "entry_points",
    "node_user_state",
    "telemt_releases",
    "rollouts",
    "jobs",
    # 4.4
    "ip_presence",
    "device_runs",
    "user_live",
    "traffic_cursor",
    "user_node_daily",
    "user_daily",
    "node_daily",
    "device_overages",
    # 4.5
    "alerts",
    "notification_templates",
    "reminder_rules",
    "notifications",
    "probe_agents",
    "probe_runs",
    "probe_results",
    "backups",
}

PHASE_2_TABLES = {
    "tg_accounts",
    "invite_tokens",
    "bot_fsm",
    "bot_events",
    "payment_proofs",
}

WITHOUT_ROWID_TABLES = {
    "node_user_state",
    "telemt_releases",
    "device_runs",
    "traffic_cursor",
    "user_node_daily",
    "user_daily",
    "node_daily",
    "notification_templates",
}

EXPECTED_MODEL_CLASSES = {
    "Setting",
    "Announcement",
    "Trial",
    "TrialCode",
    "Admin",
    "AdminSession",
    "LoginAttempt",
    "AuditLog",
    "Plan",
    "User",
    "SubscriptionPeriod",
    "Payment",
    "TelegramLinkCode",
    "SshKey",
    "Node",
    "EntryPoint",
    "NodeUserState",
    "TelemtRelease",
    "Rollout",
    "Job",
    "IpPresence",
    "DeviceRun",
    "UserLive",
    "TrafficCursor",
    "UserNodeDaily",
    "UserDaily",
    "NodeDaily",
    "DeviceOverage",
    "Alert",
    "NotificationTemplate",
    "ReminderRule",
    "Notification",
    "ProbeAgent",
    "ProbeRun",
    "ProbeResult",
    "Backup",
}


def _rows(path: Path, sql: str) -> list[tuple[Any, ...]]:
    conn = sqlite3.connect(path)
    try:
        return conn.execute(sql).fetchall()
    finally:
        conn.close()


def _normalized_schema(path: Path) -> dict[tuple[str, str], str]:
    """``(type, name) -> normalized CREATE statement`` for every table and index."""
    rows = _rows(
        path,
        "SELECT type, name, sql FROM sqlite_master "
        "WHERE name NOT LIKE 'sqlite_%' AND name != 'alembic_version' AND sql IS NOT NULL",
    )
    return {(kind, name): re.sub(r"\s+", " ", sql).strip().lower() for kind, name, sql in rows}


# --- the model set ------------------------------------------------------------------------


def test_every_designed_model_class_is_exported() -> None:
    assert set(model_names) == EXPECTED_MODEL_CLASSES | {"Base"}


def test_metadata_has_exactly_the_phase_1_tables() -> None:
    assert set(Base.metadata.tables) == EXPECTED_TABLES
    assert not PHASE_2_TABLES & set(Base.metadata.tables)


def test_every_constraint_and_index_is_named() -> None:
    for table in Base.metadata.tables.values():
        for constraint in table.constraints:
            assert constraint.name, f"{table.name}: unnamed {constraint!r}"
        for index in table.indexes:
            assert index.name, f"{table.name}: unnamed index"


def test_constraint_names_follow_the_convention() -> None:
    assert set(NAMING_CONVENTION) == {"ix", "uq", "ck", "fk", "pk"}
    for table in Base.metadata.tables.values():
        for constraint in table.constraints:
            name = constraint.name
            assert isinstance(name, str)
            if isinstance(constraint, sa.PrimaryKeyConstraint):
                assert name == f"pk_{table.name}"
            elif isinstance(constraint, sa.CheckConstraint):
                assert name.startswith(f"ck_{table.name}_")
            elif isinstance(constraint, sa.UniqueConstraint):
                assert name.startswith(f"uq_{table.name}_")
            elif isinstance(constraint, sa.ForeignKeyConstraint):
                assert name.startswith(f"fk_{table.name}_")


def test_an_unnamed_check_constraint_is_rejected_by_the_metadata() -> None:
    metadata = sa.MetaData(naming_convention=NAMING_CONVENTION)
    with pytest.raises(sa.exc.InvalidRequestError, match="constraint_name"):
        sa.Table("t", metadata, sa.Column("a", sa.Integer), sa.CheckConstraint("a > 0"))


# --- migrate from zero --------------------------------------------------------------------


def test_upgrade_from_zero_creates_all_tables(migrated_db_path: Path) -> None:
    tables = {
        row[0]
        for row in _rows(
            migrated_db_path,
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
        )
    }
    assert tables == EXPECTED_TABLES | {"alembic_version"}


def test_the_head_revision_is_recorded(migrated_db_path: Path) -> None:
    assert migrate.head_revision() == "0009"
    assert migrate.current_revision(migrated_db_path) == "0009"
    migrate.assert_schema_at_head(migrated_db_path)
    assert not migrate.pending_migrations(migrated_db_path)


def test_a_fresh_database_has_no_rows(migrated_db_path: Path) -> None:
    for table in EXPECTED_TABLES:
        assert _rows(migrated_db_path, f"SELECT count(*) FROM {table}") == [(0,)], table


def test_upgrading_twice_is_a_no_op(migrated_db_path: Path) -> None:
    before = _normalized_schema(migrated_db_path)
    migrate.upgrade(migrated_db_path)
    assert _normalized_schema(migrated_db_path) == before
    assert migrate.current_revision(migrated_db_path) == "0009"


def test_upgrade_refuses_to_create_a_missing_database(db_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        migrate.upgrade(db_path)
    assert not db_path.exists()


def test_a_single_head_exists() -> None:
    from alembic.script import ScriptDirectory

    script = ScriptDirectory.from_config(migrate.alembic_config())
    assert script.get_heads() == ["0009"]


# --- migration versus models --------------------------------------------------------------


def test_compare_metadata_shows_no_difference(migrated_db_path: Path) -> None:
    eng = sync_engine(migrated_db_path)
    try:
        with eng.connect() as conn, warnings.catch_warnings():
            # Alembic cannot reflect the constant-expression index; that one is covered by
            # test_the_expression_index_exists_in_the_migrated_database.
            warnings.filterwarnings("ignore", message=".*expression-based index.*")
            context = MigrationContext.configure(
                conn, opts={"compare_type": True, "compare_server_default": True}
            )
            assert compare_metadata(context, Base.metadata) == []
    finally:
        eng.dispose()


def test_migration_ddl_equals_the_ddl_generated_from_the_models(
    migrated_db_path: Path, tmp_path: Path
) -> None:
    """The hand-written migration and ``create_all`` agree statement for statement.

    Alembic's comparison ignores CHECK constraints and expression indexes; comparing the
    stored DDL text covers them (and server defaults, constraint names, WITHOUT ROWID).
    """
    created = tmp_path / "from-models.db"
    eng = sa.create_engine(f"sqlite:///{created}")
    try:
        Base.metadata.create_all(eng)
    finally:
        eng.dispose()
    from_models = _normalized_schema(created)
    from_migration = _normalized_schema(migrated_db_path)
    assert from_migration.keys() == from_models.keys()
    for key in sorted(from_models):
        assert from_migration[key] == from_models[key], key


def test_the_expression_index_exists_in_the_migrated_database(migrated_db_path: Path) -> None:
    (sql,) = _rows(
        migrated_db_path, "SELECT sql FROM sqlite_master WHERE name='ux_rollout_active'"
    )[0]
    flat = re.sub(r"\s+", "", sql).lower()
    assert flat == (
        "createuniqueindexux_rollout_activeonrollouts((1))wherestatein('running','halted')"
    )


def test_without_rowid_tables(migrated_db_path: Path) -> None:
    rows = _rows(migrated_db_path, "PRAGMA table_list")
    flags = {row[1]: row[4] for row in rows if row[0] == "main"}  # (schema, name, type, ncol, wr)
    assert {name for name, wr in flags.items() if wr == 1} == WITHOUT_ROWID_TABLES
    for name in EXPECTED_TABLES - WITHOUT_ROWID_TABLES:
        assert flags[name] == 0, name


def test_integer_primary_keys_are_rowid_aliases(migrated_db_path: Path) -> None:
    """``INTEGER PRIMARY KEY`` tables must autogenerate ids (no NOT NULL ... AUTOINCREMENT)."""
    conn = sqlite3.connect(migrated_db_path)
    try:
        conn.execute(
            "INSERT INTO plans(code, name, kind, created_at, updated_at) VALUES (?,?,?,?,?)",
            ("a", "A", "paid", 1, 1),
        )
        conn.execute(
            "INSERT INTO plans(code, name, kind, created_at, updated_at) VALUES (?,?,?,?,?)",
            ("b", "B", "paid", 1, 1),
        )
        ids = [row[0] for row in conn.execute("SELECT id FROM plans ORDER BY id")]
    finally:
        conn.close()
    assert ids == [1, 2]


def test_the_migrated_database_is_healthy(migrated_db_path: Path) -> None:
    assert maintenance.integrity_check(migrated_db_path) == []
    assert maintenance.foreign_key_check(migrated_db_path) == []
    conn = sqlite3.connect(migrated_db_path)
    try:
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
        assert conn.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        assert conn.execute("PRAGMA quick_check").fetchall() == [("ok",)]
    finally:
        conn.close()


def test_every_foreign_key_targets_an_existing_primary_key(migrated_db_path: Path) -> None:
    for table in EXPECTED_TABLES:
        for fk in _rows(migrated_db_path, f"PRAGMA foreign_key_list({table})"):
            parent, to_column = fk[2], fk[4]
            assert parent in EXPECTED_TABLES
            assert to_column == "id", (table, fk)


# --- schema version guard -----------------------------------------------------------------


def test_assert_schema_at_head_rejects_an_old_schema(migrated_db_path: Path) -> None:
    conn = sqlite3.connect(migrated_db_path)
    conn.execute("UPDATE alembic_version SET version_num = '0000'")
    conn.commit()
    conn.close()
    with pytest.raises(migrate.SchemaVersionError, match=r"0000.*0009") as info:
        migrate.assert_schema_at_head(migrated_db_path)
    assert info.value.current == "0000"
    assert info.value.head == "0009"
    assert migrate.pending_migrations(migrated_db_path)


def test_assert_schema_at_head_rejects_an_unversioned_database(tmp_path: Path) -> None:
    path = tmp_path / "plain.db"
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE t (x)")
    conn.commit()
    conn.close()
    assert migrate.current_revision(path) is None
    with pytest.raises(migrate.SchemaVersionError, match="none"):
        migrate.assert_schema_at_head(path)


def test_current_revision_of_a_missing_file_raises(db_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        migrate.current_revision(db_path)
    assert not db_path.exists()


# --- forward-only -------------------------------------------------------------------------


def test_downgrade_is_refused_and_changes_nothing(migrated_db_path: Path) -> None:
    before = _normalized_schema(migrated_db_path)
    with pytest.raises(NotImplementedError, match="forward-only"):
        command.downgrade(migrate.alembic_config(migrated_db_path), "base")
    assert _normalized_schema(migrated_db_path) == before
    assert migrate.current_revision(migrated_db_path) == "0009"


def test_every_migration_script_is_forward_only() -> None:
    for script in sorted(migrate.MIGRATIONS_DIR.glob("versions/*.py")):
        source = script.read_text()
        assert "NotImplementedError" in source, script.name


# --- failure mid-migration ----------------------------------------------------------------


def test_a_failing_migration_rolls_back_completely(tmp_path: Path) -> None:
    """SQLite DDL is transactional: a conflicting table aborts 0001 and leaves nothing behind."""
    path = tmp_path / "conflict.db"
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE users (x)")  # clashes with 0001
    conn.commit()
    conn.close()
    with pytest.raises(sa.exc.OperationalError, match="already exists"):
        migrate.upgrade(path)
    tables = {row[0] for row in _rows(path, "SELECT name FROM sqlite_master WHERE type='table'")}
    assert tables == {"users"}  # nothing from 0001 survived, no alembic_version either


# --- Alembic batch mode on the real schema ------------------------------------------------


def test_batch_mode_rebuild_keeps_named_constraints_and_data(migrated_db_path: Path) -> None:
    """The naming convention is what lets a future migration alter an existing table."""
    conn = sqlite3.connect(migrated_db_path)
    conn.execute(
        "INSERT INTO plans(code, name, kind, created_at, updated_at) VALUES ('p','P','paid',1,1)"
    )
    conn.execute(
        "INSERT INTO users(username, display_name, status, secret, plan_id, created_at, updated_at)"
        " VALUES ('u','U','active','00112233445566778899aabbccddeeff',1,1,1)"
    )
    conn.commit()
    conn.close()

    eng = sync_engine(migrated_db_path, foreign_keys=False)
    try:
        with eng.begin() as connection:
            context = MigrationContext.configure(
                connection, opts={"render_as_batch": True, "target_metadata": Base.metadata}
            )
            with Operations.context(context):
                from alembic import op

                with op.batch_alter_table("users", recreate="always") as batch:
                    batch.add_column(sa.Column("batch_probe", sa.Text(), nullable=True))
                    batch.drop_constraint("uq_users_username", type_="unique")
                    batch.create_unique_constraint("uq_users_username", ["username"])
    finally:
        eng.dispose()

    schema = _normalized_schema(migrated_db_path)
    users_sql = schema[("table", "users")]
    assert "batch_probe" in users_sql
    assert "constraint ck_users_status check" in users_sql
    assert "constraint ck_users_disabled_reason check" in users_sql
    assert (
        "constraint fk_users_plan_id_plans foreign key(plan_id) references plans (id)" in users_sql
    )
    assert ("index", "ix_users_status_expires") in schema
    assert _rows(migrated_db_path, "SELECT username, plan_id FROM users") == [("u", 1)]
    assert maintenance.foreign_key_check(migrated_db_path) == []


# --- DDL sanity of the model DDL ----------------------------------------------------------


def test_model_ddl_uses_text_not_varchar() -> None:
    dialect = sqlite_dialect.dialect()
    for table in Base.metadata.sorted_tables:
        ddl = str(CreateTable(table).compile(dialect=dialect))
        assert "VARCHAR" not in ddl, table.name
        assert "BOOLEAN" not in ddl, table.name
        for index in table.indexes:
            assert "CREATE" in str(CreateIndex(index).compile(dialect=dialect))


def test_init_db_twice_in_different_files_is_independent(tmp_path: Path) -> None:
    first, second = tmp_path / "a.db", tmp_path / "b.db"
    init_db(first)
    init_db(second)
    assert _normalized_schema(first) == _normalized_schema(second)


# --- the plain `alembic` command line -----------------------------------------------------


def _alembic_cli(*args: str) -> None:
    from alembic.config import main

    main(argv=["-c", str(migrate.ALEMBIC_INI), *args])


def test_alembic_cli_creates_and_migrates_a_scratch_database(db_path: Path) -> None:
    _alembic_cli("-x", f"db_path={db_path}", "-x", "create=1", "upgrade", "head")
    assert migrate.current_revision(db_path) == migrate.head_revision()
    assert _rows(db_path, "PRAGMA auto_vacuum") == [(2,)]  # created through create_empty_database
    assert maintenance.integrity_check(db_path) == []


def test_alembic_cli_never_creates_a_database_implicitly(db_path: Path) -> None:
    for command_name in (["upgrade", "head"], ["current"]):
        with pytest.raises(RuntimeError, match="does not exist"):
            _alembic_cli("-x", f"db_path={db_path}", *command_name)
        assert not db_path.exists()


def test_alembic_cli_works_on_an_existing_database(
    migrated_db_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _alembic_cli("-x", f"db_path={migrated_db_path}", "current")
    _alembic_cli("-x", f"db_path={migrated_db_path}", "upgrade", "head")
    assert migrate.current_revision(migrated_db_path) == "0009"
