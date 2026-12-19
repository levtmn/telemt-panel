# ruff: noqa: PT018  (``assert x is not None and x.y`` is the narrowing idiom used throughout)
"""``mtpanel admin``: create, set-password, unlock, list, logout-all (design 11.3)."""

from __future__ import annotations

import asyncio
import sqlite3
from pathlib import Path

import pytest
from typer.testing import CliRunner

from mtpanel.cli import app as root_app
from mtpanel.cli_cmds import admin as admin_cmd
from mtpanel.config import SessionPolicy
from mtpanel.db.engine import make_engine, make_sessionmaker, write_tx
from mtpanel.domain import auth
from tests.unit.test_web_harness import fast_argon2  # noqa: F401  (autouse fixture)

runner = CliRunner()
PASSWORD = "correct horse battery staple"
NEW_PASSWORD = "an entirely different passphrase"


def invoke(db: Path, *args: str, input_text: str | None = None) -> tuple[int, str]:
    result = runner.invoke(admin_cmd.app, [*args, "--db", str(db)], input=input_text)
    return result.exit_code, result.output


def create(db: Path, name: str = "alice", password: str = PASSWORD) -> None:
    code, output = invoke(db, "create", name, "--password-stdin", input_text=password + "\n")
    assert code == 0, output


def rows(db: Path, sql: str, *params: object) -> list[tuple[object, ...]]:
    conn = sqlite3.connect(db)
    try:
        return list(conn.execute(sql, params))
    finally:
        conn.close()


def make_session(db: Path, admin_name: str = "alice", ip: str = "203.0.113.5") -> str:
    async def go() -> str:
        engine = make_engine(db)
        try:
            async with write_tx(make_sessionmaker(engine)) as s:
                admin = await auth.get_admin_by_username(s, admin_name)
                assert admin is not None
                new = await auth.create_session(
                    s,
                    admin_id=admin.id,
                    ip=ip,
                    user_agent=None,
                    now=1_800_000_000,
                    policy=SessionPolicy(),
                )
                return new.id_hash
        finally:
            await engine.dispose()

    return asyncio.run(go())


def test_command_name_and_subcommands() -> None:
    assert admin_cmd.COMMAND_NAME == "admin"
    result = runner.invoke(admin_cmd.app, ["--help"])
    assert result.exit_code == 0
    for name in ("create", "set-password", "unlock", "list", "logout-all"):
        assert name in result.output


def test_the_group_is_discovered_by_the_root_cli() -> None:
    result = runner.invoke(root_app, ["admin", "--help"])
    assert result.exit_code == 0 and "create" in result.output


def test_there_is_no_way_to_pass_a_password_on_the_command_line(migrated_db_path: Path) -> None:
    for command in ("create", "set-password"):
        help_text = runner.invoke(admin_cmd.app, [command, "--help"]).output
        assert "--password-stdin" in help_text
        assert "--password " not in help_text and "--password\n" not in help_text
    code, output = invoke(migrated_db_path, "create", "alice", "--password", PASSWORD)
    assert code == 2  # no such option
    assert rows(migrated_db_path, "SELECT count(*) FROM admins") == [(0,)]
    assert PASSWORD not in output or "No such option" in output


# --- create -------------------------------------------------------------------------------------


def test_create_from_stdin(migrated_db_path: Path) -> None:
    code, output = invoke(
        migrated_db_path, "create", "Alice", "--password-stdin", input_text=PASSWORD + "\n"
    )
    assert code == 0, output
    assert "created administrator alice" in output
    assert PASSWORD not in output
    ((name, stored),) = rows(migrated_db_path, "SELECT username, password_hash FROM admins")
    assert name == "alice"
    assert isinstance(stored, str) and stored.startswith("$argon2id$") and PASSWORD not in stored
    audit = rows(migrated_db_path, "SELECT actor, action, summary, diff_json FROM audit_log")
    assert [(a, b) for a, b, _, _ in audit] == [("cli", "admin.create")]
    assert PASSWORD not in "".join(str(x) for row in audit for x in row)


def test_create_from_an_interactive_prompt_asks_twice_without_echo(migrated_db_path: Path) -> None:
    code, output = invoke(
        migrated_db_path, "create", "alice", input_text=f"{PASSWORD}\n{PASSWORD}\n"
    )
    assert code == 0, output
    assert PASSWORD not in output  # hidden input is not echoed
    assert "Repeat for confirmation" in output
    assert rows(migrated_db_path, "SELECT count(*) FROM admins") == [(1,)]


def test_create_prompt_mismatch_creates_nothing(migrated_db_path: Path) -> None:
    code, _ = invoke(
        migrated_db_path,
        "create",
        "alice",
        input_text=f"{PASSWORD}\n{PASSWORD}x\n{PASSWORD}\n{PASSWORD}y\n",
    )
    assert code != 0
    assert rows(migrated_db_path, "SELECT count(*) FROM admins") == [(0,)]


@pytest.mark.parametrize("password", ["short", "x" * 11, " " * 20])
def test_create_enforces_the_minimum_length(migrated_db_path: Path, password: str) -> None:
    code, output = invoke(
        migrated_db_path, "create", "alice", "--password-stdin", input_text=password + "\n"
    )
    assert code == 1
    assert "at least 12 characters" in output
    assert rows(migrated_db_path, "SELECT count(*) FROM admins") == [(0,)]


def test_create_rejects_empty_stdin_bad_names_and_duplicates(migrated_db_path: Path) -> None:
    code, output = invoke(migrated_db_path, "create", "alice", "--password-stdin", input_text="")
    assert code == 1 and "no password on stdin" in output
    code, output = invoke(
        migrated_db_path, "create", "bad name!", "--password-stdin", input_text=PASSWORD + "\n"
    )
    assert code == 1 and "invalid administrator name" in output
    create(migrated_db_path)
    code, output = invoke(
        migrated_db_path, "create", "ALICE", "--password-stdin", input_text=PASSWORD + "\n"
    )
    assert code == 1 and "already exists" in output
    assert rows(migrated_db_path, "SELECT count(*) FROM admins") == [(1,)]


def test_stdin_password_keeps_inner_and_trailing_spaces_but_not_the_newline(
    migrated_db_path: Path,
) -> None:
    spaced = "  spaces inside and out  "
    code, output = invoke(
        migrated_db_path, "create", "alice", "--password-stdin", input_text=spaced + "\r\n"
    )
    assert code == 0, output
    ((stored,),) = rows(migrated_db_path, "SELECT password_hash FROM admins")
    assert asyncio.run(auth.verify_password(str(stored), spaced))
    assert not asyncio.run(auth.verify_password(str(stored), spaced.strip()))


def test_missing_database_is_a_clean_error(tmp_path: Path) -> None:
    code, output = invoke(tmp_path / "missing.db", "list")
    assert code == 1
    assert "database error" in output and "Traceback" not in output


def test_missing_settings_without_db_option_is_a_clean_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("MTPANEL_CONFIG", str(tmp_path / "nope.toml"))
    result = runner.invoke(admin_cmd.app, ["list"])
    assert result.exit_code == 1
    assert "cannot load the panel settings" in result.output


# --- set-password -------------------------------------------------------------------------------


def test_set_password_changes_it_and_revokes_all_sessions(migrated_db_path: Path) -> None:
    create(migrated_db_path)
    make_session(migrated_db_path)
    make_session(migrated_db_path, ip="203.0.113.6")
    code, output = invoke(
        migrated_db_path,
        "set-password",
        "Alice",
        "--password-stdin",
        input_text=NEW_PASSWORD + "\n",
    )
    assert code == 0, output
    assert "2 session(s) revoked" in output and NEW_PASSWORD not in output
    ((stored,),) = rows(migrated_db_path, "SELECT password_hash FROM admins")
    assert asyncio.run(auth.verify_password(str(stored), NEW_PASSWORD))
    assert not asyncio.run(auth.verify_password(str(stored), PASSWORD))
    assert rows(
        migrated_db_path, "SELECT count(*) FROM admin_sessions WHERE revoked_at IS NULL"
    ) == [(0,)]
    actions = [r[0] for r in rows(migrated_db_path, "SELECT action FROM audit_log ORDER BY id")]
    assert actions == ["admin.create", "auth.password_changed"]


def test_set_password_failures(migrated_db_path: Path) -> None:
    code, output = invoke(
        migrated_db_path,
        "set-password",
        "ghost",
        "--password-stdin",
        input_text=NEW_PASSWORD + "\n",
    )
    assert code == 1 and "no administrator" in output
    create(migrated_db_path)
    code, output = invoke(
        migrated_db_path, "set-password", "alice", "--password-stdin", input_text="short\n"
    )
    assert code == 1 and "at least 12" in output
    ((stored,),) = rows(migrated_db_path, "SELECT password_hash FROM admins")
    assert asyncio.run(auth.verify_password(str(stored), PASSWORD))  # unchanged


# --- unlock -------------------------------------------------------------------------------------


def seed_failures(db: Path) -> None:
    conn = sqlite3.connect(db)
    try:
        conn.execute("UPDATE admins SET locked_until = 4102444800 WHERE username = 'alice'")
        for i in range(6):
            conn.execute(
                "INSERT INTO login_attempts (at, ip, username, success) "
                "VALUES (?, '203.0.113.5', 'alice', 0)",
                (1_800_000_000 + i,),
            )
        conn.execute(
            "INSERT INTO login_attempts (at, ip, username, success) "
            "VALUES (1800000100, '203.0.113.5', 'alice', 1)"
        )
        conn.commit()
    finally:
        conn.close()


def test_unlock_clears_account_lock_and_ip_blocks(migrated_db_path: Path) -> None:
    create(migrated_db_path)
    seed_failures(migrated_db_path)
    code, output = invoke(migrated_db_path, "unlock")
    assert code == 0, output
    assert "unlocked 1 account(s); cleared 6 failed attempt(s)" in output
    assert rows(migrated_db_path, "SELECT locked_until FROM admins") == [(None,)]
    assert rows(migrated_db_path, "SELECT count(*) FROM login_attempts WHERE success = 0") == [(0,)]
    assert rows(migrated_db_path, "SELECT count(*) FROM login_attempts WHERE success = 1") == [(1,)]
    assert ("cli", "auth.unlock") in [
        (r[0], r[1]) for r in rows(migrated_db_path, "SELECT actor, action FROM audit_log")
    ]


def test_unlock_a_single_account_or_ip(migrated_db_path: Path) -> None:
    create(migrated_db_path)
    create(migrated_db_path, "bob")
    seed_failures(migrated_db_path)
    conn = sqlite3.connect(migrated_db_path)
    conn.execute("UPDATE admins SET locked_until = 4102444800")
    conn.execute(
        "INSERT INTO login_attempts (at, ip, username, success) "
        "VALUES (1800000200, '203.0.113.9', NULL, 0)"
    )
    conn.commit()
    conn.close()
    code, output = invoke(migrated_db_path, "unlock", "bob")
    assert code == 0 and "unlocked 1 account(s); cleared 0" in output
    assert rows(migrated_db_path, "SELECT username FROM admins WHERE locked_until IS NOT NULL") == [
        ("alice",)
    ]
    code, output = invoke(migrated_db_path, "unlock", "--ip", "203.0.113.9")
    assert code == 0 and "unlocked 0 account(s); cleared 1" in output
    assert rows(migrated_db_path, "SELECT count(*) FROM login_attempts WHERE success = 0") == [(6,)]


@pytest.mark.parametrize("spelling", ["::ffff:203.0.113.9", " ::FFFF:cb00:7109 ", "203.0.113.9"])
def test_unlock_ip_accepts_the_spellings_the_web_layer_normalises(
    migrated_db_path: Path, spelling: str
) -> None:
    """The web layer stores IPv4-mapped IPv6 addresses as IPv4: ``--ip`` must find those rows."""
    create(migrated_db_path)
    conn = sqlite3.connect(migrated_db_path)
    conn.execute(
        "INSERT INTO login_attempts (at, ip, username, success) "
        "VALUES (1800000200, '203.0.113.9', NULL, 0)"
    )
    conn.execute(
        "INSERT INTO login_attempts (at, ip, username, success) "
        "VALUES (1800000201, '203.0.113.10', NULL, 0)"
    )
    conn.commit()
    conn.close()
    code, output = invoke(migrated_db_path, "unlock", "--ip", spelling)
    assert code == 0 and "cleared 1 failed" in output, output
    assert rows(migrated_db_path, "SELECT ip FROM login_attempts") == [("203.0.113.10",)]


def test_unlock_rejects_a_malformed_ip(migrated_db_path: Path) -> None:
    code, output = invoke(migrated_db_path, "unlock", "--ip", "not-an-ip")
    assert code == 2 and "not an IP address" in output


# --- list / logout-all --------------------------------------------------------------------------


def test_list_shows_admins_without_secrets(migrated_db_path: Path) -> None:
    code, output = invoke(migrated_db_path, "list")
    assert code == 0 and "no administrators" in output
    create(migrated_db_path)
    create(migrated_db_path, "bob")
    seed_failures(migrated_db_path)
    conn = sqlite3.connect(migrated_db_path)
    conn.execute(
        "UPDATE admins SET last_login_at = 1800000000, last_login_ip = '203.0.113.5' "
        "WHERE username = 'alice'"
    )
    conn.commit()
    conn.close()
    make_session(migrated_db_path)
    code, output = invoke(migrated_db_path, "list")
    assert code == 0, output
    lines = output.strip().splitlines()
    assert lines[0].split()[:2] == ["ID", "USERNAME"]
    alice = next(line for line in lines if " alice " in line)
    bob = next(line for line in lines if " bob " in line)
    assert "2027-01-15T08:00:00Z" in alice and "203.0.113.5" in alice and "yes" in alice
    assert bob.split()[-2:] == ["no", "0"]
    assert "argon2" not in output


def test_logout_all_one_admin_or_everybody(migrated_db_path: Path) -> None:
    create(migrated_db_path)
    create(migrated_db_path, "bob")
    make_session(migrated_db_path, "alice")
    make_session(migrated_db_path, "alice", ip="203.0.113.6")
    make_session(migrated_db_path, "bob")
    code, output = invoke(migrated_db_path, "logout-all", "alice")
    assert code == 0 and "revoked 2 session(s)" in output
    assert rows(
        migrated_db_path, "SELECT count(*) FROM admin_sessions WHERE revoked_at IS NULL"
    ) == [(1,)]
    code, output = invoke(migrated_db_path, "logout-all")
    assert code == 0 and "revoked 1 session(s)" in output
    assert rows(
        migrated_db_path, "SELECT count(*) FROM admin_sessions WHERE revoked_at IS NULL"
    ) == [(0,)]
    code, output = invoke(migrated_db_path, "logout-all", "ghost")
    assert code == 1 and "no administrator" in output
    actions = [
        r[0]
        for r in rows(
            migrated_db_path, "SELECT action FROM audit_log WHERE action = 'auth.logout_all'"
        )
    ]
    assert len(actions) == 3  # alice, then alice + bob


def test_commands_never_print_hashes_or_passwords(migrated_db_path: Path) -> None:
    outputs = []
    create(migrated_db_path)
    outputs.append(invoke(migrated_db_path, "list")[1])
    outputs.append(
        invoke(
            migrated_db_path,
            "set-password",
            "alice",
            "--password-stdin",
            input_text=NEW_PASSWORD + "\n",
        )[1]
    )
    outputs.append(invoke(migrated_db_path, "unlock")[1])
    outputs.append(invoke(migrated_db_path, "logout-all")[1])
    blob = "\n".join(outputs)
    assert PASSWORD not in blob and NEW_PASSWORD not in blob and "$argon2" not in blob
