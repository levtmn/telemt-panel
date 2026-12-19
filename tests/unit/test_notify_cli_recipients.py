"""``set-chat-id`` and ``set-admin-email``: validate, print the mtpanel.toml lines, edit nothing."""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest

from mtpanel.config import Settings
from mtpanel.domain.outbox import AdminRecipients
from tests.unit.test_notify_cli_support import CHAT_ID, CliEnv, make_cli_env


@pytest.fixture
def cli_env(tmp_path: Path, migrated_db_path: Path, monkeypatch: pytest.MonkeyPatch) -> CliEnv:
    return make_cli_env(tmp_path, migrated_db_path, monkeypatch)


def toml_block(stdout: str) -> str:
    """The TOML fragment the command printed (from the first ``[`` line to the blank line)."""
    lines = stdout.splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith("["))
    end = next((i for i in range(start, len(lines)) if lines[i] == ""), len(lines))
    return "\n".join(lines[start:end])


# ---------------------------------------------------------------------------------------------
# set-chat-id
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize("value", ["555000111", "-1001234567890", "7", " 42 "])
def test_set_chat_id_prints_lines_that_the_worker_would_read_back(
    cli_env: CliEnv, value: str
) -> None:
    result = cli_env.invoke("set-chat-id", "--", value)
    assert result.exit_code == 0
    block = toml_block(result.stdout)
    data = tomllib.loads(block)
    assert data == {"telegram": {"admin_chat_id": int(value)}}
    # the very text, loaded as the worker's configuration, yields the recipient the worker uses
    settings = Settings.model_validate({"env": "dev", **data})
    assert AdminRecipients.from_settings(settings).telegram_chat_id == str(int(value))
    assert "not stored in the database" in result.stdout
    assert "restart" in result.stdout


def test_set_chat_id_changes_nothing(cli_env: CliEnv) -> None:
    config_before = cli_env.config_path.read_bytes()
    db_before = cli_env.db_bytes()
    assert cli_env.invoke("set-chat-id", "555000111").exit_code == 0
    assert cli_env.config_path.read_bytes() == config_before  # the file is never edited
    assert cli_env.db_bytes() == db_before  # nor the database
    assert cli_env.audit() == []
    assert cli_env.query("SELECT COUNT(*) FROM settings WHERE key LIKE '%chat%'") == [(0,)]


def test_set_chat_id_says_when_the_file_already_has_the_value(cli_env: CliEnv) -> None:
    same = cli_env.invoke("set-chat-id", str(CHAT_ID))
    assert "already has this value" in same.stdout
    other = cli_env.invoke("set-chat-id", "555000111")
    assert "already has this value" not in other.stdout


@pytest.mark.parametrize("value", ["", "0", "abc", "1.5", "@channel", "+5", "9" * 17, "12 34"])
def test_set_chat_id_refuses_a_bad_id(cli_env: CliEnv, value: str) -> None:
    result = cli_env.invoke("set-chat-id", "--", value)
    assert result.exit_code == 2
    assert result.stderr.startswith("error: ")
    assert result.stdout == ""


def test_set_chat_id_works_without_a_config_file(
    cli_env: CliEnv, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("MTPANEL_CONFIG", str(tmp_path / "missing.toml"))
    result = cli_env.invoke("set-chat-id", "555000111")
    assert result.exit_code == 0
    assert tomllib.loads(toml_block(result.stdout)) == {"telegram": {"admin_chat_id": 555000111}}


# ---------------------------------------------------------------------------------------------
# set-admin-email
# ---------------------------------------------------------------------------------------------


def test_set_admin_email_appends_to_the_existing_recipients(cli_env: CliEnv) -> None:
    result = cli_env.invoke("set-admin-email", "ops@example.org")
    assert result.exit_code == 0
    data = tomllib.loads(toml_block(result.stdout))
    assert data == {"smtp": {"admin_to": ["admin@example.org", "ops@example.org"]}}
    settings = Settings.model_validate({"env": "dev", **data})
    assert AdminRecipients.from_settings(settings).emails == (
        "admin@example.org",
        "ops@example.org",
    )
    assert "not stored in the database" in result.stdout
    assert "restart" in result.stdout


def test_set_admin_email_is_idempotent(cli_env: CliEnv) -> None:
    result = cli_env.invoke("set-admin-email", "admin@example.org")
    assert result.exit_code == 0
    assert tomllib.loads(toml_block(result.stdout)) == {"smtp": {"admin_to": ["admin@example.org"]}}
    assert "already lists this address" in result.stdout


def test_set_admin_email_with_no_recipients_yet(cli_env: CliEnv) -> None:
    cli_env.reconfigure(admin_to=())
    result = cli_env.invoke("set-admin-email", "  first@example.org  ")
    assert result.exit_code == 0
    assert tomllib.loads(toml_block(result.stdout)) == {"smtp": {"admin_to": ["first@example.org"]}}
    assert "already lists" not in result.stdout


def test_set_admin_email_changes_nothing(cli_env: CliEnv) -> None:
    config_before = cli_env.config_path.read_bytes()
    db_before = cli_env.db_bytes()
    assert cli_env.invoke("set-admin-email", "ops@example.org").exit_code == 0
    assert cli_env.config_path.read_bytes() == config_before
    assert cli_env.db_bytes() == db_before
    assert cli_env.audit() == []


@pytest.mark.parametrize(
    "value",
    [
        "",
        "plain",
        "a b@example.org",
        "a@example.org,b@example.org",
        "Name <a@example.org>",
        "a@example.org\nBcc: x@y.z",
        "ü@example.org",
        "a..b@example.org",
    ],
)
def test_set_admin_email_refuses_a_bad_address(cli_env: CliEnv, value: str) -> None:
    result = cli_env.invoke("set-admin-email", value)
    assert result.exit_code == 2
    assert result.stderr.startswith("error: ")
    assert result.stdout == ""


def test_set_admin_email_without_a_config_prints_just_the_new_address(
    cli_env: CliEnv, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("MTPANEL_CONFIG", str(tmp_path / "missing.toml"))
    result = cli_env.invoke("set-admin-email", "ops@example.org")
    assert result.exit_code == 0
    assert tomllib.loads(toml_block(result.stdout)) == {"smtp": {"admin_to": ["ops@example.org"]}}


def test_set_admin_email_uses_the_config_option(cli_env: CliEnv, tmp_path: Path) -> None:
    from tests.unit.test_notify_cli_support import write_config

    other = tmp_path / "other.toml"
    write_config(other, tmp_path, admin_to=("x@example.org",))
    result = cli_env.invoke("set-admin-email", "ops@example.org", "--config", str(other))
    assert tomllib.loads(toml_block(result.stdout)) == {
        "smtp": {"admin_to": ["x@example.org", "ops@example.org"]}
    }
