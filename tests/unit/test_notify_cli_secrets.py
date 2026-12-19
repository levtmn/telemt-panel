"""``set-telegram-token`` / ``set-smtp-password`` / ``clear-*``: sealing, audit, input, leaks."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest

from mtpanel.cli_cmds import notify as notify_cli
from mtpanel.crypto import CryptoError, SecretBox
from mtpanel.worker.notify import BOT_TOKEN_KEY, SMTP_PASSWORD_KEY, ChannelConfig, SenderLoop
from tests.unit.test_notify_cli_support import (
    MASTER_KEY,
    OTHER_KEY,
    SMTP_PASSWORD,
    TOKEN,
    CliEnv,
    all_output,
    assert_no_secrets,
    make_cli_env,
)

SET_TOKEN = "set-telegram-token"
SET_PASSWORD = "set-smtp-password"


@pytest.fixture
def cli_env(tmp_path: Path, migrated_db_path: Path, monkeypatch: pytest.MonkeyPatch) -> CliEnv:
    return make_cli_env(tmp_path, migrated_db_path, monkeypatch)


CASES = [
    pytest.param(SET_TOKEN, BOT_TOKEN_KEY, TOKEN, "clear-telegram-token", id="telegram"),
    pytest.param(SET_PASSWORD, SMTP_PASSWORD_KEY, SMTP_PASSWORD, "clear-smtp-password", id="smtp"),
]

# ---------------------------------------------------------------------------------------------
# Storing
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(("command", "key", "secret", "_clear"), CASES)
def test_stdin_value_is_sealed_with_the_workers_context(
    cli_env: CliEnv, command: str, key: str, secret: str, _clear: str
) -> None:
    result = cli_env.invoke(command, "--stdin", input=secret + "\n")
    assert result.exit_code == 0
    assert result.stdout == "stored\n"
    assert result.stderr == ""
    row = cli_env.setting(key)
    assert row is not None
    blob, value_json, updated_by = row
    assert blob is not None
    assert value_json is None
    assert updated_by == "cli"
    box = SecretBox(MASTER_KEY)
    assert box.open_str(blob, f"settings:{key}") == secret  # exactly what SenderLoop opens
    with pytest.raises(CryptoError):
        box.open_str(blob, "settings:other.key")  # bound to its own setting
    with pytest.raises(CryptoError):
        SecretBox(OTHER_KEY).open_str(blob, f"settings:{key}")


@pytest.mark.parametrize(("command", "key", "secret", "_clear"), CASES)
def test_the_plain_secret_exists_nowhere_in_the_database(
    cli_env: CliEnv, command: str, key: str, secret: str, _clear: str
) -> None:
    assert cli_env.invoke(command, "--stdin", input=secret + "\n").exit_code == 0
    data = cli_env.db_bytes()
    assert secret.encode() not in data
    assert secret.split(":", 1)[-1].encode() not in data
    rows = cli_env.query("SELECT * FROM audit_log")
    assert secret not in repr(rows)
    assert secret not in repr(cli_env.query("SELECT * FROM settings"))


@pytest.mark.parametrize(("command", "key", "secret", "_clear"), CASES)
def test_one_audit_row_without_the_value(
    cli_env: CliEnv, command: str, key: str, secret: str, _clear: str
) -> None:
    assert cli_env.invoke(command, "--stdin", input=secret + "\n").exit_code == 0
    rows = cli_env.audit()
    assert len(rows) == 1
    actor, action, entity_type, entity_id, summary, diff_json = rows[0]
    assert (actor, action, entity_type, entity_id) == ("cli", "notify.secret_set", "setting", None)
    assert summary is not None
    assert summary.startswith("Сохранён секрет")
    diff = json.loads(diff_json)
    assert diff == {"name": key, "op": "set", "replaced": False}
    assert secret not in (summary or "") + diff_json


@pytest.mark.parametrize(("command", "key", "secret", "_clear"), CASES)
def test_replacing_a_secret_says_so_and_changes_the_blob(
    cli_env: CliEnv, command: str, key: str, secret: str, _clear: str
) -> None:
    assert cli_env.invoke(command, "--stdin", input=secret + "\n").exit_code == 0
    first = cli_env.setting(key)
    assert first is not None
    import sqlite3

    con = sqlite3.connect(cli_env.db_path)
    con.execute(
        "UPDATE settings SET updated_by = 'someone-else', updated_at = 1 WHERE key = ?", (key,)
    )
    con.commit()
    con.close()
    assert cli_env.invoke(command, "--stdin", input=secret + "\n").exit_code == 0
    second = cli_env.setting(key)
    assert second is not None
    assert second[0] != first[0]  # a fresh nonce: the worker rebuilds its channels
    assert second[2] == "cli"  # the replacement is attributed to the CLI again
    assert cli_env.query("SELECT updated_at FROM settings WHERE key = ?", (key,)) != [(1,)]
    assert len(cli_env.query("SELECT 1 FROM settings WHERE key = ?", (key,))) == 1
    diffs = [json.loads(row[5]) for row in cli_env.audit()]
    assert [d["replaced"] for d in diffs] == [False, True]


def test_the_two_secrets_are_independent(cli_env: CliEnv) -> None:
    assert cli_env.invoke(SET_TOKEN, "--stdin", input=TOKEN + "\n").exit_code == 0
    assert cli_env.invoke(SET_PASSWORD, "--stdin", input=SMTP_PASSWORD + "\n").exit_code == 0
    assert cli_env.invoke("clear-smtp-password").exit_code == 0
    assert cli_env.setting(BOT_TOKEN_KEY) is not None
    assert cli_env.setting(SMTP_PASSWORD_KEY) is None


def test_the_worker_reads_what_the_cli_wrote(cli_env: CliEnv) -> None:
    """Interoperability: SenderLoop decrypts the blobs the CLI stored."""
    import asyncio

    from mtpanel.db.engine import make_engine, make_sessionmaker
    from mtpanel.domain.outbox import AdminRecipients
    from mtpanel.timeutil import FakeClock

    assert cli_env.invoke(SET_TOKEN, "--stdin", input=TOKEN + "\n").exit_code == 0
    assert cli_env.invoke(SET_PASSWORD, "--stdin", input=SMTP_PASSWORD + "\n").exit_code == 0
    seen: list[ChannelConfig] = []

    def factory(config: ChannelConfig) -> dict[str, object]:
        seen.append(config)
        return {}

    async def run() -> None:
        engine = make_engine(cli_env.db_path)
        try:
            loop = SenderLoop(
                make_sessionmaker(engine),
                FakeClock(1_790_000_000),
                lambda: AdminRecipients(),
                secret_box=SecretBox(MASTER_KEY),
                channels_factory=factory,  # type: ignore[arg-type]
            )
            await loop.channels()
        finally:
            await engine.dispose()

    asyncio.run(run())
    assert len(seen) == 1
    assert seen[0].bot_token == TOKEN
    assert seen[0].smtp_password == SMTP_PASSWORD


# ---------------------------------------------------------------------------------------------
# Input: stdin and the hidden prompt
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(("command", "key", "secret", "_clear"), CASES)
@pytest.mark.parametrize("ending", ["\n", "\r\n", ""])
def test_one_line_ending_is_stripped_and_nothing_else(
    cli_env: CliEnv, command: str, key: str, secret: str, _clear: str, ending: str
) -> None:
    assert cli_env.invoke(command, "--stdin", input=secret + ending).exit_code == 0
    row = cli_env.setting(key)
    assert row is not None
    assert row[0] is not None
    assert SecretBox(MASTER_KEY).open_str(row[0], f"settings:{key}") == secret


@pytest.mark.parametrize(("command", "key", "secret", "_clear"), CASES)
def test_only_the_first_stdin_line_is_used(
    cli_env: CliEnv, command: str, key: str, secret: str, _clear: str
) -> None:
    assert cli_env.invoke(command, "--stdin", input=f"{secret}\nsecond line\n").exit_code == 0
    row = cli_env.setting(key)
    assert row is not None
    assert row[0] is not None
    assert SecretBox(MASTER_KEY).open_str(row[0], f"settings:{key}") == secret


@pytest.mark.parametrize(("command", "key", "secret", "_clear"), CASES)
@pytest.mark.parametrize("stdin", ["", "\n", "\r\n"])
def test_empty_stdin_is_a_usage_error(
    cli_env: CliEnv, command: str, key: str, secret: str, _clear: str, stdin: str
) -> None:
    result = cli_env.invoke(command, "--stdin", input=stdin)
    assert result.exit_code == 2
    assert "on stdin" in result.stderr
    assert cli_env.setting(key) is None
    assert cli_env.audit() == []


@pytest.mark.parametrize(("command", "key", "secret", "_clear"), CASES)
def test_an_overlong_stdin_line_is_refused(
    cli_env: CliEnv, command: str, key: str, secret: str, _clear: str
) -> None:
    result = cli_env.invoke(command, "--stdin", input="9" * (notify_cli.MAX_SECRET_CHARS + 50))
    assert result.exit_code == 2
    assert "too long" in result.stderr
    assert cli_env.setting(key) is None


def test_the_longest_accepted_stdin_line_is_the_limit(cli_env: CliEnv) -> None:
    longest = "p" * 256  # the password limit
    assert cli_env.invoke(SET_PASSWORD, "--stdin", input=longest + "\n").exit_code == 0
    too_long = "p" * 257
    result = cli_env.invoke(SET_PASSWORD, "--stdin", input=too_long + "\n")
    assert result.exit_code == 2
    assert "longer than 256" in result.stderr


def test_the_token_is_read_from_a_hidden_prompt_and_never_echoed(cli_env: CliEnv) -> None:
    result = cli_env.invoke(SET_TOKEN, input=TOKEN + "\n")
    assert result.exit_code == 0
    assert "Bot token" in result.stdout
    assert result.stdout.rstrip().endswith("stored")
    assert_no_secrets(all_output(result))
    assert cli_env.setting(BOT_TOKEN_KEY) is not None


def test_the_smtp_password_prompt_asks_twice(cli_env: CliEnv) -> None:
    result = cli_env.invoke(SET_PASSWORD, input=f"{SMTP_PASSWORD}\n{SMTP_PASSWORD}\n")
    assert result.exit_code == 0
    assert "SMTP password" in result.stdout
    assert "Repeat for confirmation" in result.stdout
    assert_no_secrets(all_output(result))
    row = cli_env.setting(SMTP_PASSWORD_KEY)
    assert row is not None
    assert row[0] is not None
    assert SecretBox(MASTER_KEY).open_str(row[0], "settings:smtp.password") == SMTP_PASSWORD


def test_a_mismatched_confirmation_stores_nothing(cli_env: CliEnv) -> None:
    result = cli_env.invoke(SET_PASSWORD, input=f"{SMTP_PASSWORD}\nsomething-else-entirely\n")
    assert result.exit_code != 0
    assert cli_env.setting(SMTP_PASSWORD_KEY) is None
    assert cli_env.audit() == []
    assert_no_secrets(all_output(result))


def test_a_prompt_with_no_input_aborts_cleanly(cli_env: CliEnv) -> None:
    result = cli_env.invoke(SET_TOKEN, input="")
    assert result.exit_code != 0
    assert cli_env.setting(BOT_TOKEN_KEY) is None


# ---------------------------------------------------------------------------------------------
# Rejected values
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("command", "key", "bad"),
    [
        (SET_TOKEN, BOT_TOKEN_KEY, "not-a-token"),
        (SET_TOKEN, BOT_TOKEN_KEY, TOKEN + " "),
        (SET_TOKEN, BOT_TOKEN_KEY, " " + TOKEN),
        (SET_TOKEN, BOT_TOKEN_KEY, TOKEN[:-9]),  # the secret part is one character short
        (SET_TOKEN, BOT_TOKEN_KEY, TOKEN[:12] + "\t" + TOKEN[12:]),
        (SET_TOKEN, BOT_TOKEN_KEY, "bot" + TOKEN),
        (SET_PASSWORD, SMTP_PASSWORD_KEY, " " + SMTP_PASSWORD),
        (SET_PASSWORD, SMTP_PASSWORD_KEY, SMTP_PASSWORD + " "),
        (SET_PASSWORD, SMTP_PASSWORD_KEY, "pw\x00pw"),
        (SET_PASSWORD, SMTP_PASSWORD_KEY, "pw\x1bpw"),
    ],
)
def test_a_value_of_the_wrong_shape_is_refused_and_not_echoed(
    cli_env: CliEnv, command: str, key: str, bad: str
) -> None:
    result = cli_env.invoke(command, "--stdin", input=bad + "\n")
    assert result.exit_code == 2
    assert result.stderr.startswith("error: ")
    out = all_output(result)
    assert bad.strip() not in out
    assert bad.strip()[:8] not in out
    assert cli_env.setting(key) is None
    assert cli_env.audit() == []


def test_a_rejected_value_does_not_replace_a_good_one(cli_env: CliEnv) -> None:
    assert cli_env.invoke(SET_TOKEN, "--stdin", input=TOKEN + "\n").exit_code == 0
    before = cli_env.setting(BOT_TOKEN_KEY)
    assert cli_env.invoke(SET_TOKEN, "--stdin", input="garbage\n").exit_code == 2
    assert cli_env.setting(BOT_TOKEN_KEY) == before
    assert len(cli_env.audit()) == 1


# ---------------------------------------------------------------------------------------------
# Clearing
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(("command", "key", "secret", "clear"), CASES)
def test_clear_removes_the_setting_and_audits(
    cli_env: CliEnv, command: str, key: str, secret: str, clear: str
) -> None:
    assert cli_env.invoke(command, "--stdin", input=secret + "\n").exit_code == 0
    result = cli_env.invoke(clear)
    assert result.exit_code == 0
    assert result.stdout == "cleared\n"
    assert cli_env.setting(key) is None
    rows = cli_env.audit()
    assert [r[1] for r in rows] == ["notify.secret_set", "notify.secret_clear"]
    assert json.loads(rows[1][5]) == {"name": key, "op": "clear"}
    assert rows[1][2] == "setting"
    assert secret.encode() not in cli_env.db_bytes()


@pytest.mark.parametrize(("command", "key", "secret", "clear"), CASES)
def test_clearing_nothing_is_not_an_error_and_not_audited(
    cli_env: CliEnv, command: str, key: str, secret: str, clear: str
) -> None:
    result = cli_env.invoke(clear)
    assert result.exit_code == 0
    assert result.stdout == "nothing to clear\n"
    assert cli_env.audit() == []


def test_clear_does_not_need_the_master_key(
    cli_env: CliEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert cli_env.invoke(SET_TOKEN, "--stdin", input=TOKEN + "\n").exit_code == 0
    monkeypatch.delenv("MTPANEL_MASTER_KEY_FILE")
    assert cli_env.invoke("clear-telegram-token").exit_code == 0
    assert cli_env.setting(BOT_TOKEN_KEY) is None


# ---------------------------------------------------------------------------------------------
# Failure paths
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(("command", "key", "secret", "_clear"), CASES)
def test_no_master_key_means_nothing_is_stored(
    cli_env: CliEnv,
    monkeypatch: pytest.MonkeyPatch,
    command: str,
    key: str,
    secret: str,
    _clear: str,
) -> None:
    monkeypatch.delenv("MTPANEL_MASTER_KEY_FILE")
    result = cli_env.invoke(command, "--stdin", input=secret + "\n")
    assert result.exit_code == 1
    assert "master key" in result.stderr
    assert cli_env.setting(key) is None
    assert cli_env.audit() == []
    assert_no_secrets(all_output(result))


def test_a_master_key_of_the_wrong_size_is_refused(cli_env: CliEnv) -> None:
    cli_env.key_path.write_bytes(b"short")
    result = cli_env.invoke(SET_TOKEN, "--stdin", input=TOKEN + "\n")
    assert result.exit_code == 1
    assert "master key" in result.stderr
    assert cli_env.setting(BOT_TOKEN_KEY) is None


def test_the_database_override_works_without_a_config_file(
    cli_env: CliEnv, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("MTPANEL_CONFIG", str(tmp_path / "missing.toml"))
    result = cli_env.invoke(SET_TOKEN, "--stdin", "--db", str(cli_env.db_path), input=TOKEN + "\n")
    assert result.exit_code == 0
    assert cli_env.setting(BOT_TOKEN_KEY) is not None


def test_a_database_that_does_not_exist_is_a_clean_error(cli_env: CliEnv, tmp_path: Path) -> None:
    result = cli_env.invoke(
        SET_TOKEN, "--stdin", "--db", str(tmp_path / "absent.db"), input=TOKEN + "\n"
    )
    assert result.exit_code == 1
    assert "database error" in result.stderr
    assert_no_secrets(all_output(result))


def test_a_failed_write_rolls_back_the_secret_and_the_audit_row(
    cli_env: CliEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def explode(*args: object, **kwargs: object) -> None:
        raise RuntimeError(f"audit exploded while storing {TOKEN}")

    monkeypatch.setattr(notify_cli.audit, "record", explode)
    result = cli_env.invoke(SET_TOKEN, "--stdin", input=TOKEN + "\n")
    assert result.exit_code == 1
    assert cli_env.setting(BOT_TOKEN_KEY) is None  # one transaction: no secret without its audit
    assert_no_secrets(all_output(result))


def test_an_unexpected_exception_shows_only_its_class(
    cli_env: CliEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    def explode(*args: object, **kwargs: object) -> None:
        raise ZeroDivisionError(f"boom {TOKEN} {SMTP_PASSWORD}")

    monkeypatch.setattr(notify_cli, "_store_secret", explode)
    result = cli_env.invoke(SET_TOKEN, "--stdin", input=TOKEN + "\n")
    assert result.exit_code == 1
    assert "unexpected error (ZeroDivisionError)" in result.stderr
    assert "Traceback" not in all_output(result)
    assert_no_secrets(all_output(result))


# ---------------------------------------------------------------------------------------------
# Nothing leaks: output, logs
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(("command", "key", "secret", "clear"), CASES)
def test_no_stream_or_log_ever_contains_the_secret(
    cli_env: CliEnv,
    caplog: pytest.LogCaptureFixture,
    command: str,
    key: str,
    secret: str,
    clear: str,
) -> None:
    caplog.set_level(logging.DEBUG)
    outputs = [
        all_output(cli_env.invoke(command, "--stdin", input=secret + "\n")),
        all_output(cli_env.invoke("status")),
        all_output(cli_env.invoke(command, "--stdin", input="rejected value\n")),
        all_output(cli_env.invoke(clear)),
    ]
    assert_no_secrets(*outputs)
    # the database driver logs the statements; its parameters are the encrypted blob only
    logs = "\n".join(r.getMessage() for r in caplog.records)
    assert secret not in logs
