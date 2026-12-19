"""``mtpanel notify``: input validation, registration, root refusal, ``status``."""

from __future__ import annotations

import os
import string
from pathlib import Path

import pytest
import typer.main
from hypothesis import given, settings
from hypothesis import strategies as st

from mtpanel import cli
from mtpanel.channels.telegram import is_valid_token
from mtpanel.cli_cmds import notify as notify_cli
from mtpanel.cli_cmds.notify import (
    InputError,
    toml_string,
    validate_bot_token,
    validate_chat_id,
    validate_email,
    validate_smtp_password,
)
from mtpanel.crypto import SecretBox
from tests.unit.test_notify_cli_support import (
    DEADMAN_URL,
    MASTER_KEY,
    OTHER_KEY,
    SMTP_PASSWORD,
    TOKEN,
    CliEnv,
    all_output,
    assert_no_secrets,
    make_cli_env,
    runner,
    write_config,
)


@pytest.fixture
def cli_env(tmp_path: Path, migrated_db_path: Path, monkeypatch: pytest.MonkeyPatch) -> CliEnv:
    return make_cli_env(tmp_path, migrated_db_path, monkeypatch)


# ---------------------------------------------------------------------------------------------
# Bot token shape
# ---------------------------------------------------------------------------------------------


def token(digits: int = 9, secret: int = 35) -> str:
    return "1" * digits + ":" + "A" * secret


@pytest.mark.parametrize(
    "value",
    [
        TOKEN,
        "123456789:AAFakeTokenForTests_0123456789abcde",
        token(6, 30),
        token(15, 50),
        token(10, 35),
        "123456:" + "-" * 30,
        "123456:" + "_" * 30,
        "123456:" + "aZ09-_" * 6,
    ],
)
def test_valid_bot_tokens(value: str) -> None:
    assert validate_bot_token(value) == value
    assert is_valid_token(value)  # the sender accepts everything the CLI accepts


@pytest.mark.parametrize(
    "value",
    [
        "",
        "token",
        "123456789",
        "123456789:",
        ":AAFakeTokenForTests_0123456789abcde",
        token(5, 35),  # too few digits
        token(16, 35),  # too many digits
        token(9, 29),  # secret part one short
        token(9, 51),  # secret part one long
        "12345678a:" + "A" * 35,
        "١٢٣٤٥٦٧٨٩:" + "A" * 35,  # Arabic-Indic digits are not digits here
        "123456789:" + "A" * 34 + "!",
        "123456789:" + "A" * 34 + ".",
        "123456789:" + "A" * 34 + "/",
        "123456789:" + "A" * 34 + "?",
        "123456789:" + "A" * 34 + "#",
        "123456789:" + "A" * 34 + "é",
        "bot" + token(),
        "123456789:" + "A" * 17 + ":" + "A" * 17,
        " " + token(),
        token() + " ",
        token() + "\n",
        token() + "\r\n",
        "\t" + token(),
        token()[:10] + " " + token()[10:],
        token()[:10] + "\x00" + token()[10:],
        token()[:10] + "\x1b" + token()[10:],
        token()[:10] + "​" + token()[10:],  # zero-width space (format character)
        token()[:10] + " " + token()[10:],
        "https://api.telegram.org/bot" + token(),
    ],
)
def test_invalid_bot_tokens_are_refused_without_echo(value: str) -> None:
    with pytest.raises(InputError) as info:
        validate_bot_token(value)
    assert len(value.strip()) < 8 or value.strip() not in str(info.value)
    assert "AAAAAAAA" not in str(info.value)


@pytest.mark.parametrize(
    "value",
    [
        token() + " ",
        token()[:10] + "\t" + token()[10:],
        token()[:10] + "\u200b" + token()[10:],  # a format character is not whitespace
        token()[:10] + "\u2028" + token()[10:],
        token()[:10] + "\x00" + token()[10:],
    ],
)
def test_whitespace_and_control_characters_get_their_own_message(value: str) -> None:
    with pytest.raises(InputError, match="whitespace or control characters"):
        validate_bot_token(value)


def test_a_plain_shape_error_gets_the_shape_message() -> None:
    with pytest.raises(InputError, match="must look like <bot id>:<secret>"):
        validate_bot_token("123456789:short")


@pytest.mark.parametrize("value", [None, 5, b"1:2"])
def test_a_non_string_token_is_refused(value: object) -> None:
    with pytest.raises(InputError):
        validate_bot_token(value)  # type: ignore[arg-type]


@settings(derandomize=True, max_examples=300)
@given(st.text(alphabet=string.digits + ":" + string.ascii_letters + "_- \t\n.", max_size=80))
def test_every_accepted_token_is_acceptable_to_the_sender_and_has_no_whitespace(
    value: str,
) -> None:
    try:
        checked = validate_bot_token(value)
    except InputError:
        return
    assert checked == value
    assert is_valid_token(value)
    assert not any(ch.isspace() for ch in value)


@settings(derandomize=True, max_examples=200)
@given(
    st.integers(min_value=6, max_value=15),
    st.integers(min_value=30, max_value=50),
    st.text(alphabet=string.ascii_letters + string.digits + "_-", min_size=50, max_size=50),
)
def test_every_token_of_the_documented_shape_is_accepted(
    digits: int, secret_len: int, pool: str
) -> None:
    value = "7" * digits + ":" + pool[:secret_len]
    assert validate_bot_token(value) == value


# ---------------------------------------------------------------------------------------------
# SMTP password
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        "x",
        SMTP_PASSWORD,
        "abcd efgh ijkl mnop",  # app passwords are shown in groups
        "пароль-с-кириллицей",
        "p@ss:w0rd/with?symbols#and%quotes\"'",
        "a" * 256,
        "ключ 🔑",
    ],
)
def test_valid_smtp_passwords(value: str) -> None:
    assert validate_smtp_password(value) == value


@pytest.mark.parametrize(
    "value",
    [
        "",
        "a" * 257,
        " leading",
        "trailing ",
        "\tpw",
        "pw\n",
        "pw\r\n",
        "p\nw",
        "p\x00w",
        "p\x1bw",
        "p\x7fw",
        "p w",
        "p​w",
        " ",
        "   ",
    ],
)
def test_invalid_smtp_passwords_are_refused_without_echo(value: str) -> None:
    with pytest.raises(InputError) as info:
        validate_smtp_password(value)
    assert len(value.strip()) < 8 or value.strip() not in str(info.value)


def test_a_non_string_password_is_refused() -> None:
    with pytest.raises(InputError):
        validate_smtp_password(None)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------------------------
# Chat id and e-mail address
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("123456789", 123456789),
        ("-1001234567890", -1001234567890),
        ("1", 1),
        ("-1", -1),
        (" 42 ", 42),
        ("9" * 16, int("9" * 16)),
    ],
)
def test_valid_chat_ids(value: str, expected: int) -> None:
    assert validate_chat_id(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "",
        " ",
        "0",
        "-0",
        "00",
        "007",
        "+5",
        "--5",
        "1.5",
        "1e3",
        "abc",
        "@channel",
        "12 34",
        "١٢٣",
        "9" * 17,
        "-" + "9" * 17,
        "42\n",
        "\n42",
        "4​2",
    ],
)
def test_invalid_chat_ids(value: str) -> None:
    with pytest.raises(InputError):
        validate_chat_id(value)


@pytest.mark.parametrize(
    "value",
    [
        "admin@example.org",
        "a@b",
        "first.last+tag@sub.example.co.uk",
        "A_B-C%D@Example.ORG",
        "x" * 64 + "@example.org",
        "  padded@example.org  ",
        "root@localhost",
    ],
)
def test_valid_emails(value: str) -> None:
    assert validate_email(value) == value.strip()


@pytest.mark.parametrize(
    "value",
    [
        "",
        "plain",
        "@example.org",
        "a@",
        "a b@example.org",
        "a@exa mple.org",
        "a@@example.org",
        "a..b@example.org",
        "a@example..org",
        "a@-example.org",
        "a@example.org-",
        "x" * 65 + "@example.org",
        "ü@example.org",
        "a@exämple.org",
        "a@example.org\n",
        "a@example.org\r\nBcc: x@y.z",
        "a@example.org,b@example.org",
        "Name <a@example.org>",
        '"a"@example.org',
        "a@example.org\x00",
        "a@example.org ",
    ],
)
def test_invalid_emails(value: str) -> None:
    with pytest.raises(InputError):
        validate_email(value)


@pytest.mark.parametrize(
    "value",
    [
        "admin@example.org",
        "a@b",
        "a..b@example.org",
        "a b@example.org",
        "ü@example.org",
        "a@example.org\n",
        "a@example.org ",
        "  padded@example.org  ",
        "Name <a@example.org>",
        "x" * 65 + "@example.org",
        "a@-example.org",
        "a@example.org\x00",
        "",
    ],
)
async def test_the_cli_and_the_email_channel_agree_on_what_an_address_is(value: str) -> None:
    from mtpanel.channels import ChannelError
    from mtpanel.channels.email import send

    class Smtp:
        host = "smtp.example.org"
        port = 587
        starttls = True
        user = None
        from_addr = "panel@example.org"

    async def accept(*args: object, **kwargs: object) -> None:
        return None

    try:
        validate_email(value)
        cli_ok = True
    except InputError:
        cli_ok = False
    try:
        # a comma-separated list is a list for the channel; the CLI takes one address at a time
        await send(Smtp(), None, [value], "s", "b", smtp_send=accept)
        channel_ok = True
    except ChannelError:
        channel_ok = False
    assert cli_ok == channel_ok


def test_toml_strings_are_quoted_and_escaped() -> None:
    assert toml_string("a@example.org") == '"a@example.org"'
    assert toml_string('a"b') == '"a\\"b"'
    assert toml_string("a\\b") == '"a\\\\b"'


# ---------------------------------------------------------------------------------------------
# Registration and the shape of the commands
# ---------------------------------------------------------------------------------------------

COMMANDS = {
    "status",
    "set-telegram-token",
    "clear-telegram-token",
    "set-smtp-password",
    "clear-smtp-password",
    "set-chat-id",
    "set-admin-email",
    "set-admins",
    "test",
    "set-deadman-url",
    "clear-deadman-url",
    "announce",
}


def test_the_group_is_auto_registered_under_notify() -> None:
    result = runner.invoke(cli.app, ["notify", "--help"])
    assert result.exit_code == 0
    for name in COMMANDS:
        assert name in result.output
    assert notify_cli.COMMAND_NAME == "notify"


def test_the_group_has_exactly_the_documented_commands() -> None:
    group = typer.main.get_command(notify_cli.app)
    assert set(group.commands) == COMMANDS


@pytest.mark.parametrize("name", ["set-telegram-token", "set-smtp-password"])
def test_no_command_takes_a_secret_as_an_argument_or_option(name: str) -> None:
    group = typer.main.get_command(notify_cli.app)
    command = group.commands[name]
    arguments = [p for p in command.params if p.param_type_name == "argument"]
    assert arguments == []
    names = {o for p in command.params if p.param_type_name == "option" for o in p.opts}
    assert names == {"--stdin", "--db", "--config"}


def test_the_deadman_url_may_be_an_argument_but_has_a_warning_alternative() -> None:
    group = typer.main.get_command(notify_cli.app)
    command = group.commands["set-deadman-url"]
    assert [p.name for p in command.params if p.param_type_name == "argument"] == ["url"]
    assert any(
        o == "--stdin" for p in command.params if p.param_type_name == "option" for o in p.opts
    )


def test_every_command_runs_with_help() -> None:
    for name in COMMANDS:
        result = runner.invoke(cli.app, ["notify", name, "--help"])
        assert result.exit_code == 0, name


# ---------------------------------------------------------------------------------------------
# Root refusal and environment problems (like the other commands)
# ---------------------------------------------------------------------------------------------


def test_running_as_root_is_refused_before_anything_is_read(
    cli_env: CliEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("MTPANEL_ALLOW_ROOT", raising=False)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    before = cli_env.db_bytes()
    result = cli_env.invoke("set-telegram-token", "--stdin", input=TOKEN + "\n")
    assert result.exit_code == 2
    assert "must not run as root" in all_output(result)
    assert cli_env.setting("telegram.bot_token") is None
    assert cli_env.db_bytes() == before
    assert_no_secrets(all_output(result))


def test_a_regular_user_is_not_refused(cli_env: CliEnv, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MTPANEL_ALLOW_ROOT", raising=False)
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    assert cli_env.invoke("status").exit_code == 0


def test_without_a_config_and_without_db_the_command_fails_cleanly(
    cli_env: CliEnv, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("MTPANEL_CONFIG", str(tmp_path / "missing.toml"))
    result = cli_env.invoke("status")
    assert result.exit_code == 1
    assert "cannot load the panel settings" in result.stderr
    assert "--db" in result.stderr


def test_a_broken_config_that_echoes_a_token_is_scrubbed(cli_env: CliEnv) -> None:
    # pydantic shows the offending input value; here that would be a bot token someone put in
    cli_env.config_path.write_text(f'[telegram]\nbot_token = "{TOKEN}"\n', encoding="utf-8")
    result = cli_env.invoke("status")
    assert result.exit_code == 1
    assert "cannot load the panel settings" in result.stderr
    assert_no_secrets(all_output(result))


def test_a_missing_database_file_is_a_clean_error(cli_env: CliEnv, tmp_path: Path) -> None:
    result = cli_env.invoke("status", "--db", str(tmp_path / "nope.db"))
    assert result.exit_code == 1
    assert "database error" in result.stderr


def test_the_config_option_overrides_the_environment(cli_env: CliEnv, tmp_path: Path) -> None:
    other = tmp_path / "other.toml"
    write_config(other, tmp_path, chat_id=555000111, admin_to=("other@example.org",))
    result = cli_env.invoke("status", "--config", str(other))
    assert result.exit_code == 0
    assert "555000111" in result.stdout
    assert "other@example.org" in result.stdout
    assert "123456789" not in result.stdout


# ---------------------------------------------------------------------------------------------
# status
# ---------------------------------------------------------------------------------------------


def test_status_of_a_bare_installation(cli_env: CliEnv) -> None:
    result = cli_env.invoke("status")
    assert result.exit_code == 0
    out = result.stdout
    assert "bot token        : not set" in out
    assert "admin chat id    : 123456789 (from mtpanel.toml)" in out
    assert "smtp host        : smtp.example.org" in out
    assert "smtp port        : 587" in out
    assert "smtp security    : STARTTLS" in out
    assert "smtp user        : -" in out
    assert "smtp from        : panel@example.org" in out
    assert "smtp from name   : -" in out
    assert "smtp reply-to    : -" in out
    assert "smtp password    : not set" in out
    assert "admin recipients : admin@example.org" in out
    assert "url host         : not set" in out
    assert result.stderr == ""


def test_status_prints_the_sender_name_and_reply_to(cli_env: CliEnv) -> None:
    cli_env.reconfigure(from_name="Телега", reply_to="support@example.org")
    out = cli_env.invoke("status").stdout
    assert "smtp from name   : Телега" in out
    assert "smtp reply-to    : support@example.org" in out


def test_status_says_when_the_values_are_missing_from_the_config(cli_env: CliEnv) -> None:
    cli_env.reconfigure(chat_id=None, smtp_host=None, from_addr=None, admin_to=())
    out = cli_env.invoke("status").stdout
    assert (
        "admin chat id    : not set (mtpanel.toml [telegram] admin_chat_id; see set-chat-id)" in out
    )
    assert "smtp host        : not set (mtpanel.toml [smtp] host)" in out
    assert "smtp from        : not set (mtpanel.toml [smtp] from_addr)" in out
    assert "admin recipients : not set (mtpanel.toml [smtp] admin_to; see set-admin-email)" in out


@pytest.mark.parametrize(
    ("port", "starttls", "expected"),
    [
        (587, True, "STARTTLS"),
        (465, True, "implicit TLS (port 465)"),
        (465, False, "implicit TLS (port 465)"),
        (25, False, "none (accepted only for a loopback relay)"),
    ],
)
def test_status_smtp_security(cli_env: CliEnv, port: int, starttls: bool, expected: str) -> None:
    cli_env.reconfigure(smtp_port=port, starttls=starttls, smtp_user="mailer")
    out = cli_env.invoke("status").stdout
    assert f"smtp port        : {port}" in out
    assert f"smtp security    : {expected}" in out
    assert "smtp user        : mailer" in out


def test_status_lists_all_recipients(cli_env: CliEnv) -> None:
    cli_env.reconfigure(admin_to=("a@example.org", "b@example.org"))
    assert "admin recipients : a@example.org, b@example.org" in cli_env.invoke("status").stdout


def test_status_with_everything_stored_shows_yes_no_and_the_host_only(cli_env: CliEnv) -> None:
    assert cli_env.invoke("set-telegram-token", "--stdin", input=TOKEN + "\n").exit_code == 0
    assert cli_env.invoke("set-smtp-password", "--stdin", input=SMTP_PASSWORD + "\n").exit_code == 0
    assert cli_env.invoke("set-deadman-url", "--stdin", input=DEADMAN_URL + "\n").exit_code == 0
    result = cli_env.invoke("status")
    assert result.exit_code == 0
    out = result.stdout
    assert "bot token        : set\n" in out
    assert "smtp password    : set\n" in out
    assert "url host         : hc-ping.example.org (path and query hidden)" in out
    assert_no_secrets(all_output(result))
    assert "create=1" not in out
    assert "9876" not in out  # not even the bot id, and no last characters either
    assert TOKEN[-4:] not in out
    assert SMTP_PASSWORD[-4:] not in out


def test_status_flags_secrets_that_the_current_master_key_cannot_open(
    cli_env: CliEnv, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    assert cli_env.invoke("set-telegram-token", "--stdin", input=TOKEN + "\n").exit_code == 0
    assert cli_env.invoke("set-deadman-url", "--stdin", input=DEADMAN_URL + "\n").exit_code == 0
    other = tmp_path / "other.key"
    other.write_bytes(OTHER_KEY)
    other.chmod(0o600)
    monkeypatch.setenv("MTPANEL_MASTER_KEY_FILE", str(other))
    result = cli_env.invoke("status")
    assert result.exit_code == 0
    assert "bot token        : set, but it cannot be decrypted with the current master key" in (
        result.stdout
    )
    assert "url host         : set, but it cannot be decrypted with the current master key" in (
        result.stdout
    )
    assert_no_secrets(all_output(result))


def test_status_works_without_a_master_key(
    cli_env: CliEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert cli_env.invoke("set-telegram-token", "--stdin", input=TOKEN + "\n").exit_code == 0
    monkeypatch.delenv("MTPANEL_MASTER_KEY_FILE")
    result = cli_env.invoke("status")
    assert result.exit_code == 0
    assert "bot token        : set (not verified: the master key is not available)" in result.stdout


def test_status_without_config_but_with_db_still_reports_the_secrets(
    cli_env: CliEnv, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    assert cli_env.invoke("set-smtp-password", "--stdin", input=SMTP_PASSWORD + "\n").exit_code == 0
    monkeypatch.setenv("MTPANEL_CONFIG", str(tmp_path / "missing.toml"))
    result = cli_env.invoke("status", "--db", str(cli_env.db_path))
    assert result.exit_code == 0
    assert "smtp password    : set" in result.stdout
    assert "the configuration file was not loaded" in result.stdout
    assert "smtp settings    : unknown" in result.stdout


@pytest.mark.parametrize(
    ("stored", "expected"),
    [
        ('"http://hc-ping.example.org/abc"', "set, but not acceptable (the ping is disabled)"),
        ('"https://127.0.0.1/abc"', "set, but not acceptable (the ping is disabled)"),
        ("123", "set, but invalid (the ping is disabled)"),
        ("{oops", "set, but invalid (the ping is disabled)"),
        ('"https://hc-ping.example.org/abc?x=1"', "hc-ping.example.org (path and query hidden)"),
        ("null", "not set"),
        ('""', "not set"),
    ],
)
def test_status_judges_a_plain_deadman_value_the_way_the_worker_does(
    cli_env: CliEnv, stored: str, expected: str
) -> None:
    import sqlite3

    con = sqlite3.connect(cli_env.db_path)
    con.execute(
        "INSERT INTO settings (key, value_json, value_enc, updated_at, updated_by) "
        "VALUES ('monitoring.deadman_url', ?, NULL, 1, 'test')",
        (stored,),
    )
    con.commit()
    con.close()
    result = cli_env.invoke("status")
    assert result.exit_code == 0
    assert f"url host         : {expected}" in result.stdout
    assert "abc" not in result.stdout


def test_a_plain_value_under_a_secret_key_is_not_a_configured_secret(cli_env: CliEnv) -> None:
    import sqlite3

    con = sqlite3.connect(cli_env.db_path)
    con.execute(
        "INSERT INTO settings (key, value_json, value_enc, updated_at, updated_by) "
        "VALUES ('telegram.bot_token', '\"x\"', NULL, 1, 'test')"
    )
    con.commit()
    con.close()
    # the worker reads value_enc only, so a plain value does not make the token "set"
    assert "bot token        : not set" in cli_env.invoke("status").stdout


def test_status_loads_the_master_key_once(cli_env: CliEnv, monkeypatch: pytest.MonkeyPatch) -> None:
    assert cli_env.invoke("set-telegram-token", "--stdin", input=TOKEN + "\n").exit_code == 0
    assert cli_env.invoke("set-smtp-password", "--stdin", input=SMTP_PASSWORD + "\n").exit_code == 0
    assert cli_env.invoke("set-deadman-url", "--stdin", input=DEADMAN_URL + "\n").exit_code == 0
    calls: list[int] = []
    real = notify_cli.load_master_key

    def counting() -> bytes:
        calls.append(1)
        return real()

    monkeypatch.setattr(notify_cli, "load_master_key", counting)
    assert cli_env.invoke("status").exit_code == 0
    assert calls == [1]


def test_status_does_not_touch_the_master_key_when_nothing_is_sealed(
    cli_env: CliEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    def forbidden() -> bytes:
        raise AssertionError("the master key must not be loaded")

    monkeypatch.setattr(notify_cli, "load_master_key", forbidden)
    assert cli_env.invoke("status").exit_code == 0


def test_the_stored_blob_does_not_contain_the_plain_token(cli_env: CliEnv) -> None:
    assert cli_env.invoke("set-telegram-token", "--stdin", input=TOKEN + "\n").exit_code == 0
    row = cli_env.setting("telegram.bot_token")
    assert row is not None
    assert row[0] is not None
    assert TOKEN.encode() not in row[0]
    assert SecretBox(MASTER_KEY).open_str(row[0], "settings:telegram.bot_token") == TOKEN
