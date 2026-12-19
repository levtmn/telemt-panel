"""``mtpanel notify test``: one direct test message per channel against local fake servers."""

from __future__ import annotations

import email
import logging
import threading
from collections.abc import Iterator
from email import policy
from pathlib import Path

import httpx
import pytest

from mtpanel.cli_cmds import notify as notify_cli
from tests.unit.test_notify_cli_support import (
    CHAT_ID,
    MASTER_KEY,
    OTHER_KEY,
    SMTP_PASSWORD,
    TOKEN,
    CliEnv,
    FakeSmtp,
    FakeTelegram,
    all_output,
    assert_no_secrets,
    make_cli_env,
    serve_smtp,
    serve_telegram,
    telegram_via,
)

BODY = "Проверка связи: панель MTProto (тестовое сообщение)"
SUBJECT = "Проверка связи: панель MTProto"


@pytest.fixture
def cli_env(tmp_path: Path, migrated_db_path: Path, monkeypatch: pytest.MonkeyPatch) -> CliEnv:
    return make_cli_env(tmp_path, migrated_db_path, monkeypatch)


@pytest.fixture
def telegram(monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeTelegram]:
    yield from serve_telegram(monkeypatch)


@pytest.fixture
def smtp(cli_env: CliEnv) -> Iterator[FakeSmtp]:
    for fake in serve_smtp():
        cli_env.reconfigure(
            smtp_host="127.0.0.1",
            smtp_port=fake.port,
            starttls=False,
            admin_to=("admin@example.org", "ops@example.org"),
        )
        yield fake


def store_token(env: CliEnv) -> None:
    assert env.invoke("set-telegram-token", "--stdin", input=TOKEN + "\n").exit_code == 0


def store_password(env: CliEnv) -> None:
    assert env.invoke("set-smtp-password", "--stdin", input=SMTP_PASSWORD + "\n").exit_code == 0


def test_the_test_text_is_the_one_in_the_brief() -> None:
    assert notify_cli.TEST_BODY == BODY
    assert notify_cli.TEST_SUBJECT == SUBJECT


# ---------------------------------------------------------------------------------------------
# Telegram
# ---------------------------------------------------------------------------------------------


def test_telegram_delivery_over_loopback(cli_env: CliEnv, telegram: FakeTelegram) -> None:
    store_token(cli_env)
    result = cli_env.invoke("test", "--channel", "telegram")
    assert result.exit_code == 0, all_output(result)
    assert result.stdout.splitlines() == ["telegram : ok"]
    assert len(telegram.requests) == 1
    path, payload = telegram.requests[0]
    assert path == f"/bot{TOKEN}/sendMessage"  # the stored token really was used
    assert payload["chat_id"] == CHAT_ID
    assert payload["text"] == BODY
    assert "parse_mode" not in payload
    assert_no_secrets(all_output(result))


def test_the_message_goes_straight_out_not_through_the_outbox(
    cli_env: CliEnv, telegram: FakeTelegram
) -> None:
    store_token(cli_env)
    assert cli_env.invoke("test", "--channel", "telegram").exit_code == 0
    assert cli_env.query("SELECT COUNT(*) FROM notifications") == [(0,)]
    assert [r[1] for r in cli_env.audit()] == ["notify.secret_set"]  # a test changes nothing


@pytest.mark.parametrize(
    ("status", "fragment"),
    [
        (401, "[permanent] telegram HTTP 401: Unauthorized"),
        (403, "[permanent] telegram HTTP 403"),
        (400, "[permanent] telegram HTTP 400"),
        (429, "[rate_limited] telegram HTTP 429"),
        (500, "[transient] telegram HTTP 500"),
        (502, "[transient] telegram HTTP 502"),
    ],
)
def test_telegram_errors_exit_1_with_a_scrubbed_reason(
    cli_env: CliEnv, telegram: FakeTelegram, status: int, fragment: str
) -> None:
    store_token(cli_env)
    telegram.status = status
    result = cli_env.invoke("test", "--channel", "telegram")
    assert result.exit_code == 1
    assert f"telegram : error - {fragment}" in result.stdout
    assert_no_secrets(all_output(result))


def test_a_description_that_contains_the_token_is_scrubbed(
    cli_env: CliEnv, telegram: FakeTelegram
) -> None:
    store_token(cli_env)
    telegram.status = 400
    telegram.body = {"ok": False, "error_code": 400, "description": f"bad request {TOKEN}"}
    result = cli_env.invoke("test", "--channel", "telegram")
    assert result.exit_code == 1
    assert "telegram HTTP 400" in result.stdout
    assert_no_secrets(all_output(result))


def test_an_httpx_error_that_embeds_the_url_is_reduced_to_its_class(
    cli_env: CliEnv, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    store_token(cli_env)

    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"All connection attempts failed for {request.url}")

    telegram_via(monkeypatch, boom)
    result = cli_env.invoke("test", "--channel", "telegram")
    assert result.exit_code == 1
    assert "telegram transport error (ConnectError)" in result.stdout
    assert_no_secrets(all_output(result))
    assert TOKEN not in "\n".join(
        r.getMessage() for r in caplog.records if not r.name.startswith(("aiosqlite", "sqlalchemy"))
    )


def test_a_timeout_error_is_reported_as_such(
    cli_env: CliEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    store_token(cli_env)

    def slow(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout(f"timed out: {request.url}")

    telegram_via(monkeypatch, slow)
    result = cli_env.invoke("test", "--channel", "telegram")
    assert result.exit_code == 1
    assert "telegram request timed out (ReadTimeout)" in result.stdout
    assert_no_secrets(all_output(result))


def test_a_server_that_never_answers_is_cut_off_by_the_hard_cap(
    cli_env: CliEnv, telegram: FakeTelegram, monkeypatch: pytest.MonkeyPatch
) -> None:
    store_token(cli_env)
    telegram.hang = threading.Event()
    monkeypatch.setattr(notify_cli, "TEST_TIMEOUT_S", 0.3)
    result = cli_env.invoke("test", "--channel", "telegram")
    assert result.exit_code == 1
    assert "telegram : error - timed out after 0.3 s" in result.stdout
    assert_no_secrets(all_output(result))


def test_the_hard_cap_is_thirty_seconds_and_the_channels_use_ten() -> None:
    from mtpanel.channels import email as email_channel
    from mtpanel.channels import telegram as telegram_channel

    assert notify_cli.TEST_TIMEOUT_S == 30.0
    assert httpx.Timeout(10.0) == telegram_channel.TIMEOUT
    assert email_channel.SMTP_TIMEOUT_S == 10.0


class LeakyChannel:
    """A channel whose error text carries the credentials (what a careless library would do)."""

    def __init__(self, secret: str) -> None:
        self.secret = secret

    async def send(self, message: object) -> str:
        from mtpanel.channels import ChannelError

        raise ChannelError("permanent", f"login failed for {self.secret} (wrong credentials)")


def test_the_cli_scrubs_the_credentials_out_of_an_error_text_on_its_own(
    cli_env: CliEnv, monkeypatch: pytest.MonkeyPatch, smtp: FakeSmtp
) -> None:
    # defence in depth: even if a channel let a short password into its message, the CLI removes it
    store_password(cli_env)
    monkeypatch.setattr(
        notify_cli,
        "build_channels",
        lambda **kwargs: {"email_admin": LeakyChannel(SMTP_PASSWORD)},
    )
    result = cli_env.invoke("test", "--channel", "email")
    assert result.exit_code == 1
    assert "login failed for" in result.stdout
    assert_no_secrets(all_output(result))


def test_an_exception_that_is_not_a_channel_error_is_reduced_to_its_class(
    cli_env: CliEnv, monkeypatch: pytest.MonkeyPatch, smtp: FakeSmtp
) -> None:
    class Broken:
        async def send(self, message: object) -> str:
            raise KeyError(f"state {SMTP_PASSWORD}")

    store_password(cli_env)
    monkeypatch.setattr(notify_cli, "build_channels", lambda **kwargs: {"email_admin": Broken()})
    result = cli_env.invoke("test", "--channel", "email")
    assert result.exit_code == 1
    assert result.stdout == "email    : error - KeyError\n"


def test_typer_is_told_not_to_show_local_variables() -> None:
    assert notify_cli.app.pretty_exceptions_show_locals is False


# ---------------------------------------------------------------------------------------------
# Telegram: configuration problems
# ---------------------------------------------------------------------------------------------


def test_without_a_token_telegram_is_not_configured(
    cli_env: CliEnv, telegram: FakeTelegram
) -> None:
    cli_env.reconfigure(smtp_host=None, from_addr=None)
    result = cli_env.invoke("test", "--channel", "telegram")
    assert result.exit_code == 2
    assert "telegram : not configured - no bot token" in result.stdout
    assert "nothing is configured" in result.stderr
    assert telegram.requests == []


def test_without_a_chat_id_telegram_is_not_configured(
    cli_env: CliEnv, telegram: FakeTelegram
) -> None:
    store_token(cli_env)
    cli_env.reconfigure(chat_id=None)
    result = cli_env.invoke("test", "--channel", "telegram")
    assert result.exit_code == 2
    assert "telegram : not configured - no admin chat id" in result.stdout
    assert telegram.requests == []


def test_a_token_sealed_with_another_master_key_is_an_error_not_a_crash(
    cli_env: CliEnv, telegram: FakeTelegram, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    store_token(cli_env)
    other = tmp_path / "other.key"
    other.write_bytes(OTHER_KEY)
    other.chmod(0o600)
    monkeypatch.setenv("MTPANEL_MASTER_KEY_FILE", str(other))
    result = cli_env.invoke("test", "--channel", "telegram")
    assert result.exit_code == 1
    assert "cannot be decrypted with the current master key" in result.stdout
    assert telegram.requests == []
    assert_no_secrets(all_output(result))


def test_a_missing_master_key_is_an_error_when_a_secret_is_stored(
    cli_env: CliEnv, telegram: FakeTelegram, monkeypatch: pytest.MonkeyPatch
) -> None:
    store_token(cli_env)
    monkeypatch.delenv("MTPANEL_MASTER_KEY_FILE")
    result = cli_env.invoke("test", "--channel", "telegram")
    assert result.exit_code == 1
    assert "telegram : error - the master key is not available" in result.stdout
    assert telegram.requests == []


def test_a_malformed_stored_token_is_reported_without_a_request(
    cli_env: CliEnv, telegram: FakeTelegram
) -> None:
    from mtpanel.crypto import SecretBox

    blob = SecretBox(MASTER_KEY).seal("not-a-bot-token", "settings:telegram.bot_token")
    import sqlite3

    con = sqlite3.connect(cli_env.db_path)
    con.execute(
        "INSERT INTO settings (key, value_json, value_enc, updated_at, updated_by) "
        "VALUES ('telegram.bot_token', NULL, ?, 1, 'test')",
        (blob,),
    )
    con.commit()
    con.close()
    result = cli_env.invoke("test", "--channel", "telegram")
    assert result.exit_code == 1
    assert "telegram : error - the stored bot token is malformed" in result.stdout
    assert telegram.requests == []
    assert "not-a-bot-token" not in all_output(result)


# ---------------------------------------------------------------------------------------------
# E-mail
# ---------------------------------------------------------------------------------------------


def test_email_delivery_over_loopback(cli_env: CliEnv, smtp: FakeSmtp) -> None:
    result = cli_env.invoke("test", "--channel", "email")
    assert result.exit_code == 0, all_output(result)
    assert result.stdout.splitlines() == ["email    : ok"]
    envelope = [c for c in smtp.commands if c.split(" ", 1)[0].upper() in {"MAIL", "RCPT"}]
    assert envelope == [
        "MAIL FROM:<panel@example.org>",
        "RCPT TO:<admin@example.org>",
        "RCPT TO:<ops@example.org>",
    ]
    assert len(smtp.data) == 1
    parsed = email.message_from_bytes(smtp.data[0], policy=policy.default)
    assert parsed["Subject"] == SUBJECT
    assert parsed["From"] == "panel@example.org"
    assert parsed["To"] == "admin@example.org, ops@example.org"
    body = parsed.get_body()
    assert body is not None
    assert body.get_content().strip() == BODY


def test_the_stored_password_is_the_one_used_to_log_in(cli_env: CliEnv, smtp: FakeSmtp) -> None:
    store_password(cli_env)
    smtp.offer_auth = True
    cli_env.reconfigure(
        smtp_host="127.0.0.1",
        smtp_port=smtp.port,
        starttls=False,
        smtp_user="mailer",
        admin_to=("admin@example.org",),
    )
    result = cli_env.invoke("test", "--channel", "email")
    assert result.exit_code == 0, all_output(result)
    assert smtp.logins == [("mailer", SMTP_PASSWORD)]
    assert_no_secrets(all_output(result))


def test_a_user_without_a_stored_password_is_a_clear_error(cli_env: CliEnv, smtp: FakeSmtp) -> None:
    cli_env.reconfigure(
        smtp_host="127.0.0.1", smtp_port=smtp.port, starttls=False, smtp_user="mailer"
    )
    result = cli_env.invoke("test", "--channel", "email")
    assert result.exit_code == 1
    assert "smtp.user is set but the SMTP password is missing" in result.stdout
    assert smtp.commands == []


@pytest.mark.parametrize(
    ("rcpt_reply", "data_reply", "fragment"),
    [
        ("550 no such user", "250 queued", "[permanent] SMTP recipients refused (550,550)"),
        ("250 OK", "554 transaction failed", "[permanent] SMTP error 554"),
        ("250 OK", "451 try later", "[transient] SMTP error 451"),
    ],
)
def test_smtp_refusals_exit_1_with_the_reply_code(
    cli_env: CliEnv, smtp: FakeSmtp, rcpt_reply: str, data_reply: str, fragment: str
) -> None:
    smtp.rcpt_reply = rcpt_reply
    smtp.data_reply = data_reply
    result = cli_env.invoke("test", "--channel", "email")
    assert result.exit_code == 1
    assert f"email    : error - {fragment}" in result.stdout


def test_a_login_failure_does_not_print_the_password(cli_env: CliEnv, smtp: FakeSmtp) -> None:
    store_password(cli_env)
    cli_env.reconfigure(
        smtp_host="127.0.0.1", smtp_port=smtp.port, starttls=False, smtp_user="mailer"
    )
    result = cli_env.invoke("test", "--channel", "email")  # this fake offers no AUTH at all
    assert result.exit_code == 1
    assert "email    : error" in result.stdout
    assert_no_secrets(all_output(result))
    assert smtp.logins == []


def test_a_closed_port_is_a_transient_error(cli_env: CliEnv) -> None:
    import socket

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    cli_env.reconfigure(smtp_host="127.0.0.1", smtp_port=port, starttls=False)
    result = cli_env.invoke("test", "--channel", "email")
    assert result.exit_code == 1
    assert "email    : error - [transient]" in result.stdout


def test_clear_text_to_a_remote_relay_is_refused_before_connecting(cli_env: CliEnv) -> None:
    cli_env.reconfigure(smtp_host="smtp.example.org", smtp_port=25, starttls=False)
    result = cli_env.invoke("test", "--channel", "email")
    assert result.exit_code == 1
    assert "refusing to send in clear text" in result.stdout


def test_a_server_that_never_answers_is_cut_off(
    cli_env: CliEnv, smtp: FakeSmtp, monkeypatch: pytest.MonkeyPatch
) -> None:
    smtp.hang = threading.Event()
    monkeypatch.setattr(notify_cli, "TEST_TIMEOUT_S", 0.3)
    result = cli_env.invoke("test", "--channel", "email")
    assert result.exit_code == 1
    assert "email    : error - timed out after 0.3 s" in result.stdout


@pytest.mark.parametrize(
    ("overrides", "fragment"),
    [
        ({"smtp_host": None}, "no SMTP host or sender"),
        ({"from_addr": None}, "no SMTP host or sender"),
        ({"admin_to": ()}, "no admin recipients"),
    ],
)
def test_incomplete_smtp_settings_mean_not_configured(
    cli_env: CliEnv, smtp: FakeSmtp, overrides: dict[str, object], fragment: str
) -> None:
    base: dict[str, object] = {
        "smtp_host": "127.0.0.1",
        "smtp_port": smtp.port,
        "starttls": False,
    }
    base.update(overrides)
    cli_env.reconfigure(**base)
    result = cli_env.invoke("test", "--channel", "email")
    assert result.exit_code == 2
    assert f"email    : not configured - {fragment}" in result.stdout
    assert smtp.connections == 0


def test_a_password_sealed_with_another_master_key_is_reported(
    cli_env: CliEnv, smtp: FakeSmtp, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    store_password(cli_env)
    other = tmp_path / "other.key"
    other.write_bytes(OTHER_KEY)
    other.chmod(0o600)
    monkeypatch.setenv("MTPANEL_MASTER_KEY_FILE", str(other))
    result = cli_env.invoke("test", "--channel", "email")
    assert result.exit_code == 1
    assert "cannot be decrypted with the current master key" in result.stdout
    assert smtp.connections == 0


# ---------------------------------------------------------------------------------------------
# Several channels, exit codes
# ---------------------------------------------------------------------------------------------


def test_all_channels_deliver(cli_env: CliEnv, telegram: FakeTelegram, smtp: FakeSmtp) -> None:
    store_token(cli_env)
    result = cli_env.invoke("test")
    assert result.exit_code == 0
    assert result.stdout.splitlines() == ["telegram : ok", "email    : ok"]
    assert len(telegram.requests) == 1
    assert len(smtp.data) == 1


def test_all_is_the_default_and_an_explicit_all_is_the_same(
    cli_env: CliEnv, telegram: FakeTelegram, smtp: FakeSmtp
) -> None:
    store_token(cli_env)
    assert cli_env.invoke("test", "--channel", "all").stdout.splitlines() == [
        "telegram : ok",
        "email    : ok",
    ]


def test_one_failing_channel_exits_1_and_the_other_is_still_tried(
    cli_env: CliEnv, telegram: FakeTelegram, smtp: FakeSmtp
) -> None:
    store_token(cli_env)
    telegram.status = 401
    result = cli_env.invoke("test", "--channel", "all")
    assert result.exit_code == 1
    lines = result.stdout.splitlines()
    assert lines[0].startswith("telegram : error - [permanent] telegram HTTP 401")
    assert lines[1] == "email    : ok"
    assert len(smtp.data) == 1


def test_an_unconfigured_channel_is_skipped_under_all(
    cli_env: CliEnv, telegram: FakeTelegram, smtp: FakeSmtp
) -> None:
    # no bot token: Telegram is skipped, e-mail delivers; the exit status stays 0
    result = cli_env.invoke("test")
    assert result.exit_code == 0
    assert result.stdout.splitlines()[0].startswith("telegram : not configured")
    assert result.stdout.splitlines()[1] == "email    : ok"
    assert telegram.requests == []


def test_nothing_configured_exits_2(cli_env: CliEnv, telegram: FakeTelegram) -> None:
    cli_env.reconfigure(chat_id=None, smtp_host=None, from_addr=None, admin_to=())
    result = cli_env.invoke("test")
    assert result.exit_code == 2
    assert result.stdout.count("not configured") == 2
    assert "nothing is configured" in result.stderr


def test_a_requested_channel_that_is_not_configured_exits_2_even_if_another_is(
    cli_env: CliEnv, telegram: FakeTelegram, smtp: FakeSmtp
) -> None:
    cli_env.reconfigure(smtp_host=None, from_addr=None)
    store_token(cli_env)
    result = cli_env.invoke("test", "--channel", "email")
    assert result.exit_code == 2
    assert telegram.requests == []  # Telegram was not requested, so it is not used
    assert smtp.connections == 0


def test_only_the_requested_channel_is_used(
    cli_env: CliEnv, telegram: FakeTelegram, smtp: FakeSmtp
) -> None:
    store_token(cli_env)
    assert cli_env.invoke("test", "--channel", "email").exit_code == 0
    assert telegram.requests == []
    assert cli_env.invoke("test", "--channel", "telegram").exit_code == 0
    assert len(smtp.data) == 1  # still only the first command's message


def test_an_unknown_channel_is_a_usage_error(cli_env: CliEnv) -> None:
    result = cli_env.invoke("test", "--channel", "sms")
    assert result.exit_code == 2
    assert "sms" in all_output(result)


def test_without_a_config_the_test_command_cannot_run(
    cli_env: CliEnv, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("MTPANEL_CONFIG", str(tmp_path / "missing.toml"))
    result = cli_env.invoke("test", "--db", str(cli_env.db_path))
    assert result.exit_code == 1
    assert "cannot load the panel settings" in result.stderr


def test_no_output_of_any_variant_contains_a_planted_secret(
    cli_env: CliEnv, telegram: FakeTelegram, smtp: FakeSmtp, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    store_token(cli_env)
    store_password(cli_env)
    outputs = []
    for status in (200, 401, 429, 500):
        telegram.status = status
        outputs.append(all_output(cli_env.invoke("test")))
    smtp.rcpt_reply = "550 refused " + SMTP_PASSWORD
    outputs.append(all_output(cli_env.invoke("test", "--channel", "email")))
    assert_no_secrets(*outputs)
    logs = "\n".join(
        r.getMessage() for r in caplog.records if not r.name.startswith(("aiosqlite", "sqlalchemy"))
    )
    assert_no_secrets(logs)
