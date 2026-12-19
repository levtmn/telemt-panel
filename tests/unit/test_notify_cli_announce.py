"""``mtpanel notify announce``: dry run, apply, validation, observe gate (release 2026-11-19)."""

# ruff: noqa: PT018

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from tests.unit.test_notify_cli_support import CliEnv, all_output, make_cli_env

BODY = "Здравствуйте, {{ name }}!\n{% for l in links %}{{ l.https_url }}\n{% endfor %}"
SECRET_A = "00112233445566778899aabbccddeeff"


@pytest.fixture
def cli_env(tmp_path: Path, migrated_db_path: Path, monkeypatch: pytest.MonkeyPatch) -> CliEnv:
    return make_cli_env(tmp_path, migrated_db_path, monkeypatch)


def seed(env: CliEnv, *, mode: str = "managed") -> None:
    con = sqlite3.connect(env.db_path)
    con.execute(
        "INSERT INTO plans(code, name, kind, created_at, updated_at) VALUES ('p','P','paid',1,1)"
    )
    users = [
        ("ivan", "ivan@example.com", "active", None, 0),
        ("anna", "anna@example.com", "active", 100, 0),  # expired long ago
        ("off", "off@example.com", "disabled", None, 0),
        ("sys", "sys@example.com", "active", None, 1),
        ("none", None, "active", None, 0),
    ]
    for i, (name, email, status, expires, system) in enumerate(users):
        con.execute(
            "INSERT INTO users(username, display_name, status, plan_id, secret, email, expires_at,"
            " is_system, created_at, updated_at) VALUES (?,?,?,1,?,?,?,?,1,1)",
            (name, name, status, f"{i:032x}", email, expires, system),
        )
    con.execute(
        "INSERT INTO nodes(name, status, mode, layout, public_ipv4, awg_ip, tls_domain,"
        " created_at, updated_at)"
        " VALUES ('n1','active',?,'managed','8.8.8.8','10.66.0.11','a.example.com',1,1)",
        (mode,),
    )
    con.execute(
        "INSERT INTO entry_points(node_id, kind, label, host, port, tls_domain, created_at,"
        " updated_at) VALUES (1,'direct','Основной','proxy.example.com',443,'a.example.com',1,1)"
    )
    con.commit()
    con.close()


def write_body(env: CliEnv, text: str = BODY) -> str:
    path = env.root / "body.txt"
    path.write_text(text, encoding="utf-8")
    return str(path)


def count(env: CliEnv, table: str) -> int:
    return int(env.query(f"SELECT count(*) FROM {table}")[0][0])


def test_dry_run_is_the_default_and_queues_nothing(cli_env: CliEnv) -> None:
    seed(cli_env)
    result = cli_env.invoke("announce", "--subject", "Тема", "--body-file", write_body(cli_env))
    assert result.exit_code == 0, all_output(result)
    assert "recipients, e-mail: 1" in result.stdout
    assert "recipients, Telegram: 0" in result.stdout
    assert "dry run: nothing was queued" in result.stdout
    assert "secret=***" in result.stdout  # the preview shows masked links
    assert SECRET_A not in all_output(result)
    assert count(cli_env, "notifications") == 0 and count(cli_env, "announcements") == 0


def test_explicit_dry_run_flag_and_include_expired(cli_env: CliEnv) -> None:
    seed(cli_env)
    result = cli_env.invoke(
        "announce", "--subject", "Тема", "--body-file", write_body(cli_env),
        "--include-expired", "--dry-run",
    )  # fmt: skip
    assert result.exit_code == 0
    assert "recipients, e-mail: 2" in result.stdout
    assert count(cli_env, "notifications") == 0


def test_apply_queues_rows_audits_and_stores_no_links(cli_env: CliEnv) -> None:
    seed(cli_env)
    result = cli_env.invoke(
        "announce", "--subject", "Тема", "--body-file", write_body(cli_env), "--apply"
    )
    assert result.exit_code == 0, all_output(result)
    assert "queued announcement 1: 1 e-mail, 0 Telegram" in result.stdout
    rows = cli_env.query(
        "SELECT channel, recipient, dedup_key, template_key, body FROM notifications"
    )
    assert len(rows) == 1
    channel, recipient, key, template, body = rows[0]
    assert (channel, recipient, template) == ("email_user", "ivan@example.com", "user.announcement")
    assert key.startswith("announce:1:") and key.endswith(":email_user")
    assert "tg://" not in body and "secret=" not in body
    assert (cli_env.audit()[-1][1], cli_env.audit()[-1][4]) == (
        "announcement.send",
        "Рассылка: 1 писем, 0 в Telegram",
    )
    assert count(cli_env, "announcements") == 1


def test_telegram_option_counts_the_bot_channel(cli_env: CliEnv) -> None:
    seed(cli_env)
    con = sqlite3.connect(cli_env.db_path)
    con.execute(
        "UPDATE users SET telegram_user_id = 777, telegram_state = 'started'"
        " WHERE username = 'ivan'"
    )
    con.commit()
    con.close()
    result = cli_env.invoke(
        "announce", "--subject", "Тема", "--body-file", write_body(cli_env), "--telegram", "--apply"
    )
    assert result.exit_code == 0, all_output(result)
    assert "1 e-mail, 1 Telegram" in result.stdout
    assert sorted(r[0] for r in cli_env.query("SELECT channel FROM notifications")) == [
        "email_user",
        "tg_user",
    ]


def test_observe_mode_refuses_even_the_apply(cli_env: CliEnv) -> None:
    seed(cli_env, mode="observe")
    result = cli_env.invoke(
        "announce", "--subject", "Тема", "--body-file", write_body(cli_env), "--apply"
    )
    assert result.exit_code == 2
    assert "наблюдает" in result.stderr
    assert count(cli_env, "notifications") == 0


@pytest.mark.parametrize("text", ["", "{{ unknown_variable }}", "{{ ''.__class__ }}"])
def test_a_bad_text_is_refused_with_exit_2(cli_env: CliEnv, text: str) -> None:
    seed(cli_env)
    result = cli_env.invoke(
        "announce", "--subject", "Тема", "--body-file", write_body(cli_env, text), "--apply"
    )
    assert result.exit_code == 2
    assert count(cli_env, "notifications") == 0


def test_missing_body_file_and_empty_subject(cli_env: CliEnv) -> None:
    seed(cli_env)
    missing = cli_env.invoke(
        "announce", "--subject", "Тема", "--body-file", str(cli_env.root / "nope.txt")
    )
    assert missing.exit_code == 2
    empty = cli_env.invoke("announce", "--subject", "  ", "--body-file", write_body(cli_env))
    assert empty.exit_code == 2
