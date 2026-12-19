"""``set-deadman-url`` / ``clear-deadman-url``: validation, sealing, audit, no echo, interop."""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path

import httpx
import pytest

from mtpanel.crypto import CryptoError, SecretBox
from mtpanel.db.engine import make_engine, make_sessionmaker
from mtpanel.timeutil import FakeClock
from mtpanel.worker.deadman import DEADMAN_URL_KEY, DeadmanLoop
from mtpanel.worker.state import WorkerState
from tests.unit.test_notify_cli_support import (
    DEADMAN_TOKEN,
    DEADMAN_URL,
    MASTER_KEY,
    OTHER_KEY,
    CliEnv,
    all_output,
    assert_no_secrets,
    make_cli_env,
)
from tests.unit.test_worker_deadman import HOSTILE

SET = "set-deadman-url"


@pytest.fixture
def cli_env(tmp_path: Path, migrated_db_path: Path, monkeypatch: pytest.MonkeyPatch) -> CliEnv:
    return make_cli_env(tmp_path, migrated_db_path, monkeypatch)


def stored_url(env: CliEnv) -> str:
    row = env.setting(DEADMAN_URL_KEY)
    assert row is not None
    assert row[0] is not None
    return SecretBox(MASTER_KEY).open_str(row[0], "settings:monitoring.deadman_url")


# ---------------------------------------------------------------------------------------------
# set
# ---------------------------------------------------------------------------------------------


def test_stdin_value_is_validated_sealed_and_only_the_host_is_echoed(cli_env: CliEnv) -> None:
    result = cli_env.invoke(SET, "--stdin", input=DEADMAN_URL + "\n")
    assert result.exit_code == 0
    assert result.stdout == "stored (host hc-ping.example.org)\n"
    assert result.stderr == ""
    assert_no_secrets(all_output(result))
    row = cli_env.setting(DEADMAN_URL_KEY)
    assert row is not None
    blob, value_json, updated_by = row
    assert blob is not None
    assert value_json is None
    assert updated_by == "cli"
    assert stored_url(cli_env) == DEADMAN_URL
    with pytest.raises(CryptoError):
        SecretBox(MASTER_KEY).open_str(blob, "settings:smtp.password")  # bound to its setting
    assert DEADMAN_TOKEN.encode() not in cli_env.db_bytes()
    assert b"hc-ping.example.org/" not in cli_env.db_bytes()  # the host alone is in the audit row


def test_the_stored_form_is_the_canonical_one(cli_env: CliEnv) -> None:
    raw = "HTTPS://Hc-Ping.Example.ORG/Abc?x=1"
    assert cli_env.invoke(SET, "--stdin", input=raw + "\n").exit_code == 0
    assert stored_url(cli_env) == "https://hc-ping.example.org/Abc?x=1"


def test_audit_row_names_the_host_and_never_the_path(cli_env: CliEnv) -> None:
    assert cli_env.invoke(SET, "--stdin", input=DEADMAN_URL + "\n").exit_code == 0
    rows = cli_env.audit()
    assert len(rows) == 1
    actor, action, entity_type, entity_id, summary, diff_json = rows[0]
    assert (actor, action, entity_type, entity_id) == ("cli", "notify.deadman_set", "setting", None)
    assert summary is not None
    assert "hc-ping.example.org" in summary
    assert json.loads(diff_json) == {
        "name": "monitoring.deadman_url",
        "op": "set",
        "replaced": False,
        "host": "hc-ping.example.org",
    }
    assert DEADMAN_TOKEN not in summary + diff_json
    assert "create=1" not in summary + diff_json


def test_replacing_the_url_is_flagged_in_the_audit_row(cli_env: CliEnv) -> None:
    assert cli_env.invoke(SET, "--stdin", input=DEADMAN_URL + "\n").exit_code == 0
    assert cli_env.invoke(SET, "--stdin", input="https://other.example.org/zz\n").exit_code == 0
    assert stored_url(cli_env) == "https://other.example.org/zz"
    diffs = [json.loads(r[5]) for r in cli_env.audit()]
    assert [d["replaced"] for d in diffs] == [False, True]
    assert [d["host"] for d in diffs] == ["hc-ping.example.org", "other.example.org"]
    assert len(cli_env.query("SELECT 1 FROM settings WHERE key = 'monitoring.deadman_url'")) == 1


def test_a_plain_value_is_replaced_by_the_sealed_one(cli_env: CliEnv) -> None:
    import sqlite3

    con = sqlite3.connect(cli_env.db_path)
    con.execute(
        "INSERT INTO settings (key, value_json, value_enc, updated_at, updated_by) "
        "VALUES ('monitoring.deadman_url', ?, NULL, 1, 'test')",
        (json.dumps("https://old.example.org/plain"),),
    )
    con.commit()
    con.close()
    assert cli_env.invoke(SET, "--stdin", input=DEADMAN_URL + "\n").exit_code == 0
    row = cli_env.setting(DEADMAN_URL_KEY)
    assert row is not None
    assert row[0] is not None
    assert row[1] is None  # the plain copy is gone
    assert b"old.example.org" not in cli_env.db_bytes()
    # a plain value is not a sealed secret: nothing "replaced" in the sense of the audit row
    assert json.loads(cli_env.audit()[-1][5])["replaced"] is False


def test_the_prompt_is_hidden_and_not_echoed(cli_env: CliEnv) -> None:
    result = cli_env.invoke(SET, input=DEADMAN_URL + "\n")
    assert result.exit_code == 0
    assert "Dead-man URL" in result.stdout
    assert_no_secrets(all_output(result))
    assert stored_url(cli_env) == DEADMAN_URL


def test_an_url_argument_works_but_warns_about_argv_and_still_never_echoes_it(
    cli_env: CliEnv,
) -> None:
    result = cli_env.invoke(SET, DEADMAN_URL)
    assert result.exit_code == 0
    assert result.stdout == "stored (host hc-ping.example.org)\n"
    assert "process list" in result.stderr
    assert_no_secrets(all_output(result))
    assert stored_url(cli_env) == DEADMAN_URL


def test_both_an_argument_and_stdin_is_a_usage_error(cli_env: CliEnv) -> None:
    result = cli_env.invoke(SET, DEADMAN_URL, "--stdin", input=DEADMAN_URL + "\n")
    assert result.exit_code == 2
    assert "not both" in result.stderr
    assert cli_env.setting(DEADMAN_URL_KEY) is None
    assert_no_secrets(all_output(result))


@pytest.mark.parametrize("stdin", ["", "\n"])
def test_empty_stdin_is_a_usage_error(cli_env: CliEnv, stdin: str) -> None:
    result = cli_env.invoke(SET, "--stdin", input=stdin)
    assert result.exit_code == 2
    assert "on stdin" in result.stderr


def test_stdin_accepts_a_url_of_exactly_the_maximum_length(cli_env: CliEnv) -> None:
    base = "https://hc-ping.example.org/"
    url = base + "a" * (2048 - len(base))
    assert len(url) == 2048
    result = cli_env.invoke(SET, "--stdin", input=url + "\n")
    assert result.exit_code == 0, all_output(result)
    assert stored_url(cli_env) == url


def test_stdin_refuses_a_url_one_character_too_long(cli_env: CliEnv) -> None:
    base = "https://hc-ping.example.org/"
    result = cli_env.invoke(SET, "--stdin", input=base + "a" * (2049 - len(base)) + "\n")
    assert result.exit_code == 2
    assert "too long" in result.stderr
    assert cli_env.setting(DEADMAN_URL_KEY) is None


# ---------------------------------------------------------------------------------------------
# Hostile input through the CLI (the validation table itself is in test_worker_deadman.py)
# ---------------------------------------------------------------------------------------------

#: One-liners that survive stdin (a line break would end the value; it is tested separately).
ONE_LINE_HOSTILE = [h for h in HOSTILE if h and "\n" not in h and "\r" not in h and h == h.strip()]


@pytest.mark.parametrize("hostile", ONE_LINE_HOSTILE)
def test_hostile_urls_are_refused_with_status_2_and_never_echoed(
    cli_env: CliEnv, hostile: str
) -> None:
    result = cli_env.invoke(SET, "--stdin", input=hostile + "\n")
    assert result.exit_code == 2, hostile
    assert result.stderr.startswith("error: ")
    assert result.stdout == ""
    out = all_output(result)
    assert len(hostile) < 8 or hostile not in out
    assert cli_env.setting(DEADMAN_URL_KEY) is None
    assert cli_env.audit() == []


@pytest.mark.parametrize(
    "hostile",
    [
        "http://hc-ping.example.org/x",
        "https://169.254.169.254/latest/meta-data/",
        "https://127.0.0.1:8080/x",
        "https://10.66.0.2:9091/v1/users",
        "https://[::1]/x",
        "https://user:pw@hc-ping.example.org/x",
    ],
)
def test_hostile_urls_as_an_argument_are_refused_too(cli_env: CliEnv, hostile: str) -> None:
    result = cli_env.invoke(SET, hostile)
    assert result.exit_code == 2
    assert hostile not in all_output(result)
    assert cli_env.setting(DEADMAN_URL_KEY) is None


def test_a_rejected_url_does_not_replace_a_good_one(cli_env: CliEnv) -> None:
    assert cli_env.invoke(SET, "--stdin", input=DEADMAN_URL + "\n").exit_code == 0
    before = cli_env.setting(DEADMAN_URL_KEY)
    assert cli_env.invoke(SET, "--stdin", input="http://evil.example.org/x\n").exit_code == 2
    assert cli_env.setting(DEADMAN_URL_KEY) == before


def test_no_master_key_means_nothing_is_stored(
    cli_env: CliEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("MTPANEL_MASTER_KEY_FILE")
    result = cli_env.invoke(SET, "--stdin", input=DEADMAN_URL + "\n")
    assert result.exit_code == 1
    assert "master key" in result.stderr
    assert cli_env.setting(DEADMAN_URL_KEY) is None
    assert_no_secrets(all_output(result))


def test_an_unexpected_exception_shows_only_its_class(
    cli_env: CliEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mtpanel.cli_cmds import notify as notify_cli

    async def explode(*args: object, **kwargs: object) -> bool:
        raise ZeroDivisionError(f"boom {DEADMAN_URL}")

    monkeypatch.setattr(notify_cli, "_put_secret", explode)
    result = cli_env.invoke(SET, "--stdin", input=DEADMAN_URL + "\n")
    assert result.exit_code == 1
    assert "database error" in result.stderr or "unexpected error" in result.stderr
    assert_no_secrets(all_output(result))
    assert cli_env.setting(DEADMAN_URL_KEY) is None


# ---------------------------------------------------------------------------------------------
# clear
# ---------------------------------------------------------------------------------------------


def test_clear_removes_the_url_and_audits(cli_env: CliEnv) -> None:
    assert cli_env.invoke(SET, "--stdin", input=DEADMAN_URL + "\n").exit_code == 0
    result = cli_env.invoke("clear-deadman-url")
    assert result.exit_code == 0
    assert result.stdout == "cleared\n"
    assert cli_env.setting(DEADMAN_URL_KEY) is None
    rows = cli_env.audit()
    assert [r[1] for r in rows] == ["notify.deadman_set", "notify.deadman_clear"]
    assert json.loads(rows[1][5]) == {"name": "monitoring.deadman_url", "op": "clear"}
    assert rows[1][2] == "setting"
    assert DEADMAN_TOKEN.encode() not in cli_env.db_bytes()


def test_clearing_nothing_is_not_audited(cli_env: CliEnv) -> None:
    result = cli_env.invoke("clear-deadman-url")
    assert result.exit_code == 0
    assert result.stdout == "nothing to clear\n"
    assert cli_env.audit() == []


def test_status_after_set_and_clear(cli_env: CliEnv) -> None:
    assert "url host         : not set" in cli_env.invoke("status").stdout
    assert cli_env.invoke(SET, "--stdin", input=DEADMAN_URL + "\n").exit_code == 0
    assert "url host         : hc-ping.example.org" in cli_env.invoke("status").stdout
    assert cli_env.invoke("clear-deadman-url").exit_code == 0
    assert "url host         : not set" in cli_env.invoke("status").stdout


# ---------------------------------------------------------------------------------------------
# Interoperability with the worker
# ---------------------------------------------------------------------------------------------


def run_loop_once(env: CliEnv, key: bytes = MASTER_KEY) -> list[str]:
    """Run one DeadmanLoop step against the database the CLI wrote; return the requested URLs."""
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(200)

    async def resolver(host: str, port: int) -> list[str]:
        return ["93.184.216.34"]

    async def main() -> None:
        engine = make_engine(env.db_path)
        try:
            state = WorkerState()
            clock = FakeClock(1_790_000_000)
            loop = DeadmanLoop(
                make_sessionmaker(engine),
                state,
                clock,
                client_factory=lambda: httpx.AsyncClient(transport=httpx.MockTransport(handler)),
                secret_box=SecretBox(key),
                resolver=resolver,
            )
            for name in loop._allowances:
                state.beat(name, clock.now())
            await loop.step()
        finally:
            await engine.dispose()

    asyncio.run(main())
    return seen


def test_the_worker_pings_exactly_what_the_cli_stored(cli_env: CliEnv) -> None:
    assert run_loop_once(cli_env) == []  # nothing stored yet
    assert cli_env.invoke(SET, "--stdin", input=DEADMAN_URL + "\n").exit_code == 0
    assert run_loop_once(cli_env) == [DEADMAN_URL]
    assert cli_env.invoke("clear-deadman-url").exit_code == 0
    assert run_loop_once(cli_env) == []


def test_the_worker_cannot_read_it_with_another_master_key(cli_env: CliEnv) -> None:
    assert cli_env.invoke(SET, "--stdin", input=DEADMAN_URL + "\n").exit_code == 0
    assert run_loop_once(cli_env, key=OTHER_KEY) == []


def test_no_log_line_of_the_cli_run_contains_the_url(
    cli_env: CliEnv, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    assert cli_env.invoke(SET, "--stdin", input=DEADMAN_URL + "\n").exit_code == 0
    assert cli_env.invoke("status").exit_code == 0
    assert cli_env.invoke("clear-deadman-url").exit_code == 0
    logs = "\n".join(
        r.getMessage() for r in caplog.records if not r.name.startswith(("aiosqlite", "sqlalchemy"))
    )
    assert_no_secrets(logs)
