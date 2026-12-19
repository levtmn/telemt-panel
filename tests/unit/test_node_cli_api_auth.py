# ruff: noqa: PT018  (compound asserts keep the failing operand readable)
"""``mtpanel node set-api-auth``: the key never travels through argv, output, audit or the file.

Planted-secret scans: the key is an obviously fake value; every byte the command prints, every
audit row and the raw database file are searched for it.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from typer.testing import CliRunner

from mtpanel.cli_cmds import node as node_cmd
from mtpanel.crypto import SecretBox
from mtpanel.domain import nodes as nodes_domain
from mtpanel.timeutil import FakeClock

runner = CliRunner()
T0 = 1_800_000_000
KEY_BYTES = bytes(range(32))
SECRET = "Zk3-obviously-fake-auth-header-1"
SECRET_2 = "Qm9-obviously-fake-second-header-2"
HEX_SECRET = "00112233445566778899aabbccddeeff"


@pytest.fixture(autouse=True)
def cli_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    key_file = tmp_path / "master.key"
    key_file.write_bytes(KEY_BYTES)
    key_file.chmod(0o600)
    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    monkeypatch.delenv("MTPANEL_CONFIG", raising=False)
    monkeypatch.setenv("MTPANEL_MASTER_KEY_FILE", str(key_file))
    clock = FakeClock(T0)
    monkeypatch.setattr(node_cmd, "_clock", lambda: clock)
    return key_file


def invoke(db: Path, *args: str, input_text: str | None = None) -> tuple[int, str, str]:
    result = runner.invoke(node_cmd.app, [*args, "--db", str(db)], input=input_text)
    return result.exit_code, result.stdout, result.stderr


def make_node(db: Path, name: str = "node-a", awg: str = "10.66.0.11") -> None:
    code, out, err = invoke(
        db,
        "add",
        "--name",
        name,
        "--public-ipv4",
        "8.8.8.8",
        "--awg-ip",
        awg,
        "--tls-domain",
        "www.example.com",
    )
    assert code == 0, (out, err)


def rows(db: Path, sql: str, *params: object) -> list[tuple[object, ...]]:
    conn = sqlite3.connect(db)
    try:
        return list(conn.execute(sql, params))
    finally:
        conn.close()


def stored_key(db: Path, node_id: int = 1, *, previous: bool = False) -> str | None:
    column = "api_auth_prev_enc" if previous else "api_auth_enc"
    ((blob,),) = rows(db, f"SELECT {column} FROM nodes WHERE id = ?", node_id)
    if blob is None:
        return None
    assert isinstance(blob, bytes)
    return SecretBox(KEY_BYTES).open_str(blob, nodes_domain.api_auth_context(node_id))


def everything(db: Path, *outputs: str) -> str:
    """All text the command produced plus the audit log; the raw database file is checked apart."""
    audit = rows(db, "SELECT action, summary, diff_json FROM audit_log")
    return "\n".join([*outputs, *(f"{a}|{b}|{c}" for a, b, c in audit)])


def assert_not_leaked(db: Path, secret: str, *outputs: str) -> None:
    assert secret not in everything(db, *outputs)
    assert secret.encode() not in db.read_bytes()
    wal = Path(f"{db}-wal")
    if wal.exists():
        assert secret.encode() not in wal.read_bytes()


# --- storing ------------------------------------------------------------------------------------


def test_stdin_stores_the_key_encrypted_and_prints_only_stored(migrated_db_path: Path) -> None:
    make_node(migrated_db_path)
    code, out, err = invoke(
        migrated_db_path, "set-api-auth", "node-a", "--stdin", input_text=SECRET + "\n"
    )
    assert (code, out.strip(), err) == (0, "stored", "")
    assert stored_key(migrated_db_path) == SECRET
    assert_not_leaked(migrated_db_path, SECRET, out, err)
    audit = rows(
        migrated_db_path,
        "SELECT actor, action, entity_id, diff_json FROM audit_log WHERE action = 'node.api_auth'",
    )
    assert audit == [("cli", "node.api_auth", 1, '{"credential":"set"}')]


def test_the_hidden_prompt_stores_the_key_and_does_not_echo_it(migrated_db_path: Path) -> None:
    make_node(migrated_db_path)
    code, out, err = invoke(migrated_db_path, "set-api-auth", "1", input_text=SECRET + "\n")
    assert code == 0 and err == ""
    assert SECRET not in out
    assert out.strip().endswith("stored")
    assert stored_key(migrated_db_path) == SECRET
    assert_not_leaked(migrated_db_path, SECRET, out)


def test_surrounding_whitespace_of_a_prompted_key_is_dropped(migrated_db_path: Path) -> None:
    make_node(migrated_db_path)
    code, out, _ = invoke(migrated_db_path, "set-api-auth", "node-a", input_text=f"  {SECRET}  \n")
    assert code == 0 and out.strip().endswith("stored")
    assert stored_key(migrated_db_path) == SECRET


def test_surrounding_whitespace_of_a_pasted_key_is_dropped(migrated_db_path: Path) -> None:
    make_node(migrated_db_path)
    invoke(migrated_db_path, "set-api-auth", "node-a", "--stdin", input_text=f"  {SECRET} \r\n")
    assert stored_key(migrated_db_path) == SECRET


def test_only_the_first_line_of_stdin_is_used(migrated_db_path: Path) -> None:
    make_node(migrated_db_path)
    invoke(
        migrated_db_path,
        "set-api-auth",
        "node-a",
        "--stdin",
        input_text=f"{SECRET}\n{SECRET_2}\n",
    )
    assert stored_key(migrated_db_path) == SECRET


def test_replacing_a_key_keeps_the_previous_one_for_the_worker(migrated_db_path: Path) -> None:
    make_node(migrated_db_path)
    invoke(migrated_db_path, "set-api-auth", "node-a", "--stdin", input_text=SECRET + "\n")
    code, out, err = invoke(
        migrated_db_path, "set-api-auth", "node-a", "--stdin", input_text=SECRET_2 + "\n"
    )
    assert code == 0 and out.strip() == "stored"
    assert stored_key(migrated_db_path) == SECRET_2
    assert stored_key(migrated_db_path, previous=True) == SECRET
    assert_not_leaked(migrated_db_path, SECRET, out, err)
    assert_not_leaked(migrated_db_path, SECRET_2, out, err)
    diffs = [
        r[0]
        for r in rows(
            migrated_db_path, "SELECT diff_json FROM audit_log WHERE action = 'node.api_auth'"
        )
    ]
    assert diffs == ['{"credential":"set"}', '{"credential":"rotated"}']


def test_the_same_key_twice_is_stored_without_a_second_audit_row(migrated_db_path: Path) -> None:
    make_node(migrated_db_path)
    for _ in range(2):
        code, out, _ = invoke(
            migrated_db_path, "set-api-auth", "node-a", "--stdin", input_text=SECRET + "\n"
        )
        assert code == 0 and out.strip() == "stored"
    assert rows(
        migrated_db_path, "SELECT count(*) FROM audit_log WHERE action = 'node.api_auth'"
    ) == [(1,)]
    assert stored_key(migrated_db_path, previous=True) is None


def test_a_key_that_looks_like_a_user_secret_is_not_leaked_either(migrated_db_path: Path) -> None:
    make_node(migrated_db_path)
    code, out, err = invoke(
        migrated_db_path, "set-api-auth", "node-a", "--stdin", input_text=HEX_SECRET + "\n"
    )
    assert code == 0
    assert_not_leaked(migrated_db_path, HEX_SECRET, out, err)


# --- the key is never an argument ---------------------------------------------------------------


def test_there_is_no_option_that_takes_the_key(migrated_db_path: Path) -> None:
    make_node(migrated_db_path)
    help_text = runner.invoke(node_cmd.app, ["set-api-auth", "--help"]).output
    assert "--stdin" in help_text and "--clear" in help_text
    for option in ("--key", "--api-auth", "--secret", "--value", "--password", "--token"):
        assert option not in help_text
        code, out, err = invoke(migrated_db_path, "set-api-auth", "node-a", option, SECRET)
        assert code == 2, option
        assert stored_key(migrated_db_path) is None
        assert "No such option" in err or "No such option" in out


def test_a_second_positional_argument_is_refused(migrated_db_path: Path) -> None:
    make_node(migrated_db_path)
    code, _out, _err = invoke(migrated_db_path, "set-api-auth", "node-a", SECRET)
    assert code == 2 and stored_key(migrated_db_path) is None


# --- refusals -----------------------------------------------------------------------------------


@pytest.mark.parametrize("value", ["", "   ", "\n"])
def test_empty_stdin_is_a_usage_error(migrated_db_path: Path, value: str) -> None:
    make_node(migrated_db_path)
    code, _out, err = invoke(
        migrated_db_path, "set-api-auth", "node-a", "--stdin", input_text=value
    )
    assert code == 2 and err.strip() == "error: no API key on stdin"
    assert stored_key(migrated_db_path) is None


@pytest.mark.parametrize(
    "value",
    ["short", 'has"quote-1234567', "back\\slash-1234567", "ключ-на-русском-123", "a" * 513],
)
def test_a_key_the_registry_refuses_is_reported_without_echoing_it(
    migrated_db_path: Path, value: str
) -> None:
    make_node(migrated_db_path)
    code, out, err = invoke(
        migrated_db_path, "set-api-auth", "node-a", "--stdin", input_text=value + "\n"
    )
    assert code == 2, (out, err)
    assert err.startswith("error: api_auth:")
    assert value not in out + err
    assert stored_key(migrated_db_path) is None
    assert rows(
        migrated_db_path, "SELECT count(*) FROM audit_log WHERE action = 'node.api_auth'"
    ) == [(0,)]


def test_an_unknown_node_is_reported_before_the_key_is_asked_for(migrated_db_path: Path) -> None:
    make_node(migrated_db_path)
    code, out, err = invoke(migrated_db_path, "set-api-auth", "ghost", input_text=SECRET + "\n")
    assert code == 2 and err.strip() == "error: no node matches 'ghost'"
    assert "API key" not in out  # the prompt never appeared
    assert_not_leaked(migrated_db_path, SECRET, out, err)


def test_an_ambiguous_node_is_refused(migrated_db_path: Path) -> None:
    make_node(migrated_db_path)
    make_node(migrated_db_path, name="node-b", awg="10.66.0.12")
    conn = sqlite3.connect(migrated_db_path)
    conn.execute("UPDATE nodes SET name = '1' WHERE id = 2")
    conn.commit()
    conn.close()
    code, _, err = invoke(
        migrated_db_path, "set-api-auth", "1", "--stdin", input_text=SECRET + "\n"
    )
    assert code == 2 and "ambiguous" in err
    assert stored_key(migrated_db_path, 1) is None and stored_key(migrated_db_path, 2) is None
    assert (
        invoke(migrated_db_path, "set-api-auth", "id:1", "--stdin", input_text=SECRET + "\n")[0]
        == 0
    )
    assert stored_key(migrated_db_path, 1) == SECRET


def test_a_removed_node_is_refused(migrated_db_path: Path) -> None:
    make_node(migrated_db_path)
    conn = sqlite3.connect(migrated_db_path)
    conn.execute("UPDATE nodes SET status = 'removed'")
    conn.commit()
    conn.close()
    code, out, err = invoke(
        migrated_db_path, "set-api-auth", "node-a", "--stdin", input_text=SECRET + "\n"
    )
    assert code == 1 and "removed" in err
    assert_not_leaked(migrated_db_path, SECRET, out, err)


def test_a_missing_master_key_is_a_clean_error(
    migrated_db_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    make_node(migrated_db_path)
    monkeypatch.delenv("MTPANEL_MASTER_KEY_FILE")
    code, out, err = invoke(
        migrated_db_path, "set-api-auth", "node-a", "--stdin", input_text=SECRET + "\n"
    )
    assert code == 1 and err.startswith("error: master key unavailable:")
    assert_not_leaked(migrated_db_path, SECRET, out, err)
    assert stored_key.__name__  # the helper is still importable; nothing was written
    assert rows(migrated_db_path, "SELECT api_auth_enc FROM nodes") == [(None,)]


def test_a_wrong_sized_master_key_is_a_clean_error(migrated_db_path: Path, cli_env: Path) -> None:
    make_node(migrated_db_path)
    cli_env.write_bytes(b"too short")
    code, out, err = invoke(
        migrated_db_path, "set-api-auth", "node-a", "--stdin", input_text=SECRET + "\n"
    )
    assert code == 1 and "master key" in err
    assert_not_leaked(migrated_db_path, SECRET, out, err)


@pytest.mark.parametrize(
    ("error", "shown"),
    [
        (RuntimeError, "error: database error: RuntimeError"),  # the class name, never the text
        (ValueError, "error: unexpected error: ValueError"),
        (KeyError, "error: unexpected error: KeyError"),
    ],
)
def test_an_unexpected_failure_does_not_print_the_key_or_a_traceback(
    migrated_db_path: Path, monkeypatch: pytest.MonkeyPatch, error: type[Exception], shown: str
) -> None:
    make_node(migrated_db_path)

    async def boom(*args: object, **kwargs: object) -> None:
        raise error(f"cannot store {SECRET}")

    monkeypatch.setattr(nodes_domain, "set_api_auth", boom)
    result = runner.invoke(
        node_cmd.app,
        ["set-api-auth", "node-a", "--stdin", "--db", str(migrated_db_path)],
        input=SECRET + "\n",
    )
    combined = result.stdout + result.stderr + repr(result.exception)
    assert result.exit_code == 1
    assert SECRET not in combined
    assert "Traceback" not in combined
    assert result.stderr.strip() == shown


# --- clear --------------------------------------------------------------------------------------


def test_clear_removes_both_keys(migrated_db_path: Path) -> None:
    make_node(migrated_db_path)
    invoke(migrated_db_path, "set-api-auth", "node-a", "--stdin", input_text=SECRET + "\n")
    invoke(migrated_db_path, "set-api-auth", "node-a", "--stdin", input_text=SECRET_2 + "\n")
    code, out, err = invoke(migrated_db_path, "set-api-auth", "node-a", "--clear")
    assert (code, out.strip(), err) == (0, "cleared", "")
    assert stored_key(migrated_db_path) is None
    assert stored_key(migrated_db_path, previous=True) is None
    ((actor, action),) = rows(
        migrated_db_path, "SELECT actor, action FROM audit_log WHERE action = 'node.api_auth_clear'"
    )
    assert (actor, action) == ("cli", "node.api_auth_clear")
    assert_not_leaked(migrated_db_path, SECRET, out, err)
    assert_not_leaked(migrated_db_path, SECRET_2, out, err)


def test_clear_does_not_prompt_and_works_without_a_key(migrated_db_path: Path) -> None:
    make_node(migrated_db_path)
    code, out, _ = invoke(migrated_db_path, "set-api-auth", "node-a", "--clear")
    assert code == 0 and out.strip() == "cleared"
    assert "API key" not in out
    assert rows(
        migrated_db_path, "SELECT count(*) FROM audit_log WHERE action = 'node.api_auth_clear'"
    ) == [(0,)]


def test_clear_needs_no_master_key(migrated_db_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    make_node(migrated_db_path)
    invoke(migrated_db_path, "set-api-auth", "node-a", "--stdin", input_text=SECRET + "\n")
    monkeypatch.delenv("MTPANEL_MASTER_KEY_FILE")
    assert invoke(migrated_db_path, "set-api-auth", "node-a", "--clear")[0] == 0
    assert stored_key.__name__
    assert rows(migrated_db_path, "SELECT api_auth_enc FROM nodes") == [(None,)]


def test_clear_cannot_be_combined_with_stdin(migrated_db_path: Path) -> None:
    make_node(migrated_db_path)
    invoke(migrated_db_path, "set-api-auth", "node-a", "--stdin", input_text=SECRET + "\n")
    code, _, err = invoke(
        migrated_db_path, "set-api-auth", "node-a", "--clear", "--stdin", input_text=SECRET_2 + "\n"
    )
    assert code == 2 and "--clear" in err
    assert stored_key(migrated_db_path) == SECRET  # nothing changed


def test_clear_of_an_unknown_node(migrated_db_path: Path) -> None:
    code, _, err = invoke(migrated_db_path, "set-api-auth", "ghost", "--clear")
    assert code == 2 and "no node matches" in err


def test_a_cleared_node_can_still_be_started(migrated_db_path: Path) -> None:
    make_node(migrated_db_path)
    invoke(migrated_db_path, "set-api-auth", "node-a", "--stdin", input_text=SECRET + "\n")
    invoke(migrated_db_path, "set-api-auth", "node-a", "--clear")
    code, out, _ = invoke(migrated_db_path, "start", "node-a")
    assert code == 0 and "observation started" in out
