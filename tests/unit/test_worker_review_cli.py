"""Review round 1 of ``mtpanel worker``: secrets in start-up errors, the unit file, root."""

from __future__ import annotations

import os
import re
from pathlib import Path

import pytest
from typer.testing import CliRunner

from mtpanel.cli import app
from mtpanel.cli_cmds import worker as worker_cli
from mtpanel.config import Paths
from mtpanel.crypto import MASTER_KEY_FILENAME
from mtpanel.worker.runtime import DEFAULT_SHUTDOWN_GRACE_S, watchdog_interval_s
from tests.unit.test_worker_runtime_support import FAKE_SECRET, FAKE_SMTP_PASSWORD, FAKE_TOKEN

runner = CliRunner()
ROOT = Path(__file__).resolve().parents[2]
UNIT = ROOT / "deploy/control/systemd/mtpanel-worker.service"


def unit_value(name: str) -> str:
    text = UNIT.read_text(encoding="utf-8")
    match = re.search(rf"^{name}=(.*)$", text, re.MULTILINE)
    assert match is not None, name
    return match.group(1).strip()


# ---------------------------------------------------------------------------------------------
# A secret that ends up in the configuration file by mistake is not echoed
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize("command", [["worker", "run"], ["worker", "once"]])
@pytest.mark.parametrize(
    "body",
    [
        f'env = "dev"\n[telegram]\nadmin_chat_id = 1\nbot_token = "{FAKE_TOKEN}"\n',
        f'env = "dev"\nuser_secret = "{FAKE_SECRET}"\n',
        f'env = "dev"\n[smtp]\nhost = "mail.example.com"\npassword = "{FAKE_SMTP_PASSWORD}"\n',
        f'env = "dev"\n[telegram]\nadmin_chat_id = "{FAKE_TOKEN}"\n',
        f'env = "dev"\n[paths]\nstate_dir = 5\nrun_dir = "ee{FAKE_SECRET}"\n',
    ],
    ids=["extra-token", "extra-secret", "extra-smtp-password", "wrong-type", "ee-link-value"],
)
def test_an_invalid_configuration_never_echoes_its_values(
    tmp_path: Path, command: list[str], body: str
) -> None:
    path = tmp_path / "bad.toml"
    path.write_text(body, encoding="utf-8")
    result = runner.invoke(app, [*command, "--config", str(path)])
    assert result.exit_code == 1
    assert "invalid configuration" in result.output
    for planted in (FAKE_TOKEN, FAKE_TOKEN.split(":")[1], FAKE_SECRET, FAKE_SMTP_PASSWORD):
        assert planted not in result.output, planted
    assert "Traceback" not in result.output


def test_an_invalid_configuration_still_names_the_offending_key(tmp_path: Path) -> None:
    path = tmp_path / "bad.toml"
    path.write_text('env = "dev"\n[telegram]\nadmin_chat_id = 1\nbogus = 3\n', encoding="utf-8")
    result = runner.invoke(app, ["worker", "run", "--config", str(path)])
    assert result.exit_code == 1
    assert "telegram" in result.output
    assert "bogus" in result.output


def test_a_toml_syntax_error_is_reported_without_the_text(tmp_path: Path) -> None:
    path = tmp_path / "bad.toml"
    path.write_text(f'env = "dev\nsecret = "{FAKE_SECRET}"\n', encoding="utf-8")
    result = runner.invoke(app, ["worker", "run", "--config", str(path)])
    assert result.exit_code == 1
    assert FAKE_SECRET not in result.output
    assert "invalid configuration" in result.output


# ---------------------------------------------------------------------------------------------
# The unit file and the process agree
# ---------------------------------------------------------------------------------------------


def test_the_unit_runs_unprivileged_and_the_cli_would_refuse_root() -> None:
    assert unit_value("User") != "root"
    assert unit_value("Group") != "root"


def test_the_ping_interval_leaves_room_inside_watchdogsec() -> None:
    watchdog_s = int(unit_value("WatchdogSec").rstrip("s"))
    interval = watchdog_interval_s({"WATCHDOG_USEC": str(watchdog_s * 1_000_000)})
    assert interval == watchdog_s / 2
    # the default (no $WATCHDOG_USEC) must not be slower than the unit's watchdog either
    assert watchdog_interval_s({}) < watchdog_s


def test_the_stop_timeout_outlasts_the_shutdown_grace_period() -> None:
    stop_s = int(unit_value("TimeoutStopSec").rstrip("s"))
    assert stop_s >= DEFAULT_SHUTDOWN_GRACE_S + 5


def test_notifications_come_from_the_main_process_only() -> None:
    assert unit_value("Type") == "notify"
    assert unit_value("NotifyAccess") == "main"


def test_the_unit_delivers_the_master_key_under_the_name_the_code_reads() -> None:
    credential = unit_value("LoadCredential")
    assert credential.split(":", 1)[0] == MASTER_KEY_FILENAME


def test_the_unit_can_write_where_the_worker_writes() -> None:
    writable = unit_value("ReadWritePaths").split()
    paths = Paths()
    for needed in (paths.state_dir, paths.worker_lock.parent):
        assert any(
            str(needed) == w or str(needed).startswith(w.rstrip("/") + "/") for w in writable
        ), needed
    # the uploader's status is only read: it must not need write access
    assert str(paths.upload_dir) not in writable


def test_the_unit_points_at_the_default_configuration_file() -> None:
    assert unit_value("Environment=MTPANEL_CONFIG").endswith("/mtpanel.toml") or (
        "MTPANEL_CONFIG=/etc/mtpanel/mtpanel.toml" in UNIT.read_text(encoding="utf-8")
    )


def test_a_failing_start_is_restarted_but_a_clean_stop_is_not_a_failure() -> None:
    text = UNIT.read_text(encoding="utf-8")
    assert "Restart=always" in text
    assert "SuccessExitStatus" not in text  # exit status 0 is the only clean one


# ---------------------------------------------------------------------------------------------
# Root
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize("command", [["worker", "run"], ["worker", "once"]])
def test_the_mtpanel_command_refuses_root_before_anything_else(
    monkeypatch: pytest.MonkeyPatch, command: list[str], tmp_path: Path
) -> None:
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.delenv("MTPANEL_ALLOW_ROOT", raising=False)
    result = runner.invoke(app, [*command, "--config", str(tmp_path / "does-not-matter.toml")])
    assert result.exit_code == 2
    assert "must not run as root" in result.output


def test_root_refusal_needs_the_explicit_opt_in_value(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    for value in ("0", "true", "yes", ""):
        monkeypatch.setenv("MTPANEL_ALLOW_ROOT", value)
        with pytest.raises(SystemExit) as info:
            worker_cli.main()
        assert info.value.code == 2, value


# ---------------------------------------------------------------------------------------------
# Any other failure ends the process with one line, not with a rich traceback full of locals
# ---------------------------------------------------------------------------------------------


@pytest.fixture
def valid_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "mtpanel.toml"
    path.write_text(
        'env = "dev"\n[paths]\n'
        f'state_dir = "{tmp_path}"\nrun_dir = "{tmp_path}"\nupload_dir = "{tmp_path}"\n'
        "[telegram]\nadmin_chat_id = 123456789\n",
        encoding="utf-8",
    )
    monkeypatch.delenv("NOTIFY_SOCKET", raising=False)
    return path


@pytest.mark.parametrize("command", ["run", "once"])
def test_an_unexpected_error_prints_one_line_without_values(
    valid_config: Path, monkeypatch: pytest.MonkeyPatch, command: str
) -> None:
    from sqlalchemy.exc import OperationalError

    from mtpanel.worker import runtime

    def boom(*_args: object, **_kwargs: object) -> object:
        local_secret = FAKE_SECRET  # noqa: F841 (a local that a traceback with locals would show)
        raise OperationalError(f"select {FAKE_TOKEN}", {"token": FAKE_TOKEN}, Exception(FAKE_TOKEN))

    monkeypatch.setattr(runtime.Worker, "from_settings", classmethod(boom))
    result = runner.invoke(app, ["worker", command, "--config", str(valid_config)])
    assert result.exit_code == 1
    assert "Traceback" not in result.output
    assert FAKE_TOKEN not in result.output
    assert FAKE_SECRET not in result.output
    assert "OperationalError" in result.output
    assert len(result.output.strip().splitlines()) == 1


def test_an_exception_group_from_the_task_group_is_reported_by_class_only(
    valid_config: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mtpanel.worker import runtime

    async def broken(self: object) -> int:
        raise ExceptionGroup("loops", [ValueError(FAKE_TOKEN)])

    monkeypatch.setattr(runtime.Worker, "run_until_signalled", broken)
    monkeypatch.setattr(
        runtime.Worker, "from_settings", classmethod(lambda cls, *_a, **_k: cls.__new__(cls))
    )
    result = runner.invoke(app, ["worker", "run", "--config", str(valid_config)])
    assert result.exit_code == 1
    assert FAKE_TOKEN not in result.output
    assert "Traceback" not in result.output


# ---------------------------------------------------------------------------------------------
# describe_config_error
# ---------------------------------------------------------------------------------------------


def _write_extra_keys(tmp_path: Path, count: int) -> Path:
    path = tmp_path / "many.toml"
    keys = "\n".join(f"extra{n} = {n}" for n in range(count))
    path.write_text(f'env = "dev"\n{keys}\n', encoding="utf-8")
    return path


def test_at_most_ten_problems_are_listed(tmp_path: Path) -> None:
    path = _write_extra_keys(tmp_path, 10)
    result = runner.invoke(app, ["worker", "run", "--config", str(path)])
    assert result.exit_code == 1
    assert "extra9" in result.output
    assert "more" not in result.output


def test_more_than_ten_problems_are_summarised(tmp_path: Path) -> None:
    path = _write_extra_keys(tmp_path, 13)
    result = runner.invoke(app, ["worker", "run", "--config", str(path)])
    assert result.exit_code == 1
    assert "extra9" in result.output
    assert "extra10" not in result.output
    assert "and 3 more" in result.output


def test_a_toml_error_names_line_and_column_only(tmp_path: Path) -> None:
    path = tmp_path / "bad.toml"
    path.write_text('env = "dev"\n[x\n', encoding="utf-8")
    result = runner.invoke(app, ["worker", "run", "--config", str(path)])
    assert result.exit_code == 1
    assert "TOML syntax error" in result.output
    assert "line 2" in result.output


def test_describe_config_error_of_an_unknown_exception_is_its_class_name() -> None:
    assert worker_cli.describe_config_error(KeyError(FAKE_TOKEN)) == "KeyError"


# ---------------------------------------------------------------------------------------------
# Survivors of the first mutation round
# ---------------------------------------------------------------------------------------------


def test_the_worker_group_without_a_command_prints_its_help() -> None:
    result = runner.invoke(app, ["worker"])
    assert "run" in result.output
    assert "once" in result.output
    assert "Usage" in result.output


def test_errors_go_to_stderr_not_stdout(tmp_path: Path) -> None:
    result = runner.invoke(app, ["worker", "run", "--config", str(tmp_path / "missing.toml")])
    assert "configuration file not found" in result.stderr
    assert "configuration file not found" not in result.stdout


def test_the_root_refusal_goes_to_stderr(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.delenv("MTPANEL_ALLOW_ROOT", raising=False)
    with pytest.raises(SystemExit):
        worker_cli.main()
    captured = capsys.readouterr()
    assert "must not run as root" in captured.err
    assert captured.out == ""


def test_a_config_error_does_not_carry_the_pydantic_documentation_link(tmp_path: Path) -> None:
    path = tmp_path / "bad.toml"
    path.write_text('env = "dev"\nbogus = 1\n', encoding="utf-8")
    result = runner.invoke(app, ["worker", "run", "--config", str(path)])
    assert "pydantic.dev" not in result.output
    assert "For further information" not in result.output


def test_one_very_long_problem_is_cut_at_six_hundred_characters(tmp_path: Path) -> None:
    path = tmp_path / "long.toml"
    path.write_text(f'env = "dev"\n{"k" * 900} = 1\n', encoding="utf-8")
    result = runner.invoke(app, ["worker", "run", "--config", str(path)])
    (line,) = result.stderr.strip().splitlines()
    assert line.startswith("invalid configuration: ")
    assert len(line) - len("invalid configuration: ") == 600
    assert line.endswith("…")


def test_file_system_errors_show_their_reason_only() -> None:
    error = FileNotFoundError(2, "No such file or directory", "/secret/path/with/token")
    exit_ = worker_cli._startup_failure(error)
    assert isinstance(exit_, worker_cli.typer.Exit)
    assert exit_.exit_code == 1


def test_file_system_error_text_is_the_reason_not_the_path(
    capsys: pytest.CaptureFixture[str],
) -> None:
    worker_cli._startup_failure(FileNotFoundError(2, "No such file or directory", "/x/token"))
    err = capsys.readouterr().err
    assert "cannot start: FileNotFoundError: No such file or directory" in err
    assert "/x/token" not in err


def test_a_file_system_error_without_a_reason_prints_its_text(
    capsys: pytest.CaptureFixture[str],
) -> None:
    worker_cli._startup_failure(PermissionError("denied by policy"))
    assert "cannot start: PermissionError: denied by policy" in capsys.readouterr().err
