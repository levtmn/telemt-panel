from typer.testing import CliRunner

from mtpanel.cli import app

runner = CliRunner()


def test_version() -> None:
    res = runner.invoke(app, ["version"])
    assert res.exit_code == 0
    assert res.stdout.strip() == "1.0.0"


def test_refuses_root_without_optin(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.delenv("MTPANEL_ALLOW_ROOT")
    monkeypatch.setattr("os.geteuid", lambda: 0)
    res = runner.invoke(app, ["version"])
    assert res.exit_code == 2


def test_module_entry_points_actually_run_the_cli() -> None:
    """`python -m mtpanel.cli` is what deploy/control/mtpanel and the systemd units execute.

    Without a __main__ guard it prints nothing and exits 0, which silently disables backups.
    """
    import os
    import subprocess
    import sys

    env = {**os.environ, "MTPANEL_ALLOW_ROOT": "1"}
    for module in ("mtpanel.cli", "mtpanel"):
        res = subprocess.run(  # noqa: S603
            [sys.executable, "-m", module, "version"],
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert res.returncode == 0, res.stderr
        assert res.stdout.strip() == "1.0.0", (module, res.stdout)
