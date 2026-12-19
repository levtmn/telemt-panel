"""Exercise deploy/dev/{deploy,verify}.sh end to end with a fake ssh and a fake uv.

The real scripts run on the owner's machine against the dev VM; here the "VM" is a temp HOME.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
DEV = ROOT / "deploy" / "dev"
HEX64 = "ab" * 32

FAKE_SSH = """#!/usr/bin/env bash
# fake ssh: drop options and the host, then run the remote command locally in $HOME like a real
# login shell would (stdin passes through)
while [ $# -gt 0 ]; do case "$1" in -o) shift 2 ;; -*) shift ;; *) break ;; esac; done
host="$1"; shift
if [ -n "${FAKE_SSH_FAIL:-}" ]; then echo "ssh: connect to host $host: refused" >&2; exit 255; fi
cd "$HOME" && exec bash -c "$*"
"""

FAKE_UV = """#!/usr/bin/env bash
echo "$*" >> "$FAKE_UV_LOG"
case "$*" in
  --version) echo "uv 0.0-fake"; exit 0 ;;
  *"mtpanel --help"*)
    [ -z "${FAKE_UV_HELP_FAIL:-}" ] || exit 2
    printf '%s\\n' "${FAKE_UV_HELP:-}"; exit 0 ;;
  *"python -c"*) exit 1 ;;
esac
if [ -n "${FAKE_UV_FAIL:-}" ] && [[ "$*" == *"$FAKE_UV_FAIL"* ]]; then
  echo "fake failure: $*"; exit 1
fi
if [[ "$*" == *"pytest -q"* ]] && [ -n "${FAKE_UV_LEAK:-}" ]; then echo "leaked $FAKE_UV_LEAK"; fi
exit 0
"""


# user-systemd stand-ins; "user systemd available" is switched on with FAKE_SYSTEMD=1
FAKE_SYSTEMCTL = """#!/usr/bin/env bash
echo "systemctl $*" >> "$FAKE_SD_LOG"
case "$*" in
  *show-environment*) [ "${FAKE_SYSTEMD:-}" = 1 ]; exit $? ;;
  *"is-active"*"mtpanel-dev-worker.service"*) [ "${FAKE_WORKER_ACTIVE:-}" = 1 ]; exit $? ;;
  *"is-active"*"mtpanel-dev-verify.service"*) [ "${FAKE_VERIFY_ACTIVE:-}" = 1 ]; exit $? ;;
esac
exit 0
"""

FAKE_SYSTEMD_RUN = """#!/usr/bin/env bash
echo "systemd-run $*" >> "$FAKE_SD_LOG"
while [ $# -gt 0 ]; do
  case "$1" in
    -p) shift 2 ;;
    --setenv=*) export "${1#--setenv=}"; shift ;;
    --*) shift ;;
    *) break ;;
  esac
done
if [ -n "${FAKE_SD_RUN_RC:-}" ]; then exit "$FAKE_SD_RUN_RC"; fi
exec "$@"
"""

FAKE_LOGINCTL = """#!/usr/bin/env bash
echo "loginctl $*" >> "$FAKE_SD_LOG"
echo "${FAKE_LINGER:-no}"
"""

FAKE_JOURNALCTL = """#!/usr/bin/env bash
echo "journalctl $*" >> "$FAKE_SD_LOG"
echo "worker journal line ee$FAKE_JOURNAL_HEX"
"""

# the official uv installer, as far as these scripts care: it drops a `uv` into ~/.local/bin
FAKE_CURL = """#!/usr/bin/env bash
printf 'mkdir -p "$HOME/.local/bin" && install -m 755 "%s" "$HOME/.local/bin/uv"\\n' "$FAKE_UV_SRC"
"""


@pytest.fixture
def env(tmp_path: Path) -> dict[str, str]:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for name, body in (
        ("ssh", FAKE_SSH),
        ("uv", FAKE_UV),
        ("systemctl", FAKE_SYSTEMCTL),
        ("systemd-run", FAKE_SYSTEMD_RUN),
        ("loginctl", FAKE_LOGINCTL),
        ("journalctl", FAKE_JOURNALCTL),
    ):
        (bindir / name).write_text(body)
        (bindir / name).chmod(0o755)
    # PATH of a bare non-interactive ssh command: the fake tools, but no uv and no curl
    pristine = tmp_path / "pristine"
    pristine.mkdir()
    for name in ("ssh", "systemctl", "systemd-run", "loginctl", "journalctl"):
        (pristine / name).symlink_to(bindir / name)
    (pristine / "curl").write_text(FAKE_CURL)
    (pristine / "curl").chmod(0o755)
    home = tmp_path / "home"
    home.mkdir()
    e = dict(os.environ)
    # the runner's XDG paths must not leak in: the scripts honour XDG_CONFIG_HOME over $HOME/.config
    for k in ("XDG_CONFIG_HOME", "XDG_RUNTIME_DIR"):
        e.pop(k, None)
    e.update(
        HOME=str(home),
        MTPANEL_DEV_SSH=str(bindir / "ssh"),
        MTPANEL_DEV_UV=str(bindir / "uv"),
        MTPANEL_DEV_REPORT=str(tmp_path / "report.txt"),
        FAKE_UV_LOG=str(tmp_path / "uv.log"),
        FAKE_UV_SRC=str(bindir / "uv"),
        FAKE_SD_LOG=str(tmp_path / "sd.log"),
        FAKE_UV_HELP="  db   database\n  selftest  checks",
        FAKE_PRISTINE_PATH=f"{pristine}:/usr/bin:/bin",
        MTPANEL_DEV_HOST="dev-vm",
    )
    for k in (
        "FAKE_SSH_FAIL",
        "FAKE_UV_FAIL",
        "FAKE_UV_LEAK",
        "FAKE_UV_HELP_FAIL",
        "FAKE_SYSTEMD",
        "FAKE_WORKER_ACTIVE",
        "FAKE_VERIFY_ACTIVE",
        "FAKE_SD_RUN_RC",
        "FAKE_LINGER",
        "FAKE_JOURNAL_HEX",
        "PYTEST_ADDOPTS",
        "MTPANEL_DEV_VERIFY_GUARD",
        "MTPANEL_DEV_VERIFY_MEMORY_MAX",
        "MTPANEL_DEV_VERIFY_CPU_QUOTA",
        "MTPANEL_DEV_VERIFY_RUNTIME_MAX",
    ):
        e.pop(k, None)
    # the bin dir leads PATH so the fake systemd tools shadow any real ones
    e["PATH"] = f"{bindir}:{e['PATH']}"
    return e


def run(
    script: str, *args: str, env: dict[str, str], cwd: Path
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        ["bash", str(DEV / script), *args],  # noqa: S607
        env=env,
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def test_scripts_are_syntactically_valid() -> None:
    scripts = [str(DEV / n) for n in ("common.sh", "deploy.sh", "verify.sh", "remote.sh")]
    for script in scripts:
        subprocess.run(["bash", "-n", script], check=True)  # noqa: S603, S607
    shellcheck = shutil.which("shellcheck")
    if shellcheck:
        subprocess.run([shellcheck, "-S", "warning", "-x", *scripts], check=True)  # noqa: S603


def test_verify_all_stages_pass(env: dict[str, str], tmp_path: Path) -> None:
    res = run("verify.sh", env=env, cwd=tmp_path)
    assert res.returncode == 0, res.stdout + res.stderr
    report = Path(env["MTPANEL_DEV_REPORT"]).read_text()
    for stage in ("env", "sync", "config", "ruff", "mypy", "unit", "migrate", "e2e", "selftest"):
        assert f"::stage-result:: {stage} PASS" in report, stage
    assert "VERIFY OK" in report
    assert "docker SKIP" in report or "docker PASS" in report
    uv_log = Path(env["FAKE_UV_LOG"]).read_text()
    assert "sync --frozen --python 3.12" in uv_log
    assert "run --frozen pytest -q" in uv_log
    # the code landed on the "VM" and the dev config was created there, not in the report
    vm = Path(env["HOME"]) / "mtpanel-dev"
    assert (vm / "src" / "pyproject.toml").is_file()
    assert 'env = "dev"' in (vm / "config" / "mtpanel.toml").read_text()
    assert oct((vm / "config" / "master.key").stat().st_mode & 0o777) == "0o400"
    assert (vm / "config" / "master.key").stat().st_size == 32


def test_failed_stage_does_not_stop_the_run_and_sets_exit_1(
    env: dict[str, str], tmp_path: Path
) -> None:
    env["FAKE_UV_FAIL"] = "mypy"
    res = run("verify.sh", env=env, cwd=tmp_path)
    assert res.returncode == 1
    report = Path(env["MTPANEL_DEV_REPORT"]).read_text()
    assert "::stage-result:: mypy FAIL rc=1" in report
    assert "::stage-result:: unit PASS" in report  # later stages still ran
    assert "VERIFY FAILED" in report


def test_unreachable_host_fails_fast(env: dict[str, str], tmp_path: Path) -> None:
    env["FAKE_SSH_FAIL"] = "1"
    res = run("verify.sh", env=env, cwd=tmp_path)
    assert res.returncode != 0
    assert "cannot ssh" in res.stderr


def test_secret_like_hex_is_masked_in_report(env: dict[str, str], tmp_path: Path) -> None:
    env["FAKE_UV_LEAK"] = HEX64
    res = run("verify.sh", env=env, cwd=tmp_path)
    assert res.returncode == 0
    report = Path(env["MTPANEL_DEV_REPORT"]).read_text()
    assert HEX64 not in report
    assert HEX64 not in res.stdout
    assert "<hex-redacted>" in report


def test_missing_commands_are_skipped_not_failed(env: dict[str, str], tmp_path: Path) -> None:
    env["FAKE_UV_HELP"] = "  version  Print the version."
    run("verify.sh", env=env, cwd=tmp_path)
    log = Path(env["FAKE_UV_LOG"]).read_text()
    assert "mtpanel db upgrade" not in log  # fake `mtpanel --help` lists no db command
    env["FAKE_UV_HELP"] = "  db   database\n  selftest  checks"
    res = run("verify.sh", env=env, cwd=tmp_path)
    assert res.returncode == 0
    log = Path(env["FAKE_UV_LOG"]).read_text()
    assert "mtpanel db upgrade" in log
    assert "mtpanel selftest" in log


def test_commands_are_found_in_the_rich_box_that_typer_prints(
    env: dict[str, str], tmp_path: Path
) -> None:
    box = ["╭─ Commands ─╮", "│ version  Print the version. │", "│ db       Database. │"]
    env["FAKE_UV_HELP"] = "\n".join([*box, "│ selftest  Checks. │"])
    res = run("verify.sh", env=env, cwd=tmp_path)
    assert res.returncode == 0
    log = Path(env["FAKE_UV_LOG"]).read_text()
    assert "mtpanel db upgrade" in log
    assert "mtpanel selftest" in log


def test_deploy_no_start_preserves_state_and_venv(env: dict[str, str], tmp_path: Path) -> None:
    assert run("deploy.sh", "--no-start", env=env, cwd=tmp_path).returncode == 0
    vm = Path(env["HOME"]) / "mtpanel-dev"
    key = (vm / "config" / "master.key").read_bytes()
    (vm / "data").mkdir(exist_ok=True)
    (vm / "data" / "mtpanel.db").write_text("state")
    (vm / "src" / ".venv").mkdir()
    (vm / "src" / ".venv" / "marker").write_text("v")
    assert run("deploy.sh", "--no-start", env=env, cwd=tmp_path).returncode == 0
    assert (vm / "config" / "master.key").read_bytes() == key
    assert (vm / "data" / "mtpanel.db").read_text() == "state"
    assert (vm / "src" / ".venv" / "marker").read_text() == "v"
    assert (vm / "src.prev").is_dir()


def test_deploy_without_web_app_is_not_an_error(env: dict[str, str], tmp_path: Path) -> None:
    res = run("deploy.sh", env=env, cwd=tmp_path)
    assert res.returncode == 0, res.stdout + res.stderr
    assert "web app is not part of this revision" in res.stdout


@pytest.mark.parametrize(
    ("var", "value"),
    [("MTPANEL_DEV_HOST", "a;rm -rf /"), ("MTPANEL_DEV_DIR", "x'; touch /tmp/pwned; '")],
)
def test_rejects_unsafe_settings(env: dict[str, str], tmp_path: Path, var: str, value: str) -> None:
    env[var] = value
    res = run("deploy.sh", "--no-start", env=env, cwd=tmp_path)
    assert res.returncode == 1
    assert "unexpected characters" in res.stderr
    assert not Path("/tmp/pwned").exists()


def test_tunnel_prints_command(env: dict[str, str], tmp_path: Path) -> None:
    res = run("deploy.sh", "tunnel", env=env, cwd=tmp_path)
    assert res.returncode == 0
    assert "ssh -N -L 8000:127.0.0.1:8000 dev-vm" in res.stdout


def test_admin_command_runs_mtpanel_admin_on_the_vm_without_a_password_in_argv(
    env: dict[str, str], tmp_path: Path
) -> None:
    assert run("deploy.sh", "--no-start", env=env, cwd=tmp_path).returncode == 0
    res = run("deploy.sh", "admin", "create", "alice", env=env, cwd=tmp_path)
    assert res.returncode == 0, res.stdout + res.stderr
    log = Path(env["FAKE_UV_LOG"]).read_text()
    assert "mtpanel admin create alice" in log
    assert "password" not in log.lower()


def test_admin_command_needs_a_subcommand(env: dict[str, str], tmp_path: Path) -> None:
    res = run("deploy.sh", "admin", env=env, cwd=tmp_path)
    assert res.returncode == 1
    assert "usage" in res.stderr


# ---- honest verdicts, bootstrap, resource guard, worker unit ----------------------------------


def remote(
    *args: str, env: dict[str, str], extra: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    """Run remote.sh directly, as the VM does after the ssh hop."""
    e = {**env, **(extra or {})}
    return subprocess.run(  # noqa: S603
        ["bash", str(DEV / "remote.sh"), *args],  # noqa: S607
        env=e,
        cwd=e["HOME"],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def verdicts(out: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in out.splitlines():
        if line.startswith("::stage-result:: "):
            name, _, rest = line.removeprefix("::stage-result:: ").partition(" ")
            result[name] = rest
    return result


def vm_dir(tmp_path: Path) -> str:
    """A bare dev dir with an (empty) src tree, as `swap` leaves it."""
    (tmp_path / "d" / "src").mkdir(parents=True, exist_ok=True)
    return str(tmp_path / "d")


def pristine_env(env: dict[str, str]) -> dict[str, str]:
    e = {**env, "PATH": env["FAKE_PRISTINE_PATH"]}
    e.pop("MTPANEL_DEV_UV")
    if shutil.which("uv", path=e["PATH"]):
        pytest.skip("a real uv is on the minimal PATH of this machine")
    return e


def test_verify_on_a_pristine_vm_bootstraps_uv_like_deploy(
    env: dict[str, str], tmp_path: Path
) -> None:
    e = pristine_env(env)
    res = run("verify.sh", env=e, cwd=tmp_path)
    assert res.returncode == 0, res.stdout + res.stderr
    report = Path(e["MTPANEL_DEV_REPORT"]).read_text()
    assert (Path(e["HOME"]) / ".local" / "bin" / "uv").is_file()
    for stage in ("env", "sync", "ruff", "mypy", "unit"):
        assert f"::stage-result:: {stage} PASS" in report, report
    assert "VERIFY OK" in report


def test_deploy_on_a_pristine_vm_finds_the_user_local_uv_in_later_ssh_sessions(
    env: dict[str, str], tmp_path: Path
) -> None:
    e = pristine_env(env)
    res = run("deploy.sh", "--no-start", env=e, cwd=tmp_path)
    assert res.returncode == 0, res.stdout + res.stderr
    assert "sync --frozen --python 3.12" in Path(e["FAKE_UV_LOG"]).read_text()


def test_verify_stops_cleanly_when_uv_cannot_be_installed(
    env: dict[str, str], tmp_path: Path
) -> None:
    e = pristine_env(env)
    e["MTPANEL_DEV_SKIP_UV_INSTALL"] = "1"
    res = run("verify.sh", env=e, cwd=tmp_path)
    assert res.returncode == 2
    assert "prepare step failed" in Path(e["MTPANEL_DEV_REPORT"]).read_text()


def test_stages_that_need_uv_fail_as_a_missing_prerequisite_never_pass(
    env: dict[str, str], tmp_path: Path
) -> None:
    e = pristine_env(env)
    res = remote("verify", env=e, extra={"MTPANEL_DEV_DIR": vm_dir(tmp_path)})
    v = verdicts(res.stdout)
    for stage in ("env", "sync", "ruff", "mypy", "unit", "migrate", "e2e", "selftest"):
        assert v[stage].startswith("FAIL"), (stage, res.stdout)
    assert "prerequisite missing" in res.stdout
    assert "::verify-done::" in res.stdout
    assert res.returncode == 1


def test_remote_exit_code_reflects_failed_stages(env: dict[str, str], tmp_path: Path) -> None:
    ok = remote("verify", env=env, extra={"MTPANEL_DEV_DIR": vm_dir(tmp_path)})
    assert ok.returncode == 0, ok.stdout
    bad = remote(
        "verify",
        env=env,
        extra={"MTPANEL_DEV_DIR": vm_dir(tmp_path), "FAKE_UV_FAIL": "mypy"},
    )
    assert bad.returncode == 1
    assert verdicts(bad.stdout)["mypy"] == "FAIL rc=1"
    assert "::verify-done::" in bad.stdout


def test_absent_commands_are_an_explained_skip_not_a_pass(
    env: dict[str, str], tmp_path: Path
) -> None:
    env["FAKE_UV_HELP"] = "  version  Print the version."
    res = remote("verify", env=env, extra={"MTPANEL_DEV_DIR": vm_dir(tmp_path)})
    assert res.returncode == 0, res.stdout
    v = verdicts(res.stdout)
    assert v["selftest"].startswith("SKIP (")
    assert "selftest" in v["selftest"]
    assert v["migrate"].startswith("SKIP (")
    assert "'mtpanel db'" in v["migrate"]
    assert v["unit"] == "PASS"


def test_a_failing_command_discovery_is_a_failure_not_a_skip(
    env: dict[str, str], tmp_path: Path
) -> None:
    env["FAKE_UV_HELP_FAIL"] = "1"
    res = remote("verify", env=env, extra={"MTPANEL_DEV_DIR": vm_dir(tmp_path)})
    v = verdicts(res.stdout)
    assert v["migrate"].startswith("FAIL")
    assert v["selftest"].startswith("FAIL")
    assert res.returncode == 1


def sd_log(env: dict[str, str]) -> str:
    p = Path(env["FAKE_SD_LOG"])
    return p.read_text() if p.exists() else ""


def test_verify_runs_under_the_default_resource_guard(env: dict[str, str], tmp_path: Path) -> None:
    env["FAKE_SYSTEMD"] = "1"
    res = run("verify.sh", env=env, cwd=tmp_path)
    assert res.returncode == 0, res.stdout + res.stderr
    log = sd_log(env)
    assert "MemoryMax=400M" in log
    assert "MemorySwapMax=0" in log
    assert "CPUQuota=50%" in log
    assert "RuntimeMaxSec=1800" in log
    assert "--unit=mtpanel-dev-verify" in log
    assert "resource guard: MemoryMax=400M" in Path(env["MTPANEL_DEV_REPORT"]).read_text()
    assert "::stage-result:: unit PASS" in Path(env["MTPANEL_DEV_REPORT"]).read_text()


def test_guard_limits_can_be_overridden(env: dict[str, str], tmp_path: Path) -> None:
    env.update(
        FAKE_SYSTEMD="1",
        MTPANEL_DEV_VERIFY_MEMORY_MAX="256M",
        MTPANEL_DEV_VERIFY_CPU_QUOTA="25%",
        MTPANEL_DEV_VERIFY_RUNTIME_MAX="900",
    )
    assert run("verify.sh", env=env, cwd=tmp_path).returncode == 0
    log = sd_log(env)
    assert "MemoryMax=256M" in log
    assert "CPUQuota=25%" in log
    assert "RuntimeMaxSec=900" in log


def test_guard_can_be_switched_off(env: dict[str, str], tmp_path: Path) -> None:
    env.update(FAKE_SYSTEMD="1", MTPANEL_DEV_VERIFY_GUARD="0")
    assert run("verify.sh", env=env, cwd=tmp_path).returncode == 0
    assert "systemd-run" not in sd_log(env)


def test_no_user_systemd_means_an_unguarded_run(env: dict[str, str], tmp_path: Path) -> None:
    res = run("verify.sh", env=env, cwd=tmp_path)
    assert res.returncode == 0
    assert "systemd-run" not in sd_log(env)
    assert "resource guard: not active" in Path(env["MTPANEL_DEV_REPORT"]).read_text()


@pytest.mark.parametrize(
    ("var", "value"),
    [
        ("MTPANEL_DEV_VERIFY_MEMORY_MAX", "400M -p ExecStartPre=/bin/evil"),
        ("MTPANEL_DEV_VERIFY_CPU_QUOTA", "fifty"),
        ("MTPANEL_DEV_VERIFY_RUNTIME_MAX", "1h; touch /tmp/pwned"),
    ],
)
def test_guard_values_are_validated(
    env: dict[str, str], tmp_path: Path, var: str, value: str
) -> None:
    env["FAKE_SYSTEMD"] = "1"
    env[var] = value
    res = run("verify.sh", env=env, cwd=tmp_path)
    assert res.returncode == 1
    assert var in res.stderr
    assert "systemd-run" not in sd_log(env)


def test_a_guarded_stage_failure_is_a_failed_verify_not_an_incomplete_one(
    env: dict[str, str], tmp_path: Path
) -> None:
    env.update(FAKE_SYSTEMD="1", FAKE_UV_FAIL="mypy")
    res = run("verify.sh", env=env, cwd=tmp_path)
    assert res.returncode == 1
    assert "VERIFY FAILED" in Path(env["MTPANEL_DEV_REPORT"]).read_text()


def test_a_killed_guard_unit_is_reported_as_an_incomplete_run(
    env: dict[str, str], tmp_path: Path
) -> None:
    env.update(FAKE_SYSTEMD="1", FAKE_SD_RUN_RC="137")
    res = run("verify.sh", env=env, cwd=tmp_path)
    assert res.returncode == 2
    report = Path(env["MTPANEL_DEV_REPORT"]).read_text()
    assert "VERIFY INCOMPLETE" in report
    assert "limit hit or killed" in report


def test_verify_stops_the_dev_worker_and_starts_it_again(
    env: dict[str, str], tmp_path: Path
) -> None:
    env.update(FAKE_SYSTEMD="1", FAKE_WORKER_ACTIVE="1")
    assert run("verify.sh", env=env, cwd=tmp_path).returncode == 0
    log = sd_log(env).splitlines()
    stop = log.index("systemctl --user stop mtpanel-dev-worker.service")
    start = log.index("systemctl --user start mtpanel-dev-worker.service")
    guard = next(i for i, ln in enumerate(log) if ln.startswith("systemd-run"))
    assert stop < guard < start


def test_an_idle_worker_is_left_alone_by_verify(env: dict[str, str], tmp_path: Path) -> None:
    env["FAKE_SYSTEMD"] = "1"
    assert run("verify.sh", env=env, cwd=tmp_path).returncode == 0
    assert "mtpanel-dev-worker.service" not in sd_log(env).replace(
        "is-active --quiet mtpanel-dev-worker.service", ""
    )


def deployed_vm(env: dict[str, str], tmp_path: Path) -> Path:
    assert run("deploy.sh", "--no-start", env=env, cwd=tmp_path).returncode == 0
    vm = Path(env["HOME"]) / "mtpanel-dev"
    mtpanel = vm / "src" / ".venv" / "bin" / "mtpanel"
    mtpanel.parent.mkdir(parents=True)
    mtpanel.write_text("#!/bin/sh\n")
    mtpanel.chmod(0o755)
    return vm


def test_worker_start_writes_the_user_unit_and_does_not_enable_lingering(
    env: dict[str, str], tmp_path: Path
) -> None:
    env["FAKE_SYSTEMD"] = "1"
    vm = deployed_vm(env, tmp_path)
    res = run("deploy.sh", "worker", "start", env=env, cwd=tmp_path)
    assert res.returncode == 0, res.stdout + res.stderr
    unit = (Path(env["HOME"]) / ".config/systemd/user/mtpanel-dev-worker.service").read_text()
    for line in (
        "Type=notify",
        "WatchdogSec=60",
        "Restart=on-failure",
        "RestartSec=5",
        "MemoryMax=300M",
        "TimeoutStartSec=120",
        f"Environment=MTPANEL_CONFIG={vm}/config/mtpanel.toml",
        f"Environment=MTPANEL_MASTER_KEY_FILE={vm}/config/master.key",
        f"ExecStart={vm}/src/.venv/bin/mtpanel worker run",
    ):
        assert line in unit.splitlines(), line
    log = sd_log(env)
    assert "systemctl --user daemon-reload" in log
    assert "systemctl --user start mtpanel-dev-worker.service" in log
    assert "enable-linger" not in log
    assert "sudo loginctl enable-linger" in res.stdout  # printed for the owner to run
    assert "enable " not in log


def test_worker_start_is_quiet_about_lingering_when_it_is_already_on(
    env: dict[str, str], tmp_path: Path
) -> None:
    env.update(FAKE_SYSTEMD="1", FAKE_LINGER="yes")
    deployed_vm(env, tmp_path)
    res = run("deploy.sh", "worker", "start", env=env, cwd=tmp_path)
    assert res.returncode == 0
    assert "enable-linger" not in res.stdout


def test_worker_stop_status_logs(env: dict[str, str], tmp_path: Path) -> None:
    env.update(FAKE_SYSTEMD="1", FAKE_JOURNAL_HEX="ab" * 32)
    deployed_vm(env, tmp_path)
    assert run("deploy.sh", "worker", "stop", env=env, cwd=tmp_path).returncode == 0
    assert run("deploy.sh", "worker", "status", env=env, cwd=tmp_path).returncode == 0
    logs = run("deploy.sh", "worker", "logs", env=env, cwd=tmp_path)
    assert logs.returncode == 0
    assert "worker journal line" in logs.stdout
    assert HEX64 not in logs.stdout
    log = sd_log(env)
    assert "systemctl --user stop mtpanel-dev-worker.service" in log
    assert "systemctl --user status mtpanel-dev-worker.service" in log
    assert "journalctl --user -u mtpanel-dev-worker.service" in log


def test_worker_needs_user_systemd_and_a_valid_subcommand(
    env: dict[str, str], tmp_path: Path
) -> None:
    deployed_vm(env, tmp_path)  # FAKE_SYSTEMD unset: no user manager
    res = run("deploy.sh", "worker", "start", env=env, cwd=tmp_path)
    assert res.returncode != 0
    assert "systemd --user is not reachable" in res.stdout
    bad = run("deploy.sh", "worker", "frobnicate", env=env, cwd=tmp_path)
    assert bad.returncode == 1
    assert "usage" in bad.stderr
