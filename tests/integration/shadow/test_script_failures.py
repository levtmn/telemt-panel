"""The generated script when things go wrong: refusals, rollback, fault injection per step."""

# ruff: noqa: S603, S607

from __future__ import annotations

import os
import re
import signal
import stat
import subprocess
import time
from pathlib import Path

import pytest

from tests.integration.shadow.conftest import NodeEnv, assert_no_secrets
from tests.unit.test_shadow_support import LEGACY, MIRROR, patch

ORIGINAL = LEGACY.encode()
LEGACY_UNITS = ("legacy-panel.service", "legacy-notify.timer")


def started(node: NodeEnv) -> list[str]:
    return [c.split()[-1] for c in node.tool_calls("systemctl") if c.startswith("systemctl start")]


def assert_pristine(node: NodeEnv) -> None:
    """The node looks exactly as before the script ran (apart from the kept backup)."""
    assert node.config.read_bytes() == ORIGINAL
    assert not node.dropin.exists()
    assert not node.nft_conf.exists()
    assert not node.nft_unit.exists()
    assert not (node.state / "nft.loaded").exists()
    assert node.leftovers() == []
    assert not list(node.root.rglob("*.shadow-prev"))
    assert not list(node.root.rglob("*.shadow-new.*"))
    assert not (node.root / "etc/mtpanel-node").exists()
    assert not (node.root / "etc/systemd/system/telemt.service.d").exists()


# ---------------------------------------------------------------------------
# Refusals: nothing is touched
# ---------------------------------------------------------------------------


def test_changed_config_exits_3_and_touches_nothing(node: NodeEnv) -> None:
    rendered = node.render()
    node.write_config(LEGACY + "# somebody edited this\n")
    edited = node.config.read_bytes()
    r = node.run(rendered)
    assert r.returncode == 3
    assert "has changed since the panel read it" in r.stderr
    assert rendered.old_sha256 in r.stderr
    assert node.config.read_bytes() == edited
    assert node.calls() == []  # not even a legacy unit was stopped
    assert node.backups() == []
    assert not node.dropin.exists()
    assert_no_secrets(r.stdout, r.stderr)


def test_one_byte_difference_is_enough(node: NodeEnv) -> None:
    rendered = node.render()
    node.write_config(LEGACY.replace("normal", "normaL"))
    assert node.run(rendered).returncode == 3


def test_line_ending_difference_is_a_difference(node: NodeEnv) -> None:
    rendered = node.render()
    node.write_config(LEGACY.replace("\n", "\r\n"))
    assert node.run(rendered).returncode == 3


def test_missing_config_exits_3(node: NodeEnv) -> None:
    rendered = node.render()
    node.config.unlink()
    r = node.run(rendered)
    assert r.returncode == 3
    assert "does not exist" in r.stderr
    assert node.calls() == []


def test_symlinked_config_exits_2(node: NodeEnv) -> None:
    rendered = node.render()
    real = node.root / "etc" / "real.toml"
    node.config.rename(real)
    node.config.symlink_to(real)
    r = node.run(rendered)
    assert r.returncode == 2
    assert "symlink" in r.stderr
    assert real.read_bytes() == ORIGINAL
    assert node.calls() == []


def test_not_root_exits_2_and_touches_nothing(node: NodeEnv) -> None:
    r = node.run(node.render(), env={"MTPANEL_SHADOW_EUID": "1000"})
    assert r.returncode == 2
    assert "must run as root" in r.stderr
    assert node.calls() == []
    assert node.config.read_bytes() == ORIGINAL


@pytest.mark.parametrize(
    "var", ["MTPANEL_SYSTEMCTL", "MTPANEL_NFT", "MTPANEL_CURL", "MTPANEL_SLEEP"]
)
def test_missing_tool_exits_2_before_any_change(node: NodeEnv, var: str) -> None:
    r = node.run(node.render(), env={var: "/nonexistent/tool"})
    assert r.returncode == 2
    assert "required commands not found" in r.stderr
    assert node.calls() == []
    assert node.config.read_bytes() == ORIGINAL


def test_unknown_option_exits_2(node: NodeEnv) -> None:
    r = node.run(node.render(), "--force")
    assert r.returncode == 2
    assert "unknown option" in r.stderr
    assert node.calls() == []


# ---------------------------------------------------------------------------
# telemt never answers: rollback
# ---------------------------------------------------------------------------


def test_api_never_up_rolls_back_to_the_exact_original_bytes(node: NodeEnv) -> None:
    node.config.chmod(0o640)
    if os.geteuid() == 0:
        os.chown(node.config, 1234, 5678)
    before = node.config.stat()
    r = node.run(node.render(), env={"FAKE_CURL_FAIL": "1"})
    assert r.returncode == 4
    assert "did not answer GET /v1/health" in r.stderr
    assert "ROLLING BACK" in r.stderr
    assert_pristine(node)
    after = node.config.stat()
    assert stat.S_IMODE(after.st_mode) == 0o640
    assert (after.st_uid, after.st_gid) == (before.st_uid, before.st_gid)
    assert len(node.backups()) == 1  # kept as a record
    assert_no_secrets(r.stdout, r.stderr)


def test_rollback_restarts_telemt_once_more_and_the_legacy_units(node: NodeEnv) -> None:
    node.run(node.render(), env={"FAKE_CURL_FAIL": "1"})
    calls = node.tool_calls("systemctl")
    assert [c for c in calls if c.startswith("systemctl restart")] == [
        "systemctl restart telemt.service"
    ] * 2
    assert started(node) == ["legacy-notify.timer", "legacy-panel.service"]
    assert calls[-3].startswith("systemctl restart")  # restart, then the legacy units
    assert "systemctl disable mtpanel-nft.service" in calls
    assert "nft delete table inet mtpanel" in node.calls()
    assert calls.count("systemctl daemon-reload") == 2


def test_api_wait_is_60_polls_of_one_second(node: NodeEnv) -> None:
    node.run(node.render(), env={"FAKE_CURL_FAIL": "1"})
    assert len(node.tool_calls("curl")) == 60
    assert node.tool_calls("sleep") == ["sleep 1"] * 60


def test_rollback_keeps_a_preexisting_nft_table(node: NodeEnv) -> None:
    node.run(node.render(), env={"FAKE_CURL_FAIL": "1", "FAKE_NFT_EXISTS": "1"})
    assert "nft delete table inet mtpanel" not in node.calls()


def test_rolled_back_node_can_be_patched_again(node: NodeEnv) -> None:
    rendered = node.render()
    assert node.run(rendered, env={"FAKE_CURL_FAIL": "1"}).returncode == 4
    assert node.run(rendered).returncode == 0
    assert node.config.read_bytes() == patch(LEGACY, (MIRROR,)).new_text.encode()
    assert len(node.backups()) == 2


# ---------------------------------------------------------------------------
# Fault injection at every step
# ---------------------------------------------------------------------------

#: (id, env that makes ONE step fail, exit code, whether the config had been replaced)
STEPS = [
    ("stop-first-unit", {"FAKE_FAIL_ONCE": "systemctl:stop legacy-panel*"}, 1),
    ("stop-second-unit", {"FAKE_FAIL_ONCE": "systemctl:stop legacy-notify*"}, 1),
    ("backup-chmod", {"FAKE_FAIL_ONCE": "chmod:0600*shadow-bak*"}, 1),
    ("decode-blob", {"FAKE_FAIL_ONCE": "base64:-d"}, 1),
    ("temp-chown", {"FAKE_FAIL_ONCE": "chown:--reference*shadow-new*"}, 1),
    ("rename-config", {"FAKE_FAIL_ONCE": "mv:-f*shadow-new*"}, 1),
    ("dropin-mktemp", {"FAKE_FAIL_ONCE": "mktemp:*90-mtpanel-shadow.conf*"}, 1),
    ("dropin-rename", {"FAKE_FAIL_ONCE": "mv:-f*90-mtpanel-shadow.conf*"}, 1),
    ("nft-conf-rename", {"FAKE_FAIL_ONCE": "mv:-f*nft.conf*"}, 1),
    ("nft-unit-rename", {"FAKE_FAIL_ONCE": "mv:-f*mtpanel-nft.service*"}, 1),
    ("daemon-reload", {"FAKE_FAIL_ONCE": "systemctl:daemon-reload"}, 1),
    ("enable-unit", {"FAKE_FAIL_ONCE": "systemctl:enable*"}, 1),
    ("nft-check", {"FAKE_FAIL_ONCE": "nft:-c*"}, 1),
    ("nft-load", {"FAKE_FAIL_ONCE": "nft:-f*"}, 1),
    ("telemt-restart", {"FAKE_FAIL_ONCE": "systemctl:restart*"}, 1),
]


@pytest.mark.parametrize(
    ("env", "code"), [(e, c) for _, e, c in STEPS], ids=[i for i, _, _ in STEPS]
)
def test_a_failing_step_leaves_the_node_as_it_was_and_the_legacy_units_running(
    node: NodeEnv, env: dict[str, str], code: int
) -> None:
    r = node.run(node.render(), env=env)
    assert r.returncode == code, (r.stdout, r.stderr)
    assert_pristine(node)
    # every legacy unit that was stopped is started again, in the start-list order
    stopped = [
        c.split()[-1] for c in node.tool_calls("systemctl") if c.startswith("systemctl stop")
    ]
    assert stopped, "the failing step must come after the legacy units were stopped"
    expected_start = [u for u in ("legacy-notify.timer", "legacy-panel.service") if u in stopped]
    assert started(node) == expected_start
    assert_no_secrets(r.stdout, r.stderr)


@pytest.mark.parametrize(
    ("block", "stopped_only"),
    [
        ("systemctl:stop legacy-notify*", True),  # while the legacy units are being stopped
        ("nft:-c*", False),  # after the config, drop-in and firewall files were written
        ("systemctl:restart*", False),  # during the telemt restart
        ("curl:*", False),  # while waiting for the API
    ],
    ids=["stopping", "nft-check", "restart", "health"],
)
def test_sigterm_at_any_point_rolls_back_and_restarts_the_legacy_units(
    node: NodeEnv, block: str, stopped_only: bool
) -> None:
    """Terminate the whole process group (what Ctrl-C does) while a step blocks."""
    script = node.script_file(node.render())
    proc = subprocess.Popen(
        ["bash", str(script)],
        env={**node.base_env, "FAKE_BLOCK": block},
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    marker = node.state / "blocked"
    deadline = time.monotonic() + 30
    while not marker.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert marker.exists(), "the script never reached the blocking step"
    os.killpg(proc.pid, signal.SIGTERM)
    out, err = proc.communicate(timeout=60)
    assert proc.returncode == 1, (out, err)
    assert "interrupted" in err
    assert_pristine(node)
    stopped = [
        c.split()[-1] for c in node.tool_calls("systemctl") if c.startswith("systemctl stop")
    ]
    assert started(node) == [
        u for u in ("legacy-notify.timer", "legacy-panel.service") if u in stopped
    ]
    assert "legacy-panel.service" in started(node)
    assert_no_secrets(out, err)


def test_rollback_failure_is_exit_5_with_instructions(node: NodeEnv) -> None:
    r = node.run(
        node.render(),
        env={"FAKE_CURL_FAIL": "1", "FAKE_FAIL": "mv:-f*shadow-rb*"},
    )
    assert r.returncode == 5
    assert "COULD NOT RESTORE /etc/telemt.toml" in r.stderr
    assert "telemt.toml.shadow-bak." in r.stderr
    assert started(node) == ["legacy-notify.timer", "legacy-panel.service"]  # still restarted
    (backup,) = node.backups()
    assert backup.read_bytes() == ORIGINAL  # the hand recovery source is intact


def test_failing_legacy_start_is_exit_5_and_the_others_still_start(node: NodeEnv) -> None:
    r = node.run(node.render(), env={"FAKE_FAIL": "systemctl:start legacy-notify*"})
    assert r.returncode == 5
    assert "COULD NOT START legacy-notify.timer" in r.stderr
    assert "legacy-panel.service" in started(node)
    # the shadow work itself is done and stays
    assert node.config.read_bytes() == patch(LEGACY, (MIRROR,)).new_text.encode()


def test_failed_run_on_a_node_with_a_preexisting_dropin_restores_it(node: NodeEnv) -> None:
    node.dropin.parent.mkdir(parents=True)
    node.dropin.write_text("[Service]\nEnvironment=OLD=1\n")
    r = node.run(node.render(), env={"FAKE_CURL_FAIL": "1"})
    assert r.returncode == 4
    assert node.dropin.read_text() == "[Service]\nEnvironment=OLD=1\n"
    assert not list(node.dropin.parent.glob("*.shadow-prev"))


def test_stop_failure_leaves_no_backup_and_no_partial_state(node: NodeEnv) -> None:
    node.run(node.render(), env={"FAKE_FAIL": "systemctl:stop legacy-panel*"})
    assert node.backups() == []
    assert "systemctl restart telemt.service" not in node.calls()


# ---------------------------------------------------------------------------
# A damaged or truncated script
# ---------------------------------------------------------------------------


def test_truncated_scripts_do_nothing(node: NodeEnv) -> None:
    """A copy cut anywhere either fails to parse or is complete: it never runs half a procedure.

    Everything is defined in functions and the only top-level call, ``main``, is the last line,
    so a prefix that contains the call contains every function (and the whole blob) too.
    """
    text = node.render().text
    for cut in (len(text) // 10, len(text) // 2, len(text) - 200, len(text) - 60, len(text) - 20):
        path = node.root / "cut.sh"
        path.write_text(text[:cut])
        r = node.run(path)
        if cut > len(text) // 10:  # inside the code: a syntax error, not a half run
            assert r.returncode != 0, cut
        assert node.calls() == [], cut
        assert node.config.read_bytes() == ORIGINAL, cut
        assert node.backups() == [], cut
    # cut right before the call: all functions parse, nothing is invoked
    path = node.root / "nocall.sh"
    path.write_text(text[: text.rindex("main ")])
    assert node.run(path).returncode == 0
    assert node.calls() == []


def test_a_corrupted_blob_is_caught_before_anything_changes(node: NodeEnv) -> None:
    rendered = node.render()
    lines = rendered.text.split("\n")
    idx = next(i for i, ln in enumerate(lines) if ln == "emit_blob() {") + 2
    lines[idx] = lines[idx][:10] + ("A" if lines[idx][10] != "A" else "B") + lines[idx][11:]
    r = node.run(
        node.script_file(
            type(rendered)("\n".join(lines), rendered.old_sha256, rendered.new_sha256, [])
        )
    )
    assert r.returncode == 1
    assert "embedded config is damaged" in r.stderr
    assert node.config.read_bytes() == ORIGINAL
    assert started(node) == ["legacy-notify.timer", "legacy-panel.service"]
    assert_pristine(node)


def test_script_text_has_the_secret_warning_and_valid_syntax(node: NodeEnv) -> None:
    text = node.render().text
    head = text.split("set -euo pipefail")[0]
    assert "CONTAINS USER SECRETS" in head
    assert "0600" in head
    assert text.rstrip("\n").endswith('main "$@"')
    assert subprocess.run(["bash", "-n", "-c", text], check=False).returncode == 0
    script = node.root / "s.sh"
    script.write_text(text)
    assert subprocess.run(["bash", "-n", str(script)], check=False).returncode == 0


def test_all_logic_is_inside_functions(node: NodeEnv) -> None:
    """A truncated copy must not run half of a procedure: the only top-level call is ``main``."""
    text = node.render().text
    top_level = []
    depth = 0
    in_heredoc = None
    for line in text.split("\n"):
        if in_heredoc:
            if line == in_heredoc:
                in_heredoc = None
            continue
        stripped = line.strip()
        if "<<'" in line:
            in_heredoc = line.split("<<'")[1].split("'")[0]
        if "<<MTPANEL" in line:
            in_heredoc = line.split("<<")[1].strip()
        if depth == 0 and stripped and not stripped.startswith("#"):
            top_level.append(stripped)
        depth += line.count("{") - line.count("}") if depth or stripped.endswith("{") else 0
        if depth < 0:
            depth = 0
    suspicious = [
        ln
        for ln in top_level
        if not re.match(r"^[A-Za-z_]+=", ln)
        and any(
            w in ln for w in ("systemctl", "SYSTEMCTL", "rm ", "mv ", "base64", "$NFT", "trap ")
        )
    ]
    assert suspicious == []
    assert top_level[-1] == 'main "$@"'


def test_no_output_ever_contains_the_config(node: NodeEnv) -> None:
    for env in ({}, {"FAKE_CURL_FAIL": "1"}, {"FAKE_FAIL": "nft:-f*"}):
        node.write_config(LEGACY)
        r = node.run(node.render(), env=env)
        assert_no_secrets(r.stdout, r.stderr)
        assert "alice" not in r.stdout + r.stderr
        assert "[access" not in r.stdout + r.stderr


def test_stale_environment_overrides_cannot_redirect_writes(node: NodeEnv, tmp_path: Path) -> None:
    """Without MTPANEL_SHADOW_ROOT the script targets the real path, whatever else is set."""
    env = {k: v for k, v in node.base_env.items() if k != "MTPANEL_SHADOW_ROOT"}
    script = node.script_file(node.render())
    r = subprocess.run(
        ["bash", str(script), "--check"],
        env={**env, "MTPANEL_SHADOW_EUID": "0"},
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if os.geteuid() == 0:
        # /etc/telemt.toml does not exist in the test container: exit 3 and no change anywhere
        assert r.returncode == (3 if not Path("/etc/telemt.toml").exists() else r.returncode)
    else:
        # the pretended uid is ignored without a fake root: the real uid is checked, nothing runs
        assert r.returncode == 2
        assert "must run as root" in r.stderr
        assert node.calls() == []


def test_a_rename_that_reports_failure_after_it_happened_is_rolled_back(node: NodeEnv) -> None:
    """The flags are set before the rename: a rename that happened and then 'failed' is undone."""
    r = node.run(node.render(), env={"FAKE_FAIL_AFTER": "mv:-f*shadow-new*"})
    assert r.returncode == 1
    assert_pristine(node)
    assert started(node) == ["legacy-notify.timer", "legacy-panel.service"]


def test_a_restore_that_does_not_reproduce_the_original_is_exit_5(node: NodeEnv) -> None:
    r = node.run(
        node.render(),
        env={"FAKE_CURL_FAIL": "1", "FAKE_CORRUPT_BEFORE": "mv:-f*shadow-rb*"},
    )
    assert r.returncode == 5
    assert "COULD NOT RESTORE" in r.stderr
    assert started(node) == ["legacy-notify.timer", "legacy-panel.service"]


def test_secret_files_are_private_from_the_moment_they_exist(node: NodeEnv) -> None:
    """chmod runs after the content is written: the umask must already have made it 0600."""
    node.run(node.render())
    saw = [c.split(" ", 2) for c in node.calls() if c.startswith("chmod-saw")]
    secret_files = [s for s in saw if "shadow-bak" in s[2] or "shadow-new" in s[2]]
    assert len(secret_files) >= 2
    assert {s[1] for s in secret_files} == {"600"}
