"""put-access: refused while telemt is active; the write happens as telemt through setpriv."""

# ruff: noqa: PT018, PT011, PT017, S104, S603, S607, E501, SIM102, RUF005, C420, RUF100

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

import pytest

from tests.integration.node_helper.support import FAKE_SECRET, HELPER, NodeRig, sha

ACCESS = (
    f'[access.users]\nalice = "{FAKE_SECRET}"\n'
    '[access.user_enabled]\n[access.user_expirations]\nalice = "2030-01-01T20:59:00Z"\n'
).encode()
ACCESS2 = ACCESS + b"[access.user_ad_tags]\n"


def access(rig: NodeRig) -> Path:
    return rig.path("/etc/telemt/access/access.toml")


def stray(rig: NodeRig) -> list[str]:
    return sorted(
        p.name for p in rig.path("/etc/telemt/access").iterdir() if p.name != "access.toml"
    )


def put(rig: NodeRig, data: bytes = ACCESS, **env: str) -> int:
    return rig.run("put-access", sha(data), stdin=data, **env).returncode


def test_happy_path_writes_with_mode_0600_through_setpriv(rig: NodeRig) -> None:
    rig.set_state("inactive")
    result = rig.run("put-access", sha(ACCESS), stdin=ACCESS)
    assert result.returncode == 0, result.stderr
    assert result.stdout.decode().strip() == f"ok put-access {sha(ACCESS)}"
    assert access(rig).read_bytes() == ACCESS
    assert stat.S_IMODE(access(rig).stat().st_mode) == 0o600
    assert stray(rig) == []
    [call] = rig.calls_of("setpriv")
    assert call[:5] == [
        "--reuid=telemt",
        "--regid=telemt",
        "--clear-groups",
        "--no-new-privs",
        "--inh-caps=-all",
    ]
    assert call[5:] == [sys.executable, "-I", str(HELPER), "__install-access", sha(ACCESS)]


def test_the_write_is_delegated_the_root_process_never_opens_the_file_itself(rig: NodeRig) -> None:
    """With a setpriv that refuses to run anything, no file can appear: root does not write it."""
    rig.set_rules([{"tool": "setpriv", "match": [], "rc": 1, "stderr": "denied\n"}])
    result = rig.run("put-access", sha(ACCESS), stdin=ACCESS)
    assert result.returncode == 1
    assert not access(rig).exists()
    assert stray(rig) == []


@pytest.mark.parametrize("state", ["active", "activating", "reloading", "deactivating"])
def test_refused_while_telemt_is_running(rig: NodeRig, state: str) -> None:
    rig.set_state(state)
    result = rig.run("put-access", sha(ACCESS), stdin=ACCESS)
    assert result.returncode == 3
    assert b"not stopped" in result.stderr
    assert not access(rig).exists()
    assert rig.calls_of("setpriv") == []


@pytest.mark.parametrize(
    "state", ["", "weird", "unknown", "ACTIVE", "inactive extra", "maintenance"]
)
def test_refused_when_the_state_is_not_clearly_stopped(rig: NodeRig, state: str) -> None:
    rig.set_state(state)
    result = rig.run("put-access", sha(ACCESS), stdin=ACCESS)
    assert result.returncode == 3
    assert not access(rig).exists()


def test_refused_when_systemctl_cannot_be_asked(rig: NodeRig) -> None:
    rig.set_rules([{"tool": "systemctl", "match": ["is-active"], "rc": 127}])
    assert rig.run("put-access", sha(ACCESS), stdin=ACCESS).returncode == 3
    assert not access(rig).exists()


@pytest.mark.parametrize("state", ["inactive", "failed"])
def test_allowed_when_stopped_or_failed(rig: NodeRig, state: str) -> None:
    rig.set_state(state)
    assert put(rig) == 0
    assert access(rig).read_bytes() == ACCESS


def test_the_state_message_never_echoes_unknown_text(rig: NodeRig) -> None:
    rig.set_state("ZZQXMARKER")
    result = rig.run("put-access", sha(ACCESS), stdin=ACCESS)
    assert b"ZZQXMARKER" not in result.stderr


def test_state_is_checked_before_stdin_is_read(rig: NodeRig) -> None:
    rig.set_state("active")
    proc = rig.popen("put-access", sha(ACCESS))
    assert proc.wait(timeout=10) == 3  # exits without waiting for any input


def test_state_is_rechecked_after_the_input_arrives(rig: NodeRig) -> None:
    """telemt may be started by someone else while the (slow) upload is in progress."""
    rig.set_state("inactive")
    proc = rig.popen("put-access", sha(ACCESS))
    assert proc.stdin is not None
    proc.stdin.write(ACCESS[:5])
    proc.stdin.flush()
    rig.set_state("active")
    proc.stdin.write(ACCESS[5:])
    proc.stdin.close()
    assert proc.wait(timeout=30) == 3
    assert not access(rig).exists()
    assert rig.calls_of("setpriv") == []


def test_sha_mismatch_writes_nothing_and_starts_no_child(rig: NodeRig) -> None:
    assert put(rig) == 0
    result = rig.run("put-access", sha(b"other"), stdin=ACCESS2)
    assert result.returncode == 4
    assert access(rig).read_bytes() == ACCESS
    assert stray(rig) == []
    assert len(rig.calls_of("setpriv")) == 1  # only the first, successful put


@pytest.mark.parametrize("bad", [b"[broken", b"\xff\xfe", b"a=1\na=2\n"])
def test_invalid_toml_is_rejected_in_the_parent_before_any_child(rig: NodeRig, bad: bytes) -> None:
    result = rig.run("put-access", sha(bad), stdin=bad)
    assert result.returncode == 4
    assert rig.calls_of("setpriv") == []
    assert not access(rig).exists()


def test_too_large_input_is_rejected(rig: NodeRig) -> None:
    big = b"# " + b"x" * (1024 * 1024)
    result = rig.run("put-access", sha(big), stdin=big)
    assert result.returncode == 4
    assert rig.calls_of("setpriv") == []


def test_replace_is_atomic_and_leaves_no_temp_file(rig: NodeRig) -> None:
    assert put(rig) == 0
    assert put(rig, ACCESS2) == 0
    assert access(rig).read_bytes() == ACCESS2
    assert stray(rig) == []


def test_missing_access_directory_points_at_install_unit(rig: NodeRig) -> None:
    rig.path("/etc/telemt/access").rmdir()
    result = rig.run("put-access", sha(ACCESS), stdin=ACCESS)
    assert result.returncode == 3
    assert b"install-unit" in result.stderr
    assert rig.calls_of("setpriv") == []


def test_symlinked_access_directory_is_refused(rig: NodeRig, tmp_path: Path) -> None:
    rig.path("/etc/telemt/access").rmdir()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    rig.path("/etc/telemt/access").symlink_to(elsewhere)
    result = rig.run("put-access", sha(ACCESS), stdin=ACCESS)
    assert result.returncode == 3
    assert list(elsewhere.iterdir()) == []


def test_group_writable_etc_telemt_is_refused(rig: NodeRig) -> None:
    rig.path("/etc/telemt").chmod(0o770)
    assert put(rig) == 1
    assert rig.calls_of("setpriv") == []


# --- the child verb -----------------------------------------------------------------------


def test_the_internal_verb_needs_the_marker(rig: NodeRig) -> None:
    result = rig.run("__install-access", sha(ACCESS), stdin=ACCESS)
    assert result.returncode == 2
    assert not access(rig).exists()


def test_the_internal_verb_is_not_reachable_over_ssh(rig: NodeRig) -> None:
    result = rig.run(ssh=f"__install-access {sha(ACCESS)}", stdin=ACCESS, MTPANEL_NODE_INTERNAL="1")
    assert result.returncode == 2
    assert not access(rig).exists()


def test_the_internal_verb_verifies_the_sha_again(rig: NodeRig) -> None:
    result = rig.run("__install-access", sha(b"other"), stdin=ACCESS, MTPANEL_NODE_INTERNAL="1")
    assert result.returncode == 4
    assert not access(rig).exists()


def test_the_internal_verb_writes_with_its_own_identity(rig: NodeRig) -> None:
    result = rig.run("__install-access", sha(ACCESS), stdin=ACCESS, MTPANEL_NODE_INTERNAL="1")
    assert result.returncode == 0, result.stderr
    st = access(rig).stat()
    assert (st.st_uid, st.st_gid) == (os.geteuid(), os.getegid())
    assert stat.S_IMODE(st.st_mode) == 0o600


@pytest.mark.skipif(os.geteuid() != 0, reason="needs root to chown")
def test_the_internal_verb_refuses_a_directory_owned_by_someone_else(rig: NodeRig) -> None:
    os.chown(rig.path("/etc/telemt/access"), 4242, 4242)
    result = rig.run("__install-access", sha(ACCESS), stdin=ACCESS, MTPANEL_NODE_INTERNAL="1")
    assert result.returncode == 1
    assert not access(rig).exists()


def test_the_internal_verb_refuses_a_symlinked_directory(rig: NodeRig, tmp_path: Path) -> None:
    rig.path("/etc/telemt/access").rmdir()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    rig.path("/etc/telemt/access").symlink_to(elsewhere)
    result = rig.run("__install-access", sha(ACCESS), stdin=ACCESS, MTPANEL_NODE_INTERNAL="1")
    assert result.returncode == 1
    assert list(elsewhere.iterdir()) == []


def test_the_child_failure_message_is_masked(rig: NodeRig) -> None:
    rig.set_rules(
        [{"tool": "setpriv", "match": [], "rc": 1, "stderr": f"boom secret={FAKE_SECRET}\n"}]
    )
    result = rig.run("put-access", sha(ACCESS), stdin=ACCESS)
    assert result.returncode == 1
    assert FAKE_SECRET.encode() not in result.stderr
    assert FAKE_SECRET.encode() not in result.stdout
