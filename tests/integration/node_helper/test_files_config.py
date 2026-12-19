"""put-config, read-config, rollback-config: sha first, .prev handling, modes, atomicity."""

# ruff: noqa: PT018, PT011, PT017, S104, S603, S607, E501, SIM102, RUF005, C420, RUF100

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from tests.integration.node_helper.support import FAKE_SECRET, NodeRig, sha

CFG1 = b'include = "access/access.toml"\n[server]\nport = 443\n'
CFG2 = b'include = "access/access.toml"\n[server]\nport = 8443\n'
CFG3 = b'include = "access/access.toml"\n[server]\nport = 9443\n'
TELEMT_GID = "4242"


def config(rig: NodeRig) -> Path:
    return rig.path("/etc/telemt/telemt.toml")


def prev(rig: NodeRig) -> Path:
    return rig.path("/etc/telemt/telemt.toml.prev")


def put(rig: NodeRig, data: bytes, **env: str) -> int:
    return rig.run(
        "put-config", sha(data), stdin=data, MTPANEL_NODE_TELEMT_GID=TELEMT_GID, **env
    ).returncode


def tmp_files(rig: NodeRig) -> list[str]:
    return sorted(p.name for p in rig.path("/etc/telemt").iterdir() if ".tmp." in p.name)


def test_first_put_writes_the_file_without_prev(rig: NodeRig) -> None:
    result = rig.run("put-config", sha(CFG1), stdin=CFG1)
    assert result.returncode == 0, result.stderr
    assert result.stdout.decode().strip() == f"ok put-config {sha(CFG1)}"
    assert config(rig).read_bytes() == CFG1
    assert stat.S_IMODE(config(rig).stat().st_mode) == 0o640
    assert not prev(rig).exists()
    assert tmp_files(rig) == []


def test_second_put_moves_the_old_file_to_prev(rig: NodeRig) -> None:
    assert put(rig, CFG1) == 0
    assert put(rig, CFG2) == 0
    assert config(rig).read_bytes() == CFG2
    assert prev(rig).read_bytes() == CFG1
    assert stat.S_IMODE(prev(rig).stat().st_mode) == 0o640
    assert tmp_files(rig) == []


def test_third_put_replaces_prev_with_the_second(rig: NodeRig) -> None:
    for data in (CFG1, CFG2, CFG3):
        assert put(rig, data) == 0
    assert config(rig).read_bytes() == CFG3
    assert prev(rig).read_bytes() == CFG2


def test_putting_the_same_content_again_keeps_prev_intact(rig: NodeRig) -> None:
    assert put(rig, CFG1) == 0
    assert put(rig, CFG2) == 0
    result = rig.run("put-config", sha(CFG2), stdin=CFG2)
    assert result.returncode == 0
    assert result.stdout.decode().strip().endswith("unchanged")
    assert prev(rig).read_bytes() == CFG1  # a rollback target must survive a retried job


def test_sha_mismatch_writes_nothing_and_keeps_the_old_config(rig: NodeRig) -> None:
    assert put(rig, CFG1) == 0
    result = rig.run("put-config", sha(b"different"), stdin=CFG2)
    assert result.returncode == 4
    assert config(rig).read_bytes() == CFG1
    assert not prev(rig).exists()
    assert tmp_files(rig) == []


@pytest.mark.parametrize(
    "bad",
    [b"[unterminated", b"key = ", b"\xff\xfe=1", b"a = 1\na = 2\n", b"[a]\n[a]\n", b"\x00", b"a = '\n",
     b"a = " + b"[" * 100_000],
)  # fmt: skip
def test_content_that_is_not_utf8_toml_is_rejected_even_with_a_matching_sha(
    rig: NodeRig, bad: bytes
) -> None:
    assert put(rig, CFG1) == 0
    result = rig.run("put-config", sha(bad), stdin=bad)
    assert result.returncode == 4
    assert b"TOML" in result.stderr
    assert config(rig).read_bytes() == CFG1
    assert tmp_files(rig) == []


def test_empty_input_is_rejected(rig: NodeRig) -> None:
    assert rig.run("put-config", sha(b""), stdin=b"").returncode == 4
    assert not config(rig).exists()


def test_exactly_1_mib_is_accepted_and_one_byte_more_is_not(rig: NodeRig) -> None:
    limit = 1024 * 1024
    ok = (b"# " + b"x" * limit)[: limit - 1] + b"\n"
    assert len(ok) == limit
    assert put(rig, ok) == 0
    assert config(rig).stat().st_size == limit
    too_big = ok + b"#"
    result = rig.run("put-config", sha(too_big), stdin=too_big)
    assert result.returncode == 4
    assert b"size limit" in result.stderr
    assert config(rig).read_bytes() == ok


def test_etc_telemt_is_created_with_mode_0750_when_missing(rig: NodeRig) -> None:
    import shutil

    shutil.rmtree(rig.path("/etc/telemt"))
    assert put(rig, CFG1) == 0
    assert stat.S_IMODE(rig.path("/etc/telemt").stat().st_mode) == 0o750


def test_group_writable_etc_telemt_is_refused(rig: NodeRig) -> None:
    rig.path("/etc/telemt").chmod(0o770)
    result = rig.run("put-config", sha(CFG1), stdin=CFG1)
    assert result.returncode == 1
    assert not config(rig).exists()


def test_symlinked_etc_telemt_is_refused(rig: NodeRig, tmp_path: Path) -> None:
    import shutil

    shutil.rmtree(rig.path("/etc/telemt"))
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    rig.path("/etc/telemt").symlink_to(elsewhere)
    result = rig.run("put-config", sha(CFG1), stdin=CFG1)
    assert result.returncode == 1
    assert list(elsewhere.iterdir()) == []


def test_a_symlink_in_place_of_the_config_is_not_followed_or_overwritten(
    rig: NodeRig, tmp_path: Path
) -> None:
    target = tmp_path / "target.toml"
    target.write_bytes(b"x = 1\n")
    config(rig).symlink_to(target)
    result = rig.run("put-config", sha(CFG1), stdin=CFG1)
    assert result.returncode == 1  # cannot make the .prev backup of a link
    assert target.read_bytes() == b"x = 1\n"
    assert config(rig).is_symlink()


@pytest.mark.skipif(os.geteuid() != 0, reason="needs root to chown")
def test_config_belongs_to_root_and_group_telemt(rig: NodeRig) -> None:
    assert put(rig, CFG1) == 0
    assert put(rig, CFG2) == 0
    for path in (config(rig), prev(rig)):
        st = path.stat()
        assert (st.st_uid, st.st_gid) == (0, int(TELEMT_GID))


def test_a_stalled_upload_leaves_the_config_untouched(rig: NodeRig) -> None:
    assert put(rig, CFG1) == 0
    proc = rig.popen("put-config", sha(CFG2), MTPANEL_NODE_STDIN_TIMEOUT="1")
    assert proc.stdin is not None
    proc.stdin.write(CFG2[:5])
    proc.stdin.flush()
    assert proc.wait(timeout=30) == 1
    assert config(rig).read_bytes() == CFG1
    assert not prev(rig).exists()
    assert tmp_files(rig) == []


def test_config_is_never_partially_visible_during_the_swap(rig: NodeRig) -> None:
    """The old file stays complete until the single rename (verification precedes any write)."""
    assert put(rig, CFG1) == 0
    proc = rig.popen("put-config", sha(CFG2))
    assert proc.stdin is not None
    proc.stdin.write(CFG2[:10])
    proc.stdin.flush()
    assert config(rig).read_bytes() == CFG1
    assert tmp_files(rig) == []  # nothing is even staged before the whole input is verified
    proc.stdin.write(CFG2[10:])
    proc.stdin.close()
    assert proc.wait(timeout=30) == 0
    assert config(rig).read_bytes() == CFG2


def test_operations_are_serialised_by_the_lock(rig: NodeRig) -> None:
    holder = rig.popen("put-config", sha(CFG2), MTPANEL_NODE_STDIN_TIMEOUT="30")
    assert holder.stdin is not None
    holder.stdin.write(CFG2[:3])
    holder.stdin.flush()
    import time

    time.sleep(0.5)  # the holder owns the lock while it waits for stdin
    second = rig.run("put-config", sha(CFG1), stdin=CFG1, MTPANEL_NODE_LOCK_WAIT="0.3")
    assert second.returncode == 3
    assert b"in progress" in second.stderr
    assert not config(rig).exists()
    holder.stdin.write(CFG2[3:])
    holder.stdin.close()
    assert holder.wait(timeout=30) == 0
    assert config(rig).read_bytes() == CFG2


# --- read-config --------------------------------------------------------------------------

FULL = f"""include = "access/access.toml"
[general]
use_middle_proxy = true
[server.api]
listen = "0.0.0.0:9091"
auth_header = "Bearer top-secret-header"
[access.users]
alice = "{FAKE_SECRET}"
[censorship]
tls_domain = "example.org"
""".encode()


def test_read_config_prints_the_managed_config_without_secrets(rig: NodeRig) -> None:
    config(rig).write_bytes(FULL)
    result = rig.run("read-config")
    assert result.returncode == 0
    text = result.stdout.decode()
    assert "tls_domain" in text and "use_middle_proxy" in text
    assert "top-secret-header" not in text
    assert FAKE_SECRET not in text
    assert "[access" not in text
    assert "alice" not in text


def test_read_config_falls_back_to_the_legacy_file_and_drops_access(rig: NodeRig) -> None:
    rig.path("/etc/telemt.toml").write_bytes(FULL.replace(b'include = "access/access.toml"\n', b""))
    result = rig.run("read-config")
    assert result.returncode == 0
    assert b"tls_domain" in result.stdout
    assert FAKE_SECRET.encode() not in result.stdout
    assert b"alice" not in result.stdout


def test_read_config_prefers_the_managed_layout(rig: NodeRig) -> None:
    config(rig).write_bytes(b"[managed]\nx = 1\n")
    rig.path("/etc/telemt.toml").write_bytes(b"[legacy]\nx = 1\n")
    assert b"[managed]" in rig.run("read-config").stdout


def test_read_config_without_any_config_fails_cleanly(rig: NodeRig) -> None:
    result = rig.run("read-config")
    assert result.returncode == 3
    assert result.stdout == b""


# --- rollback-config ----------------------------------------------------------------------


def test_rollback_without_prev_is_refused_and_does_not_restart(rig: NodeRig) -> None:
    assert put(rig, CFG1) == 0
    result = rig.run("rollback-config")
    assert result.returncode == 3
    assert config(rig).read_bytes() == CFG1
    assert rig.calls_of("systemctl") == []


def test_rollback_restores_prev_and_restarts_telemt(rig: NodeRig) -> None:
    assert put(rig, CFG1) == 0
    assert put(rig, CFG2) == 0
    result = rig.run("rollback-config", MTPANEL_NODE_TELEMT_GID=TELEMT_GID)
    assert result.returncode == 0, result.stderr
    assert config(rig).read_bytes() == CFG1
    assert stat.S_IMODE(config(rig).stat().st_mode) == 0o640
    assert rig.calls_of("systemctl") == [["restart", "telemt.service"]]
    assert tmp_files(rig) == []


def test_rollback_is_idempotent_prev_stays_available(rig: NodeRig) -> None:
    assert put(rig, CFG1) == 0
    assert put(rig, CFG2) == 0
    for _ in range(2):
        assert rig.run("rollback-config").returncode == 0
        assert config(rig).read_bytes() == CFG1
        assert prev(rig).read_bytes() == CFG1


def test_rollback_refuses_an_invalid_prev(rig: NodeRig) -> None:
    config(rig).write_bytes(CFG2)
    prev(rig).write_bytes(b"[broken")
    result = rig.run("rollback-config")
    assert result.returncode == 4
    assert config(rig).read_bytes() == CFG2
    assert rig.calls_of("systemctl") == []


def test_rollback_reports_a_failed_restart_but_keeps_the_rolled_back_file(rig: NodeRig) -> None:
    assert put(rig, CFG1) == 0
    assert put(rig, CFG2) == 0
    rig.set_rules([{"tool": "systemctl", "match": ["restart"], "rc": 1, "stderr": "boom\n"}])
    result = rig.run("rollback-config")
    assert result.returncode == 1
    assert b"restart failed" in result.stderr
    assert config(rig).read_bytes() == CFG1
