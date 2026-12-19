"""put-binary: sha256 before rename, size limit, --version gate, atomic replace."""

# ruff: noqa: PT018, PT011, PT017, S104, S603, S607, E501, SIM102, RUF005, C420, RUF100

from __future__ import annotations

import os
import stat
import time
from pathlib import Path

import pytest

from tests.integration.node_helper.support import NodeRig, sha

VERSION = "3.5.11"
SCRIPT = b"#!/bin/sh\necho 'telemt 3.5.11'\nexit 0\n"


def vdir(rig: NodeRig, version: str = VERSION) -> Path:
    return rig.path(f"/opt/telemt/versions/{version}")


def leftovers(directory: Path) -> list[str]:
    return sorted(p.name for p in directory.iterdir() if p.name != "telemt")


def test_happy_path(rig: NodeRig) -> None:
    result = rig.run("put-binary", VERSION, sha(SCRIPT), stdin=SCRIPT)
    assert result.returncode == 0, result.stderr
    assert result.stdout.decode().splitlines() == [
        f"ok put-binary {VERSION} {sha(SCRIPT)}",
        "version: telemt 3.5.11",
    ]
    binary = vdir(rig) / "telemt"
    assert binary.read_bytes() == SCRIPT
    assert stat.S_IMODE(binary.stat().st_mode) == 0o755
    assert stat.S_IMODE(vdir(rig).stat().st_mode) == 0o755
    assert leftovers(vdir(rig)) == []


def test_version_check_runs_as_telemt_on_the_verified_file_before_it_is_in_place(
    rig: NodeRig,
) -> None:
    rig.run("put-binary", VERSION, sha(SCRIPT), stdin=SCRIPT)
    [call] = rig.calls_of("setpriv")
    assert call[:5] == [
        "--reuid=telemt",
        "--regid=telemt",
        "--clear-groups",
        "--no-new-privs",
        "--inh-caps=-all",
    ]
    assert call[6] == "10"
    assert call[8] == "--version"
    tmp = Path(call[7])
    assert tmp.parent == vdir(rig)
    assert tmp.name.startswith(".telemt.tmp.")  # the file under test is NOT yet the final name


def test_sha_mismatch_leaves_nothing_behind(rig: NodeRig) -> None:
    result = rig.run("put-binary", VERSION, sha(b"other"), stdin=SCRIPT)
    assert result.returncode == 4
    assert b"mismatch" in result.stderr
    assert not vdir(rig).exists()  # the directory this call created is removed again
    assert rig.calls_of("setpriv") == []  # a mismatching file is never executed


def test_sha_mismatch_keeps_an_existing_good_binary_untouched(rig: NodeRig) -> None:
    rig.run("put-binary", VERSION, sha(SCRIPT), stdin=SCRIPT)
    binary = vdir(rig) / "telemt"
    inode = binary.stat().st_ino
    result = rig.run("put-binary", VERSION, sha(b"zzz"), stdin=b"#!/bin/sh\nexit 1\n")
    assert result.returncode == 4
    assert binary.read_bytes() == SCRIPT
    assert binary.stat().st_ino == inode
    assert leftovers(vdir(rig)) == []


def test_empty_input_is_rejected(rig: NodeRig) -> None:
    result = rig.run("put-binary", VERSION, sha(b""), stdin=b"")
    assert result.returncode == 4
    assert not vdir(rig).exists()


def test_binary_that_does_not_run_is_not_installed(rig: NodeRig) -> None:
    rig.set_rules([{"tool": "setpriv", "match": [], "rc": 1}])
    result = rig.run("put-binary", VERSION, sha(SCRIPT), stdin=SCRIPT)
    assert result.returncode == 1
    assert b"--version" in result.stderr
    assert not vdir(rig).exists()


def test_failed_version_check_keeps_the_previous_binary(rig: NodeRig) -> None:
    rig.run("put-binary", VERSION, sha(SCRIPT), stdin=SCRIPT)
    new = b"#!/bin/sh\nexit 3\n"
    result = rig.run("put-binary", VERSION, sha(new), stdin=new)
    assert result.returncode == 1
    assert (vdir(rig) / "telemt").read_bytes() == SCRIPT
    assert leftovers(vdir(rig)) == []


def test_version_check_output_is_masked(rig: NodeRig) -> None:
    leaky = b"#!/bin/sh\necho 'telemt secret=00112233445566778899aabbccddeeff'\n"
    result = rig.run("put-binary", VERSION, sha(leaky), stdin=leaky)
    assert result.returncode == 0
    assert b"00112233445566778899aabbccddeeff" not in result.stdout
    assert b"[masked]" in result.stdout


def test_replacing_a_version_is_atomic_the_old_file_is_visible_until_the_end(rig: NodeRig) -> None:
    rig.run("put-binary", VERSION, sha(SCRIPT), stdin=SCRIPT)
    new = SCRIPT + b"# " + b"x" * 5000 + b"\n"
    proc = rig.popen("put-binary", VERSION, sha(new))
    assert proc.stdin is not None
    proc.stdin.write(new[:1000])
    proc.stdin.flush()
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and not [
        p for p in vdir(rig).iterdir() if p.name != "telemt"
    ]:
        time.sleep(0.02)
    [tmp] = [p for p in vdir(rig).iterdir() if p.name != "telemt"]
    assert (vdir(rig) / "telemt").read_bytes() == SCRIPT  # old content, complete
    assert tmp.name.startswith(".telemt.tmp.")
    proc.stdin.write(new[1000:])
    proc.stdin.close()
    assert proc.wait(timeout=30) == 0
    assert (vdir(rig) / "telemt").read_bytes() == new
    assert leftovers(vdir(rig)) == []


def test_a_stalled_client_times_out_and_leaves_no_partial_file(rig: NodeRig) -> None:
    proc = rig.popen("put-binary", VERSION, sha(SCRIPT), MTPANEL_NODE_STDIN_TIMEOUT="1")
    assert proc.stdin is not None
    proc.stdin.write(SCRIPT[:10])
    proc.stdin.flush()
    assert proc.wait(timeout=30) == 1
    assert b"timed out" in (proc.stderr.read() if proc.stderr else b"")
    assert not vdir(rig).exists()


def test_symlinked_version_directory_is_refused(rig: NodeRig, tmp_path: Path) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    vdir(rig).symlink_to(elsewhere)
    result = rig.run("put-binary", VERSION, sha(SCRIPT), stdin=SCRIPT)
    assert result.returncode == 1
    assert list(elsewhere.iterdir()) == []


def test_group_writable_version_directory_is_refused(rig: NodeRig) -> None:
    vdir(rig).mkdir()
    vdir(rig).chmod(0o775)
    result = rig.run("put-binary", VERSION, sha(SCRIPT), stdin=SCRIPT)
    assert result.returncode == 1
    assert list(vdir(rig).iterdir()) == []


@pytest.mark.skipif(os.geteuid() != 0, reason="needs root to chown")
def test_version_directory_owned_by_someone_else_is_refused(rig: NodeRig) -> None:
    vdir(rig).mkdir(mode=0o755)
    os.chown(vdir(rig), 4242, 4242)
    result = rig.run("put-binary", VERSION, sha(SCRIPT), stdin=SCRIPT)
    assert result.returncode == 1
    assert list(vdir(rig).iterdir()) == []


def test_missing_optional_parents_are_created_with_mode_0755(rig: NodeRig) -> None:
    import shutil

    shutil.rmtree(rig.path("/opt"))
    rig.path("/opt").mkdir(mode=0o755)
    result = rig.run("put-binary", VERSION, sha(SCRIPT), stdin=SCRIPT)
    assert result.returncode == 0, result.stderr
    for d in ("/opt/telemt", "/opt/telemt/versions", f"/opt/telemt/versions/{VERSION}"):
        assert stat.S_IMODE(rig.path(d).stat().st_mode) == 0o755


def test_two_versions_side_by_side(rig: NodeRig) -> None:
    other = SCRIPT + b"# other\n"
    assert rig.run("put-binary", "3.5.11", sha(SCRIPT), stdin=SCRIPT).returncode == 0
    assert rig.run("put-binary", "3.5.12", sha(other), stdin=other).returncode == 0
    assert (vdir(rig, "3.5.11") / "telemt").read_bytes() == SCRIPT
    assert (vdir(rig, "3.5.12") / "telemt").read_bytes() == other


# --- size limit (design 10.2: <= 64 MB) ---------------------------------------------------

LIMIT = 64 * 1024 * 1024


def padded(size: int) -> bytes:
    return (SCRIPT + b"#" * size)[:size]


def test_exactly_64_mib_is_accepted(rig: NodeRig) -> None:
    data = padded(LIMIT)
    assert len(data) == LIMIT
    result = rig.run("put-binary", VERSION, sha(data), stdin=data, timeout=120)
    assert result.returncode == 0, result.stderr
    assert (vdir(rig) / "telemt").stat().st_size == LIMIT


def test_one_byte_more_than_64_mib_is_rejected_and_nothing_stays(rig: NodeRig) -> None:
    data = padded(LIMIT + 1)
    result = rig.run("put-binary", VERSION, sha(data), stdin=data, timeout=120)
    assert result.returncode == 4
    assert b"size limit" in result.stderr
    assert not vdir(rig).exists()
    assert rig.calls_of("setpriv") == []
