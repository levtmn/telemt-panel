"""``--check`` refuses when something else still names the old config path (release 2026-11-19).

control had ``chown-config.conf`` (``ExecStartPost=/bin/chown ... /etc/telemt.toml``) and
``telemt-toml-chown.path`` (``PathModified=/etc/telemt.toml``): both would fail or fire after C20
moves the file. The script finds them with ``systemctl cat`` of the unit and a scan of the ``.path``
units, prints the name and the line, and exits 2 with nothing changed.
"""

# ruff: noqa: PT018

from __future__ import annotations

from pathlib import Path

import pytest

from tests.integration.cutover.conftest import NodeEnv, assert_no_secrets

UNIT = "[Service]\nExecStart=/usr/local/bin/telemt /etc/telemt.toml\n"


def write_unit(node: NodeEnv, text: str = UNIT) -> Path:
    path = node.root / "etc/systemd/system/telemt.service"
    path.write_text(text, encoding="utf-8")
    return path


def write_dropin(node: NodeEnv, name: str, text: str) -> Path:
    folder = node.root / "etc/systemd/system/telemt.service.d"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    path.write_text(text, encoding="utf-8")
    return path


def write_path_unit(node: NodeEnv, name: str, text: str, where: str = "etc/systemd/system") -> Path:
    folder = node.root / where
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    path.write_text(text, encoding="utf-8")
    return path


CHOWN = "[Service]\nExecStartPost=/bin/chown telemt:telemt /etc/telemt.toml\n"
WATCH = "[Path]\nPathModified=/etc/telemt.toml\nUnit=telemt-toml-chown.service\n"


def assert_untouched(node: NodeEnv, before: dict[str, bytes]) -> None:
    assert node.snapshot() == before
    assert node.restarts() == 0
    assert not node.dropin.exists() and not node.new_root.exists()


@pytest.mark.parametrize("flags", [("--check",), ()])
def test_a_chown_dropin_refuses_with_exit_2_and_names_it(
    node: NodeEnv, flags: tuple[str, ...]
) -> None:
    write_unit(node)
    write_dropin(node, "chown-config.conf", CHOWN)
    before = node.snapshot()
    result = node.run(node.render(), *flags)
    assert result.returncode == 2, result.stderr
    assert "chown-config.conf" in result.stderr
    assert "ExecStartPost=/bin/chown telemt:telemt /etc/telemt.toml" in result.stderr
    assert "prefix the command with '-'" in result.stderr
    assert "Nothing was changed" in result.stderr
    assert_untouched(node, before)
    assert_no_secrets(result.stdout, result.stderr)


@pytest.mark.parametrize(
    "line",
    [
        "ExecStartPre=/bin/test -r /etc/telemt.toml",
        "ExecStop=/bin/sh -c 'cp /etc/telemt.toml /root/x'",
        'ExecReload=/bin/kill -HUP $MAINPID "/etc/telemt.toml"',
        "ExecStartPost=/usr/bin/foo --config=/etc/telemt.toml",
    ],
)
def test_every_exec_kind_counts(node: NodeEnv, line: str) -> None:
    write_unit(node)
    write_dropin(node, "x.conf", f"[Service]\n{line}\n")
    result = node.run(node.render(), "--check")
    assert result.returncode == 2, result.stderr
    assert "x.conf" in result.stderr


def test_a_path_unit_refuses_and_names_the_unit(node: NodeEnv) -> None:
    write_unit(node)
    write_path_unit(node, "telemt-toml-chown.path", WATCH)
    before = node.snapshot()
    result = node.run(node.render(), "--check")
    assert result.returncode == 2, result.stderr
    assert "telemt-toml-chown.path" in result.stderr
    assert "PathModified=/etc/telemt.toml" in result.stderr
    assert "systemctl disable --now telemt-toml-chown.path" in result.stderr
    assert_untouched(node, before)


def test_a_path_unit_in_the_vendor_directory_is_found_too(node: NodeEnv) -> None:
    write_unit(node)
    write_path_unit(
        node, "w.path", "[Path]\nPathChanged=/etc/telemt.toml\n", "usr/lib/systemd/system"
    )
    result = node.run(node.render(), "--check")
    assert result.returncode == 2
    assert "w.path" in result.stderr


def test_both_kinds_are_reported_together(node: NodeEnv) -> None:
    write_unit(node)
    write_dropin(node, "chown-config.conf", CHOWN)
    write_path_unit(node, "telemt-toml-chown.path", WATCH)
    result = node.run(node.render(), "--check")
    assert result.returncode == 2
    assert "chown-config.conf" in result.stderr and "telemt-toml-chown.path" in result.stderr


def test_the_fix_from_the_message_lets_the_check_pass(node: NodeEnv) -> None:
    write_unit(node)
    drop = write_dropin(node, "chown-config.conf", CHOWN)
    path_unit = write_path_unit(node, "telemt-toml-chown.path", WATCH)
    assert node.run(node.render(), "--check").returncode == 2
    drop.write_text("[Service]\nExecStartPost=-/bin/chown telemt:telemt /etc/telemt.toml\n")
    # the '-' prefix is not enough for the path unit: it still watches the file
    assert node.run(node.render(), "--check").returncode == 2
    path_unit.unlink()
    # a '-'-prefixed command still names the path, but its failure is ignored: that is the fix
    result = node.run(node.render(), "--check")
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize(
    ("dropin", "text"),
    [
        ("env.conf", "[Service]\nEnvironment=RUST_LOG=info\n"),
        ("other-path.conf", "[Service]\nExecStartPost=/bin/chown telemt:telemt /etc/other.toml\n"),
        ("lock.conf", "[Service]\nExecStartPost=/bin/touch /etc/telemt.toml.lock\n"),
        ("comment.conf", "[Service]\n# ExecStartPost=/bin/chown x /etc/telemt.toml\n"),
        ("env2.conf", "[Service]\nEnvironment=CONF=/etc/telemt.toml\n"),
        ("95-mtpanel-cutover.conf", "[Service]\nExecStartPost=/bin/true /etc/telemt.toml\n"),
    ],
)
def test_unrelated_dropins_and_our_own_do_not_refuse(node: NodeEnv, dropin: str, text: str) -> None:
    write_unit(node)
    write_dropin(node, dropin, text)
    write_path_unit(node, "other.path", "[Path]\nPathModified=/etc/other.toml\n")
    result = node.run(node.render(), "--check")
    # the '-prefixed' variant above passes, so this is the generic "no refusal" case
    assert result.returncode == 0, result.stderr


def test_the_unit_file_itself_is_not_judged_here(node: NodeEnv) -> None:
    """Its ExecStart names the old path by design (check_execstart judges it)."""
    write_unit(node)
    assert node.run(node.render(), "--check").returncode == 0


def test_a_plain_execstart_is_judged_by_its_position_relative_to_our_dropin(
    node: NodeEnv,
) -> None:
    """Before ours it is replaced by our ExecStart; after ours it would override it."""
    write_unit(node)
    line = "[Service]\nExecStart=\nExecStart=/usr/local/bin/telemt /etc/telemt.toml\n"
    before = write_dropin(node, "30-exec.conf", line)
    assert node.run(node.render(), "--check").returncode == 0
    before.unlink()
    write_dropin(node, "99-exec.conf", line)
    result = node.run(node.render(), "--check")
    assert result.returncode == 2
    assert "99-exec.conf" in result.stderr
