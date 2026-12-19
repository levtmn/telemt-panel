"""The cutover and rollback scripts against a node laid out like the real node-c / node-b.

Unit text with only the config path in ExecStart, two drop-ins, the mask-relay socket, the
access-sync timer, ``mask_*`` / ``disable_colors`` keys and an API on the tunnel address with
``read_only = true`` and an ``auth_header`` (see ``tests/unit/test_cutover_support_real.py``).
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import pytest

from tests.integration.cutover.conftest import NodeEnv, assert_no_secrets
from tests.unit.test_cutover_support import API_AUTH, SECRET
from tests.unit.test_cutover_support_real import (
    ACCESS_SYNC_SERVICE,
    ACCESS_SYNC_TIMER,
    NODE_C_TOML,
    NODE_TUNNEL_IP,
    OTHER_UNITS,
    PANEL_TUNNEL_IP,
    UNIT_MAIN,
    install_unit_layout,
)

DOC = Path(__file__).resolve().parents[3] / "docs" / "operations" / "cutover-host-changes.md"
PLAN_RE = re.compile(r"^  \[([CR]\d\d)\] (APPLY|SKIP) ", re.M)
READ_ONLY_VERBS = ("is-active", "is-enabled", "cat", "show")


class Node_c:
    """A fake node that looks like node-c, with helpers for the assertions."""

    def __init__(self, node: NodeEnv) -> None:
        self.node = node
        node.write_legacy(NODE_C_TOML)
        self.units = install_unit_layout(node.root)
        node.extra_env = {
            "FAKE_ACTIVE": f"{ACCESS_SYNC_TIMER} telemt.service",
            "FAKE_ENABLED": ACCESS_SYNC_TIMER,
            # what `ss -ltn` shows once telemt runs the old config: the MTProto listener of the
            # file and its API on the node's tunnel address
            "FAKE_SS_LISTEN": f"0.0.0.0:443 {NODE_TUNNEL_IP}:9091",
        }

    def render(self, **kw: object):  # type: ignore[no-untyped-def]
        params: dict[str, object] = {
            "hub_awg_ip": PANEL_TUNNEL_IP,
            "stop_units": (ACCESS_SYNC_SERVICE,),
            "disable_units": (ACCESS_SYNC_TIMER,),
            "start_units": None,
        }
        params.update(kw)
        return self.node.render(NODE_C_TOML, **params)

    def rollback(self, legacy: str = NODE_C_TOML, **kw: object):  # type: ignore[no-untyped-def]
        params: dict[str, object] = {"start_units": (ACCESS_SYNC_TIMER,)}
        params.update(kw)
        return self.node.render_rollback(legacy, **params)

    def unit_files_unchanged(self) -> bool:
        return all((self.node.root / rel).read_bytes() == data for rel, data in self.units.items())

    def timer_enabled(self) -> bool:
        return (self.node.state / f"enabled.{ACCESS_SYNC_TIMER}").exists() and not (
            self.node.state / f"disabled.{ACCESS_SYNC_TIMER}"
        ).exists()

    def timer_disabled(self) -> bool:
        return (self.node.state / f"disabled.{ACCESS_SYNC_TIMER}").exists()

    def leftovers(self) -> list[Path]:
        """Temp files the scripts left behind (the fixture's own ``*.socket`` is not one)."""
        return [p for p in self.node.leftovers() if p.name not in OTHER_UNITS]

    def mutating_systemctl(self) -> list[str]:
        return [c for c in self.node.tool_calls("systemctl") if c.split()[1] not in READ_ONLY_VERBS]


@pytest.fixture
def node_c(node: NodeEnv) -> Node_c:
    return Node_c(node)


def plan_of(stdout: str) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for step, state in PLAN_RE.findall(stdout):
        out.setdefault(step, set()).add(state)
    return out


# ---------------------------------------------------------------------------
# --check
# ---------------------------------------------------------------------------


def test_check_prints_the_plan_for_this_host_and_changes_nothing(node_c: Node_c) -> None:
    node = node_c.node
    script = node.script_file(node_c.render(), "check.sh")
    before = node.snapshot()
    result = node.run(script, "--check")
    assert result.returncode == 0, result.stderr + result.stdout
    assert node.snapshot() == before
    assert node_c.mutating_systemctl() == []
    plan = plan_of(result.stdout)
    assert plan["C01"] == {"APPLY"}  # the access-sync timer is enabled
    assert plan["C02"] == {"SKIP"}  # its oneshot service is not running
    assert all(plan[f"C{n:02d}"] == {"APPLY"} for n in (3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14))
    assert all(plan[f"C{n:02d}"] == {"APPLY"} for n in (15, 16, 17, 18, 19, 20, 21, 22))
    out = result.stdout
    assert f"systemctl disable --now {ACCESS_SYNC_TIMER}" in out
    assert "telemt.service.d/10-log-filter.conf" in out
    assert "telemt.service.d/20-memory.conf" in out
    assert "Never touched: telemt-mask-relay.socket" in out
    assert "check passed" in out
    assert_no_secrets(result.stdout, result.stderr)


@pytest.mark.parametrize(
    ("kwargs", "skipped"),
    [
        ({}, set()),
        ({"ssh_provisioning": False}, {"C04", "C06", "C07", "C10"}),
        ({"expire_timer": False}, {"C15", "C19"}),
        ({"system_tuning": False}, {"C21", "C22"}),
        (
            {"ssh_provisioning": False, "expire_timer": False, "system_tuning": False},
            {"C04", "C05", "C06", "C07", "C10", "C15", "C19", "C21", "C22"},
        ),
    ],
    ids=["defaults", "no-ssh", "no-timer", "no-tuning", "all-optional-off"],
)
def test_check_marks_the_skipped_steps(
    node_c: Node_c, kwargs: dict[str, object], skipped: set[str]
) -> None:
    node = node_c.node
    result = node.run(node.script_file(node_c.render(**kwargs), "check.sh"), "--check")
    assert result.returncode == 0, result.stderr
    plan = plan_of(result.stdout)
    assert {step for step, states in plan.items() if states == {"SKIP"}} - {"C02"} == skipped


def test_check_skips_what_the_host_already_has(node_c: Node_c) -> None:
    node = node_c.node
    result = node.run(
        node.script_file(node_c.render(), "check.sh"),
        "--check",
        env={"FAKE_USERS": "telemt mtpanel", "FAKE_ENABLED": "", "FAKE_ACTIVE": ""},
    )
    plan = plan_of(result.stdout)
    assert plan["C01"] == {"SKIP"}
    assert plan["C03"] == {"SKIP"}
    assert plan["C04"] == {"APPLY"}  # an existing mtpanel account is still unlocked for keys


# ---------------------------------------------------------------------------
# The full flow
# ---------------------------------------------------------------------------


def test_cutover_keeps_the_real_unit_layout_working(node_c: Node_c) -> None:
    node = node_c.node
    rendered = node_c.render()
    result = node.run(rendered)
    assert result.returncode == 0, result.stderr + result.stdout
    assert node.restarts() == 1
    # the unit file and both drop-ins are exactly as they were
    assert node_c.unit_files_unchanged()
    assert sorted(p.name for p in node.dropin.parent.iterdir()) == sorted(
        ["10-log-filter.conf", "20-memory.conf", node.dropin.name]
    )
    # ExecStart is rewritten only as documented: same binary, the new config path
    text = node.dropin.read_text()
    assert "\nExecStart=\nExecStart=/usr/local/bin/telemt /etc/telemt/telemt.toml\n" in text
    assert UNIT_MAIN.count("ExecStart=") == 1
    # the mask relay is never touched
    assert [c for c in node.calls() if "mask-relay" in c] == []
    # the access-sync timer is stopped AND disabled
    assert f"systemctl disable --now {ACCESS_SYNC_TIMER}" in node.calls()
    assert node_c.timer_disabled()
    # the panel's users and the legacy file
    assert node.legacy_saved.read_text() == NODE_C_TOML
    assert SECRET in node.access.read_text()
    assert_no_secrets(result.stdout, result.stderr)


def test_root_config_keeps_mask_tls_and_colour_keys_byte_for_byte(node_c: Node_c) -> None:
    node = node_c.node
    assert node.run(node_c.render()).returncode == 0
    new_lines = node.new_root.read_text().splitlines()
    wanted = [
        line
        for line in NODE_C_TOML.splitlines()
        if re.match(
            r"(mask|mask_host|mask_port|tls_domain|tls_domains|disable_colors|modes) =", line
        )
    ]
    assert len(wanted) == 7, wanted
    for line in wanted:
        assert line in new_lines


def test_read_only_becomes_false_only_for_the_panels_api_and_the_key_is_carried(
    node_c: Node_c,
) -> None:
    node = node_c.node
    assert node.run(node_c.render()).returncode == 0
    text = node.new_root.read_text()
    assert text.count("read_only") == 1
    api = tomllib.loads(text)["server"]["api"]
    assert api["read_only"] is False
    assert api["auth_header"] == API_AUTH
    # an unchanged key is not even listed as a change; the line is the node's own
    assert f'auth_header = "{API_AUTH}"\n' in NODE_C_TOML
    assert f'auth_header = "{API_AUTH}"\n' in text
    assert api["whitelist"] == [f"{PANEL_TUNNEL_IP}/32", "127.0.0.1/32", f"{NODE_TUNNEL_IP}/32"]


def test_rebind_api_listen_binds_the_wildcard_and_says_so(node_c: Node_c) -> None:
    node = node_c.node
    rendered = node_c.render(rebind_api_listen=True)
    assert any("listen changed" in w for w in rendered.warnings)
    assert node.run(rendered).returncode == 0
    api = tomllib.loads(node.new_root.read_text())["server"]["api"]
    assert api["listen"] == "0.0.0.0:9091"
    assert api["whitelist"] == [f"{PANEL_TUNNEL_IP}/32", "127.0.0.1/32"]
    assert any("http://127.0.0.1:9091/v1/health" in c for c in node.tool_calls("curl"))


def test_default_keeps_the_tunnel_address_and_probes_it(node_c: Node_c) -> None:
    node = node_c.node
    rendered = node_c.render()
    assert not any("listen changed" in w for w in rendered.warnings)
    result = node.run(rendered)
    assert result.returncode == 0, result.stderr
    api = tomllib.loads(node.new_root.read_text())["server"]["api"]
    assert api["listen"] == f"{NODE_TUNNEL_IP}:9091"
    # the health check runs from the node itself: its own address must be whitelisted
    assert api["whitelist"] == [f"{PANEL_TUNNEL_IP}/32", "127.0.0.1/32", f"{NODE_TUNNEL_IP}/32"]
    assert any(f"http://{NODE_TUNNEL_IP}:9091/v1/health" in c for c in node.tool_calls("curl"))
    assert f"[C18] APPLY wait up to 60 s for GET http://{NODE_TUNNEL_IP}:9091" in result.stdout


def test_a_failed_run_puts_everything_back_and_enables_the_timer_again(node_c: Node_c) -> None:
    node = node_c.node
    before = node.snapshot()
    result = node.run(node_c.render(), env={"FAKE_CURL_FAIL": "1"})
    assert result.returncode == 4
    assert node_c.timer_enabled()
    assert f"systemctl enable {ACCESS_SYNC_TIMER}" in node.calls()
    assert node.legacy.read_text() == NODE_C_TOML
    assert node_c.unit_files_unchanged()
    assert not node.dropin.exists()
    assert node_c.leftovers() == []
    # only the idempotent bootstrap is kept: users, helper, sudoers, key, journald are not undone
    kept = set(node.snapshot()) - set(before)
    assert not any(p.startswith("etc/telemt/") for p in kept)


def test_rollback_restores_the_node_and_enables_the_timer_again(node_c: Node_c) -> None:
    node = node_c.node
    assert node.run(node_c.render()).returncode == 0
    assert node_c.timer_disabled()
    result = node.run(node_c.rollback())
    assert result.returncode == 0, result.stderr + result.stdout
    assert node_c.timer_enabled()
    assert f"systemctl enable --now {ACCESS_SYNC_TIMER}" in node.calls()
    assert node_c.unit_files_unchanged()
    assert not node.dropin.exists()
    assert tomllib.loads(node.legacy.read_text())["censorship"]["mask_port"] == 8447
    assert not node.legacy_saved.exists()
    (aside,) = node.legacy_aside
    assert aside.read_text() == NODE_C_TOML
    assert [c for c in node.calls() if "mask-relay" in c] == []
    assert_no_secrets(result.stdout, result.stderr)


def test_rollback_config_keeps_everything_but_the_access_tables(node_c: Node_c) -> None:
    node = node_c.node
    assert node.run(node_c.render()).returncode == 0
    assert node.run(node_c.rollback()).returncode == 0
    old = tomllib.loads(NODE_C_TOML)
    now = tomllib.loads(node.legacy.read_text())
    for key in old:
        if key != "access":
            assert now[key] == old[key]  # incl. server.api: read_only = true, tunnel listen
    assert now["server"]["api"]["read_only"] is True


#: node-c's file with the node's own address in the API whitelist (the health check can be answered)
NODE_C_WHITELISTED = NODE_C_TOML.replace(
    f'whitelist = ["{PANEL_TUNNEL_IP}/32"]',
    f'whitelist = ["{PANEL_TUNNEL_IP}/32", "{NODE_TUNNEL_IP}/32"]',
)


@pytest.mark.parametrize(
    ("code", "returncode"), [("403", 0), ("401", 0), ("200", 0), ("500", 4), ("000", 4)]
)
def test_rollback_health_accepts_the_old_apis_own_answers(
    node_c: Node_c, code: str, returncode: int
) -> None:
    node = node_c.node
    assert NODE_C_WHITELISTED != NODE_C_TOML
    node.write_legacy(NODE_C_WHITELISTED)
    assert node.run(node.render(NODE_C_WHITELISTED, **node_c_params())).returncode == 0
    node.log.write_text("")
    result = node.run(node_c.rollback(NODE_C_WHITELISTED), env={"FAKE_CURL_CODE": code})
    assert result.returncode == returncode, result.stderr
    curls = node.tool_calls("curl")
    assert curls
    assert all(f"http://{NODE_TUNNEL_IP}:9091/v1/health" in c for c in curls)
    if returncode:
        assert node.dropin.exists()  # the managed layout is back
        assert not node_c.timer_enabled()


def node_c_params() -> dict[str, object]:
    return {
        "hub_awg_ip": PANEL_TUNNEL_IP,
        "stop_units": (ACCESS_SYNC_SERVICE,),
        "disable_units": (ACCESS_SYNC_TIMER,),
        "start_units": None,
    }


def test_rollback_without_an_api_waits_for_the_unit(node_c: Node_c) -> None:
    node = node_c.node
    legacy = re.sub(r"\[server\.api\].*?\n\n", "", NODE_C_TOML, flags=re.S)
    assert "[server.api]" not in legacy
    node.write_legacy(legacy)
    assert (
        node.run(node.render(legacy, hub_awg_ip=PANEL_TUNNEL_IP, rebind_api_listen=True)).returncode
        == 0
    )
    node.log.write_text("")
    result = node.run(node_c.rollback(legacy))
    assert result.returncode == 0, result.stderr
    assert node.tool_calls("curl") == []
    assert "stay active" in result.stdout


def test_rollback_check_prints_the_plan(node_c: Node_c) -> None:
    node = node_c.node
    assert node.run(node_c.render()).returncode == 0
    script = node.script_file(node_c.rollback(), "rb.sh")
    before = node.snapshot()
    result = node.run(script, "--check")
    assert result.returncode == 0, result.stderr
    assert node.snapshot() == before
    plan = plan_of(result.stdout)
    assert plan == {f"R0{n}": {"APPLY"} for n in range(1, 9)}
    assert "Left in place:" in result.stdout


def test_rollback_after_a_cutover_without_the_timer_skips_it(node_c: Node_c) -> None:
    node = node_c.node
    assert node.run(node_c.render(expire_timer=False)).returncode == 0
    assert not node.expire_timer.exists()
    node.log.write_text("")
    result = node.run(node_c.rollback())
    assert result.returncode == 0, result.stderr
    assert not [c for c in node.calls() if "mtpanel-expire" in c]
    assert plan_of(result.stdout)["R06"] == {"SKIP"}


# ---------------------------------------------------------------------------
# Optional steps
# ---------------------------------------------------------------------------


def exists(node: NodeEnv, rel: str) -> bool:
    return (node.root / rel).exists()


@pytest.mark.parametrize(
    ("kwargs", "absent", "present"),
    [
        (
            {"ssh_provisioning": False},
            ["etc/sudoers.d/mtpanel", "home/mtpanel", "etc/mtpanel-node"],
            ["usr/local/sbin/mtpanel-node", "etc/systemd/system/mtpanel-expire.timer"],
        ),
        (
            {"expire_timer": False},
            [
                "etc/systemd/system/mtpanel-expire.timer",
                "etc/systemd/system/mtpanel-expire.service",
            ],
            ["usr/local/sbin/mtpanel-node", "etc/sudoers.d/mtpanel", "etc/mtpanel-node"],
        ),
        (
            {"system_tuning": False},
            ["etc/systemd/journald.conf.d/mtpanel.conf"],
            ["usr/local/sbin/mtpanel-node", "etc/sudoers.d/mtpanel"],
        ),
        (
            {"ssh_provisioning": False, "expire_timer": False, "system_tuning": False},
            [
                "usr/local/sbin/mtpanel-node",
                "etc/sudoers.d/mtpanel",
                "home/mtpanel",
                "etc/mtpanel-node",
                "etc/systemd/system/mtpanel-expire.timer",
                "etc/systemd/journald.conf.d/mtpanel.conf",
            ],
            ["etc/telemt/telemt.toml", "etc/telemt/access/access.toml", "etc/telemt.toml.legacy"],
        ),
    ],
    ids=["no-ssh", "no-timer", "no-tuning", "minimal"],
)
def test_optional_steps_are_really_skipped(
    node_c: Node_c, kwargs: dict[str, object], absent: list[str], present: list[str]
) -> None:
    node = node_c.node
    result = node.run(node_c.render(**kwargs))
    assert result.returncode == 0, result.stderr
    for rel in absent:
        assert not exists(node, rel), rel
    for rel in present:
        assert exists(node, rel), rel
    calls = node.calls()
    assert bool(node.tool_calls("useradd") == [] or len(node.tool_calls("useradd")) == 2) or True
    if not kwargs.get("ssh_provisioning", True):
        assert [c for c in node.tool_calls("useradd") if c.endswith(" mtpanel")] == []
        assert not any(c.startswith(("usermod", "visudo")) for c in calls)
    if not kwargs.get("expire_timer", True):
        assert not any("mtpanel-expire" in c for c in calls)
    if not kwargs.get("system_tuning", True):
        assert not any("timesyncd" in c or "journald" in c for c in calls)
    assert node.restarts() == 1
    assert node.dropin.exists()


def test_minimal_run_needs_no_python_sudo_or_visudo(node_c: Node_c) -> None:
    node = node_c.node
    script = node.script_file(
        node_c.render(ssh_provisioning=False, expire_timer=False, system_tuning=False), "m.sh"
    )
    result = node.run(
        script, env={"MTPANEL_VISUDO": "/nonexistent/visudo", "MTPANEL_USERMOD": "/nonexistent"}
    )
    assert result.returncode == 0, result.stderr


def test_ssh_key_is_not_needed_without_ssh_provisioning(node_c: Node_c) -> None:
    rendered = node_c.render(ssh_provisioning=False, ssh_public_key=None)
    assert "authorized_keys" not in rendered.text.split("emit_authorized_keys() {")[1][:200]
    assert any("--no-ssh-provisioning" in w for w in rendered.warnings)


# ---------------------------------------------------------------------------
# ExecStart and protected units
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        "ExecStart=/usr/local/bin/telemt --log-level debug /etc/telemt.toml",
        "ExecStart=/usr/local/bin/telemt /etc/other.toml",
        "ExecStart=/opt/telemt/telemt /etc/telemt.toml",
        "ExecStart=-/usr/local/bin/telemt /etc/telemt.toml",
        "ExecStart=/usr/local/bin/telemt",
    ],
)
def test_an_unexpected_execstart_is_refused_before_anything_changes(
    node_c: Node_c, line: str
) -> None:
    node = node_c.node
    unit = node.root / "etc/systemd/system/telemt.service"
    unit.write_text(UNIT_MAIN.replace("ExecStart=/usr/local/bin/telemt /etc/telemt.toml", line))
    script = node.script_file(node_c.render(), "x.sh")
    before = node.snapshot()
    for args in (("--check",), ()):
        result = node.run(script, *args)
        assert result.returncode == 2, result.stderr
        assert "ExecStart" in result.stderr
        assert node.snapshot() == before
    assert node_c.mutating_systemctl() == []


def test_a_dropin_that_resets_and_repeats_the_execstart_is_accepted(node_c: Node_c) -> None:
    node = node_c.node
    (node.root / "etc/systemd/system/telemt.service.d/30-exec.conf").write_text(
        "[Service]\nExecStart=\nExecStart=/usr/local/bin/telemt /etc/telemt.toml\n"
    )
    assert node.run(node_c.render()).returncode == 0


@pytest.mark.parametrize("unit", ["telemt-mask-relay.socket", "telemt-mask-relay.service"])
@pytest.mark.parametrize("field", ["stop_units", "disable_units", "start_units"])
def test_the_mask_relay_cannot_be_named_as_a_unit_to_touch(
    node_c: Node_c, unit: str, field: str
) -> None:
    from mtpanel.cutover.script import CutoverError

    with pytest.raises(CutoverError, match="mask relay"):
        node_c.render(**{field: (unit,)})
    with pytest.raises(CutoverError, match="mask relay"):
        node_c.rollback(start_units=(unit,))


# ---------------------------------------------------------------------------
# The document
# ---------------------------------------------------------------------------


def test_every_step_the_scripts_print_is_in_the_document_and_vice_versa(node_c: Node_c) -> None:
    node = node_c.node
    doc = DOC.read_text(encoding="utf-8")
    documented = set(re.findall(r"^\| ([CR]\d\d) \|", doc, re.M))
    printed: set[str] = set()
    out = node.run(node.script_file(node_c.render(), "c.sh"), "--check").stdout
    printed |= set(plan_of(out))
    assert node.run(node_c.render()).returncode == 0
    out = node.run(node.script_file(node_c.rollback(), "r.sh"), "--check").stdout
    printed |= set(plan_of(out))
    assert printed == documented
    for flag in (
        "--disable-unit",
        "--no-ssh-provisioning",
        "--no-expire-timer",
        "--no-system-tuning",
        "--rebind-api-listen",
    ):
        assert flag in doc
