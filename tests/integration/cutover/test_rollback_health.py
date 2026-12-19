"""The rollback health check when the old API cannot answer the node itself (node-c rehearsal).

The legacy `[server.api] whitelist = ["<panel>/32"]` does not contain the node's own tunnel
address, and telemt answers a client outside the whitelist with an EMPTY reply (curl exit 52), not
401/403. The script must not widen that whitelist: it checks the unit (active for 10 s), the API
port and the old MTProto listeners instead.
"""

from __future__ import annotations

import tomllib

import pytest

from tests.integration.cutover.conftest import NodeEnv, assert_no_secrets
from tests.integration.cutover.test_real_layout import (
    NODE_C_WHITELISTED,
    Node_c,
    node_c_params,
)
from tests.unit.test_cutover_support_real import NODE_TUNNEL_IP, PANEL_TUNNEL_IP

ACTIVE_WITHOUT_TELEMT = "telemt-access-sync.service"


@pytest.fixture
def node_c(node: NodeEnv) -> Node_c:
    return Node_c(node)


@pytest.fixture
def cut_over(node_c: Node_c) -> Node_c:
    assert node_c.node.run(node_c.render()).returncode == 0
    node_c.node.log.write_text("")
    return node_c


def sleeps(node: NodeEnv) -> int:
    return len(node.tool_calls("sleep"))


def managed_layout_is_back(node: NodeEnv) -> bool:
    return node.dropin.exists() and node.etc_telemt.exists() and not node.legacy.exists()


def test_empty_reply_from_a_non_whitelisted_node_is_healthy_when_telemt_is_up(
    cut_over: Node_c,
) -> None:
    node = cut_over.node
    result = node.run(cut_over.rollback(), env={"FAKE_CURL_RC": "52"})
    assert result.returncode == 0, result.stderr + result.stdout
    assert "does not include" in result.stdout
    # the whitelist of the old file is exactly what it was: the panel only
    now = tomllib.loads(node.legacy.read_text())["server"]["api"]["whitelist"]
    assert now == [f"{PANEL_TUNNEL_IP}/32"]
    assert node.restarts() == 1
    assert sleeps(node) >= 10  # the unit was watched for 10 s
    assert_no_secrets(result.stdout, result.stderr)


def test_other_failures_of_the_api_do_not_matter_when_the_port_listens(cut_over: Node_c) -> None:
    # curl exit 56 (reset) instead of 52: the API port is in `ss -ltn` and telemt is stable
    node = cut_over.node
    result = node.run(cut_over.rollback(), env={"FAKE_CURL_RC": "56"})
    assert result.returncode == 0, result.stderr + result.stdout


def test_a_dead_unit_rolls_the_rollback_back(cut_over: Node_c) -> None:
    node = cut_over.node
    result = node.run(
        cut_over.rollback(), env={"FAKE_CURL_RC": "52", "FAKE_ACTIVE": ACTIVE_WITHOUT_TELEMT}
    )
    assert result.returncode == 4, result.stderr
    assert managed_layout_is_back(node)
    assert node.restarts() == 2
    assert not cut_over.timer_enabled()
    assert cut_over.leftovers() == []


def test_a_closed_api_port_rolls_the_rollback_back(cut_over: Node_c) -> None:
    node = cut_over.node
    result = node.run(
        cut_over.rollback(),
        env={"FAKE_CURL_RC": "7", "FAKE_SS_LISTEN": "0.0.0.0:443"},  # connection refused
    )
    assert result.returncode == 4, result.stderr
    assert managed_layout_is_back(node)
    assert node.restarts() == 2


def test_missing_mtproto_listeners_roll_the_rollback_back(cut_over: Node_c) -> None:
    node = cut_over.node
    result = node.run(
        cut_over.rollback(),
        env={"FAKE_CURL_RC": "52", "FAKE_SS_LISTEN": f"{NODE_TUNNEL_IP}:9091"},
    )
    assert result.returncode == 4, result.stderr
    assert "not listening: 0.0.0.0:443" in result.stdout
    assert managed_layout_is_back(node)


def test_a_restarting_unit_rolls_the_rollback_back(cut_over: Node_c) -> None:
    node = cut_over.node
    result = node.run(cut_over.rollback(), env={"FAKE_CURL_RC": "52", "FAKE_MAINPID_CHANGES": "1"})
    assert result.returncode == 4, result.stderr
    assert managed_layout_is_back(node)


def test_a_specific_listener_is_not_satisfied_by_another_address(cut_over: Node_c) -> None:
    node = cut_over.node
    env = {"FAKE_CURL_RC": "52", "FAKE_SS_LISTEN": f"10.9.9.9:443 {NODE_TUNNEL_IP}:9091"}
    assert node.run(cut_over.rollback(), env=env).returncode == 4


def test_a_wildcard_listener_satisfies_the_api_address(cut_over: Node_c) -> None:
    node = cut_over.node
    env = {"FAKE_CURL_RC": "7", "FAKE_SS_LISTEN": "*:443 [::]:9091"}
    assert node.run(cut_over.rollback(), env=env).returncode == 0


def test_without_ss_the_script_refuses_before_changing_anything(cut_over: Node_c) -> None:
    node = cut_over.node
    script = node.script_file(cut_over.rollback(), "rb.sh")
    before = node.snapshot()
    result = node.run(script, env={"MTPANEL_SS": "/nonexistent/ss"})
    assert result.returncode == 2
    assert "required commands not found" in result.stderr
    assert node.snapshot() == before
    assert node.restarts() == 0


def test_the_whitelisted_node_keeps_the_full_http_check(node_c: Node_c) -> None:
    node = node_c.node
    node.write_legacy(NODE_C_WHITELISTED)
    assert node.run(node.render(NODE_C_WHITELISTED, **node_c_params())).returncode == 0
    node.log.write_text("")
    rendered = node_c.rollback(NODE_C_WHITELISTED)
    # no `ss` needed and none called when the HTTP answer is there
    result = node.run(rendered, env={"MTPANEL_SS": "/nonexistent/ss"})
    assert result.returncode == 0, result.stderr
    assert node.tool_calls("ss") == []
    assert sleeps(node) < 10


def test_curl_exit_52_with_a_whitelisted_node_falls_back_to_the_listener_check(
    node_c: Node_c,
) -> None:
    node = node_c.node
    node.write_legacy(NODE_C_WHITELISTED)
    assert node.run(node.render(NODE_C_WHITELISTED, **node_c_params())).returncode == 0
    ok = node.run(node_c.rollback(NODE_C_WHITELISTED), env={"FAKE_CURL_RC": "52"})
    assert ok.returncode == 0, ok.stderr


def test_curl_exit_52_with_a_whitelisted_node_still_needs_the_listeners(node_c: Node_c) -> None:
    node = node_c.node
    node.write_legacy(NODE_C_WHITELISTED)
    assert node.run(node.render(NODE_C_WHITELISTED, **node_c_params())).returncode == 0
    result = node.run(
        node_c.rollback(NODE_C_WHITELISTED),
        env={"FAKE_CURL_RC": "52", "FAKE_SS_LISTEN": ""},
    )
    assert result.returncode == 4


def test_check_prints_the_health_mode_the_legacy_checksum_and_the_user_count(
    cut_over: Node_c,
) -> None:
    node = cut_over.node
    rendered = cut_over.rollback()
    before = node.snapshot()
    result = node.run(rendered, "--check")
    assert result.returncode == 0, result.stderr
    assert node.snapshot() == before
    assert node.restarts() == 0
    out = result.stdout
    assert f"sha256 {rendered.legacy_sha256}" in out
    assert f"sha256 {rendered.merged_sha256}" in out
    assert f"with {rendered.users} users" in out
    assert rendered.users == 2
    assert (rendered.disabled, rendered.with_expiry) == (0, 1)
    assert "0 disabled (user_enabled = false), 1 with an expiry" in out
    assert "_probe user is NOT in the merged file on purpose" in out
    assert f"[R04] APPLY this host ({NODE_TUNNEL_IP}) is NOT in the old API whitelist" in out
    assert "0.0.0.0:443" in out
    assert_no_secrets(out, result.stderr, extra=("alice",))


def test_check_for_a_whitelisted_node_names_the_http_check(node_c: Node_c) -> None:
    node = node_c.node
    node.write_legacy(NODE_C_WHITELISTED)
    assert node.run(node.render(NODE_C_WHITELISTED, **node_c_params())).returncode == 0
    out = node.run(node_c.rollback(NODE_C_WHITELISTED), "--check").stdout
    assert f"[R04] APPLY wait up to 60 s for GET http://{NODE_TUNNEL_IP}:9091/v1/health" in out
