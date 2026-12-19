"""``diff_config`` and ``mask_config``: readable diffs with every secret masked."""

from __future__ import annotations

import re

import pytest

from mtpanel.crypto import secret_fingerprint
from mtpanel.domain.desired import Limits
from mtpanel.domain.node_render import (
    diff_config,
    mask_config,
    render_access_toml,
    render_node_config,
)
from tests.unit.test_node_render_support import (
    API_AUTH,
    HUB,
    SECRET_A,
    SECRET_B,
    TAG,
    FakeMirror,
    FakeNode,
    present,
    user,
)


def root(
    node: FakeNode | None = None, mirrors: list[FakeMirror] | None = None, auth: str = API_AUTH
) -> str:
    return render_node_config(node or FakeNode(), mirrors or [], HUB, auth).root_toml


def test_identical_texts_have_an_empty_diff() -> None:
    assert diff_config(root(), root()) == ""


def test_a_change_is_a_readable_unified_diff() -> None:
    diff = diff_config(root(), root(FakeNode(max_connections=777), [FakeMirror()]))
    assert diff.startswith("--- telemt.toml\n+++ telemt.toml (new)\n")
    assert "-max_connections = 50000\n" in diff
    assert "+max_connections = 777\n" in diff
    assert '+proxy_protocol_trusted_cidrs = ["198.51.100.7/32"]\n' in diff
    assert "+[[server.listeners]]\n" in diff
    assert "@@" in diff


def test_api_auth_is_masked_on_both_sides() -> None:
    old = root(auth="old-api-auth-value-123")
    new = root(auth="new-api-auth-value-456")
    diff = diff_config(old, new)
    assert "old-api-auth" not in diff
    assert "new-api-auth" not in diff
    assert "auth_header" not in diff or 'auth_header = "***"' in diff
    # both sides mask to the same text, so a rotation alone is not shown as a text change
    assert diff == ""


def test_api_auth_is_masked_in_context_lines() -> None:
    diff = diff_config(root(), root(FakeNode(max_connections=1)), context=50)
    assert API_AUTH not in diff
    assert 'auth_header = "***"' in diff


def test_mask_config_masks_auth_header_only_on_its_line() -> None:
    masked = mask_config(root())
    assert 'auth_header = "***"' in masked
    assert API_AUTH not in masked
    assert masked.replace('"***"', f'"{API_AUTH}"') == root()


@pytest.mark.parametrize("auth", ["a]b[c=d#e", "x y z 12345", "p@ss:w0rd/with/slash"])
def test_odd_api_auth_values_are_masked(auth: str) -> None:
    assert auth not in mask_config(root(auth=auth))


def test_user_secrets_and_tags_become_fingerprints() -> None:
    text = render_access_toml(
        [user(1, "alice", state=present(SECRET_A, limits=Limits(user_ad_tag=TAG)))]
    ).text
    masked = mask_config(text)
    assert SECRET_A not in masked
    assert TAG not in masked
    assert f'"alice" = "<fp:{secret_fingerprint(SECRET_A)}>"' in masked
    assert f'"alice" = "<fp:{secret_fingerprint(TAG)}>"' in masked


def test_a_secret_rotation_is_visible_but_not_revealed() -> None:
    old = render_access_toml([user(1, "alice", state=present(SECRET_A))]).text
    new = render_access_toml([user(1, "alice", state=present(SECRET_B))]).text
    diff = diff_config(old, new)
    assert SECRET_A not in diff
    assert SECRET_B not in diff
    assert f'-"alice" = "<fp:{secret_fingerprint(SECRET_A)}>"' in diff
    assert f'+"alice" = "<fp:{secret_fingerprint(SECRET_B)}>"' in diff


def test_non_secret_access_tables_stay_readable() -> None:
    old = render_access_toml([user(1, "alice", state=present(expiration=1_800_000_000))]).text
    new = render_access_toml([user(1, "alice", state=present(expiration=1_800_086_400))]).text
    diff = diff_config(old, new)
    assert '-"alice" = "2027-01-15T08:00:00Z"' in diff
    assert '+"alice" = "2027-01-16T08:00:00Z"' in diff


def test_blank_lines_in_secret_tables_are_kept() -> None:
    masked = mask_config(render_access_toml([]).text)
    assert "***" not in masked
    assert masked == render_access_toml([]).text


def test_stray_hex_secrets_elsewhere_are_masked() -> None:
    legacy = f'[general]\nad_tag = "{TAG}"\nlink = "ee{SECRET_A}7777"\n'
    masked = mask_config(legacy)
    assert TAG not in masked
    assert SECRET_A not in masked
    assert masked.count("***") == 2


def test_extra_secrets_are_masked_literally() -> None:
    text = '[x]\nbot = "123456:ABC-token-value"\nother = 1\n'
    masked = mask_config(text, ["123456:ABC-token-value"])
    assert "ABC-token-value" not in masked
    assert "other = 1" in masked
    diff = diff_config(
        text, text.replace("other = 1", "other = 2"), extra_secrets=["ABC-token-value"]
    )
    assert "ABC-token-value" not in diff
    assert "-other = 1" in diff
    assert "+other = 2" in diff


def test_secrets_never_appear_in_any_diff_shape() -> None:
    old_root = root(auth="legacy-api-auth-abc12345")
    new_root = root(FakeNode(client_mss="1200"), [FakeMirror()], auth="rotated-api-auth-xyz98765")
    old_acc = render_access_toml([user(1, "a", state=present(SECRET_A))]).text
    new_acc = render_access_toml(
        [user(1, "a", state=present(SECRET_B, limits=Limits(user_ad_tag=TAG)))]
    ).text
    for old, new in ((old_root, new_root), (new_root, old_root), (old_acc, new_acc)):
        for context in (0, 3, 100):
            diff = diff_config(old, new, context=context)
            for secret in ("legacy-api-auth", "rotated-api-auth", SECRET_A, SECRET_B, TAG):
                assert secret not in diff


def test_inline_or_odd_secret_lines_are_masked_whole() -> None:
    text = '[access.users]\n"a" = [1, 2]\n"b" = "x"\n'
    masked = mask_config(text)
    assert "[1, 2]" not in masked
    assert re.search(r'^"a" = \*\*\*$', masked, re.M)
    assert '"b" = "***"' in masked


def test_diff_has_stable_labels() -> None:
    diff = diff_config("a = 1\n", "a = 2\n")
    assert diff.splitlines()[:2] == ["--- telemt.toml", "+++ telemt.toml (new)"]
    assert diff.splitlines()[3:] == ["-a = 1", "+a = 2"]
