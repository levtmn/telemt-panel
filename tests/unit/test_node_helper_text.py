"""Secret masking and config redaction of the node helper (design 10.2, `journal`)."""

# ruff: noqa: PT018, PT011, PT017, S104, S603, S607, E501, SIM102, RUF005, C420, RUF100

from __future__ import annotations

import re

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.integration.node_helper.support import FAKE_SECRET, load_helper

helper = load_helper()
HEX32 = re.compile(r"[0-9a-fA-F]{32}")


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        (f"user alice secret {FAKE_SECRET}", "user alice secret [masked]"),
        (f"link ee{FAKE_SECRET}7777", "link [masked]"),
        (f"link dd{FAKE_SECRET}", "link [masked]"),
        (f"tg://proxy?server=1.2.3.4&port=443&secret=ee{FAKE_SECRET}", "tg://proxy?server=1.2.3.4&port=443&secret=[masked]"),
        ("secret=abc and more", "secret=[masked] and more"),
        ("SECRET=Abc", "secret=[masked]"),
        (f"upper {FAKE_SECRET.upper()}", "upper [masked]"),
        ("Authorization: Bearer abc123", "Authorization: [masked]"),
        ("auth_header = \"hunter2\"", "auth_header = [masked]"),
        ("api_auth=hunter2", "api_auth=[masked]"),
        ("nothing to hide 1.2.3.4:443", "nothing to hide 1.2.3.4:443"),
        ("a" * 31 + " short", "a" * 31 + " short"),
        ("f" * 32, "[masked]"),
        ("f" * 31, "f" * 31),
        ("0" * 64, "[masked]"),
        ("", ""),
    ],
)  # fmt: skip
def test_mask_secrets_table(line: str, expected: str) -> None:
    assert helper.mask_secrets(line) == expected


@settings(derandomize=True, max_examples=300, deadline=None)
@given(
    prefix=st.text(max_size=20),
    suffix=st.text(max_size=20),
    secret=st.text(alphabet="0123456789abcdefABCDEF", min_size=32, max_size=80),
    lead=st.sampled_from(["", "ee", "dd", "EE", "secret="]),
)
def test_mask_leaves_no_32_hex_run(prefix: str, suffix: str, secret: str, lead: str) -> None:
    masked = helper.mask_secrets(f"{prefix} {lead}{secret} {suffix}")
    assert not re.search(r"[0-9a-fA-F]{32}", masked)


@settings(derandomize=True, max_examples=200, deadline=None)
@given(text=st.text(max_size=200))
def test_mask_is_idempotent(text: str) -> None:
    once = helper.mask_secrets(text)
    assert helper.mask_secrets(once) == once


def test_first_line_masks_and_truncates() -> None:
    assert helper.first_line(f"x {FAKE_SECRET}\nsecond") == "x [masked]"
    assert helper.first_line("") == ""
    assert len(helper.first_line("z" * 500)) == 200
    assert helper.first_line("z" * 500, 10) == "z" * 10


CONFIG = f"""include = "access/access.toml"

[general]
use_middle_proxy = true

[server.api]
enabled = true
listen = "0.0.0.0:9091"
auth_header = "Bearer-hunter2"

[access]
users_note = "x"

[access.users]
alice = "{FAKE_SECRET}"

[access.user_expirations]
alice = "2030-01-01T20:59:00Z"

[censorship]
tls_domain = "example.org"
"""


def test_redact_drops_access_tables_and_masks_auth_header() -> None:
    out = helper.redact_config(CONFIG)
    assert FAKE_SECRET not in out
    assert "hunter2" not in out
    assert "[access" not in out
    assert "alice" not in out
    assert 'include = "access/access.toml"' in out
    assert "[general]" in out and "[server.api]" in out and "[censorship]" in out
    assert 'tls_domain = "example.org"' in out
    assert "auth_header = [masked]" in out
    assert out.endswith("\n")


def test_redact_keeps_tables_that_only_start_with_access() -> None:
    out = helper.redact_config("[accessory]\nx = 1\n[access]\ny = 2\n[after]\nz = 3\n")
    assert "[accessory]" in out and "x = 1" in out
    assert "y = 2" not in out
    assert "[after]" in out and "z = 3" in out


def test_redact_handles_array_of_tables_and_spacing() -> None:
    out = helper.redact_config("[[access]]\na = 1\n  [ access . users ]\nb = 2\n[ok]\nc = 3\n")
    assert "a = 1" not in out and "b = 2" not in out
    assert "c = 3" in out


def test_redact_masks_secrets_that_escape_the_section_logic() -> None:
    # dotted keys and inline tables are not section headers: the hex mask is the second wall
    out = helper.redact_config(
        f'access.users.alice = "{FAKE_SECRET}"\nx = {{ k = "{FAKE_SECRET}" }}\n'
    )
    assert FAKE_SECRET not in out


@settings(derandomize=True, max_examples=200, deadline=None)
@given(text=st.text(max_size=300))
def test_redact_never_leaves_a_secret(text: str) -> None:
    out = helper.redact_config(text + f'\n[access.users]\nx = "{FAKE_SECRET}"\n' + text)
    assert FAKE_SECRET not in out
