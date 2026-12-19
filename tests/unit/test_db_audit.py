"""``domain.audit``: masking of secrets and the ``record`` helper (design 11.4)."""

from __future__ import annotations

import copy
import json
import math
import re
import string
import threading
from datetime import UTC, datetime
from decimal import Decimal
from enum import StrEnum
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import sqlalchemy as sa
from hypothesis import assume, given, settings
from hypothesis import strategies as st
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mtpanel.db.engine import read_session, write_tx
from mtpanel.db.models import AuditLog
from mtpanel.domain import audit
from mtpanel.domain.audit import (
    CYCLE,
    MASK,
    MAX_DIFF_BYTES,
    MAX_SUMMARY_CHARS,
    is_sensitive_key,
    mask_secrets,
    record,
    secret_fingerprint,
    secret_rotation_diff,
)

SessionMaker = async_sessionmaker[AsyncSession]

SECRET = "00112233445566778899aabbccddeeff"
FAKE_BOT_TOKEN = "123456789:" + "A" * 35
EE_LINK_SECRET = "ee" + SECRET + "6578616d706c652e636f6d"  # ee + secret + hex("example.com")


# --- keys ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "key",
    [
        "secret",
        "password",
        "password_hash",
        "token",
        "api_auth",
        "private_key",
        "authorization",
        "SECRET",
        "Password",
        "API_AUTH",
        "Authorization",
        "Private_Key",
        "bot_token",
        "new_secret",
        "old_password",
        "apiAuth",
        "privateKey",
        "api-auth",
        "api_auth_enc",
        "api_auth_prev_enc",
        "smtp_password",
        "x-authorization",
    ],
)
def test_sensitive_keys_are_masked(key: str) -> None:
    assert is_sensitive_key(key)
    assert mask_secrets({key: "value"}) == {key: MASK}


@pytest.mark.parametrize(
    "key",
    [
        "username",
        "plan",
        "status",
        "secret_rotated_at",
        "password_changed_at",
        "secret_fp",
        "obs_secret_fp",
        "secret_fingerprint",
        "token_len",
        "tokens_used_count_x",  # contains the word "tokens", not "token"
        "api",
        "auth",
        "private",
        "key",
        "",
        "___",
    ],
)
def test_other_keys_stay_readable(key: str) -> None:
    assert not is_sensitive_key(key)
    assert mask_secrets({key: "value"}) == {key: "value"}


def test_the_documented_key_set() -> None:
    assert {
        "secret",
        "password",
        "password_hash",
        "passwd",
        "token",
        "api_auth",
        "api_key",
        "master_key",
        "private_key",
        "authorization",
        "cookie",
        "deadman_url",
    } == audit.SENSITIVE_KEYS


@pytest.mark.parametrize(
    "key",
    [
        "api_key",
        "apiKey",
        "API-KEY",
        "master_key",
        "passwd",
        "cookie",
        "Set-Cookie",
        "deadman_url",  # design 11.5: an encrypted setting; the ping URL silences the watchdog
        "monitoring.deadman_url",
        "settings.monitoring.DEADMAN_URL",
        "old_deadman_url",
        "apikey",  # compound spellings without a separator
        "authtoken",
        "clientsecret",
        "X-Auth-Token",
        "AccessToken",
    ],
)
def test_other_secret_bearing_keys_of_the_design_are_masked(key: str) -> None:
    assert is_sensitive_key(key)
    assert mask_secrets({key: "https://hc-ping.example/123e4567-e89b-12d3-a456-426614174000"}) == {
        key: MASK
    }


@pytest.mark.parametrize("key", ["deadman", "url", "api", "master", "monitoring.deadman_enabled"])
def test_neighbours_of_the_new_secret_keys_stay_readable(key: str) -> None:
    assert not is_sensitive_key(key)


def test_values_under_sensitive_keys_are_masked_whatever_their_type() -> None:
    data = {
        "secret": ["a", {"b": 1}],
        "password": {"old": "x", "new": "y"},
        "token": 12345,
        "api_auth": b"\x00\x01",
        "private_key": "",
        "authorization": True,
    }
    assert mask_secrets(data) == dict.fromkeys(data, MASK)


def test_none_under_a_sensitive_key_stays_none() -> None:
    assert mask_secrets({"secret": None, "token": None}) == {"secret": None, "token": None}


def test_masking_recurses_through_dicts_lists_and_tuples() -> None:
    data = {
        "user": {"name": "alice", "creds": [{"password": "p", "keep": 1}, ("x", {"Token": "t"})]},
        "rows": [{"secret": SECRET}, {"fine": True}],
    }
    assert mask_secrets(data) == {
        "user": {"name": "alice", "creds": [{"password": MASK, "keep": 1}, ["x", {"Token": MASK}]]},
        "rows": [{"secret": MASK}, {"fine": True}],
    }


def test_the_input_is_not_modified() -> None:
    data = {"secret": SECRET, "nested": {"password": "p", "items": [SECRET, 1]}}
    snapshot = copy.deepcopy(data)
    mask_secrets(data)
    assert data == snapshot


# --- strings ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "secret", [SECRET, SECRET.upper(), "A1" * 16, "ee" + SECRET, "dd" + SECRET]
)
def test_a_proxy_secret_is_masked_anywhere_in_a_string(secret: str) -> None:
    assert mask_secrets(secret) == MASK
    out = mask_secrets({"note": f"rotated to {secret} for alice", "list": [secret]})
    assert secret not in json.dumps(out)
    assert "alice" in out["note"]


def test_a_full_ee_link_loses_its_secret_and_domain() -> None:
    link = f"tg://proxy?server=203.0.113.1&port=443&secret={EE_LINK_SECRET}"
    out = mask_secrets(link)
    assert SECRET not in out
    assert "6578616d706c652e636f6d" not in out
    assert out.startswith("tg://proxy?server=203.0.113.1&port=443&secret=")


def test_hex_shorter_than_32_digits_is_left_alone() -> None:
    short = "0123456789abcdef0123456789abcde"  # 31 digits
    assert len(short) == 31
    assert mask_secrets(short) == short
    assert mask_secrets("deadbeef") == "deadbeef"


def test_long_hex_digests_are_masked_but_fingerprints_survive() -> None:
    assert mask_secrets("a" * 64) == MASK  # a full sha256 is indistinguishable from a secret
    fingerprint = secret_fingerprint(SECRET)
    assert len(fingerprint) == 12
    assert mask_secrets(fingerprint) == fingerprint


def test_other_secret_shapes_in_text() -> None:
    assert FAKE_BOT_TOKEN not in mask_secrets(f"bot sent {FAKE_BOT_TOKEN}")
    assert "xyzzy-token-value" not in mask_secrets("Authorization: Bearer xyzzy-token-value")
    assert "Bearer" in mask_secrets("header Bearer abcdef")
    assert mask_secrets("https://x/y?secret=hunter2&a=1") == f"https://x/y?secret={MASK}&a=1"
    assert mask_secrets("password=hunter2 next") == f"password={MASK} next"


def test_ordinary_text_and_numbers_are_untouched() -> None:
    text = (
        "Продлён до 05.10.2026 (23:59 МСК); IP 2001:db8::1; "
        "uuid 123e4567-e89b-12d3-a456-426614174000"
    )
    assert mask_secrets(text) == text
    assert mask_secrets({"n": 3, "f": 1.5, "b": False, "none": None}) == {
        "n": 3,
        "f": 1.5,
        "b": False,
        "none": None,
    }


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "request headers Authorization: Basic dXNlcjpwYXNz failed",
            "request headers Authorization: Basic *** failed",
        ),
        ("Authorization: s3cr3t-api-token-xyz", "Authorization: ***"),
        ("authorization=raw-token-abc", "authorization=***"),
        ("Authorization: Bearer abc.def", "Authorization: Bearer ***"),
        ("header Bearer abcdef", "header Bearer ***"),
        ("invalid bearer token: s3cr3t", "invalid Bearer *** ***"),  # the pair goes first
        ("smtp_password=hunter2 failed", "smtp_password=*** failed"),
        ("bot_token=plain-value-1", "bot_token=***"),
        ("API_KEY=abc123&x=1", "API_KEY=***&x=1"),
        ("password: hunter2", "password: ***"),
        ('{"password": "hunter2", "x": 1}', '{"password": "***", "x": 1}'),
        ("{'token': 'abc def', 'x': 1}", "{'token': '***', 'x': 1}"),
        ("{'Authorization': 'Basic dXNlcjpwYXNz'}", "{'Authorization': '***'}"),
        ("smtp://user:hunter2@mail.example.com:587", "smtp://user:***@mail.example.com:587"),
        ("see https://u:p%40ss@host/path?a=b", "see https://u:***@host/path?a=b"),
        ("https://h/?a=1&secret=eeXYZ&b=2", "https://h/?a=1&secret=***&b=2"),
        ("apikey=abc123 x", "apikey=*** x"),
        ("authtoken: abc123", "authtoken: ***"),
        ("secret='never closed", "secret='***'"),
        ('password="never closed, x', 'password="***"'),
        ("token='a'b&c=1", "token='***'&c=1"),
        ('Authorization: secret="x y"', "Authorization: ***"),
    ],
)
def test_secret_shapes_in_free_text(text: str, expected: str) -> None:
    assert mask_secrets(text) == expected
    assert mask_secrets(expected) == expected  # already masked text is stable


@pytest.mark.parametrize(
    ("text", "leak"),
    [
        (
            "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE\n"
            "-----END OPENSSH PRIVATE KEY-----",
            "b3BlbnNzaC1rZXktdjE",
        ),
        ("-----BEGIN PRIVATE KEY-----\nTRUNCATEDBODY", "TRUNCATEDBODY"),
        ("key AGE-SECRET-KEY-1" + "Q" * 50, "QQQQQQQQ"),
    ],
)
def test_private_key_material_in_text_is_masked(text: str, leak: str) -> None:
    out = mask_secrets({"note": text})
    assert leak not in json.dumps(out)
    assert MASK in out["note"]


@pytest.mark.parametrize(
    "text",
    [
        "token_len=5",
        "secret_rotated_at=1700000000",
        "secret_fp=0123456789ab",
        "password_changed_at: 1700000000",
        "tokens=3 secrets=4",
        "http://example.com:8080/a?b=c",
        "start 20:59:00 end 2026-10-05T20:59:00Z",
        "see: key: value",
        "no credentials in https://example.com/x@y",
    ],
)
def test_harmless_pairs_and_urls_are_left_alone(text: str) -> None:
    assert mask_secrets(text) == text


def test_a_sensitive_pair_after_a_harmless_one_is_still_found() -> None:
    """``https:`` is a harmless ``key:`` whose "value" contains the real ``secret=`` pair."""
    assert mask_secrets("https://x/y?secret=hunter2") == f"https://x/y?secret={MASK}"
    assert mask_secrets("a=b=c token=zzz") == f"a=b=c token={MASK}"


@settings(max_examples=200, deadline=None)
@given(
    key=st.sampled_from(
        ["secret", "password", "token", "api_key", "smtp_password", "bot_token", "Authorization"]
    ),
    sep=st.sampled_from(["=", ": ", ":", " = "]),
    quote=st.sampled_from(["", '"', "'"]),
    value=st.text(
        alphabet=string.ascii_letters + string.digits + "-_.~/+", min_size=5, max_size=30
    ),
    before=st.text(alphabet=string.ascii_letters + " ", max_size=20),
    after=st.text(alphabet=string.ascii_letters + " ", max_size=20),
)
def test_property_a_value_after_a_sensitive_key_never_survives_in_text(
    key: str, sep: str, quote: str, value: str, before: str, after: str
) -> None:
    value += "9"  # never equal to an auth scheme word, never a substring of the other parts
    text = f"{before} {key}{sep}{quote}{value}{quote} {after}"
    out = mask_secrets(text)
    assert value not in out
    assert mask_secrets(out) == out


_SURROUNDING_TOKENS = [
    "Bearer ",
    "bearer ",
    "Basic ",
    "token ",
    "key ",
    "secret ",
    "password ",
    ":",
    "=",
    "'",
    '"',
    " ",
    "&",
    ",",
    "://",
    "u:p@h/",
    "{",
    "}",
    "(",
    ")",
    "[",
    "]",
    "\n",
    "\t",
    "x",
    "ee",
    "-",
    ".",
    "_",
    "***",
]
_ENDS_WITH_A_SECRET_KEY = re.compile(
    r"(?i)(secret|password|token|api_key|authorization|bearer|basic)\s*[:=]?\s*$"
)


@settings(max_examples=400, deadline=None)
@given(
    key=st.sampled_from(
        ["secret", "password", "token", "api_key", "apikey", "bot_token", "x-auth-token"]
    ),
    sep=st.sampled_from(["=", ": ", ":", " = "]),
    quote=st.sampled_from(["", '"', "'"]),
    value=st.text(
        alphabet=string.ascii_letters + string.digits + "-_.~/+", min_size=5, max_size=30
    ),
    before=st.lists(st.sampled_from(_SURROUNDING_TOKENS), max_size=12).map("".join),
    after=st.lists(st.sampled_from(_SURROUNDING_TOKENS), max_size=12).map("".join),
)
def test_property_a_secret_value_survives_no_surrounding_punctuation(
    key: str, sep: str, quote: str, value: str, before: str, after: str
) -> None:
    """Quotes, brackets, URLs and auth words around a ``key=value`` pair never expose the value.

    Known limit (documented in the module): the *key* position cannot be a sensitive key name
    itself, as in ``token: password = x``; the filter below keeps that shape out.
    """
    assume(not _ENDS_WITH_A_SECRET_KEY.search(before))
    value += "9"
    text = f"{before} {key}{sep}{quote}{value}{quote} {after}"
    assert value not in mask_secrets(text)


# --- labelled values: {"key": "smtp.password", "from": ..., "to": ...} -------------------------


@pytest.mark.parametrize("label", ["key", "field", "setting", "setting_key", "param", "KEY"])
@pytest.mark.parametrize(
    "name",
    [
        "smtp.password",
        "telegram.bot_token",
        "monitoring.deadman_url",
        "node.api_auth",
        "ssh.private_key",
        "secret",
    ],
)
def test_a_labelled_change_of_a_secret_masks_the_values_next_to_the_label(
    label: str, name: str
) -> None:
    diff = {
        label: name,
        "from": "old-value",
        "to": "new-value",
        "changes": {"x": ["new-value"]},
        "updated_at": 5,
        "old_fp": "0123456789ab",
        "cleared": None,
    }
    out = mask_secrets(diff)
    assert out[label] == name
    assert out["from"] == out["to"] == out["changes"] == MASK
    assert (out["updated_at"], out["old_fp"], out["cleared"]) == (5, "0123456789ab", None)
    assert "new-value" not in json.dumps(out)
    assert mask_secrets(out) == out


@pytest.mark.parametrize(
    "diff",
    [
        {"key": "sync.global_paused", "from": False, "to": True},
        {"key": "secret_rotated_at", "from": 1, "to": 2},  # a timestamp, not a secret
        {"key": 5, "to": "x"},  # the label is not text
        {"name": "Secret plan", "price": 100},  # "name" is not a label key
        {"changed": ["password", "email"]},  # field names are data, not secrets
        {"plan": {"key": "paid", "to": "free"}},
    ],
)
def test_other_labels_and_lists_of_field_names_are_left_alone(diff: dict[str, Any]) -> None:
    assert mask_secrets(diff) == diff


def test_the_label_rule_applies_per_mapping() -> None:
    out = mask_secrets(
        {
            "changes": [
                {"key": "smtp.password", "to": "p"},
                {"key": "smtp.host", "to": "mail.example.com"},
            ]
        }
    )
    assert out["changes"] == [
        {"key": "smtp.password", "to": MASK},
        {"key": "smtp.host", "to": "mail.example.com"},
    ]


# --- mapping keys are text too ------------------------------------------------------------


def test_a_secret_used_as_a_mapping_key_is_masked_and_no_entry_is_lost() -> None:
    other = "ffeeddccbbaa99887766554433221100"
    data = {SECRET: "alice", other: "bob", "ee" + SECRET: "carol", "plain": 1}
    out = mask_secrets(data)
    flat = json.dumps(out)
    assert SECRET not in flat
    assert other not in flat
    assert len(out) == 4
    assert out["plain"] == 1
    assert sorted(v for k, v in out.items() if k != "plain") == ["alice", "bob", "carol"]
    assert mask_secrets(out) == out


def test_distinct_keys_that_mask_to_the_same_text_do_not_overwrite_each_other() -> None:
    out = mask_secrets({"a1": 1, "A1": 2, 1: 3, "1": 4})  # "1" and 1 collide as text
    assert sorted(out.values()) == [1, 2, 3, 4]
    assert len(out) == 4


# --- termination --------------------------------------------------------------------------


def _finishes(fn: Any, seconds: float = 10.0) -> Any:
    """Run ``fn`` in a daemon thread; fail (instead of hanging the suite) if it does not end."""
    box: list[Any] = []
    thread = threading.Thread(target=lambda: box.append(fn()), daemon=True)
    thread.start()
    thread.join(seconds)
    assert not thread.is_alive(), "mask_secrets did not terminate"
    return box[0]


def test_reference_cycles_are_cut_instead_of_expanded() -> None:
    node: dict[str, Any] = {"name": "n"}
    node["self"] = node
    node["pair"] = [node, node]
    node["deep"] = {"again": [node]}
    out = _finishes(lambda: mask_secrets(node))
    assert out["self"] == CYCLE
    assert out["pair"] == [CYCLE, CYCLE]
    assert out["deep"] == {"again": [CYCLE]}
    json.dumps(out)

    ring: list[Any] = []
    ring.extend([ring, ring, ring])
    assert _finishes(lambda: mask_secrets(ring)) == [CYCLE, CYCLE, CYCLE]


def test_a_shared_but_acyclic_reference_is_not_a_cycle() -> None:
    shared = {"secret": "x", "n": 1}
    assert mask_secrets({"a": shared, "b": [shared, shared]}) == {
        "a": {"secret": MASK, "n": 1},
        "b": [{"secret": MASK, "n": 1}] * 2,
    }


def test_adversarial_text_is_masked_in_linear_time() -> None:
    texts = ["a." * 150_000, "a=" * 150_000, "password=" + "a=" * 100_000, "http://" * 40_000]
    for text in texts:
        assert isinstance(_finishes(lambda text=text: mask_secrets(text), 20.0), str)


# --- types --------------------------------------------------------------------------------


class Color(StrEnum):
    RED = "red"


def test_exotic_values_become_json_safe_text() -> None:
    now = datetime(2026, 10, 5, 20, 59, tzinfo=UTC)
    out = mask_secrets(
        {
            "when": now,
            "price": Decimal("12.50"),
            "path": Path("/var/lib/mtpanel"),
            "color": Color.RED,
            "blob": b"raw",
            "ba": bytearray(b"raw"),
            "set": {"b", "a"},
            "nan": math.nan,
            "inf": math.inf,
            1: "int key",
        }
    )
    assert out["when"] == str(now)
    assert out["price"] == "12.50"
    assert out["path"] == "/var/lib/mtpanel"
    assert out["color"] == "red"
    assert out["blob"] == MASK
    assert out["ba"] == MASK
    assert out["set"] == ["a", "b"]
    assert out["nan"] == "nan"
    assert out["inf"] == "inf"
    assert out["1"] == "int key"
    json.dumps(out, allow_nan=False)


def test_a_secret_hidden_in_an_object_repr_is_masked() -> None:
    class Holder:
        def __str__(self) -> str:
            return f"Holder({SECRET})"

    assert SECRET not in mask_secrets({"obj": Holder()})["obj"]


def test_deep_nesting_is_cut_off_instead_of_recursing_forever() -> None:
    deep: Any = "x"
    for _ in range(100):
        deep = [deep]
    out = json.dumps(mask_secrets(deep))
    assert MASK in out


# --- properties ---------------------------------------------------------------------------

SECRET_VALUES = st.text(alphabet="ghijklmnopqrstuvwxyz", min_size=10, max_size=40)
SENSITIVE = st.sampled_from(sorted(audit.SENSITIVE_KEYS))
JSONISH = st.recursive(
    st.none()
    | st.booleans()
    | st.integers()
    | st.floats(allow_nan=False, allow_infinity=False)
    | st.text(max_size=40),
    lambda children: (
        st.lists(children, max_size=4) | st.dictionaries(st.text(max_size=12), children, max_size=4)
    ),
    max_leaves=20,
)


@settings(max_examples=150, deadline=None)
@given(secret=SECRET_VALUES, key=SENSITIVE, upper=st.booleans(), depth=st.integers(0, 4))
def test_property_a_value_under_a_sensitive_key_never_survives(
    secret: str, key: str, upper: bool, depth: int
) -> None:
    node: Any = {key.upper() if upper else key: secret}
    for _ in range(depth):
        node = {"wrapper": [node]}
    assert secret not in json.dumps(mask_secrets(node))


@settings(max_examples=150, deadline=None)
@given(
    run=st.text(alphabet="0123456789abcdefABCDEF", min_size=32, max_size=100),
    before=st.text(max_size=30),
    after=st.text(max_size=30),
    prefix=st.sampled_from(["", "ee", "dd", "secret=", "Bearer "]),
)
def test_property_a_long_hex_run_never_survives_in_text(
    run: str, before: str, after: str, prefix: str
) -> None:
    out = mask_secrets({"free": f"{before}{prefix}{run}{after}"})
    assert run not in json.dumps(out)
    assert run[:32] not in json.dumps(out)


@settings(max_examples=150, deadline=None)
@given(JSONISH)
def test_property_masking_is_idempotent_and_json_safe(value: Any) -> None:
    once = mask_secrets(value)
    assert mask_secrets(once) == once
    json.dumps(once, allow_nan=False)


@settings(max_examples=100, deadline=None)
@given(st.dictionaries(st.text(alphabet=string.ascii_lowercase + "_", max_size=12), JSONISH))
def test_property_structure_is_preserved_except_for_masked_leaves(data: dict[str, Any]) -> None:
    out = mask_secrets(data)
    assert set(out) == set(data)


PLANTED = st.text(alphabet="0123456789abcdef", min_size=32, max_size=32)


@settings(max_examples=150, deadline=None)
@given(
    secret=PLANTED,
    where=st.sampled_from(["key", "value", "nested_key", "list_item", "label_value"]),
    noise=JSONISH,
)
def test_property_a_planted_secret_never_reaches_the_output(
    secret: str, where: str, noise: Any
) -> None:
    """Wherever a 32-hex secret sits (mapping key included), it is gone from the JSON."""
    shapes: dict[str, Any] = {
        "key": {secret: noise},
        "value": {"note": noise, "x": secret},
        "nested_key": [{"deep": {secret: [noise]}}],
        "list_item": [noise, secret, {"k": noise}],
        "label_value": {"key": "smtp.password", "to": secret, "also": noise},
    }
    out = mask_secrets(shapes[where])
    assert secret not in json.dumps(out)
    assert mask_secrets(out) == out


def test_a_secret_prefix_does_not_change_what_a_second_pass_would_find() -> None:
    """Removing the hex run turns ``<hex>secret:`` into the pair ``secret:``: do it first."""
    once = mask_secrets(SECRET + "secret:value")
    assert once == f"{MASK}secret:{MASK}"
    assert mask_secrets(once) == once


_SOUP_TOKENS = [
    "secret=",
    "token:",
    "password: ",
    "Authorization: ",
    "authorization=",
    "Basic ",
    "Bearer ",
    "api_key",
    "deadman_url=",
    "bot123456789:",
    "A" * 35,
    "123456789:" + "B" * 35,
    SECRET,
    "ee",
    "dd",
    "://",
    "u:p@h",
    "-----BEGIN PRIVATE KEY-----",
    "***",
    "x",
    "9",
    ":",
    "=",
    "'",
    '"',
    " ",
    "&",
    ",",
    "\n",
    "{",
    "}",
    "(",
    ")",
]


@settings(max_examples=500, deadline=None)
@given(st.lists(st.sampled_from(_SOUP_TOKENS), max_size=40).map("".join))
def test_property_masking_a_soup_of_secret_shapes_is_idempotent_and_hides_the_secret(
    text: str,
) -> None:
    once = mask_secrets(text)
    assert mask_secrets(once) == once
    assert SECRET not in once


# --- fingerprints -------------------------------------------------------------------------


def test_secret_fingerprint_is_stable_short_and_not_the_secret() -> None:
    fp = secret_fingerprint(SECRET)
    assert fp == secret_fingerprint(SECRET)
    assert fp != secret_fingerprint(SECRET[:-1] + "0")
    assert len(fp) == 12
    assert set(fp) <= set(string.hexdigits.lower())
    assert fp not in SECRET


def test_rotation_diff_contains_fingerprints_only() -> None:
    new = "ffeeddccbbaa99887766554433221100"
    diff = secret_rotation_diff(SECRET, new)
    assert diff == {
        "secret_fp": {"from": secret_fingerprint(SECRET), "to": secret_fingerprint(new)}
    }
    assert SECRET not in json.dumps(mask_secrets(diff))
    assert new not in json.dumps(diff)
    assert secret_rotation_diff(None, new)["secret_fp"]["from"] is None


# --- record() -----------------------------------------------------------------------------


async def _all_rows(sm: SessionMaker) -> list[AuditLog]:
    async with read_session(sm) as s:
        return list(await s.scalars(select(AuditLog).order_by(AuditLog.id)))


async def test_record_stores_every_field(sessionmaker: SessionMaker) -> None:
    async with write_tx(sessionmaker) as s:
        row = await record(
            s,
            actor="admin:1",
            action="user.renew",
            entity_type="user",
            entity_id=42,
            summary="Продлён до 05.10.2026",
            diff={"expires_at": {"from": 100, "to": 200}, "note": "ok"},
            ip="203.0.113.5",
            request_id="req-1",
            now=1_700_000_000,
        )
        assert row.id is not None  # flushed: usable in the same transaction
    (stored,) = await _all_rows(sessionmaker)
    assert (stored.at, stored.actor, stored.action) == (1_700_000_000, "admin:1", "user.renew")
    assert (stored.entity_type, stored.entity_id) == ("user", 42)
    assert stored.summary == "Продлён до 05.10.2026"
    assert (stored.ip, stored.request_id) == ("203.0.113.5", "req-1")
    assert stored.diff_json == '{"expires_at":{"from":100,"to":200},"note":"ok"}'
    assert json.loads(stored.diff_json) == {"expires_at": {"from": 100, "to": 200}, "note": "ok"}


async def test_record_with_only_the_required_fields(sessionmaker: SessionMaker) -> None:
    async with write_tx(sessionmaker) as s:
        await record(s, actor="worker", action="node.drift", now=5)
    (stored,) = await _all_rows(sessionmaker)
    assert (stored.entity_type, stored.entity_id, stored.summary, stored.diff_json) == (
        None,
        None,
        None,
        None,
    )
    assert (stored.ip, stored.request_id) == (None, None)


async def test_record_joins_the_callers_transaction(sessionmaker: SessionMaker) -> None:
    async def failing_change() -> None:
        async with write_tx(sessionmaker) as s:
            await record(s, actor="cli", action="a", now=1)
            raise RuntimeError

    with pytest.raises(RuntimeError):
        await failing_change()
    assert await _all_rows(sessionmaker) == []  # the audit row rolled back with the change

    async with sessionmaker() as s:
        await record(s, actor="cli", action="b", now=2)
        await s.rollback()  # record() never commits on its own
    assert await _all_rows(sessionmaker) == []

    async with write_tx(sessionmaker) as s:
        await record(s, actor="cli", action="c", now=3)
    assert [r.action for r in await _all_rows(sessionmaker)] == ["c"]


async def test_record_masks_secrets_in_diff_and_summary(sessionmaker: SessionMaker) -> None:
    link = f"tg://proxy?server=203.0.113.1&port=443&secret={EE_LINK_SECRET}"
    async with write_tx(sessionmaker) as s:
        await record(
            s,
            actor="admin:1",
            action="links.show",
            summary=f"Показаны ссылки: {link}",
            diff={
                "secret": SECRET,
                "link": link,
                "headers": {"Authorization": "Bearer abc.def"},
                "nested": [{"password_hash": "$argon2id$v=19$m=65536"}],
                "note": f"old {SECRET}",
            },
            now=1,
        )
    async with read_session(sessionmaker) as s:
        dumped = (await s.execute(sa.text("SELECT * FROM audit_log"))).all()
    flat = json.dumps([list(r) for r in dumped], ensure_ascii=False)
    for forbidden in (SECRET, EE_LINK_SECRET, "6578616d706c652e636f6d", "abc.def", "argon2id"):
        assert forbidden not in flat
    assert "Показаны ссылки" in flat


@pytest.mark.parametrize(
    "name", ["smtp.password", "telegram.bot_token", "monitoring.deadman_url", "node.api_auth"]
)
async def test_a_settings_change_never_stores_the_secret_value(
    sessionmaker: SessionMaker, name: str
) -> None:
    async with write_tx(sessionmaker) as s:
        await record(
            s,
            actor="admin:1",
            action="settings.update",
            entity_type="setting",
            summary=f"Изменена настройка {name}",
            diff={"key": name, "from": "old-S3CR3T-value", "to": "new-S3CR3T-value"},
            now=1,
        )
    (stored,) = await _all_rows(sessionmaker)
    assert stored.diff_json is not None
    assert "S3CR3T" not in stored.diff_json
    assert json.loads(stored.diff_json) == {"from": MASK, "key": name, "to": MASK}


async def test_secret_rotation_is_logged_as_fingerprints(sessionmaker: SessionMaker) -> None:
    old, new = SECRET, "ffeeddccbbaa99887766554433221100"
    async with write_tx(sessionmaker) as s:
        await record(
            s,
            actor="admin:1",
            action="user.secret_rotate",
            entity_type="user",
            entity_id=7,
            diff=secret_rotation_diff(old, new),
            now=1,
        )
    (stored,) = await _all_rows(sessionmaker)
    assert stored.diff_json is not None
    assert old not in stored.diff_json
    assert new not in stored.diff_json
    assert secret_fingerprint(old) in stored.diff_json
    assert secret_fingerprint(new) in stored.diff_json


async def test_diff_is_compact_key_sorted_and_keeps_russian(sessionmaker: SessionMaker) -> None:
    async with write_tx(sessionmaker) as s:
        await record(s, actor="cli", action="x", diff={"b": 1, "a": "Тариф", "c": [3, 2]}, now=1)
    (stored,) = await _all_rows(sessionmaker)
    assert stored.diff_json == '{"a":"Тариф","b":1,"c":[3,2]}'


async def test_diff_with_exotic_values_is_still_valid_json(sessionmaker: SessionMaker) -> None:
    async with write_tx(sessionmaker) as s:
        await record(
            s,
            actor="cli",
            action="x",
            diff={
                "when": datetime(2026, 10, 5, tzinfo=UTC),
                "blob": b"x",
                "set": {2, 1},
                "n": math.nan,
            },
            now=1,
        )
    (stored,) = await _all_rows(sessionmaker)
    assert stored.diff_json is not None
    parsed = json.loads(stored.diff_json)
    assert parsed["blob"] == MASK
    assert parsed["set"] == [1, 2]
    assert parsed["n"] == "nan"


async def test_an_oversized_diff_is_replaced_by_a_marker(sessionmaker: SessionMaker) -> None:
    async with write_tx(sessionmaker) as s:
        await record(s, actor="cli", action="big", diff={"blob": "x" * (MAX_DIFF_BYTES + 1)}, now=1)
        await record(
            s, actor="cli", action="ok", diff={"blob": "x" * (MAX_DIFF_BYTES - 100)}, now=2
        )
    big, ok = await _all_rows(sessionmaker)
    assert big.diff_json is not None
    marker = json.loads(big.diff_json)
    assert marker["_truncated"] is True
    assert marker["size_bytes"] > MAX_DIFF_BYTES
    assert ok.diff_json is not None
    assert len(ok.diff_json) < MAX_DIFF_BYTES
    assert "_truncated" not in json.loads(ok.diff_json)


async def test_a_long_summary_is_capped(sessionmaker: SessionMaker) -> None:
    async with write_tx(sessionmaker) as s:
        await record(s, actor="cli", action="x", summary="я" * (MAX_SUMMARY_CHARS + 500), now=1)
    (stored,) = await _all_rows(sessionmaker)
    assert stored.summary == "я" * MAX_SUMMARY_CHARS


async def test_record_defaults_the_timestamp_to_the_wall_clock(
    sessionmaker: SessionMaker, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(audit, "time", SimpleNamespace(time=lambda: 1_234_567_890.9))
    async with write_tx(sessionmaker) as s:
        row = await record(s, actor="cli", action="x")
    assert row.at == 1_234_567_890


async def test_the_diff_argument_is_not_modified(sessionmaker: SessionMaker) -> None:
    diff = {"secret": SECRET, "nested": {"token": "t"}}
    snapshot = copy.deepcopy(diff)
    async with write_tx(sessionmaker) as s:
        await record(s, actor="cli", action="x", diff=diff, now=1)
    assert diff == snapshot


@pytest.mark.parametrize(
    "actor", ["admin:1", "worker", "cli", "adminbot:123456", "bot:42", "node:7", "importer"]
)
async def test_record_accepts_the_documented_actor_forms(
    sessionmaker: SessionMaker, actor: str
) -> None:
    async with write_tx(sessionmaker) as s:
        row = await record(s, actor=actor, action="x", now=1)
    assert row.actor == actor


@pytest.mark.parametrize(
    "actor", ["", "Admin:1", "admin 1", "admin:1\n", "admin:", ":1", "admin:1:2", "1admin", " cli"]
)
async def test_record_rejects_malformed_actors(sessionmaker: SessionMaker, actor: str) -> None:
    async with sessionmaker() as s:
        with pytest.raises(ValueError, match="invalid audit actor"):
            await record(s, actor=actor, action="x", now=1)
        await s.rollback()


@pytest.mark.parametrize("action", ["", " ", " x", "x ", "a\nb"])
async def test_record_rejects_malformed_actions(sessionmaker: SessionMaker, action: str) -> None:
    async with sessionmaker() as s:
        with pytest.raises(ValueError, match="invalid audit action"):
            await record(s, actor="cli", action=action, now=1)
        await s.rollback()


async def test_entity_id_requires_entity_type(sessionmaker: SessionMaker) -> None:
    async with sessionmaker() as s:
        with pytest.raises(ValueError, match="entity_id requires entity_type"):
            await record(s, actor="cli", action="x", entity_id=1, now=1)
        await s.rollback()


async def test_a_rejected_record_leaves_nothing_in_the_session(sessionmaker: SessionMaker) -> None:
    async with write_tx(sessionmaker) as s:
        with pytest.raises(ValueError, match="invalid audit actor"):
            await record(s, actor="", action="x", now=1)
    assert await _all_rows(sessionmaker) == []


async def test_audit_rows_are_queryable_by_entity(sessionmaker: SessionMaker) -> None:
    async with write_tx(sessionmaker) as s:
        for idx, (etype, eid) in enumerate([("user", 1), ("user", 2), ("node", 1), ("user", 1)]):
            await record(
                s, actor="cli", action=f"a{idx}", entity_type=etype, entity_id=eid, now=idx
            )
    async with read_session(sessionmaker) as s:
        rows = await s.scalars(
            select(AuditLog)
            .where(AuditLog.entity_type == "user", AuditLog.entity_id == 1)
            .order_by(AuditLog.at)
        )
        assert [r.action for r in rows] == ["a0", "a3"]
