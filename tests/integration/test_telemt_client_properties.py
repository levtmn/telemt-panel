"""Model-based property test: random sequences of client calls against the fake telemt are compared
with a plain model of what telemt does (JSON Merge Patch, ``null`` clearing, ``user_exists``,
``last_user_forbidden``, the fold of zero limits and of a both-zero rate limit).

The model is written from the telemt source (``users/update.rs``, ``users/view.rs``,
``users/create.rs``) and shares no code with the fake, so a drift of the fake, of the client's
payload builders or of the response parsing breaks the property. Along the way it checks the
revision (changes exactly when the persisted content changes), ``config_reload_count`` (grows with
every effective change, no counter reset) and that other users' ``total_octets`` are untouched.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, replace
from typing import Any

import pytest
from hypothesis import event, given, settings
from hypothesis import strategies as st

from mtpanel.telemt import (
    TelemtBadRequest,
    TelemtConflict,
    TelemtNotFound,
    UserInfo,
    UserLimits,
)
from mtpanel.timeutil import FakeClock
from tests.integration.fake_telemt.node import make_node

PROP = settings(max_examples=150, deadline=None, derandomize=True)

ROOT = "root"
ROOT_SECRET = "00112233445566778899aabbccddeeff"
NAMES = ("alice", "bob", "carol.x", "d-4", ROOT)

hex32 = st.binary(min_size=16, max_size=16).map(lambda raw: raw.hex())
epoch = st.integers(min_value=1_700_000_000, max_value=4_000_000_000)
count = st.integers(min_value=0, max_value=10**6)
name = st.sampled_from(NAMES)


@dataclass(frozen=True)
class M:
    """What the node stores for one user (wire values; ``None`` = no entry)."""

    secret: str
    enabled: bool = True
    expiration: int | None = None
    ad_tag: str | None = None
    max_tcp_conns: int | None = None
    data_quota_bytes: int | None = None
    up: int = 0
    down: int = 0
    max_unique_ips: int | None = None


# -- the operations ----------------------------------------------------------------------


@dataclass(frozen=True)
class Create:
    name: str
    secret: str
    enabled: bool
    expiration: int | None
    limits: dict[str, Any]


@dataclass(frozen=True)
class Patch:
    name: str
    fields: dict[str, Any]


@dataclass(frozen=True)
class SetEnabled:
    name: str
    enabled: bool


@dataclass(frozen=True)
class Delete:
    name: str


limit_values = st.fixed_dictionaries(
    {},
    optional={
        "user_ad_tag": hex32,
        "max_tcp_conns": count,
        "data_quota_bytes": count,
        "rate_limit_up_bps": count,
        "rate_limit_down_bps": count,
        "max_unique_ips": count,
    },
)

patch_fields = st.fixed_dictionaries(
    {},
    optional={
        "secret": st.none() | hex32,
        "user_ad_tag": st.none() | hex32,
        "expiration_rfc3339": st.none() | epoch,
        "enabled": st.none() | st.booleans(),
        "max_tcp_conns": st.none() | count,
        "data_quota_bytes": st.none() | count,
        "rate_limit_up_bps": st.none() | count,
        "rate_limit_down_bps": st.none() | count,
        "max_unique_ips": st.none() | count,
    },
)

operations = st.one_of(
    st.builds(Create, name, hex32, st.booleans(), st.none() | epoch, limit_values),
    st.builds(Patch, name, patch_fields),
    st.builds(SetEnabled, name, st.booleans()),
    st.builds(Delete, name),
)


# -- the model ---------------------------------------------------------------------------


def apply_patch(user: M, fields: dict[str, Any]) -> M:
    """JSON Merge Patch as telemt applies it (``PatchUserRequest``)."""
    out = user
    for key, value in fields.items():
        if key == "secret":
            out = replace(out, secret=out.secret if value is None else value)
        elif key == "enabled":
            out = replace(out, enabled=True if value is None else value)
        elif key == "expiration_rfc3339":
            out = replace(out, expiration=value)
        elif key == "user_ad_tag":
            out = replace(out, ad_tag=value)
        elif key == "max_tcp_conns":
            out = replace(out, max_tcp_conns=value)
        elif key == "data_quota_bytes":
            out = replace(out, data_quota_bytes=value)
        elif key == "max_unique_ips":
            out = replace(out, max_unique_ips=value)
        elif key == "rate_limit_up_bps":
            out = replace(out, up=0 if value is None else value)
        elif key == "rate_limit_down_bps":
            out = replace(out, down=0 if value is None else value)
        else:  # pragma: no cover - the strategy only produces the keys above
            raise AssertionError(key)
    return out


def expected_view(user: M) -> dict[str, Any]:
    """The fields of ``UserInfo`` that the persisted record determines."""
    return {
        "enabled": user.enabled,
        "expires_at": user.expiration,
        "user_ad_tag": user.ad_tag,
        "max_tcp_conns": user.max_tcp_conns or None,
        "data_quota_bytes": user.data_quota_bytes,
        "rate_limit_up_bps": user.up or None,
        "rate_limit_down_bps": user.down or None,
        "max_unique_ips": user.max_unique_ips or None,
        "secret": user.secret,
    }


def actual_view(user: UserInfo) -> dict[str, Any]:
    return {
        "enabled": user.enabled,
        "expires_at": user.expires_at,
        "user_ad_tag": user.user_ad_tag,
        "max_tcp_conns": user.max_tcp_conns,
        "data_quota_bytes": user.data_quota_bytes,
        "rate_limit_up_bps": user.rate_limit_up_bps,
        "rate_limit_down_bps": user.rate_limit_down_bps,
        "max_unique_ips": user.max_unique_ips,
        "secret": user.observed_secret(),
    }


def from_create(op: Create) -> M:
    limits = op.limits
    return M(
        secret=op.secret,
        enabled=op.enabled,
        expiration=op.expiration,
        ad_tag=limits.get("user_ad_tag"),
        max_tcp_conns=limits.get("max_tcp_conns"),
        data_quota_bytes=limits.get("data_quota_bytes"),
        up=limits.get("rate_limit_up_bps") or 0,
        down=limits.get("rate_limit_down_bps") or 0,
        max_unique_ips=limits.get("max_unique_ips"),
    )


def empty_rate_limit_in_create(limits: dict[str, Any]) -> bool:
    """telemt refuses to create a user whose rate limit entry would be 0 up and 0 down."""
    given = "rate_limit_up_bps" in limits or "rate_limit_down_bps" in limits
    return given and not limits.get("rate_limit_up_bps") and not limits.get("rate_limit_down_bps")


# -- the run -----------------------------------------------------------------------------


async def run_sequence(ops: list[Create | Patch | SetEnabled | Delete]) -> dict[str, int]:
    """Run ``ops`` against a fresh fake node and the model; returns how often each branch ran."""
    clock = FakeClock()
    node = make_node("node-a", clock, initial_users={ROOT: ROOT_SECRET})
    client = node.client()
    model: dict[str, M] = {ROOT: M(secret=ROOT_SECRET)}
    node.state.add_traffic(ROOT, 5)
    root_is_original = True
    seen: dict[str, int] = {}
    try:
        for op in ops:
            before_model = dict(model)
            before_rev = node.state.revision
            before_reloads = node.state.config_reload_count
            revision: str | None = None

            if isinstance(op, Create):
                limits = UserLimits(**op.limits)
                create = client.create_user(
                    op.name, op.secret, enabled=op.enabled, expiration=op.expiration, limits=limits
                )
                if op.name in model:
                    seen["create_duplicate"] = seen.get("create_duplicate", 0) + 1
                    with pytest.raises(TelemtConflict) as duplicate:
                        await create
                    assert duplicate.value.user_exists
                elif empty_rate_limit_in_create(op.limits):
                    seen["create_empty_rate_limit"] = seen.get("create_empty_rate_limit", 0) + 1
                    with pytest.raises(TelemtBadRequest):
                        await create
                else:
                    seen["create"] = seen.get("create", 0) + 1
                    revision = (await create).revision
                    model[op.name] = from_create(op)
            elif isinstance(op, Patch):
                patch = client.patch_user(op.name, op.fields)
                if op.name not in model:
                    seen["patch_missing"] = seen.get("patch_missing", 0) + 1
                    with pytest.raises(TelemtNotFound) as missing:
                        await patch
                    assert missing.value.is_missing_user
                else:
                    seen["patch"] = seen.get("patch", 0) + 1
                    revision = (await patch).revision
                    model[op.name] = apply_patch(model[op.name], op.fields)
            elif isinstance(op, SetEnabled):
                toggle = (client.enable_user if op.enabled else client.disable_user)(op.name)
                if op.name not in model:
                    seen["toggle_missing"] = seen.get("toggle_missing", 0) + 1
                    with pytest.raises(TelemtNotFound) as missing:
                        await toggle
                    assert missing.value.is_missing_user
                else:
                    seen["toggle"] = seen.get("toggle", 0) + 1
                    revision = (await toggle).revision
                    model[op.name] = replace(model[op.name], enabled=op.enabled)
            else:
                delete = client.delete_user(op.name)
                if op.name not in model:
                    seen["delete_missing"] = seen.get("delete_missing", 0) + 1
                    assert await delete is None
                elif len(model) == 1:
                    seen["delete_last"] = seen.get("delete_last", 0) + 1
                    with pytest.raises(TelemtConflict) as last:
                        await delete
                    assert last.value.last_user_forbidden
                else:
                    seen["delete"] = seen.get("delete", 0) + 1
                    deleted = await delete
                    assert deleted is not None
                    assert deleted.data.username == op.name
                    revision = deleted.revision
                    del model[op.name]
                    root_is_original = root_is_original and op.name != ROOT

            changed = model != before_model
            listing = await client.users()
            assert [u.username for u in listing.data] == sorted(model), op
            for user in listing.data:
                assert actual_view(user) == expected_view(model[user.username]), (op, user.username)
            # the revision is a hash of the persisted content: it moves iff the content moved
            assert (listing.revision != before_rev) == changed, op
            assert listing.revision == node.state.revision
            if revision is not None:
                assert revision == listing.revision, op
            assert node.state.config_reload_count == before_reloads + (1 if changed else 0), op
            # mutations never reset anybody's traffic counter
            if root_is_original:
                root = next(u for u in listing.data if u.username == ROOT)
                assert root.total_octets == 5
    finally:
        await node.aclose()
    return seen


@PROP
@given(st.lists(operations, min_size=1, max_size=40))
def test_random_call_sequences_match_the_merge_patch_model(
    ops: list[Create | Patch | SetEnabled | Delete],
) -> None:
    seen = asyncio.run(run_sequence(ops))
    for branch in seen:
        event(branch)
