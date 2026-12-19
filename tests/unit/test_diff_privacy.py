"""Secrets and ad tags must not leak through ``repr``/``str``/``format`` of any sync value.

The reconciler logs and audits what it sends; a user secret in a log line is a leaked proxy link.
The values that carry a secret on purpose (``Create.payload``, ``Patch.fields`` and the
:class:`~mtpanel.domain.diff.Request` built from them) must therefore print a placeholder, and the
wire body must still be the real thing.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable

import pytest

from mtpanel.domain.classify import Discrepancy, DiscrepancyClass, observe_gate
from mtpanel.domain.desired import SYSTEM_LIMITS, Limits, Snapshot, desired
from mtpanel.domain.diff import (
    Create,
    Delete,
    Disable,
    Enable,
    Nothing,
    Observed,
    Patch,
    Request,
    apply,
    mutation_to_request,
    plan_mutation,
)
from tests.unit.test_desired_support import (
    AD_TAG,
    EXP,
    EXP_TEXT,
    FP_A,
    NOW,
    SECRET_A,
    SECRET_B,
    have,
    want,
)

SECRETS = (SECRET_A, SECRET_B, AD_TAG)


def assert_clean(obj: object) -> None:
    for text in (repr(obj), str(obj), f"{obj}", f"{obj!r}", "%s" % (obj,), "%r" % (obj,)):  # noqa: UP031
        for secret in SECRETS:
            assert secret not in text, text
            assert secret.upper() not in text, text


def test_request_repr_masks_the_secret_and_the_ad_tag_of_a_create() -> None:
    request = mutation_to_request(
        "alice",
        Create({"secret": SECRET_A, "enabled": True, "user_ad_tag": AD_TAG, "max_tcp_conns": 16}),
    )
    assert request is not None
    assert_clean(request)
    text = repr(request)
    assert "POST" in text
    assert "/v1/users" in text
    assert "alice" in text
    assert "<secret>" in text
    assert "max_tcp_conns" in text
    assert "16" in text


def test_the_masked_forms_are_exact() -> None:
    """The placeholder text is part of the log format: pin it, not just a substring of it."""
    create = Create({"secret": SECRET_A, "enabled": True})
    assert repr(create) == "Create(payload={'secret': '<secret>', 'enabled': True})"
    request = mutation_to_request("alice", create)
    assert repr(request) == (
        "Request(method='POST', path='/v1/users', "
        "json={'username': 'alice', 'secret': '<secret>', 'enabled': True})"
    )
    patch = Patch({"secret": SECRET_B, "user_ad_tag": AD_TAG, "max_tcp_conns": None})
    assert repr(patch) == (
        "Patch(fields={'secret': '<secret>', 'user_ad_tag': '<secret>', 'max_tcp_conns': None})"
    )


def test_request_repr_masks_a_patch_but_keeps_the_other_fields_readable() -> None:
    request = mutation_to_request(
        "alice",
        Patch(
            {"secret": SECRET_B, "user_ad_tag": AD_TAG, "enabled": False, "max_unique_ips": None}
        ),
    )
    assert request is not None
    assert_clean(request)
    text = repr(request)
    assert "PATCH" in text
    assert "/v1/users/alice" in text
    assert "'enabled': False" in text
    assert "'max_unique_ips': None" in text


def test_request_repr_leaves_null_secret_fields_and_empty_bodies_alone() -> None:
    cleared = mutation_to_request("alice", Patch({"user_ad_tag": None, "secret": None}))
    assert cleared is not None
    assert "<secret>" not in repr(cleared)  # a null is not a secret
    assert repr(mutation_to_request("alice", Disable())) == (
        "Request(method='POST', path='/v1/users/alice/disable', json=None)"
    )
    assert repr(mutation_to_request("alice", Enable())) == (
        "Request(method='POST', path='/v1/users/alice/enable', json=None)"
    )
    assert repr(mutation_to_request("alice", Delete())) == (
        "Request(method='DELETE', path='/v1/users/alice', json=None)"
    )


def test_the_wire_body_still_carries_the_real_values() -> None:
    request = mutation_to_request(
        "alice", Create({"secret": SECRET_A, "enabled": True, "user_ad_tag": AD_TAG})
    )
    assert request is not None
    assert request.json == {
        "username": "alice",
        "secret": SECRET_A,
        "enabled": True,
        "user_ad_tag": AD_TAG,
    }
    assert json.loads(json.dumps(request.json))["secret"] == SECRET_A
    method, path, body = request  # still a plain 3-tuple
    assert (method, path) == ("POST", "/v1/users")
    assert body is not None
    assert body["secret"] == SECRET_A
    assert request == Request("POST", "/v1/users", dict(body))


def test_a_request_in_a_log_record_does_not_leak() -> None:
    request = mutation_to_request("alice", Create({"secret": SECRET_A, "enabled": True}))
    record = logging.LogRecord("t", logging.INFO, __file__, 1, "sent %s", (request,), None)
    assert SECRET_A not in record.getMessage()
    record = logging.LogRecord("t", logging.INFO, __file__, 1, "sent %r", (request,), None)
    assert SECRET_A not in record.getMessage()


@pytest.mark.parametrize(
    "obj",
    [
        Create({"secret": SECRET_A, "enabled": True, "user_ad_tag": AD_TAG}),
        Patch({"secret": SECRET_A, "user_ad_tag": AD_TAG}),
        want(secret=SECRET_A, limits=Limits(user_ad_tag=AD_TAG)),
        Snapshot("active", EXP, SECRET_A, False, "active"),
        Limits(user_ad_tag=AD_TAG, max_tcp_conns=1),
        SYSTEM_LIMITS,
        have(limits=Limits(user_ad_tag=AD_TAG)),
        Observed.from_api(
            enabled=True, expiration_rfc3339=EXP_TEXT, secret_fp=FP_A, user_ad_tag=AD_TAG
        ),
        Discrepancy(DiscrepancyClass.SECRET_MISMATCH, "alice"),
        observe_gate([Discrepancy(DiscrepancyClass.SECRET_MISMATCH, "alice")], []),
        desired(Snapshot("active", EXP, SECRET_B, False, "active"), NOW),
    ],
)
def test_no_sync_value_prints_a_secret(obj: object) -> None:
    assert_clean(obj)


def test_planned_mutations_of_every_kind_are_clean() -> None:
    seen = set()
    for d, o in [
        (want(secret=SECRET_B, limits=Limits(user_ad_tag=AD_TAG)), None),
        (want(secret=SECRET_B), have(secret_fp=FP_A)),
        (want(enabled=False), have()),
        (want(), have(enabled=False)),
        (want(), have(limits=Limits(user_ad_tag=AD_TAG))),
        (desired(Snapshot("deleted", None, SECRET_A, False, "active"), NOW), have()),
        (want(), have()),
    ]:
        mutation = plan_mutation(d, o)
        seen.add(type(mutation))
        assert_clean(mutation)
        assert_clean(mutation_to_request("alice", mutation))
        if not isinstance(mutation, Create | Nothing) and o is not None:
            assert_clean(apply(o, mutation))
    assert seen == {Create, Patch, Enable, Disable, Delete, Nothing}


def test_error_messages_do_not_echo_secrets() -> None:
    leaky = SECRET_A[:-1] + "g"
    attempts: list[Callable[[], object]] = [
        lambda: Create({"secret": leaky, "enabled": True}),
        lambda: Patch({"secret": leaky}),
        lambda: Snapshot("active", None, leaky, False, "active"),
        lambda: want(secret=leaky),
        lambda: Limits(user_ad_tag=leaky),
    ]
    for attempt in attempts:
        with pytest.raises(ValueError, match=r".") as err:
            attempt()
        assert leaky not in str(err.value)
