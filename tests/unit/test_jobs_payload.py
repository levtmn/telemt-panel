"""Per-kind payload schemas of the jobs engine: valid shapes and hostile input."""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from mtpanel.db.enums import JobKind
from mtpanel.domain import jobs

SHA = "0123456789abcdef" * 4

VALID: dict[str, list[dict[str, Any]]] = {
    "node.check": [{}],
    "node.install": [
        {},
        {"pinned_version": "3.5.11", "enable_users": True, "emergency": True},
        {"snapshot_revs": {"1": 0, "42": 7}},
    ],
    "node.upgrade": [
        {"to_version": "3.5.12"},
        {"to_version": "3.5.12", "rollout_id": 4, "canary_wait_min": 0, "emergency": True},
        {"to_version": "1.2.3", "canary_wait_min": 60},
    ],
    "node.config": [{"config_sha": SHA}, {"config_sha": SHA, "mirrors_changed": True}],
    "node.firewall": [{}, {"emergency": True}],
    "node.pause": [{}, {"emergency": True}],
    "node.resume": [{}],
    "node.remove": [{}],
    "node.rotate_auth": [{}],
    "release.fetch": [{"version": "3.5.11"}, {"version": "3.5.11", "allow_unlocked": True}],
}

REQUIRED: dict[str, dict[str, Any]] = {
    "node.upgrade": {"to_version": "1.2.3"},
    "node.config": {"config_sha": SHA},
    "release.fetch": {"version": "1.2.3"},
}


def test_every_kind_has_a_schema() -> None:
    assert set(jobs.PAYLOAD_MODELS) == {k.value for k in JobKind}
    assert set(VALID) == set(jobs.PAYLOAD_MODELS)


@pytest.mark.parametrize(("kind", "payload"), [(k, p) for k, ps in VALID.items() for p in ps])
def test_valid_payloads(kind: str, payload: dict[str, Any]) -> None:
    assert jobs.parse_payload(kind, payload) is not None


@pytest.mark.parametrize("kind", sorted(VALID))
def test_unknown_fields_are_refused_for_every_kind(kind: str) -> None:
    with pytest.raises(jobs.InvalidPayload):
        jobs.parse_payload(kind, {**REQUIRED.get(kind, {}), "unexpected": 1})


@pytest.mark.parametrize("kind", sorted(VALID))
@pytest.mark.parametrize("bad", [None, "x", 5, [], [{}], ("a",), b"{}"])
def test_non_object_payloads_are_refused(kind: str, bad: object) -> None:
    with pytest.raises(jobs.InvalidPayload):
        jobs.parse_payload(kind, bad)


@pytest.mark.parametrize("kind", ["node.upgrade", "node.config", "release.fetch"])
def test_required_fields(kind: str) -> None:
    with pytest.raises(jobs.InvalidPayload):
        jobs.parse_payload(kind, {})


@pytest.mark.parametrize("kind", [k for k in VALID if k not in ("node.check", "release.fetch")])
@pytest.mark.parametrize("value", ["true", 1, 0, None, "yes", [], {}])
def test_emergency_must_be_a_real_boolean(kind: str, value: object) -> None:
    with pytest.raises(jobs.InvalidPayload):
        jobs.parse_payload(kind, {**REQUIRED.get(kind, {}), "emergency": value})


@pytest.mark.parametrize("kind", ["node.check", "release.fetch"])
def test_read_only_kinds_have_no_emergency_flag(kind: str) -> None:
    with pytest.raises(jobs.InvalidPayload):
        jobs.parse_payload(kind, {**REQUIRED.get(kind, {}), "emergency": True})


HOSTILE_VERSIONS = [
    "1.0;rm -rf /",
    "1.0.0;rm -rf /",
    "$(id)",
    "`id`",
    "1.2.3\n",
    "1.2.3 ",
    " 1.2.3",
    "1.2",
    "1.2.3.4",
    "1..3",
    "v1.2.3",
    "1.2.3-rc1",
    "../../etc/passwd",
    "1.2.3/../../x",
    "１.２.３",  # fullwidth digits
    "1.2.3\x00",
    "12345.1.1",
    "",
    "1.2.3" + "0" * 40,
    "١.٢.٣",  # arabic-indic digits
]


@pytest.mark.parametrize("version", HOSTILE_VERSIONS)
def test_hostile_versions_are_rejected_everywhere(version: str) -> None:
    for kind, field in (
        ("node.upgrade", "to_version"),
        ("release.fetch", "version"),
        ("node.install", "pinned_version"),
    ):
        with pytest.raises(jobs.InvalidPayload):
            jobs.parse_payload(kind, {field: version})


@pytest.mark.parametrize("version", ["0.0.0", "1.2.3", "9999.9999.9999", "3.5.11"])
def test_version_boundaries_accepted(version: str) -> None:
    assert jobs.parse_payload("release.fetch", {"version": version})


@pytest.mark.parametrize("version", [1.2, 123, True, None, ["1.2.3"]])
def test_version_must_be_a_string(version: object) -> None:
    with pytest.raises(jobs.InvalidPayload):
        jobs.parse_payload("release.fetch", {"version": version})


@pytest.mark.parametrize(
    "sha",
    [
        SHA.upper(),
        SHA[:-1],
        SHA + "0",
        "g" * 64,
        SHA + "\n",
        "",
        "../" * 21 + "x",
        123,
        None,
    ],
)
def test_config_sha_is_exactly_64_lowercase_hex(sha: object) -> None:
    with pytest.raises(jobs.InvalidPayload):
        jobs.parse_payload("node.config", {"config_sha": sha})


@pytest.mark.parametrize("rollout_id", [0, -1, 2**62 + 1, "4", 1.5, True, [1]])
def test_rollout_id_bounds(rollout_id: object) -> None:
    with pytest.raises(jobs.InvalidPayload):
        jobs.parse_payload("node.upgrade", {"to_version": "1.2.3", "rollout_id": rollout_id})


def test_rollout_id_lower_bound_is_one() -> None:
    assert jobs.parse_payload("node.upgrade", {"to_version": "1.2.3", "rollout_id": 1})


@pytest.mark.parametrize("wait", [-1, 61, "5", 5.5, None, True])
def test_canary_wait_bounds(wait: object) -> None:
    with pytest.raises(jobs.InvalidPayload):
        jobs.parse_payload("node.upgrade", {"to_version": "1.2.3", "canary_wait_min": wait})


@pytest.mark.parametrize(
    "revs",
    [
        {"abc": 1},
        {"": 1},
        {"-1": 1},
        {"1.5": 1},
        {"1" * 19: 1},
        {" 1": 1},
        {"１": 1},
        {"1": -1},
        {"1": "2"},
        {"1": 1.5},
        {"1": True},
        {1: 1},
        {"1": {"x": 1}},
        [("1", 1)],
        "1",
    ],
)
def test_snapshot_revs_hostile(revs: object) -> None:
    with pytest.raises(jobs.InvalidPayload):
        jobs.parse_payload("node.install", {"snapshot_revs": revs})


def test_snapshot_revs_size_cap() -> None:
    big = {str(i): 1 for i in range(20001)}
    with pytest.raises(jobs.InvalidPayload):
        jobs.parse_payload("node.install", {"snapshot_revs": big})
    ok = {str(i): 1 for i in range(20000)}
    assert jobs.parse_payload("node.install", {"snapshot_revs": ok})


@pytest.mark.parametrize("kind", [None, 5, "", "NODE.CHECK", "node.check ", b"node.check", ["x"]])
def test_unknown_kind_values(kind: Any) -> None:
    with pytest.raises(jobs.InvalidPayload):
        jobs.parse_payload(kind, {})


def test_error_messages_never_echo_values() -> None:
    secret = "00112233445566778899aabbccddeeff"
    with pytest.raises(jobs.InvalidPayload) as exc:
        jobs.parse_payload("node.config", {"config_sha": secret, "api_auth": secret})
    text = str(exc.value) + exc.value.reason
    assert secret not in text
    assert "config_sha" in text
    assert "api_auth" in text
    assert exc.value.__cause__ is None
    assert exc.value.__suppress_context__


def test_dump_is_canonical_and_bounded() -> None:
    model = jobs.parse_payload("node.upgrade", {"to_version": "1.2.3", "emergency": True})
    assert jobs._dump(model) == (
        '{"canary_wait_min":5,"emergency":true,"rollout_id":null,"to_version":"1.2.3"}'
    )


def test_payload_models_are_frozen() -> None:
    model = jobs.parse_payload("release.fetch", {"version": "1.2.3"})
    with pytest.raises(ValidationError, match="frozen"):
        model.version = "9.9.9"  # type: ignore[attr-defined]
