"""Reviewer's checks of the IP normalisation (design 6.2): value objects and an oracle."""

from __future__ import annotations

import dataclasses
import ipaddress

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from mtpanel.domain.ipnorm import (
    ClassifiedIps,
    classify_ips,
    excluded_seen,
    filter_excluded,
    ip_key,
    normalize_excluded,
    normalize_ip,
)


def test_the_classification_is_an_immutable_slotted_value() -> None:
    result = classify_ips(["203.0.113.7"])
    assert isinstance(result, ClassifiedIps)
    with pytest.raises(dataclasses.FrozenInstanceError):
        result.invalid = 3  # type: ignore[misc]
    assert not hasattr(result, "__dict__")


KNOWN = ["203.0.113.7", "::ffff:203.0.113.7", "1.2.3.4", "2001:db8::1", "2001:0db8::0001"]

addresses = st.one_of(
    st.ip_addresses(v=4).map(str),
    st.ip_addresses(v=6).map(str),
    st.ip_addresses(v=4).map(lambda a: f"::ffff:{a}"),
    st.sampled_from(KNOWN),
    st.sampled_from(["", " ", "garbage", "1.2.3", "1.2.3.4:80", "[::1]", "10.0.0.1/8"]),
)


@settings(derandomize=True, max_examples=300, deadline=None)
@given(
    ips=st.lists(addresses, max_size=12),
    excluded_raw=st.lists(st.sampled_from(KNOWN), max_size=3),
    v4=st.sampled_from([8, 24, 32]),
    v6=st.sampled_from([48, 64, 128]),
)
def test_one_pass_classification_agrees_with_the_separate_functions(
    ips: list[str], excluded_raw: list[str], v4: int, v6: int
) -> None:
    excluded = normalize_excluded(excluded_raw)
    result = classify_ips(ips, excluded=excluded, ipv4_prefix=v4, ipv6_prefix=v6)
    valid = [n for n in (normalize_ip(x) for x in ips) if n is not None]
    assert result.invalid == len(ips) - len(valid)
    assert result.excluded_seen == excluded_seen(ips, excluded)
    assert result.excluded_seen == frozenset(valid) & excluded
    assert tuple(result.ip_to_key) == filter_excluded(ips, excluded)
    for ip, key in result.ip_to_key.items():
        assert ip not in excluded
        assert key == ip_key(ip, v4, v6)
        assert ipaddress.ip_address(ip) in ipaddress.ip_network(key, strict=True)
    assert result.keys == frozenset(result.ip_to_key.values())
