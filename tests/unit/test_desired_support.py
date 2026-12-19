"""Shared fixtures and hypothesis strategies of the node-sync logic tests.

It lives under ``tests/unit/test_desired*.py`` (the glob this package owns) but only holds factories
and strategies for ``desired``, ``diff`` and ``classify``. All secrets are obviously fake.
"""

from __future__ import annotations

from datetime import UTC, date, datetime

from hypothesis import strategies as st

from mtpanel.crypto import secret_fingerprint
from mtpanel.domain.desired import (
    NULL_LIMITS,
    SYSTEM_LIMITS,
    Absent,
    Desired,
    Limits,
    Present,
    limits_hash,
)
from mtpanel.domain.diff import Observed
from mtpanel.timeutil import expiry_ts

SECRET_A = "00112233445566778899aabbccddeeff"
SECRET_B = "ffeeddccbbaa99887766554433221100"
SECRET_C = "0123456789abcdef0123456789abcdef"
AD_TAG = "abcdefabcdefabcdefabcdefabcdefab"
FP_A = secret_fingerprint(SECRET_A)
FP_B = secret_fingerprint(SECRET_B)
FP_C = secret_fingerprint(SECRET_C)

#: A fixed "now": 2026-10-01 09:00:00 UTC.
NOW = int(datetime(2026, 10, 1, 9, 0, tzinfo=UTC).timestamp())
#: 23:59 Moscow time on 2026-10-05 (== 2026-10-05T20:59:00Z), in the future of ``NOW``.
EXP = expiry_ts(date(2026, 10, 5))
EXP_TEXT = "2026-10-05T20:59:00Z"
#: A later expiry.
EXP2 = expiry_ts(date(2026, 11, 5))
#: An expiry in the past of ``NOW``.
PAST = expiry_ts(date(2026, 9, 20))


def want(
    *,
    secret: str = SECRET_A,
    enabled: bool = True,
    expiration: int | None = EXP,
    limits: Limits = NULL_LIMITS,
) -> Present:
    """A desired state with sensible defaults."""
    return Present(secret=secret, enabled=enabled, expiration=expiration, limits=limits)


def have(
    *,
    enabled: bool = True,
    expiration: int | None = EXP,
    secret_fp: str | None = FP_A,
    limits: Limits = NULL_LIMITS,
    hash_only: bool = False,
    in_runtime: bool = True,
) -> Observed:
    """A present observation; ``hash_only`` builds the cached form (limits hash, no values)."""
    if hash_only:
        return Observed(
            present=True,
            enabled=enabled,
            expiration=expiration,
            secret_fp=secret_fp,
            limits_hash=limits_hash(limits),
            in_runtime=in_runtime,
        )
    return Observed.from_limits(
        enabled=enabled,
        expiration=expiration,
        secret_fp=secret_fp,
        limits=limits,
        in_runtime=in_runtime,
    )


# ---------------------------------------------------------------------------
# Hypothesis strategies (small domains so that equal values collide often)
# ---------------------------------------------------------------------------

_secrets = st.sampled_from([SECRET_A, SECRET_B, SECRET_C])
_fps = st.sampled_from([None, FP_A, FP_B, FP_C])
_instants = st.sampled_from([None, PAST, NOW, NOW + 1, EXP, EXP2])
_numbers = st.one_of(st.none(), st.sampled_from([0, 1, 2, 16, 100]))
_tags = st.sampled_from([None, AD_TAG])


@st.composite
def limits_strategy(draw: st.DrawFn) -> Limits:
    """Random limits, biased towards the two limit sets that matter (null and system)."""
    pick = draw(st.integers(0, 3))
    if pick == 0:
        return NULL_LIMITS
    if pick == 1:
        return SYSTEM_LIMITS
    return Limits(
        user_ad_tag=draw(_tags),
        max_tcp_conns=draw(_numbers),
        data_quota_bytes=draw(_numbers),
        rate_limit_up_bps=draw(_numbers),
        rate_limit_down_bps=draw(_numbers),
        max_unique_ips=draw(_numbers),
    )


@st.composite
def present_strategy(draw: st.DrawFn) -> Present:
    return Present(
        secret=draw(_secrets),
        enabled=draw(st.booleans()),
        expiration=draw(_instants),
        limits=draw(limits_strategy()),
    )


desired_strategy: st.SearchStrategy[Desired] = st.one_of(st.just(Absent()), present_strategy())


@st.composite
def present_observed_strategy(draw: st.DrawFn) -> Observed:
    limits = draw(limits_strategy())
    return have(
        enabled=draw(st.booleans()),
        expiration=draw(_instants),
        secret_fp=draw(_fps),
        limits=limits,
        hash_only=draw(st.booleans()),
        in_runtime=draw(st.booleans()),
    )


observed_strategy: st.SearchStrategy[Observed | None] = st.one_of(
    st.none(), st.just(Observed.absent()), present_observed_strategy()
)
