"""``node_full_poll_failing`` end to end: ``GET /v1/users`` fails for good, the fast poll is fine.

A malformed ``access.toml`` produces exactly this on a real telemt (a permanent 500 on the user
listing while health and active IPs keep working), and nothing else would notice it.
"""

from __future__ import annotations

from sqlalchemy import select

from mtpanel.db.models import Node
from tests.integration.worker_runtime.conftest import Harness
from tests.integration.worker_runtime.test_review_rules import messages, only_alert, running

TEXT = "полный опрос не проходит"


async def test_a_permanent_user_listing_failure_is_reported_after_about_twenty_minutes(
    harness: Harness,
) -> None:
    h = harness
    async with running(h):
        await h.minutes(7)  # a healthy node: at least one full round has succeeded
        assert messages(h, TEXT) == 0
        h.node.failures.http_error(500, "internal_error", endpoint="GET /v1/users")
        await h.minutes(14)
        assert messages(h, TEXT) == 0  # last success < 15 minutes ago
        await h.minutes(10)  # 15 minutes stale, then a third of the threshold of pending
        assert messages(h, TEXT) == 1
        alert = await only_alert(h, "node_full_poll_failing")
        assert (alert.state, alert.severity) == ("firing", "warning")
        async with h.sm() as session:
            error = await session.scalar(select(Node.last_poll_error))
        assert error is not None
        assert error.startswith("full:")

        await h.minutes(10)
        assert messages(h, TEXT) == 1  # a warning is not repeated

        h.node.failures.clear()
        await h.minutes(12)  # the next full round succeeds, two clear checks follow
    assert (await only_alert(h, "node_full_poll_failing")).state == "resolved"


async def test_a_node_that_is_down_is_node_api_downs_business_not_this_rules(
    harness: Harness,
) -> None:
    h = harness
    async with running(h):
        await h.minutes(7)
        h.node.failures.down()
        await h.minutes(40)
        assert messages(h, TEXT) == 0
        assert messages(h, "API не отвечает") >= 1 or messages(h, "не отвечает") >= 1
