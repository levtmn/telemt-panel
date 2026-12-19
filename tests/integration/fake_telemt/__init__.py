"""A high-fidelity fake of a telemt 3.5.11 node for integration tests (design section 15).

* ``state.py``: the node (users, revision, counters, runtime lag, control API for tests);
* ``failures.py``: failure injection (down, hang, 5xx, 401, truncated JSON, slow, per endpoint);
* ``app.py``: the Starlette application and the ``httpx`` transport;
* ``node.py``: ``FakeNode`` (state + failures + transport + client factory), ``make_node``;
* ``fixtures.py``: ``fake_clock`` and ``fake_node`` pytest fixtures;
* ``serve.py``: the same application over a real socket (uvicorn).

The behaviour was copied from the telemt source (tag 3.5.11, ``src/api``); the fake's own tests
(``test_fake_*.py`` in this package) pin it with the exact JSON the real server produces, so the
fake cannot drift silently. See ``docs/design/research/telemt-api.md`` for the verified facts.
"""

from __future__ import annotations

from tests.integration.fake_telemt.failures import FailurePlan
from tests.integration.fake_telemt.node import FakeNode, make_node
from tests.integration.fake_telemt.state import FakeApiError, FakeTelemtState

#: Obviously fake 32-hex secrets for tests.
SECRET_A = "00112233445566778899aabbccddeeff"
SECRET_B = "ffeeddccbbaa99887766554433221100"
SECRET_C = "0123456789abcdef0123456789abcdef"

__all__ = [
    "SECRET_A",
    "SECRET_B",
    "SECRET_C",
    "FailurePlan",
    "FakeApiError",
    "FakeNode",
    "FakeTelemtState",
    "make_node",
]
