"""Edge characters of an ``Authorization`` value: only spaces are refused there.

Found by a mutation check (``strip(" ")`` widened to ``strip(" X")`` survived): a value that
starts or ends with any other character, a letter included, is a perfectly good header and is sent
verbatim.
"""

from __future__ import annotations

import pytest

from mtpanel.telemt import TelemtClient
from tests.unit.test_telemt_support import BASE_URL, Wire, client_for, ok


@pytest.mark.parametrize("value", ["X", "XabX", "Xa", "aX", "x", "~a~", "!", "a b", "0"])
async def test_any_edge_character_but_a_space_is_sent_verbatim(value: str) -> None:
    wire = Wire(ok({"status": "ok", "read_only": False}))
    async with client_for(wire, auth=value) as client:
        await client.health()
    assert wire.auth == [value]


@pytest.mark.parametrize("value", [" X", "X ", " ", "  X  "])
def test_a_space_at_either_edge_is_refused(value: str) -> None:
    with pytest.raises(ValueError, match="without edge spaces"):
        TelemtClient(BASE_URL, value)
    with pytest.raises(ValueError, match="without edge spaces"):
        TelemtClient(BASE_URL, "ok", auth_header_prev=value)
