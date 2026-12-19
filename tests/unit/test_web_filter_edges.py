"""Template filters on empty input (an empty form field is ``""``, not ``None``)."""

from __future__ import annotations

import pytest

from mtpanel.web.templating import get_env


@pytest.mark.parametrize("flt", ["dt_msk", "date_ru", "money", "bytes_ru"])
def test_filters_show_a_dash_for_an_empty_string(flt: str) -> None:
    assert get_env().from_string("{{ x|" + flt + " }}").render(x="") == "—"
    assert get_env().from_string("{{ x|" + flt + " }}").render(x=None) == "—"
