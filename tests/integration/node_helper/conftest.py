"""Fixtures of the node-helper integration tests."""

# ruff: noqa: PT018, PT011, PT017, S104, S603, S607, E501, SIM102, RUF005, C420, RUF100

from __future__ import annotations

from pathlib import Path

import pytest

from tests.integration.node_helper.support import NodeRig, make_rig


@pytest.fixture
def rig(tmp_path: Path) -> NodeRig:
    return make_rig(tmp_path)
