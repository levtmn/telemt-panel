"""Shadow-mode tooling (design 12.2): patch a legacy node, render the node script, mirror examples.

Shadow mode lets the new panel *observe* a legacy node (telemt API reachable from the hub, links
off the journal, a node firewall table) without changing users. This package holds the three pure
pieces; the CLI (``mtpanel shadow ...``) wires them to the database:

``patch``
    :func:`patch_telemt_toml`: the minimal edit of a legacy ``/etc/telemt.toml``.
``script``
    :func:`render_script`: the self-contained bash script that applies the edit on the node.
``mirror``
    :func:`render_mirror_config`: example HAProxy / nginx configs for a mirror (design 1.5).
"""

from __future__ import annotations

from mtpanel.shadow.mirror import render_mirror_config
from mtpanel.shadow.patch import PatchResult, ShadowPatchError, patch_telemt_toml
from mtpanel.shadow.script import RenderedScript, render_script

__all__ = [
    "PatchResult",
    "RenderedScript",
    "ShadowPatchError",
    "patch_telemt_toml",
    "render_mirror_config",
    "render_script",
]
