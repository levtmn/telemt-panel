"""Sidebar navigation items contributed by route modules (design section 3).

A module under ``mtpanel.web.routes`` that wants a sidebar entry exposes a module-level
``NAV: list[NavItem]``; :func:`mtpanel.web.app.create_app` collects them (sorted by ``order``, then
label) into ``app.state.nav``, and :func:`mtpanel.web.templating.render` marks the active one.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["NavItem"]


@dataclass(frozen=True, slots=True)
class NavItem:
    """One sidebar entry.

    ``label_ru`` is the Russian caption, ``href`` an absolute path of the panel (``/users``),
    ``order`` sorts the sidebar (lower first; leave gaps of 10), ``icon`` is an optional short text
    shown before the label (an emoji): no icon font is vendored and ``font-src`` is ``'none'``.
    """

    label_ru: str
    href: str
    order: int = 100
    icon: str | None = None

    def __post_init__(self) -> None:
        if not self.href.startswith("/") or self.href.startswith("//"):
            raise ValueError(f"NavItem.href must be an absolute panel path, got {self.href!r}")
        if not self.label_ru.strip():
            raise ValueError("NavItem.label_ru must not be empty")
