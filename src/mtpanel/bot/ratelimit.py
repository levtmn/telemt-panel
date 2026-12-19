"""A per-key sliding-window limiter for admin updates (pure; time is an argument)."""

from __future__ import annotations

from collections import deque
from typing import Final

__all__ = ["DEFAULT_LIMIT", "DEFAULT_WINDOW_S", "SlidingWindowLimiter"]

DEFAULT_LIMIT: Final = 30
DEFAULT_WINDOW_S: Final = 60


class SlidingWindowLimiter:
    """At most ``limit`` events per key in any window of ``window_s`` seconds.

    An event at ``t`` counts against the window ``(now - window_s, now]``: exactly ``window_s``
    seconds later it no longer does. Rejected events are not recorded (a flood does not extend
    its own penalty). Keys with no recent events are dropped, so memory follows the number of
    active admins.
    """

    def __init__(self, limit: int = DEFAULT_LIMIT, window_s: int = DEFAULT_WINDOW_S) -> None:
        if limit < 1 or window_s < 1:
            raise ValueError("limit and window must be positive")
        self.limit = limit
        self.window_s = window_s
        self._events: dict[int, deque[int]] = {}

    def allow(self, key: int, now: int) -> bool:
        """Record an event for ``key`` and return True, or return False when over the limit."""
        events = self._events.setdefault(key, deque())
        cutoff = now - self.window_s
        while events and events[0] <= cutoff:
            events.popleft()
        if len(events) >= self.limit:
            return False
        events.append(now)
        return True

    def forget_idle(self, now: int) -> None:
        """Drop keys whose events have all left the window."""
        cutoff = now - self.window_s
        for key in [k for k, ev in self._events.items() if not ev or ev[-1] <= cutoff]:
            del self._events[key]
