"""The drain's one deadline (docs/egress-broker.md §12.2 step 4).

A drain fixes it once, at the signal. From then on every wait a request
starts is clamped to it, the way Go's http.Server.Shutdown(ctx) bounds every
connection by one context: the stop is bounded by construction, not by a
hand-kept sum of per-step timeouts. Until a drain begins nothing is clamped.
"""
from __future__ import annotations

import math
import time

from broker.runs import RouteError


class StopClock:
    """`deadline`: where the join gives up. `cut_at`: where every request
    wait ends, the reply grace before it, so a cut request still writes its
    `503 broker stopping` before the join stops waiting for it."""

    def __init__(self) -> None:
        self.cut_at = math.inf
        self.deadline = math.inf

    def start(self, budget_s: float, reply_grace_s: float) -> None:
        """Fix the deadline, `budget_s` from now. Only the first call counts."""
        if self.deadline == math.inf:
            now = time.monotonic()
            self.cut_at = now + budget_s - reply_grace_s
            self.deadline = now + budget_s

    def until(self, own_deadline: float) -> float:
        """A wait's own deadline (time.monotonic), clamped to the cut."""
        return min(own_deadline, self.cut_at)

    def left(self, timeout_s: float) -> float:
        """A wait's own timeout, clamped to what is left before the cut."""
        return max(0.0, min(timeout_s, self.cut_at - time.monotonic()))

    def cut(self, ends_at: float | None = None) -> bool:
        """Has the cut come? Then a wait that ended was ended by the stop.
        `ends_at`: a wait refused ahead of its end (too little time left to
        send) is judged by when it would have ended, not by now."""
        return (time.monotonic() if ends_at is None else ends_at) >= self.cut_at


def stopping() -> RouteError:
    return RouteError(503, "broker stopping: the request was cut at the stop deadline",
                      "stopping")
