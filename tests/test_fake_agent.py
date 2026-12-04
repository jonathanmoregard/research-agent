"""The lane's fake agent (tests/e2e/fake_agent.py): plan variants that loop."""
from __future__ import annotations

import importlib.util
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location(
    "fake_agent", Path(__file__).parent / "e2e" / "fake_agent.py")
fake_agent = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(fake_agent)


class _Agent:
    """Records steps; browse_wait fails, as it does with the broker gone."""

    def __init__(self):
        self.steps: list[str] = []
        self.lines: list[str] = []

    def result(self, step, verdict, detail=""):
        self.lines.append(f"RESULT {step} {verdict}")

    def step(self, name, shim, tool, args):
        self.steps.append(name)
        if name == "browse_open":
            return "session_id: " + "ab" * 8
        return None if name == "browse_wait" else "ok"


def test_a_failing_hold_step_ends_the_long_hold():
    """Each failed browse_wait returns at once, so without a stop the hold
    loop spins for the whole long_s, hammering the broker and flooding the
    lane log with error lines."""
    a = _Agent()
    fake_agent.variant(a, "long", {"long_s": 0.5})
    assert a.steps.count("browse_wait") == 1, a.steps.count("browse_wait")
