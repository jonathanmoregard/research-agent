"""Review finding 5: an old (pre-#52) server's waiter starves against FIFO
callers.

The old loop ignores the queue and polls the slots with a backoff of 0.5 s
growing x1.5 to 5 s. Against a queue head that polled every 0.1 s it only
won a freed slot when its poll happened to land first, so behind a
never-empty queue it mostly ran out its 1800 s budget. The head now tries
the slots once on becoming head, then about every
`_VM_LOCK_HEAD_POLL_SECS` (2 s, jittered), which gives a backed-off old
waiter a real chance at a freed slot until no pre-queue process can be
alive (the later contract step).

Discrete-event simulation on a fake clock, single-threaded:
  * FIFO callers run the REAL `_vm_enqueue` / `_VMTicket.try_admit` /
    `close` against real flocks in a tmp dir, looping exactly as
    `_vm_lock` does (first attempt at arrival, then one per
    `_VM_LOCK_TICK_SECS`, a final attempt at the deadline).
  * Old callers replay the pre-#52 `_vm_lock` loop: LOCK_NB on each slot,
    sleep `delay` from 0.5 s, x1.5, capped at 5 s.
  * Ties at the same instant go to the old waiter.
"""
from __future__ import annotations

import fcntl
import heapq
import itertools
import os
import random
import types

import pytest

import mcp_server.server as server

BUDGET = 1800.0


class OldCaller:
    """The pre-#52 `_vm_lock` loop as a state machine."""

    def __init__(self, now: float, budget: float):
        self.fds = [
            os.open(f"{server._VM_LOCK_PATH}.{i}", os.O_CREAT | os.O_RDWR, 0o600)
            for i in range(server._VM_SLOTS)
        ]
        self.deadline = now + budget
        self.delay = 0.5
        self.held: int | None = None

    def attempt(self, now: float) -> str | float:
        """'admitted', 'busy', or the time of the next attempt."""
        for fd in self.fds:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.held = fd
                return "admitted"
            except BlockingIOError:
                pass  # arftl-allow: swallowed-exception -- busy slot: try the next one
        remaining = self.deadline - now
        if remaining <= 0:
            self.close()
            return "busy"
        nxt = now + min(self.delay, remaining)
        self.delay = min(self.delay * 1.5, 5.0)
        return nxt

    def close(self) -> None:
        if self.held is not None:
            fcntl.flock(self.held, fcntl.LOCK_UN)
            self.held = None
        for fd in self.fds:
            os.close(fd)
        self.fds = []


class NewCaller:
    """`_vm_lock`'s loop over the real `_VMTicket`."""

    def __init__(self, now: float, budget: float):
        self.ticket = server._vm_enqueue()
        self.deadline = now + budget

    def attempt(self, now: float) -> str | float:
        final = self.deadline - now <= 0
        if self.ticket.try_admit(final=True) if final else self.ticket.try_admit():
            return "admitted"
        if final:
            self.close()
            return "busy"
        return now + min(server._VM_LOCK_TICK_SECS, self.deadline - now)

    def close(self) -> None:
        self.ticket.close()


def simulate(
    old_names: set[str], new_names: list[str], R: float, T: float,
    horizon: float, seed: int, first_arrival: dict[str, float],
) -> list[tuple[str, str, float]]:
    """Every caller cycles: arrive, wait, hold for R (+-20 %), leave, come
    back T later. Returns (who, 'admitted'|'busy', waited) per attempt."""
    rng = random.Random(seed)
    clock = {"now": 0.0}
    saved_wall_time = server.time.time
    fake_time = types.SimpleNamespace(
        monotonic=lambda: clock["now"],
        monotonic_ns=lambda: round(clock["now"] * 1e9),
        # Wall clock stays real: the no-O_TMPFILE fallback sweeps `.tmp.*`
        # leftovers by comparing their real mtimes against time.time().
        time=saved_wall_time,
    )
    saved_time = server.time
    server.time = fake_time
    seq = itertools.count()
    ev: list = []  # (time, prio, seq, kind, who); prio 0 = old caller first on ties
    callers: dict[str, object] = {}
    arrived: dict[str, float] = {}
    log: list[tuple[str, str, float]] = []

    def push(t, kind, who):
        heapq.heappush(ev, (t, 0 if who in old_names else 1, next(seq), kind, who))

    for who in [*new_names, *old_names]:
        push(first_arrival[who], "arrive", who)
    try:
        while ev:
            now, _, _, kind, who = heapq.heappop(ev)
            if now > horizon:
                break
            clock["now"] = now
            if kind == "arrive":
                callers[who] = (OldCaller if who in old_names else NewCaller)(now, BUDGET)
                arrived[who] = now
                kind = "attempt"
            if kind == "attempt":
                r = callers[who].attempt(now)
                if r == "admitted":
                    log.append((who, "admitted", now - arrived[who]))
                    push(now + R * rng.uniform(0.8, 1.2), "free", who)
                elif r == "busy":
                    log.append((who, "busy", now - arrived[who]))
                    callers.pop(who)
                    push(now + T, "arrive", who)
                else:
                    push(r, "attempt", who)
            elif kind == "free":
                callers.pop(who).close()
                push(now + T, "arrive", who)
        return log
    finally:
        for c in callers.values():
            c.close()
        server.time = saved_time


@pytest.fixture(params=["o_tmpfile", "tmp_name_fallback"])
def one_slot(request, tmp_path, monkeypatch):
    # Run on both enqueue paths: the fallback is what a filesystem without
    # O_TMPFILE takes (round-3 review finding).
    if request.param == "tmp_name_fallback":
        monkeypatch.setattr(server, "_O_TMPFILE", 0)
    monkeypatch.setattr(server, "_VM_LOCK_PATH", tmp_path / "agent.lock")
    monkeypatch.setattr(server, "_VM_SLOTS", 1)
    monkeypatch.setattr(server, "_ROLL_LOCK_PATH", tmp_path / "research-agent.lock")
    monkeypatch.setattr(server, "_VM_LOCK_RNG", random.Random(7), raising=False)


@pytest.mark.parametrize("phase", [0.0, 1.3, 2.9])
def test_an_old_server_waiter_is_admitted_within_budget_against_fifo_callers(one_slot, phase):
    """The review's reproducer: three FIFO callers cycle (hold ~120 s, back
    after 1 s) and one old-server call arrives in the steady state."""
    first = {"c0": 0.0, "c1": 0.37, "c2": 0.74, "O": 300.0 + phase}
    log = simulate({"O"}, ["c0", "c1", "c2"], 120.0, 1.0, 300.0 + phase + BUDGET + 1, 7, first)
    o = [entry for entry in log if entry[0] == "O"]
    assert o, "the old waiter never finished"
    who, outcome, waited = o[0]
    assert outcome == "admitted", f"old-server waiter ended {outcome} after {waited:.0f}s"


@pytest.mark.parametrize("seed", [1, 2])
def test_an_old_server_gets_a_floor_share_of_the_slot(one_slot, seed):
    """One old-server caller cycling among three FIFO callers (hold ~60 s,
    back after 1 s) over ~3 h of simulated load: its admission share must
    not collapse. A fair share is 1/4. Measured 2026-12-03 for these seeds:
    ~0.005 with a 0.1 s head poll, 0.37-0.45 with the 2 s default, and
    0.56-0.77 with 5 s (docs/egress-broker.md §12.3 has the sweep). The
    floor guards the starvation the review found."""
    first = {"c0": 0.0, "c1": 0.37, "c2": 0.74, "O": 0.2}
    log = simulate({"O"}, ["c0", "c1", "c2"], 60.0, 1.0, 10000.0, seed, first)
    admitted = [w for w, outcome, _ in log if outcome == "admitted"]
    share = admitted.count("O") / len(admitted)
    busy = [w for w, outcome, _ in log if outcome == "busy"]
    assert share >= 0.15, f"old-server share {share:.2f} of {len(admitted)}; busy: {busy}"
