"""#52: research() admits waiters for a VM slot in arrival order.

The old `_vm_lock` polled the slot files with a growing backoff, so the
longest waiter polled slowest and a fresh arrival usually won a freed slot:
arrival order was inverted, and under steady load an early caller could
wait out its whole budget and fail `research backend busy` (measured: a
975.5 s wait in the switchover lane, issue #52).

These tests drive the public `_vm_lock` from threads (each call opens its
own fds, so threads contend exactly like separate processes) and replace
the module's clock and sleep with a scheduler: every waiter parks on its
own event when it would sleep, and the test chooses who wakes next. No
wall clock is involved, so the schedules are deterministic.
"""
from __future__ import annotations

import fcntl
import os
import random
import threading
import time
import types

import pytest

import mcp_server.server as server

SETTLE = 10.0  # real seconds a thread may take to reach its next park


class Sched:
    """Runs `_vm_lock` callers on threads and parks them in `time.sleep`.

    Per caller the state is one of: "running" (between parks), "parked"
    (inside the fake sleep), "admitted" (inside the `with` body), "busy"
    (`_VMBusy` raised), "done" (left the `with` body, slot released),
    "error" (anything else raised).
    """

    def __init__(self) -> None:
        self.now = 0.0
        self.cv = threading.Condition()
        self.state: dict[str, str] = {}
        self.wake: dict[str, threading.Event] = {}
        self.release: dict[str, threading.Event] = {}
        self.errors: dict[str, BaseException] = {}
        self.order: list[str] = []
        self.threads: list[threading.Thread] = []
        self.time = types.SimpleNamespace(sleep=self._sleep, monotonic=lambda: self.now)

    # --- fake time -----------------------------------------------------
    def _sleep(self, secs: float) -> None:
        name = threading.current_thread().name
        ev = self.wake.get(name)
        if ev is None:
            time.sleep(secs)
            return
        with self.cv:
            self.state[name] = "parked"
            self.cv.notify_all()
        if not ev.wait(SETTLE * 3):
            raise RuntimeError(f"{name} was never woken")
        ev.clear()

    # --- callers -------------------------------------------------------
    def _body(self, name: str, budget: float) -> None:
        try:
            with server._vm_lock(budget):
                with self.cv:
                    self.order.append(name)
                    self.state[name] = "admitted"
                    self.cv.notify_all()
                self.release[name].wait(SETTLE * 3)
        except server._VMBusy:
            with self.cv:
                self.state[name] = "busy"
                self.cv.notify_all()
            return
        except BaseException as e:  # surfaced by the test, never swallowed
            with self.cv:
                self.errors[name] = e
                self.state[name] = "error"
                self.cv.notify_all()
            return
        with self.cv:
            self.state[name] = "done"
            self.cv.notify_all()

    def _settle(self, name: str) -> str:
        with self.cv:
            ok = self.cv.wait_for(lambda: self.state[name] != "running", SETTLE)
            st = self.state[name]
        assert ok, f"{name} never settled"
        assert st != "error", f"{name} raised {self.errors[name]!r}"
        return st

    def arrive(self, name: str, budget: float = 60.0) -> str:
        self.state[name] = "running"
        self.wake[name] = threading.Event()
        self.release[name] = threading.Event()
        t = threading.Thread(target=self._body, args=(name, budget), name=name, daemon=True)
        self.threads.append(t)
        t.start()
        return self._settle(name)

    def step(self, name: str) -> str:
        """Wake a parked caller for one tick; return where it ends up."""
        assert self.state[name] == "parked", (name, self.state[name])
        with self.cv:
            self.state[name] = "running"
        self.wake[name].set()
        return self._settle(name)

    def free(self, name: str) -> None:
        """An admitted caller leaves its `with` body, releasing its slot."""
        assert self.state[name] == "admitted", (name, self.state[name])
        self.release[name].set()
        with self.cv:
            ok = self.cv.wait_for(lambda: self.state[name] != "admitted", SETTLE)
        assert ok and self.state[name] == "done", (name, self.state[name])

    def in_state(self, st: str, among: list[str] | None = None) -> list[str]:
        names = among if among is not None else list(self.state)
        return [n for n in names if self.state[n] == st]

    def drain(self, prefer: list[str]) -> None:
        """Free whoever is admitted and wake parked callers in `prefer`
        order until nobody is left waiting."""
        for _ in range(1000):
            for n in self.in_state("admitted"):
                self.free(n)
            parked = self.in_state("parked", prefer)
            if not parked:
                return
            for n in parked:
                if self.state[n] == "parked":
                    self.step(n)
        raise AssertionError(f"drain did not finish: {self.state}")

    def shutdown(self) -> None:
        for ev in self.release.values():
            ev.set()
        for ev in self.wake.values():
            ev.set()
        for t in self.threads:
            t.join(SETTLE)


@pytest.fixture
def sched(tmp_path, monkeypatch):
    monkeypatch.setattr(server, "_VM_LOCK_PATH", tmp_path / "agent.lock")
    monkeypatch.setattr(server, "_VM_SLOTS", 1)
    # Never read the host's real roll marker.
    monkeypatch.setattr(server, "_ROLL_MARKER_PATH", tmp_path / "rolling")
    s = Sched()
    monkeypatch.setattr(server, "time", s.time)
    yield s
    s.shutdown()


def test_a_freed_slot_goes_to_the_earliest_waiter_not_the_first_to_wake(sched):
    s = sched
    assert s.arrive("H") == "admitted"  # holds the only slot
    assert s.arrive("A") == "parked"
    assert s.arrive("B") == "parked"
    s.free("H")
    s.step("B")  # B polls first after the release
    s.step("A")
    s.drain(prefer=["B", "A"])
    assert s.order == ["H", "A", "B"]


def test_a_waiter_is_not_starved_by_newcomers_that_poll_first(sched):
    """A waits while each round a newcomer arrives just as the slot frees
    and polls before A does. A must be admitted before every newcomer, and
    in particular must not run out its budget."""
    s = sched
    k = 5
    assert s.arrive("H") == "admitted"
    assert s.arrive("A", budget=k - 0.5) == "parked"
    newcomers: list[str] = []
    for i in range(k):
        if s.state["A"] != "parked":
            break
        for n in s.in_state("admitted"):
            s.free(n)
        name = f"N{i}"
        newcomers.append(name)
        s.arrive(name)
        s.now += 1.0
        for n in reversed(newcomers):  # newest first, A last
            if s.state[n] == "parked":
                s.step(n)
        s.step("A")
    s.drain(prefer=newcomers + ["A"])
    assert s.state["A"] == "done", f"A ended {s.state['A']!r}; order {s.order}"
    assert all(s.order.index("A") < s.order.index(n) for n in newcomers), s.order


# --- property: any wake schedule, any arrival interleaving ------------


def _random_schedule(s: Sched, rng: random.Random, slots: int, barger: bool = False):
    """Callers arrive over time in a fixed order while the scheduler wakes,
    frees and (optionally) lets an old-style server barge in at random.
    Checks the capacity invariant after every action; returns the
    queue-using callers in arrival order."""
    holders = [f"H{i}" for i in range(slots)]
    for h in holders:
        assert s.arrive(h) == "admitted"
    callers = [f"C{i}" for i in range(rng.randint(3, 7))]
    pending = list(callers)
    barged: list[int] = []  # slot fds an old server holds via raw LOCK_NB
    for _ in range(5000):
        admitted, parked = s.in_state("admitted"), s.in_state("parked")
        if not (pending or admitted or parked or barged):
            break
        actions = []
        if pending:
            actions.append("arrive")
        if admitted:
            actions.append("free")
        if parked:
            actions.append("step")
        if barger:
            actions.append("barge" if not barged or rng.random() < 0.5 else "unbarge")
        act = rng.choice(actions)
        if act == "arrive":
            s.arrive(pending.pop(0))
        elif act == "free":
            s.free(rng.choice(admitted))
        elif act == "step":
            s.step(rng.choice(parked))
        elif act == "barge" or (act == "unbarge" and not barged):
            i = rng.randrange(slots)
            fd = os.open(f"{server._VM_LOCK_PATH}.{i}", os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                barged.append(fd)
            except BlockingIOError:
                os.close(fd)
        else:
            os.close(barged.pop(rng.randrange(len(barged))))
        running = len(s.in_state("admitted")) + len(barged)
        assert running <= slots, f"{running} runs on {slots} slots: {s.state}"
    else:
        raise AssertionError(f"schedule did not finish: {s.state}")
    assert not s.in_state("busy"), s.state
    return callers


@pytest.mark.parametrize("seed", range(30))
def test_admission_order_is_arrival_order_under_random_schedules(sched, monkeypatch, seed):
    rng = random.Random(seed)
    slots = rng.choice([1, 2, 3])
    monkeypatch.setattr(server, "_VM_SLOTS", slots)
    callers = _random_schedule(sched, rng, slots)
    assert [n for n in sched.order if n in callers] == callers


@pytest.mark.parametrize("seed", range(30))
def test_an_old_server_barging_past_the_queue_never_exceeds_capacity(sched, monkeypatch, seed):
    """An old server takes slots with a raw LOCK_NB and never looks at the
    queue. It can jump the line, but the slot flocks still cap runs at N,
    and the queued callers still go in arrival order among themselves."""
    rng = random.Random(1000 + seed)
    slots = rng.choice([1, 2])
    monkeypatch.setattr(server, "_VM_SLOTS", slots)
    callers = _random_schedule(sched, rng, slots, barger=True)
    assert [n for n in sched.order if n in callers] == callers


# --- crash, timeout, gate ---------------------------------------------


def _entries() -> list[str]:
    qdir = f"{server._VM_LOCK_PATH}.queue"
    return sorted(n for n in os.listdir(qdir) if len(n) == 20 and n.isdigit())


def _enqueue_in_child_and_die() -> None:
    """A forked child joins the queue and is killed before it leaves it."""
    pid = os.fork()
    if pid == 0:
        code = 1
        try:
            server._vm_enqueue()
            code = 0
        finally:
            os._exit(code)
    _, status = os.waitpid(pid, 0)
    assert os.waitstatus_to_exitcode(status) == 0


def test_a_head_that_died_in_the_queue_is_reaped(sched):
    _enqueue_in_child_and_die()
    assert len(_entries()) == 1  # its entry outlives it, unlocked
    with server._vm_lock(0):
        assert _entries() == []


def test_a_waiter_that_died_in_the_queue_is_reaped(sched):
    s = sched
    assert s.arrive("H") == "admitted"
    assert s.arrive("A") == "parked"
    _enqueue_in_child_and_die()  # dies queued behind A
    assert s.arrive("B") == "parked"
    assert len(_entries()) == 3
    s.free("H")
    assert s.step("A") == "admitted"
    s.free("A")
    assert s.step("B") == "admitted"
    assert _entries() == []
    s.free("B")
    assert s.order == ["H", "A", "B"]


def test_a_timed_out_waiter_leaves_the_queue_and_the_next_becomes_head(sched):
    s = sched
    assert s.arrive("H") == "admitted"
    assert s.arrive("A", budget=5) == "parked"
    assert s.arrive("B") == "parked"
    assert s.arrive("Z", budget=0) == "busy"  # no budget: gives up at once
    assert len(_entries()) == 2
    s.now = 10.0
    assert s.step("A") == "busy"
    assert len(_entries()) == 1
    s.free("H")
    assert s.step("B") == "admitted"
    s.free("B")
    assert _entries() == []
    assert s.order == ["H", "B"]


def test_a_draining_roll_on_the_gate_stops_new_admissions(sched):
    """The new roll holds `agent.lock.gate` exclusively before it takes
    the slots. While it does, nobody is admitted even with a slot free;
    once it lets go, the queue proceeds in arrival order."""
    s = sched
    gate = os.open(f"{server._VM_LOCK_PATH}.gate", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(gate, fcntl.LOCK_EX)
        assert s.arrive("A") == "parked"
        assert s.arrive("B") == "parked"
        assert s.step("A") == "parked"
        assert s.step("B") == "parked"
    finally:
        os.close(gate)
    assert s.step("B") == "parked"
    assert s.step("A") == "admitted"
    s.drain(prefer=["B", "A"])
    assert s.order == ["A", "B"]
