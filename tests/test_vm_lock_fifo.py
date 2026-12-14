"""#52: research() admits waiters for a VM slot in arrival order.

The old `_vm_lock` polled the slot files with a growing backoff, so the
longest waiter polled slowest and a fresh arrival usually won a freed slot:
arrival order was inverted, and under steady load an early caller could
wait out its whole budget and fail `research backend busy` (measured: a
975.5 s wait in the switchover lane, issue #52).

These tests drive the public `_vm_lock` from threads (each call opens its
own fds, so threads contend exactly like separate processes) and replace
the module's clock and sleep with a scheduler: every waiter parks on its
own event when it would sleep, and the test chooses who wakes next and how
far the clock moves. No wall clock is involved, so the schedules are
deterministic.

A parked waiter is, to the others, a waiter whose wait loop is not running:
its queue stamp ages while the clock moves. So `tick()` advances the clock
in steps shorter than the stale-stamp bound and wakes every parked waiter
each time, which is what live waiters ticking every 0.1 s look like. Not
waking one while the clock moves is how these tests freeze it.

The queue head tries the slots once on becoming head, then about every
`_VM_LOCK_HEAD_POLL_SECS` (2 s by default). The schedules therefore move
the clock through that interval; the order assertions do not depend on it.
"""
from __future__ import annotations

import fcntl
import os
import random
import threading
import time
import types
from pathlib import Path

import pytest

import mcp_server.server as server

SETTLE = 10.0  # real seconds a thread may take to reach its next park
BIG = 1e6  # a budget no schedule here runs out
TICK = 1.0  # clock step of tick(): well under the 2 s stale-stamp bound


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
        self.time = types.SimpleNamespace(
            sleep=self._sleep,
            monotonic=lambda: self.now,
            monotonic_ns=lambda: round(self.now * 1e9),
            time=time.time,  # wall clock: only file mtimes are compared to it
        )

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

    def arrive(self, name: str, budget: float = BIG) -> str:
        self.state[name] = "running"
        self.wake[name] = threading.Event()
        self.release[name] = threading.Event()
        t = threading.Thread(target=self._body, args=(name, budget), name=name, daemon=True)
        self.threads.append(t)
        t.start()
        return self._settle(name)

    def step(self, name: str) -> str:
        """Wake a parked caller for one loop iteration at the current time;
        return where it ends up."""
        assert self.state[name] == "parked", (name, self.state[name])
        with self.cv:
            self.state[name] = "running"
        self.wake[name].set()
        return self._settle(name)

    def tick(self, order: list[str] | None = None, dt: float = TICK) -> None:
        """Advance the clock by `dt`, then wake every parked caller once, in
        `order` (default: arrival order)."""
        self.now += dt
        for n in self.in_state("parked", order):
            if self.state[n] == "parked":
                self.step(n)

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

    def run_until(self, name: str, st: str, order: list[str] | None = None) -> None:
        for _ in range(1000):
            if self.state[name] == st:
                return
            self.tick(order)
        raise AssertionError(f"{name} never reached {st}: {self.state}")

    def drain(self, prefer: list[str]) -> None:
        """Free whoever is admitted and tick parked callers in `prefer`
        order until nobody is left waiting."""
        for _ in range(1000):
            for n in self.in_state("admitted"):
                self.free(n)
            if not self.in_state("parked", prefer):
                return
            self.tick(prefer)
        raise AssertionError(f"drain did not finish: {self.state}")

    def shutdown(self) -> None:
        for ev in self.release.values():
            ev.set()
        for ev in self.wake.values():
            ev.set()
        for t in self.threads:
            t.join(SETTLE)


class _PickRng:
    """Stand-in for the head-poll jitter source: answers `uniform(lo, hi)`
    from a script ("lo" / "hi"), then with the midpoint."""

    def __init__(self, picks: list[str]):
        self.picks = list(picks)

    def uniform(self, lo: float, hi: float) -> float:
        if not self.picks:
            return (lo + hi) / 2
        return lo if self.picks.pop(0) == "lo" else hi


@pytest.fixture
def sched(tmp_path, monkeypatch):
    monkeypatch.setattr(server, "_VM_LOCK_PATH", tmp_path / "agent.lock")
    monkeypatch.setattr(server, "_VM_SLOTS", 1)
    # Never probe the host's real roll lock.
    monkeypatch.setattr(server, "_ROLL_LOCK_PATH", tmp_path / "research-agent.lock")
    monkeypatch.setattr(server, "_VM_LOCK_RNG", random.Random(0), raising=False)
    s = Sched()
    monkeypatch.setattr(server, "time", s.time)
    yield s
    s.shutdown()


def _qdir() -> Path:
    return Path(f"{server._VM_LOCK_PATH}.queue")


def _entries() -> list[str]:
    return sorted(n for n in os.listdir(_qdir()) if len(n) == 20 and n.isdigit())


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
    k = 10  # rounds of 1 s: room for the head's jittered slot poll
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
    ticks the clock, frees and (optionally) lets an old-style server barge
    in at random. Checks the capacity invariant after every action; returns
    the queue-using callers in arrival order."""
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
            actions += ["step", "tick"]
        if barger:
            actions.append("barge" if not barged or rng.random() < 0.5 else "unbarge")
        act = rng.choice(actions)
        if act == "arrive":
            s.arrive(pending.pop(0))
        elif act == "free":
            s.free(rng.choice(admitted))
        elif act == "step":
            s.step(rng.choice(parked))
        elif act == "tick":
            s.tick(rng.sample(parked, len(parked)))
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


# --- crash, timeout ---------------------------------------------------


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
    s.run_until("A", "admitted", ["A", "B"])
    s.free("A")
    s.run_until("B", "admitted", ["B"])  # B reaps the dead entry on its way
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


# --- frozen and thawed heads (review finding 2) -----------------------
#
# A stopped (SIGSTOP / SIGTSTP) waiter keeps its fds, so its entry stays
# locked: by locks alone it is indistinguishable from a live one, and a
# stopped HEAD used to hold every later caller off every free slot until
# their budgets ran out. Each waiter now stamps its entry every tick; a
# locked entry whose stamp is older than `_VM_QUEUE_STALE_SECS` (2 s) is
# passed over, but not reaped, since its owner may resume.


def test_a_frozen_head_is_passed_over_after_two_seconds_and_not_reaped(sched):
    s = sched
    assert s.arrive("H") == "admitted"
    assert s.arrive("A") == "parked"  # head; frozen from here on
    assert s.arrive("B") == "parked"
    s.free("H")  # the slot is free; only A's entry stands in B's way
    s.now += 1.0
    assert s.step("B") == "parked"  # A's stamp is 1 s old: still ahead
    s.now += 1.5
    assert s.step("B") == "admitted"  # 2.5 s: A is passed over
    assert len(_entries()) == 1  # A's entry is still there
    s.free("B")
    s.drain(prefer=["A"])  # A resumes and still gets in
    assert s.order == ["H", "B", "A"]


def test_a_thawed_head_regains_its_place_ahead_of_later_arrivals(sched, monkeypatch):
    """B passes over a frozen A and becomes head. When A resumes, B must
    step back behind it rather than keep polling as a second head. The
    poll jitter is scripted so that B's next slot poll would come before
    A's: a B that stayed head would be admitted first."""
    s = sched
    monkeypatch.setattr(server, "_VM_LOCK_HEAD_POLL_SECS", 10.0, raising=False)
    monkeypatch.setattr(server, "_VM_LOCK_RNG", _PickRng(["hi", "lo"]), raising=False)
    assert s.arrive("H") == "admitted"
    assert s.arrive("A") == "parked"  # head, polls the slots at t=0 (+12.5 s next)
    s.now += 3.0  # A frozen for 3 s
    assert s.arrive("B") == "parked"  # passes A over, polls at t=3 (+7.5 s next)
    assert s.step("A") == "parked"  # A thaws: fresh stamp
    assert s.arrive("C") == "parked"
    assert len(_entries()) == 3
    s.free("H")
    s.drain(prefer=["C", "B", "A"])  # later arrivals poll first
    assert s.order == ["H", "A", "B", "C"]


# --- enqueue without a mutex (review finding 3) -----------------------
#
# Enqueue used to take a blocking flock on `agent.lock.queue/.mutex` before
# the budget clock started, so whoever held it (a process stopped inside
# that critical section) hung every new call with no busy answer. An entry
# is now an O_TMPFILE that is locked and stamped, then linked under the
# next free number; a lost race on the number is an EEXIST and a retry.


def test_a_held_queue_mutex_cannot_block_a_call_past_its_budget(sched):
    _qdir().mkdir(mode=0o700)
    mutex = os.open(_qdir() / ".mutex", os.O_CREAT | os.O_RDWR, 0o600)
    fcntl.flock(mutex, fcntl.LOCK_EX)  # stand-in for a stopped enqueuer
    outcome: dict[str, str] = {}

    def call() -> None:
        try:
            with server._vm_lock(0):
                outcome["r"] = "admitted"
        except server._VMBusy:
            outcome["r"] = "busy"

    t = threading.Thread(target=call, daemon=True)
    try:
        t.start()
        t.join(3.0)
        assert not t.is_alive(), "_vm_lock(0) still blocked after 3 s on a held .mutex"
    finally:
        os.close(mutex)
        t.join(SETTLE)
    assert outcome == {"r": "admitted"}  # the only slot is free


def test_enqueue_retries_when_another_caller_takes_its_number(sched, monkeypatch):
    real_link = os.link
    raced: list[str] = []

    def link_after_a_racer(src, dst, *a, **kw):
        if not raced:  # another enqueuer links this number first
            raced.append(os.path.basename(dst))
            os.close(os.open(dst, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600))
        return real_link(src, dst, *a, **kw)

    monkeypatch.setattr(server.os, "link", link_after_a_racer)
    ticket = server._vm_enqueue()
    try:
        assert raced == [f"{1:020d}"]
        assert ticket.seq == 2
        assert _entries() == [f"{1:020d}", f"{2:020d}"]
    finally:
        ticket.close()


@pytest.mark.parametrize("o_tmpfile", [True, False], ids=["o_tmpfile", "tmp_name_fallback"])
def test_an_enqueuer_killed_before_its_link_leaves_nothing_behind(sched, monkeypatch, o_tmpfile):
    """No entry on either path. The fallback's crash leaves its unlocked
    `.tmp.*` name, which readers ignore and the next enqueuer sweeps."""
    if not o_tmpfile:
        monkeypatch.setattr(server, "_O_TMPFILE", 0, raising=False)
    pid = os.fork()
    if pid == 0:
        code = 1
        try:
            server.os.link = lambda *a, **kw: os._exit(0)  # killed right here
            server._vm_enqueue()
        finally:
            os._exit(code)
    _, status = os.waitpid(pid, 0)
    assert os.waitstatus_to_exitcode(status) == 0, "child never reached the link"
    left = os.listdir(_qdir())
    assert _entries() == []
    if o_tmpfile:
        assert left == []
    else:
        assert all(n.startswith(server._QUEUE_TMP_PREFIX) for n in left), left


def test_a_failed_unlink_still_closes_the_queue_entry(sched, monkeypatch):
    """The MCP server is long-lived: an entry fd left open on an unlink
    error (EACCES, EROFS, EIO) leaks one fd per call and keeps the entry
    locked, so successors can never reap it."""
    ticket = server._vm_enqueue()
    entry_fd = ticket._entry_fd
    real_unlink = os.unlink

    def failing_unlink(path, *a, **kw):
        if str(path).startswith(str(_qdir())):
            raise PermissionError(13, "Permission denied", str(path))
        return real_unlink(path, *a, **kw)

    monkeypatch.setattr(server.os, "unlink", failing_unlink)
    with pytest.raises(PermissionError):
        ticket.close()
    with pytest.raises(OSError):
        os.fstat(entry_fd)


def test_without_o_tmpfile_entries_are_linked_from_a_temp_name(sched, monkeypatch):
    """Fallback for filesystems without O_TMPFILE: a `.tmp.<uuid>` name
    that readers ignore. A crash can leave one behind; the next enqueuer
    removes it once it is unlocked and a minute old, never a fresh one
    (that may be a live enqueuer between its create and its flock)."""
    monkeypatch.setattr(server, "_O_TMPFILE", 0, raising=False)
    s = sched
    _qdir().mkdir(mode=0o700)
    stale, fresh = _qdir() / ".tmp.stale", _qdir() / ".tmp.fresh"
    stale.touch()
    fresh.touch()
    hour_ago = time.time() - 3600
    os.utime(stale, (hour_ago, hour_ago))
    assert s.arrive("A") == "admitted"
    assert s.arrive("B") == "parked"
    s.drain(prefer=["B"])
    assert s.order == ["A", "B"]
    assert sorted(os.listdir(_qdir())) == [".tmp.fresh"]


# --- the final try at the deadline (review round 2, finding 6) ---------
#
# Just before answering busy, a waiter tries the slots once more even if
# its poll is not due. That final try used to be head-only, so a waiter
# behind a head whose next poll was still ahead could be refused busy with
# every slot free. Any waiter now makes it, head or not: a one-time jump
# ahead of the head, only at the moment it would otherwise give up.


def _free_slots() -> list[int]:
    out = []
    for i in range(server._VM_SLOTS):
        fd = os.open(f"{server._VM_LOCK_PATH}.{i}", os.O_RDWR)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            out.append(i)
        except BlockingIOError:
            pass  # arftl-allow: swallowed-exception -- a held slot is the expected case
        finally:
            os.close(fd)
    return out


# Budgets under the shortest possible head poll (2 s x 0.75 = 1.5 s), so
# W1 cannot take a slot before W2's deadline whatever the jitter.
@pytest.mark.parametrize("budget", [0.3, 1.4])
def test_a_non_head_waiter_is_not_refused_busy_while_slots_are_free(sched, monkeypatch, budget):
    monkeypatch.setattr(server, "_VM_SLOTS", 2)
    monkeypatch.setattr(server, "_VM_LOCK_HEAD_POLL_SECS", 2.0)
    s = sched
    assert s.arrive("H0") == "admitted"
    assert s.arrive("H1") == "admitted"
    assert s.arrive("W1") == "parked"  # head; its first slot try failed
    assert s.arrive("W2", budget=budget) == "parked"  # behind W1
    s.now = 0.1
    s.free("H0")
    s.free("H1")  # e.g. a roll releasing both
    assert _free_slots() == [0, 1]
    while s.state["W2"] == "parked":
        s.tick(["W1", "W2"], dt=0.1)
    assert s.state["W2"] == "admitted", (
        f"W2 ended {s.state['W2']!r} at t={s.now:.1f}s (budget {budget}s) "
        f"with slots {_free_slots()} free; W1 is {s.state['W1']!r}"
    )
    assert s.state["W1"] == "parked"  # the head was jumped once, not lost
    s.drain(prefer=["W1"])
    assert s.order == ["H0", "H1", "W2", "W1"]


def test_a_head_gets_its_final_try_too(sched, monkeypatch):
    monkeypatch.setattr(server, "_VM_SLOTS", 2)
    monkeypatch.setattr(server, "_VM_LOCK_HEAD_POLL_SECS", 2.0)
    s = sched
    assert s.arrive("H0") == "admitted"
    assert s.arrive("H1") == "admitted"
    assert s.arrive("W2", budget=0.3) == "parked"
    s.now = 0.1
    s.free("H0")
    s.free("H1")
    while s.state["W2"] == "parked":
        s.tick(["W2"], dt=0.1)
    assert s.state["W2"] == "admitted"
