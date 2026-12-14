"""Review finding 2, with real processes, real flocks and real time.

A queued caller stopped by SIGSTOP / SIGTSTP (Ctrl-Z reaching its process
group, a debugger) keeps its fds, so its queue entry stays locked. When it
was the head, every later caller was refused busy while every slot was
free, for as long as it stayed stopped. Now its stamp goes stale and the
next caller passes it over after `_VM_QUEUE_STALE_SECS` (2 s).

A stopped slot HOLDER is the limit that remains: it keeps its slot, so it
costs one slot, not all of them. The last test pins that down.

The head-poll interval is shortened here (an operator knob) so the
running-head control does not wait out the 2 s default; the stopped case
does not depend on it, since a caller that becomes head tries at once.
"""
from __future__ import annotations

import fcntl
import os
import signal
import time

import pytest

import mcp_server.server as server


@pytest.fixture
def lockdir(tmp_path, monkeypatch):
    monkeypatch.setattr(server, "_VM_LOCK_PATH", tmp_path / "agent.lock")
    monkeypatch.setattr(server, "_VM_SLOTS", 2)
    monkeypatch.setattr(server, "_ROLL_LOCK_PATH", tmp_path / "research-agent.lock")
    monkeypatch.setattr(server, "_VM_LOCK_HEAD_POLL_SECS", 0.5, raising=False)
    return tmp_path


def _entries(tmp_path) -> list[str]:
    q = tmp_path / "agent.lock.queue"
    if not q.exists():
        return []
    return sorted(n for n in os.listdir(q) if len(n) == 20 and n.isdigit())


def _slot_free(i: int) -> bool:
    fd = os.open(f"{server._VM_LOCK_PATH}.{i}", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(fd, fcntl.LOCK_UN)
        return True
    except BlockingIOError:
        return False
    finally:
        os.close(fd)


def _hold_both_slots() -> list[int]:
    fds = []
    for i in range(2):
        fd = os.open(f"{server._VM_LOCK_PATH}.{i}", os.O_CREAT | os.O_RDWR, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fds.append(fd)
    return fds


def _fork_waiter(inherited: list[int]) -> int:
    """A child that calls _vm_lock like research() does, and waits. It first
    closes the parent's slot fds it inherited (a fork shares their open file
    descriptions, and so their flocks)."""
    pid = os.fork()
    if pid == 0:
        for fd in inherited:
            os.close(fd)
        try:
            with server._vm_lock(600):
                os._exit(0)
        except BaseException:
            os._exit(3)
    return pid


@pytest.mark.parametrize("stop", [True, False], ids=["stopped-head", "control-running-head"])
def test_a_stopped_queue_head_does_not_starve_the_free_slots(lockdir, stop):
    holders = _hold_both_slots()  # two runs in progress
    child = _fork_waiter(holders)  # a caller queues behind them, as head
    try:
        for _ in range(200):
            if _entries(lockdir):
                break
            time.sleep(0.01)
        assert len(_entries(lockdir)) == 1, "child never queued"
        if stop:
            os.kill(child, signal.SIGSTOP)
        time.sleep(0.2)
        for fd in holders:  # both runs end: 2 of 2 slots free
            os.close(fd)
        holders = []

        t0 = time.monotonic()
        try:
            with server._vm_lock(5.0):
                waited = time.monotonic() - t0
        except server._VMBusy:
            pytest.fail(
                f"_VMBusy after {time.monotonic() - t0:.2f}s with free slots: "
                f"stopped queue head pid {child} blocks every slot"
            )
        if stop:
            # Passed over once its stamp is 2 s old (it stopped ~0.2 s
            # before this call started), then admitted at once as head.
            assert waited < 3.0, waited
            assert len(_entries(lockdir)) == 1, "the stopped head's entry was reaped"
    finally:
        for fd in holders:
            os.close(fd)
        os.kill(child, signal.SIGCONT)
        _, status = os.waitpid(child, 0)
    assert os.waitstatus_to_exitcode(status) == 0, "the head never got its slot"


def test_a_stopped_slot_holder_costs_one_slot_not_all(lockdir):
    """The remaining limit: a stopped holder keeps its slot. With N=2 the
    next caller still gets the other one."""
    pid = os.fork()
    if pid == 0:
        try:
            with server._vm_lock(5):
                os.kill(os.getpid(), signal.SIGSTOP)
        finally:
            os._exit(0)
    try:
        # Wait for the stop itself, not a guess at it: a SIGCONT sent below
        # before the child's own SIGSTOP would leave it stopped for good,
        # and the waitpid in `finally` would hang the suite.
        _, status = os.waitpid(pid, os.WUNTRACED)
        assert os.WIFSTOPPED(status), "the slot holder exited instead of stopping"
        with server._vm_lock(1.0):  # admitted on the other slot
            assert not _slot_free(0) and not _slot_free(1)
    finally:
        os.kill(pid, signal.SIGCONT)
        os.waitpid(pid, 0)
