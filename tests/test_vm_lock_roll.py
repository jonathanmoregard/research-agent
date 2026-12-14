"""§12.7: a call that arrives during a drained roll waits it out.

The roll (nixos-A `research-vm-roll@research-agent`) holds every slot and,
while it holds them, `flock -x` on /run/research-vm-roll/research-agent.lock
(root's, 0644). A call's own lock wait (_VM_LOCK_WAIT_SECS, 1800 s) must not
be spent against the roll: while that lock is held the wait extends, so the
call is delayed, not failed. The call probes it with LOCK_SH|LOCK_NB and lets
go at once. A ceiling still bounds the wait, because a roll stuck at its
ready check keeps the lock AND the slots; a call that then hangs forever is
worse than one that fails with a clear reason.

Times are scaled down (base wait, ceiling and release grace are module
inputs); the shape is the production one: base < ceiling.
"""
from __future__ import annotations

import fcntl
import os
import threading
import time

import pytest

import mcp_server.server as server

BASE, CEILING, GRACE = 0.3, 1.5, 0.4


@pytest.fixture
def roll(tmp_path, monkeypatch):
    monkeypatch.setattr(server, "_VM_LOCK_PATH", tmp_path / "agent.lock")
    monkeypatch.setattr(server, "_VM_SLOTS", 1)
    lock = tmp_path / "research-agent.lock"
    lock.touch(mode=0o644)              # nixos creates it; it outlives each roll
    monkeypatch.setattr(server, "_ROLL_LOCK_PATH", lock)
    monkeypatch.setattr(server, "_ROLL_WAIT_CEILING_SECS", CEILING)
    monkeypatch.setattr(server, "_ROLL_RELEASE_GRACE_SECS", GRACE)
    return lock


def _hold_roll_lock(lock):
    """What the roll does: `flock -x` on its own fd, held until it closes."""
    fd = os.open(lock, os.O_RDWR)
    fcntl.flock(fd, fcntl.LOCK_EX)
    return fd


def _roll_holds_slots(lock, unlock_at=None, release_at=None):
    """The roll: every slot held and the roll lock held; it lets go of the
    lock, then releases the slots."""
    held, done = threading.Event(), threading.Event()

    def run():
        with server._vm_lock(5):
            fd = _hold_roll_lock(lock)
            held.set()
            t0 = time.monotonic()
            if unlock_at is None:
                done.wait(30)
                os.close(fd)
                return
            time.sleep(unlock_at)
            os.close(fd)
            time.sleep(max(0.0, release_at - (time.monotonic() - t0)))

    t = threading.Thread(target=run, daemon=True)
    t.start()
    assert held.wait(5)
    return t, done


def test_a_held_roll_lock_reads_as_a_roll(roll):
    fd = _hold_roll_lock(roll)
    try:
        assert server._rolling()
    finally:
        os.close(fd)
    assert not server._rolling()


def test_an_unheld_roll_lock_is_no_roll(roll):
    """The file outlives every roll: its existence says nothing."""
    assert roll.exists() and not server._rolling()


def test_a_missing_roll_lock_is_no_roll(roll):
    roll.unlink()
    assert not server._rolling()


def test_the_probe_lets_go_at_once(roll):
    """A probe must leave no lock or fd behind: a shared lock it kept would
    make the roll's `flock -x` wait on the very calls it is draining."""
    fds = len(os.listdir("/proc/self/fd"))
    assert not server._rolling()
    assert len(os.listdir("/proc/self/fd")) == fds
    fd = os.open(roll, os.O_RDWR)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)   # raises if the probe kept it
    finally:
        os.close(fd)


def test_the_probe_needs_only_read_access(roll):
    """The lock is root's, 0644: the MCP (the host user) can only read it."""
    roll.chmod(0o444)
    fd = os.open(roll, os.O_RDONLY)     # flock needs no write access
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        assert server._rolling()
    finally:
        os.close(fd)
    assert not server._rolling()


def test_a_call_during_a_roll_waits_past_its_own_budget_and_gets_the_slot(roll):
    t, _ = _roll_holds_slots(roll, unlock_at=0.9, release_at=1.0)
    t0 = time.monotonic()
    with server._vm_lock(BASE):
        waited = time.monotonic() - t0
    t.join(5)
    assert BASE + 0.5 < waited < CEILING, waited  # delayed past BASE, not failed


def test_the_slot_release_after_the_lock_goes_gets_the_whole_grace(roll):
    """The roll lets go of its lock, then releases the slots: the grace runs
    from when the call last saw the lock held, so a release GRACE/2 after it
    is waited for wherever the lock's release falls. Here it goes just
    before the call's extended deadline (BASE + GRACE), the case a grace
    counted from that deadline alone cuts to nothing; the release is kept
    off every deadline so the outcome is not a race."""
    unlock = BASE + GRACE - 0.05
    t, _ = _roll_holds_slots(roll, unlock_at=unlock, release_at=unlock + GRACE / 2)
    t0 = time.monotonic()
    with server._vm_lock(BASE):
        waited = time.monotonic() - t0
    t.join(5)
    assert unlock < waited < unlock + GRACE, waited


def test_a_roll_that_lets_go_before_the_first_deadline_still_gets_the_grace(roll):
    """The lock goes before the call's own deadline (BASE) and the slots
    are released after it: the call saw the roll while it waited, so the
    grace from that sighting covers the release."""
    unlock = BASE - 0.1
    t, _ = _roll_holds_slots(roll, unlock_at=unlock, release_at=unlock + GRACE / 2)
    t0 = time.monotonic()
    with server._vm_lock(BASE):
        waited = time.monotonic() - t0
    t.join(5)
    assert BASE < waited < unlock + GRACE, waited


def test_a_stuck_roll_still_hits_the_ceiling_with_a_clear_reason(roll):
    t, done = _roll_holds_slots(roll)  # stuck at its ready check: lock and slots stay
    t0 = time.monotonic()
    try:
        with pytest.raises(server._VMBusy) as e:
            with server._vm_lock(BASE):
                pass
        waited = time.monotonic() - t0
    finally:
        done.set()
        t.join(5)
    assert CEILING - 0.05 < waited < CEILING + 1.0, waited
    assert e.value.during_roll


def test_without_a_roll_the_budget_is_unchanged(roll):
    with server._vm_lock(5):
        t0 = time.monotonic()
        with pytest.raises(server._VMBusy) as e:
            with server._vm_lock(BASE):
                pass
        waited = time.monotonic() - t0
    assert waited < BASE + 0.3, waited
    assert not e.value.during_roll


def test_research_names_the_stuck_roll(roll, monkeypatch):
    monkeypatch.setattr(server, "_VM_LOCK_WAIT_SECS", 0)
    monkeypatch.setattr(server, "_ROLL_WAIT_CEILING_SECS", 0.3)
    monkeypatch.setattr(server, "_scanner_health_gate", lambda: (True, ""))
    monkeypatch.setattr(server, "_run_agent", lambda *a: pytest.fail("agent must not run"))
    t, done = _roll_holds_slots(roll)
    try:
        out = server.research("q", depth="normal")
    finally:
        done.set()
        t.join(5)
    assert out["status"] == "error" and "busy" in out["error"]
    assert "roll" in out["error"]


def test_production_ceiling_outlasts_the_call_budget():
    """The ceiling exists to let a call wait PAST its own 1800 s."""
    assert server._ROLL_WAIT_CEILING_SECS > server._VM_LOCK_WAIT_SECS
