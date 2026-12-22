"""`main()` reaches `mcp.run()` without waiting on network I/O: the client
gives startup a hard 30 s. Warmup then races the first tool call, so
`_SCANNER_HEALTH` starts degraded ("warming up") and only a passing warmup
smoke flips it healthy.
"""
from __future__ import annotations

import json
import math
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

import mcp_server.server as server

_REPO_ROOT = Path(__file__).resolve().parents[1]


def _boom(*a, **k):
    raise AssertionError("must not be called")


@pytest.fixture(autouse=True)
def _restore_module_state():
    yield
    server._SCANNER_HEALTH.update(ok=True, reason="", last_check=0.0)
    server._SCANNER_WARMUP_DONE.set()


def _pre_warmup():
    """Module state as it is at import, before the warmup thread resolves."""
    server._SCANNER_WARMUP_DONE.clear()
    server._SCANNER_HEALTH.update(ok=False, reason="warming up", last_check=0.0)


def _stale_last_check() -> float:
    """A monotonic timestamp old enough that any recheck interval has elapsed.

    Not 0.0: CLOCK_MONOTONIC counts from boot, so on a fresh CI VM 0.0 is
    roughly now and the throttle would not be bypassed.
    """
    return time.monotonic() - 86_400.0



def test_scanner_health_starts_degraded_in_a_fresh_process():
    """In a subprocess: every other test mutates the live dict."""
    code = (
        "import json, mcp_server.server as s; "
        "print('RESULT' + json.dumps([s._SCANNER_HEALTH['ok'], "
        "s._SCANNER_HEALTH['reason'], s._SCANNER_WARMUP_DONE.is_set()]))"
    )
    env = dict(os.environ, PYTHONPATH=str(_REPO_ROOT))
    r = subprocess.run(
        [sys.executable, "-c", code],
        cwd=_REPO_ROOT, env=env, capture_output=True, text=True, timeout=180,
    )
    assert r.returncode == 0, r.stderr
    line = next(ln for ln in r.stdout.splitlines() if ln.startswith("RESULT"))
    ok, reason, warmup_done = json.loads(line[len("RESULT"):])
    assert ok is False, "scanner must start degraded — warmup races the first call"
    assert reason == "warming up"
    assert warmup_done is False



def test_research_refused_while_warming_up(monkeypatch):
    _pre_warmup()
    # Bound the gate's wait so the test does not sit out the real budget.
    monkeypatch.setattr(server, "_SCANNER_WARMUP_WAIT_SECS", 0.05)
    monkeypatch.setattr(server, "_run_agent", _boom)
    monkeypatch.setattr(server, "_run_boot_smoke_once", _boom)

    out = server.research("anything", depth="normal")

    assert out["status"] == "error"
    assert "warming up" in out["error"]


def test_gate_waits_for_a_warmup_that_lands_mid_call(monkeypatch):
    _pre_warmup()
    monkeypatch.setattr(server, "_SCANNER_WARMUP_WAIT_SECS", 10.0)

    def _late_warmup():
        time.sleep(0.2)
        server._SCANNER_HEALTH.update(ok=True, reason="", last_check=time.monotonic())
        server._SCANNER_WARMUP_DONE.set()

    threading.Thread(target=_late_warmup, daemon=True).start()
    ok, reason = server._scanner_health_gate()

    assert ok is True and reason == ""



def test_passing_warmup_flips_health_to_ok(monkeypatch):
    _pre_warmup()
    calls = []
    monkeypatch.setattr(
        server, "_run_boot_smoke_once", lambda: (calls.append("smoke"), (True, ""))[1]
    )

    server._scanner_warmup()

    assert calls == ["smoke"]
    assert server._SCANNER_HEALTH["ok"] is True
    assert server._SCANNER_WARMUP_DONE.is_set()


def test_warmup_stays_degraded_when_the_smoke_import_raises(monkeypatch):
    _pre_warmup()
    monkeypatch.setattr(server, "_run_boot_smoke_once", _boom)

    server._scanner_warmup()

    assert server._SCANNER_WARMUP_DONE.is_set()
    assert server._SCANNER_HEALTH["ok"] is False



def test_failing_warmup_leaves_research_refused(monkeypatch):
    _pre_warmup()
    monkeypatch.setattr(
        server, "_run_boot_smoke_once", lambda: (False, "lakera_unavailable:no-key")
    )
    server._scanner_warmup()
    monkeypatch.setattr(server, "_run_agent", _boom)

    assert server._SCANNER_HEALTH["ok"] is False
    out = server.research("anything", depth="normal")
    assert out["status"] == "error"
    assert "lakera_unavailable:no-key" in out["error"]



class _OverlapProbe:
    """Records whether two callers were ever inside the smoke at once."""

    def __init__(self, result=(True, ""), dwell=0.2):
        self._lock = threading.Lock()
        self._inside = 0
        self._result = result
        self._dwell = dwell
        self.runs = 0
        self.overlapped = False

    def __call__(self):
        with self._lock:
            self._inside += 1
            self.runs += 1
            if self._inside > 1:
                self.overlapped = True
        time.sleep(self._dwell)
        with self._lock:
            self._inside -= 1
        return self._result


def test_warmup_and_gate_never_smoke_concurrently(monkeypatch):
    _pre_warmup()
    probe = _OverlapProbe()
    monkeypatch.setattr(server, "_run_boot_smoke_once", probe)
    monkeypatch.setattr(server, "_SCANNER_WARMUP_WAIT_SECS", 10.0)

    results = []
    warm = threading.Thread(target=server._scanner_warmup, daemon=True)
    gate = threading.Thread(
        target=lambda: results.append(server._scanner_health_gate()), daemon=True
    )
    warm.start()
    gate.start()
    warm.join(20)
    gate.join(20)

    assert probe.overlapped is False
    assert probe.runs == 1, "the gate must reuse the warmup's fresh result"
    assert results == [(True, "")]


def test_two_concurrent_gate_rechecks_smoke_once(monkeypatch):
    server._SCANNER_WARMUP_DONE.set()
    server._SCANNER_HEALTH.update(
        ok=False, reason="degraded", last_check=_stale_last_check()
    )
    probe = _OverlapProbe()
    monkeypatch.setattr(server, "_run_boot_smoke_once", probe)

    results = []
    threads = [
        threading.Thread(
            target=lambda: results.append(server._scanner_health_gate()), daemon=True
        )
        for _ in range(2)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(20)

    assert probe.overlapped is False
    assert results == [(True, ""), (True, "")]
    assert probe.runs == 1


def test_a_burst_of_degraded_rechecks_smokes_once_and_shares_the_failure(monkeypatch):
    server._SCANNER_WARMUP_DONE.set()
    server._SCANNER_HEALTH.update(
        ok=False, reason="degraded", last_check=_stale_last_check()
    )
    runs = []
    gate_open = threading.Event()

    def failing_smoke():
        gate_open.wait(5)
        runs.append(1)
        return False, "lakera_unavailable:no-key"

    monkeypatch.setattr(server, "_run_boot_smoke_once", failing_smoke)
    results = []
    threads = [
        threading.Thread(
            target=lambda: results.append(server._scanner_health_gate()), daemon=True
        )
        for _ in range(12)
    ]
    for t in threads:
        t.start()
    gate_open.set()
    for t in threads:
        t.join(20)

    assert len(runs) == 1
    assert results == [(False, "lakera_unavailable:no-key")] * 12



def _main_with_blocked_warmup(monkeypatch):
    """Run main() with a warmup that never finishes. Returns (ran, started,
    release, thread); the caller must set `release`."""
    _pre_warmup()
    started, release, ran = threading.Event(), threading.Event(), threading.Event()

    def _blocking_warmup():
        started.set()
        release.wait(30)

    monkeypatch.setattr(server, "_scanner_warmup", _blocking_warmup)
    monkeypatch.setattr(server, "_log_credentials_state", lambda: None)
    # Nothing that touches the network may run on main()'s own thread.
    monkeypatch.setattr(server, "_boot_smoke", _boom)
    monkeypatch.setattr(server.mcp, "run", lambda: ran.set())

    t = threading.Thread(target=server.main, daemon=True)
    t.start()
    return ran, started, release, t


def test_main_binds_stdio_without_waiting_for_warmup(monkeypatch):
    ran, started, release, t = _main_with_blocked_warmup(monkeypatch)
    try:
        assert ran.wait(10), (
            "main() did not reach mcp.run() while warmup was pending — "
            "slow boot work is still on the pre-handshake path"
        )
        assert started.wait(10), "warmup was never started"
    finally:
        release.set()
        t.join(10)


def test_main_runs_warmup_in_a_daemon_thread(monkeypatch):
    ran, started, release, t = _main_with_blocked_warmup(monkeypatch)
    try:
        assert started.wait(10), "warmup was never started"
        warmers = [x for x in threading.enumerate() if x.name == "scanner-warmup"]
        assert warmers, "warmup thread should be named 'scanner-warmup'"
        assert all(x.daemon for x in warmers), (
            "a non-daemon warmup thread would keep the process alive after "
            "mcp.run() returns"
        )
    finally:
        release.set()
        t.join(10)



def test_import_survives_hostile_scanner_seconds_env():
    """The seconds knobs are parsed at import, before `mcp.run()` binds stdio:
    a malformed value must not kill the handshake, and `nan` must not leave the
    recheck never firing (`now - last_check >= nan` is always False). Checked in
    a subprocess because the parse happens once, at import.
    """
    code = (
        "import json, math, mcp_server.server as s; "
        "print('RESULT' + json.dumps(["
        "s._SCANNER_RECHECK_SECS, s._SCANNER_WARMUP_WAIT_SECS, "
        "s._SCANNER_HEALTH['ok']]))"
    )
    env = dict(
        os.environ,
        PYTHONPATH=str(_REPO_ROOT),
        RESEARCH_SCANNER_RECHECK_SECS="abc",
        RESEARCH_SCANNER_WARMUP_WAIT_SECS="nan",
    )
    r = subprocess.run(
        [sys.executable, "-c", code],
        cwd=_REPO_ROOT, env=env, capture_output=True, text=True, timeout=180,
    )
    assert r.returncode == 0, (
        "server module failed to import with a malformed seconds env var — "
        f"the MCP would die before binding stdio.\n{r.stderr}"
    )
    line = next(ln for ln in r.stdout.splitlines() if ln.startswith("RESULT"))
    recheck, wait, ok = json.loads(line[len("RESULT"):])
    assert math.isfinite(recheck) and recheck > 0, (
        "a non-finite or non-positive recheck interval stops the degraded "
        "server from ever re-checking"
    )
    assert math.isfinite(wait) and wait >= 0
    assert ok is False, "a bad env var must not flip the gate open"
