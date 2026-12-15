"""The broker's one lifecycle contract (docs/egress-broker.md §2.2, §6).

The broker is socket-activated: systemd holds both listening sockets and
starts the process on demand. Runs live in memory only. So a stop (SIGTERM)
must exit cleanly, and the next process systemd starts on the SAME sockets
must know no run of the old one: a token issued before the restart is
refused, and the shim tells the agent to finish with what it has.

This drives the real `broker/server.py` as a subprocess, handed two
listening sockets the way systemd hands them (sd_listen_fds: fds 3 and 4,
named by $LISTEN_FDNAMES, for this PID only).
"""
from __future__ import annotations

import http.client
import json
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
RUN_ID = "a" * 32


class _UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path: str):
        super().__init__("localhost", timeout=10)
        self._path = path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(10)
        self.sock.connect(self._path)


def _request(conn: http.client.HTTPConnection, method: str, path: str,
             body: dict | None = None, headers: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode() if body is not None else None
    conn.request(method, path, body=data,
                 headers={"Content-Type": "application/json", **(headers or {})})
    resp = conn.getresponse()
    status, raw = resp.status, resp.read()
    conn.close()
    return status, json.loads(raw)


def _start(vm: socket.socket, admin: socket.socket, creds: Path) -> subprocess.Popen:
    """Start the broker on the inherited sockets, as systemd would."""
    def as_systemd() -> None:  # in the child, before exec
        os.dup2(vm.fileno(), 3)
        os.dup2(admin.fileno(), 4)

    env = {"PATH": os.environ.get("PATH", ""), "LISTEN_FDS": "2",
           "LISTEN_FDNAMES": "vm:admin", "CREDENTIALS_DIRECTORY": str(creds)}
    # LISTEN_PID must be the broker's own PID: the shell sets it, then
    # execs into the broker, keeping that PID.
    launcher = 'LISTEN_PID=$$ exec "$@"'
    return subprocess.Popen(
        ["/bin/sh", "-c", launcher, "sh",
         sys.executable, "-I", "-B", str(ROOT / "broker" / "server.py")],
        env=env, pass_fds=(3, 4), preexec_fn=as_systemd,
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)


def _vm_call(vm_port: int, token: str) -> tuple[int, dict]:
    # A keyed route with no query: a live run gets the route's own 400, a
    # token the broker does not know gets 401 before the body is read.
    conn = http.client.HTTPConnection("127.0.0.1", vm_port, timeout=10)
    return _request(conn, "POST", "/v1/exa/search", {},
                    {"Authorization": f"Bearer {token}"})


def _stop(proc: subprocess.Popen) -> int:
    proc.send_signal(signal.SIGTERM)
    try:
        return proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        pytest.fail("broker did not exit within 10 s of SIGTERM")


def _wait_listening(admin_path: str) -> None:
    deadline = time.monotonic() + 10
    last: object = None
    while True:
        try:
            status, _ = _request(_UnixHTTP(admin_path), "GET", "/admin/health")
            if status == 200:
                return
            last = f"HTTP {status}"
        except OSError as e:  # not listening yet: keep polling
            last = e
        if time.monotonic() > deadline:
            pytest.fail(f"broker never answered /admin/health (last: {last!r})")
        time.sleep(0.05)


def test_sigterm_exits_clean_and_a_restarted_broker_refuses_the_old_token(tmp_path):
    creds = tmp_path / "creds"
    creds.mkdir()
    vm = socket.create_server(("127.0.0.1", 0))
    admin_path = str(tmp_path / "admin.sock")
    admin = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    admin.bind(admin_path)
    admin.listen(16)
    vm_port = vm.getsockname()[1]
    try:
        first = _start(vm, admin, creds)
        _wait_listening(admin_path)
        status, reply = _request(_UnixHTTP(admin_path), "POST", "/admin/runs", {
            "run_id": RUN_ID, "depth": "normal", "provider": "claude",
            "prompt_urls": [], "ttl_s": 600})
        assert status == 200, reply
        token = reply["token"]
        status, reply = _vm_call(vm_port, token)
        assert status == 400, reply  # the run is live: the route itself answered

        assert _stop(first) == 0, first.stderr.read().decode(errors="replace")

        second = _start(vm, admin, creds)
        try:
            # The VM's request is what starts it under systemd; here it is
            # already running, on the very sockets the first one served.
            status, reply = _vm_call(vm_port, token)
            assert status == 401
            assert "run not registered" in reply["error"]
            assert "finish with what you have" in reply["error"]
        finally:
            assert _stop(second) == 0
    finally:
        vm.close()
        admin.close()
