"""Suite-wide test isolation.

`mcp_server.server` reads `RESEARCH_AGENT_LOG` at import and installs its
file handler then, so the redirect has to happen here: pytest loads this
file before any test module imports the server. Without it every test run
appended boot and stage lines (fake `id=dddd…` reports included) to the real
`~/.cache/research-agent/server.log`, the log operators triage production
failures from. Set unconditionally, not `setdefault`, so an exported value
pointing at the real log cannot leak through; subprocesses the tests spawn
inherit it.
"""
from __future__ import annotations

import os
import tempfile
from pathlib import Path

_LOG_DIR = Path(tempfile.mkdtemp(prefix="research-agent-test-log-"))
os.environ["RESEARCH_AGENT_LOG"] = str(_LOG_DIR / "server.log")


import json  # noqa: E402
import socketserver  # noqa: E402
import threading  # noqa: E402
from http.server import BaseHTTPRequestHandler  # noqa: E402

import pytest  # noqa: E402

from tests._network_guard import GUARD  # noqa: E402  (installs on import)

_NO_HOST_STATE = _LOG_DIR / "no-host-state"


class FakeBrokerAdmin(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    """A stand-in for the egress broker's admin socket (broker/server.py
    `handle_admin`): records every request, answers a registration with a
    fresh token. `fail_with` makes every request answer that HTTP status."""

    daemon_threads = True

    def __init__(self, path: str):
        self.requests: list[tuple[str, str, dict | None]] = []
        self.fail_with: int | None = None
        self.tokens = 0
        self.token_prefix = "run-token-"
        app = self

        class Handler(BaseHTTPRequestHandler):
            def _serve(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n)) if n else None
                app.requests.append((self.command, self.path, body))
                if app.fail_with:
                    status, reply = app.fail_with, {"status": "error", "error": "no"}
                elif self.command == "POST" and self.path == "/admin/runs":
                    app.tokens += 1
                    status, reply = 200, {"status": "ok",
                                          "token": f"{app.token_prefix}{app.tokens}"}
                else:
                    status, reply = 200, {"status": "ok", "summaries": []}
                data = json.dumps(reply).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_POST = do_DELETE = do_GET = _serve

            def address_string(self):
                return "unix"

            def log_message(self, *a):
                pass

        super().__init__(path, Handler)

    def reset(self) -> None:
        self.requests.clear()
        self.fail_with = None
        self.tokens = 0
        self.token_prefix = "run-token-"


@pytest.fixture(scope="session")
def _broker_admin_server():
    _NO_HOST_STATE.mkdir(parents=True, exist_ok=True)
    srv = FakeBrokerAdmin(str(_LOG_DIR / "broker-admin.sock"))
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05},
                     daemon=True).start()
    yield srv
    srv.shutdown()
    srv.server_close()


@pytest.fixture(autouse=True)
def broker_admin(_broker_admin_server, monkeypatch):
    """Every test dials a fake broker admin socket, never this host's.

    `_dial_agent` registers each ssh attempt at RESEARCH_BROKER_ADMIN; an
    unpatched dial test on a host running the broker would register a run
    with the REAL one. Point it at the fake, cleared per test; a test that
    wants a missing broker points RESEARCH_BROKER_ADMIN elsewhere.
    Nor this host's scraper: research() pulls and discards its artifacts at
    127.0.0.1:8123 with the host bearer. No bearer file -> the pull fails
    before it connects.
    """
    _broker_admin_server.reset()
    monkeypatch.setenv("RESEARCH_BROKER_ADMIN", _broker_admin_server.server_address)
    from mcp_server import artifact_gate

    monkeypatch.setattr(artifact_gate, "SCRAPER_HOST_TOKEN_FILE",
                        str(_NO_HOST_STATE / "scraper-bearer"))
    return _broker_admin_server


@pytest.fixture(autouse=True)
def _no_external_network():
    """Fail any test that tried to leave the host, even if the code under
    test caught the refusal and carried on."""
    mark = len(GUARD.violations)
    yield
    tried = GUARD.violations[mark:]
    if tried:
        del GUARD.violations[mark:]
        pytest.fail("test tried to reach the network (tests are hermetic; use a "
                    "loopback stub): " + ", ".join(f"{v.via} -> {v.target!r}" for v in tried),
                    pytrace=False)


@pytest.fixture
def network_guard():
    return GUARD
