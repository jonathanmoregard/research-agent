"""§12.4 dual-mode dispatch in mcp_server.server._dial_agent.

Every dial picks a protocol from deploy state, era first, then the guest:
  /etc/research-agent/egress-era   absent | legacy-ok | broker-only | other
  a listening admin socket
  the GUEST's /workspace/scripts/.guest-protocol == broker-v1, read over ssh
  inside the slot (the server's own src says nothing about the guest: under
  store-pinned delivery a new server meets an old guest until its roll)

and the security claims pinned here are:
  * `broker-only` never ships keys, whatever the socket's state;
  * an unrecognised era fails closed;
  * the legacy branch reads keys from os.environ ONLY — never the GNOME
    keyring, which `_secret()` falls back to and nixos-B cannot clear by
    dropping the wrapper's exports alone;
  * registration retries a socket that is briefly absent or refusing (a
    reload window), instead of failing the call;
  * a pre-broker guest is never sent broker fields.

Hermetic: ssh is a fake subprocess.run, the broker is an in-process
AF_UNIX stub, the keyring is a patched function.
"""
from __future__ import annotations

import http.server
import json
import logging
import os
import shlex
import socket
import socketserver
import subprocess
import threading
import time
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from mcp_server import server

REPORT_ID = "ab" * 16
KEY_ENV = {
    "EXA_API_KEY": "CANARY-exa",
    "TAVILY_API_KEY": "CANARY-tavily",
    "EUIPO_CLIENT_ID": "CANARY-euipo-id",
    "EUIPO_CLIENT_SECRET": "CANARY-euipo-secret",
    "EBAY_CLIENT_ID": "CANARY-ebay-id",
    "EBAY_CLIENT_SECRET": "CANARY-ebay-secret",
    "TRADERA_APP_ID": "CANARY-tradera-id",
    "TRADERA_APP_KEY": "CANARY-tradera-key",
}
KEYED_NAMES = set(server._SECRET_ENV) - {"claude-token"}


class StubBroker(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    """The broker's admin API, recording every request."""

    daemon_threads = True

    def __init__(self, path, *, status=200, delay=0.0, bind_and_activate=True,
                 respond=None):
        self.requests = []
        self.status = status
        self.delay = delay
        # respond(method) -> (status, reply dict) to override the default, or
        # "drop" to close the connection without a reply; None = default.
        self.respond = respond
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def _do(h):
                n = int(h.headers.get("Content-Length", "0") or 0)
                body = json.loads(h.rfile.read(n)) if n else None
                outer.requests.append((h.command, h.path, body))
                time.sleep(outer.delay)
                status, reply = outer.status, {"status": "ok"}
                if h.command == "POST":
                    reply["token"] = f"TOKEN-{len(outer.requests)}"
                override = outer.respond(h.command) if outer.respond else None
                if override == "drop":
                    h.close_connection = True
                    h.connection.shutdown(socket.SHUT_RDWR)
                    return
                if override is not None:
                    status, reply = override
                data = json.dumps(reply).encode()
                h.send_response(status)
                h.send_header("Content-Length", str(len(data)))
                h.end_headers()
                h.wfile.write(data)

            do_POST = do_DELETE = do_GET = _do

            def log_message(h, *a):
                pass

        super().__init__(path, H, bind_and_activate=bind_and_activate)

    def serve(self):
        self.serving = True
        threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.02},
                         daemon=True).start()
        return self

    def shutdown(self):
        # socketserver's shutdown() waits for serve_forever to exit, so on a
        # stub whose bring-up failed before serve() it would block for good
        # and hide that failure behind a hung test.
        if getattr(self, "serving", False):
            super().shutdown()


class Dial:
    def __init__(self, tmp_path, monkeypatch, caplog):
        self.tmp = tmp_path
        self.era = tmp_path / "egress-era"
        self.admin = str(tmp_path / "admin.sock")
        self.calls = []
        # The guest the slot reaches: what its /workspace/scripts/.guest-protocol
        # says ("" = no marker, a pre-broker guest), and the probe's ssh rcs.
        self.guest = "broker-v1"
        self.probe_rc = []
        self.probe_stderr = ""
        self.probes = []
        self.keyring_calls = []
        self.caplog = caplog
        monkeypatch.setattr(server, "_EGRESS_ERA_PATH", self.era)
        monkeypatch.setenv("RESEARCH_BROKER_ADMIN", self.admin)
        monkeypatch.setattr(server, "_BROKER_REGISTER_BUDGET_S", 2.0)
        monkeypatch.setattr(server, "_BROKER_CONNECT_RETRY_S", 0.5)
        for k, v in {"RESEARCH_SSH_HOST": "127.0.0.1", "RESEARCH_SSH_PORT": "2223",
                     "RESEARCH_SSH_KEY": "/fake/key", "RESEARCH_SSH_USER": "agent",
                     "RESEARCH_SSH_KNOWN_HOSTS": str(tmp_path / "ssh" / "known_hosts"),
                     "CLAUDE_CODE_OAUTH_TOKEN": "CANARY-claude", **KEY_ENV}.items():
            monkeypatch.setenv(k, v)
        nowhere = server.Path("/dev/null/does-not-exist-for-tests")
        monkeypatch.setattr(server, "_CLAUDE_CREDENTIALS_PATH", nowhere)
        monkeypatch.setattr(server, "_CODEX_AUTH_PATH", nowhere)

        def keyring(key):
            self.keyring_calls.append(key)
            return f"KEYRING-{key}"

        monkeypatch.setattr(server, "_keyring_lookup", keyring)
        server.SECRETS_CACHE.clear()

        def fake_run(argv, **kw):
            if argv[-1] == getattr(server, "_GUEST_PROBE_CMD", None):
                self.probes.append(argv)
                rc = self.probe_rc.pop(0) if self.probe_rc else 0
                return MagicMock(returncode=rc, stdout=self.guest + "\n" if rc == 0 else "",
                                 stderr=self.probe_stderr if rc else "")
            self.calls.append((argv, kw.get("input")))
            return MagicMock(returncode=self.rc.pop(0) if self.rc else 0,
                             stdout="DONE\n", stderr="")

        self.rc = []
        monkeypatch.setattr(subprocess, "run", fake_run)
        monkeypatch.setattr(server, "_wait_for_sshd", lambda *a, **k: None)
        caplog.set_level(logging.INFO, logger="research-agent")

    def broker(self, **kw):
        return StubBroker(self.admin, **kw).serve()

    def run(self, prompt="look at https://shop.example/item and tell me"):
        return server._dial_agent(prompt, REPORT_ID, "normal")

    def fields(self, i=-1):
        return self.calls[i][1].split("\0")[:-1]

    def mode_line(self):
        lines = [r.getMessage() for r in self.caplog.records if " mode=" in r.getMessage()]
        assert len(lines) == 1, lines
        return lines[0]


@pytest.fixture
def dial(tmp_path, monkeypatch, caplog):
    d = Dial(tmp_path, monkeypatch, caplog)
    yield d
    server.SECRETS_CACHE.clear()


# --- transition era: legacy -------------------------------------------------------

def test_no_era_no_socket_is_todays_legacy_dial(dial):
    rc, _ = dial.run()
    assert rc == 0
    fields = dial.fields()
    assert len(fields) == 11
    assert fields[0] == "CANARY-claude"
    assert fields[2:10] == list(KEY_ENV.values())
    assert shlex.quote(server._GUEST_SCRIPT_LEGACY) in dial.calls[0][0][-1]
    assert "mode=legacy reason=no-broker era=absent" in dial.mode_line()


@pytest.mark.parametrize("guest", ["", "legacy", "broker-v2", "broker-v1 \x1b[31mforged"])
def test_a_pre_broker_guest_gets_a_legacy_dial_from_a_new_server(dial, guest):
    """New server, old guest: the store-pinned skew. A switch gives every new
    MCP the new code at once, but the research VM keeps its old `/workspace`
    until its drained roll, so a new server can win a slot on a guest whose
    run-agent.sh has never heard of a broker token. It must speak legacy to
    it (the transition era permits that), and register nothing.

    The server's own src cannot answer this — it is the new pin by
    construction — so the guest is asked, through the ssh transport, inside
    the slot. Anything but exactly `broker-v1` is a pre-broker guest: the
    value is a closed vocabulary and is never echoed."""
    dial.era.write_text("legacy-ok\n")
    dial.guest = guest
    b = dial.broker()
    try:
        rc, _ = dial.run()
    finally:
        b.shutdown()
    assert rc == 0
    assert len(dial.probes) == 1, "the guest is asked once per attempt"
    assert len(dial.fields()) == 11, "a pre-broker guest gets the legacy payload"
    assert shlex.quote(server._GUEST_SCRIPT_LEGACY) in dial.calls[0][0][-1]
    assert b.requests == [], "no broker run for a guest that cannot use it"
    line = dial.mode_line()
    assert "mode=legacy reason=guest-pre-broker era=legacy-ok" in line
    assert "forged" not in line and "\x1b" not in line


def test_a_pre_broker_guest_with_no_keys_in_env_fails_closed(dial, monkeypatch):
    """G2⁻¹(b)'s chain under store-pinned code: a keyless MCP (spawned under
    `broker-only`) dialling a guest rolled back to pre-broker code falls to
    legacy and has nothing to ship — closed, never the keyring."""
    for name in KEY_ENV:
        monkeypatch.delenv(name)
    dial.era.write_text("legacy-ok\n")
    dial.guest = ""
    b = dial.broker()
    try:
        with pytest.raises(server._BrokerUnavailable):
            dial.run()
    finally:
        b.shutdown()
    assert dial.calls == [] and b.requests == [] and dial.keyring_calls == []
    assert "mode=closed reason=legacy-no-keys era=legacy-ok" in dial.mode_line()


def test_a_guest_probe_that_cannot_reach_sshd_is_a_transport_failure(dial):
    """The probe rides the dial's rc=255 policy: wait for sshd, ask again."""
    dial.probe_rc = [255, 0]
    b = dial.broker()
    try:
        rc, _ = dial.run()
    finally:
        b.shutdown()
    assert rc == 0
    assert len(dial.probes) == 2 and len(dial.calls) == 1
    assert dial.fields()[0] == "broker-v1"
    assert [(m, p) for m, p, _ in b.requests] == [
        ("POST", "/admin/runs"), ("DELETE", f"/admin/runs/{REPORT_ID}")]


def test_a_changed_host_key_at_the_guest_probe_keeps_its_recovery_hint(dial):
    """The probe is the first ssh of an attempt, so a changed host key now
    fails there: the dial's output must still name it, or the operator's
    one-line recovery hint in the audit record never fires."""
    dial.era.write_text("legacy-ok\n")
    dial.probe_rc = [255] * (server._SSH_RETRIES + 1)
    dial.probe_stderr = ("@@@@@@@@\n@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n"
                         "Host key verification failed.\n")
    b = dial.broker()
    try:
        rc, out = dial.run()
    finally:
        b.shutdown()
    assert rc == 255 and dial.calls == []
    assert "REMOTE HOST IDENTIFICATION HAS CHANGED" in out, out


def test_a_plain_probe_transport_failure_claims_no_host_key_change(dial):
    dial.era.write_text("legacy-ok\n")
    dial.probe_rc = [255] * (server._SSH_RETRIES + 1)
    dial.probe_stderr = "ssh: connect to host 127.0.0.1 port 2223: Connection refused\n"
    b = dial.broker()
    try:
        rc, out = dial.run()
    finally:
        b.shutdown()
    assert rc == 255 and "IDENTIFICATION" not in out


def test_prompt_urls_are_trimmed_to_what_the_broker_accepts(dial):
    """A prompt is not length-limited, but the broker refuses an admin body
    over MAX_ADMIN_BODY_BYTES (`bad json`), and a refused registration fails
    the call. The URLs that fit are registered, in prompt order."""
    from broker import config as bconfig
    dial.era.write_text("legacy-ok\n")
    urls = [f"https://example.com/{i:05d}/" + "p" * 200 for i in range(2000)]
    b = dial.broker()
    try:
        rc, _ = dial.run(prompt=" ".join(urls))
    finally:
        b.shutdown()
    assert rc == 0
    method, path, body = b.requests[0]
    assert (method, path) == ("POST", "/admin/runs")
    assert len(json.dumps(body).encode()) <= bconfig.MAX_ADMIN_BODY_BYTES
    sent = body["prompt_urls"]
    assert len(sent) > 100 and sent == urls[:len(sent)]


def test_an_ambiguous_registration_is_deregistered_when_a_later_retry_fails(monkeypatch):
    """`broker-only` rides out a broker that is not serving. A try whose
    reply was lost (`io`) may have registered the run; if the grace then
    ends on another cause, that orphan must still be dropped."""
    calls = []
    causes = iter(["io"])

    def admin(method, path, body, **kw):
        calls.append((method, path))
        if method == "DELETE":
            return {"status": "ok"}
        raise server._BrokerUnavailable(next(causes, "stopping"))

    monkeypatch.setattr(server, "_broker_admin", admin)
    monkeypatch.setattr(server, "_BROKER_CONNECT_RETRY_S", 0.3)
    with pytest.raises(server._BrokerUnavailable, match="stopping"):
        server._broker_register_within_grace(REPORT_ID, "normal", "claude", [])
    assert ("DELETE", f"/admin/runs/{REPORT_ID}") in calls, calls


def test_a_stub_broker_that_never_served_shuts_down_at_once(tmp_path):
    """A test whose bring-up failed must report that failure, not hang in
    its cleanup: socketserver's shutdown() waits for a serve_forever that
    never started."""
    b = StubBroker(str(tmp_path / "admin.sock"), bind_and_activate=False)
    t = threading.Thread(target=b.shutdown, daemon=True)
    t.start()
    t.join(2)
    assert not t.is_alive(), "shutdown() of a never-served stub blocked"


def test_a_legacy_dial_needs_no_guest_probe(dial):
    """No broker listening: legacy whatever the guest speaks (a new guest
    serves both), so no extra ssh round trip."""
    dial.run()
    assert dial.probes == [] and len(dial.fields()) == 11


def test_a_stale_socket_file_with_no_listener_is_still_a_legacy_dial(dial):
    """A⁻¹ left the socket FILE behind: legacy, not fail-closed downtime.

    `research-broker-admin.socket` has no `RemoveOnStop`, so systemd's default
    (`no`) applies and `/run/research-broker/admin.sock` survives every stop —
    an operator stop, a failed start, or the A⁻¹ revert that deletes the unit
    from the configuration. `/run` then holds that corpse until reboot. With
    `os.path.exists` as the predicate, a new-code process on such a host read
    "broker present", committed the dial to the broker, and took
    ConnectionRefusedError for the whole connect retry before raising
    `research-broker unavailable` — downtime in the one era whose entire
    purpose is that legacy still works. Found by the 2026-11-05 independent
    review of the switchover lane; the lane had been `rm -f`-ing the socket,
    which is exactly the state production does NOT leave behind.

    The guest is a broker guest on purpose: that is the A⁻¹-before-code⁻¹
    ordering, where the guest still ships `scripts/.guest-protocol`.
    """
    stale = StubBroker(dial.admin, bind_and_activate=False)
    stale.server_bind()  # the inode exists; nothing ever listens on it
    try:
        assert os.path.exists(dial.admin), "the test must leave a real stale inode"
        rc, _ = dial.run()
    finally:
        stale.server_close()
    assert rc == 0
    assert len(dial.fields()) == 11, "must be the 11-field legacy payload"
    assert "mode=legacy reason=no-broker era=absent" in dial.mode_line()


def test_broker_only_names_a_stale_socket_absent_rather_than_present(dial):
    """Same corpse under `broker-only`: still closed, but for the true reason.

    Here closed is correct and deliberate (§12.7) — legacy is impossible in
    this era. What the stat predicate got wrong was the *reason* and the
    timing: it reported `broker-present`, skipped the restart grace entirely
    because the path was already there, and then spent the connect retry in
    the dial. Waiting on a listener instead means a genuine socket-unit
    restart is ridden out, and a corpse is named `broker-absent`.
    """
    dial.era.write_text("broker-only\n")
    stale = StubBroker(dial.admin, bind_and_activate=False)
    stale.server_bind()
    try:
        with pytest.raises(server._BrokerUnavailable):
            dial.run()
    finally:
        stale.server_close()
    assert dial.calls == [], "no ssh attempt may be made on a closed dial"
    assert "mode=closed reason=broker-absent era=broker-only" in dial.mode_line()


def test_legacy_resolver_never_consults_the_keyring(dial, monkeypatch):
    """After nixos-B drops the wrapper's exports, _secret() would still find
    exa/tavily in the keyring. The legacy branch must not: env or nothing."""
    for name in KEY_ENV:
        if name != "EXA_API_KEY":
            monkeypatch.delenv(name)
    dial.run()
    fields = dial.fields()
    assert fields[2] == "CANARY-exa"
    assert fields[3:10] == [""] * 7
    assert not any(f.startswith("KEYRING-") for f in fields)
    assert dial.keyring_calls == []


def test_legacy_without_any_key_in_env_fails_closed(dial, monkeypatch):
    """Legacy permitted but no keys in env → fail closed, even though the
    keyring would answer for every one of them."""
    for name in KEY_ENV:
        monkeypatch.delenv(name)
    with pytest.raises(server._BrokerUnavailable):
        dial.run()
    assert dial.calls == []
    assert dial.keyring_calls == []


# --- broker mode ------------------------------------------------------------------

def test_broker_mode_registers_ships_token_not_keys_and_deregisters(dial):
    dial.era.write_text("legacy-ok\n")
    b = dial.broker()
    try:
        rc, _ = dial.run()
    finally:
        b.shutdown()
    assert rc == 0
    fields = dial.fields()
    assert fields[0] == "broker-v1"
    assert len(fields) == 5  # version + claude token, codex auth, broker token, prompt
    assert fields[1] == "CANARY-claude" and fields[2] == "" and fields[3] == "TOKEN-1"
    payload = dial.calls[0][1]
    assert not any(v in payload for v in KEY_ENV.values())
    assert shlex.quote(server._GUEST_SCRIPT_BROKER) in dial.calls[0][0][-1]
    (m1, p1, reg), (m2, p2, _) = b.requests
    assert (m1, p1) == ("POST", "/admin/runs")
    assert reg == {"run_id": REPORT_ID, "depth": "normal", "provider": "claude",
                   "prompt_urls": ["https://shop.example/item"],
                   "ttl_s": server.AGENT_TIMEOUT + 300}
    assert (m2, p2) == ("DELETE", f"/admin/runs/{REPORT_ID}")
    assert "mode=broker reason=broker-present era=legacy-ok" in dial.mode_line()
    assert dial.keyring_calls == []


def test_broker_mode_prompt_urls_come_from_the_user_prompt_only(dial):
    """The template is formatted AFTER extraction: template text never seeds
    the ledger."""
    b = dial.broker()
    try:
        dial.run(prompt="no links here")
    finally:
        b.shutdown()
    assert b.requests[0][2]["prompt_urls"] == []


def test_each_ssh_attempt_gets_its_own_registration(dial):
    """§2.4: register per attempt, deregister in that attempt's finally."""
    dial.rc = [255, 0]
    b = dial.broker()
    try:
        rc, _ = dial.run()
    finally:
        b.shutdown()
    assert rc == 0
    assert [(m, p) for m, p, _ in b.requests] == [
        ("POST", "/admin/runs"), ("DELETE", f"/admin/runs/{REPORT_ID}"),
        ("POST", "/admin/runs"), ("DELETE", f"/admin/runs/{REPORT_ID}")]
    assert [dial.fields(i)[3] for i in (0, 1)] == ["TOKEN-1", "TOKEN-3"]


def test_registration_failure_in_transition_era_fails_closed(dial):
    """Socket present but registration fails → closed, never legacy."""
    b = dial.broker(status=500)
    try:
        with pytest.raises(server._BrokerUnavailable):
            dial.run()
    finally:
        b.shutdown()
    assert dial.calls == []


# --- broker-only era --------------------------------------------------------------

def test_broker_only_with_socket_absent_fails_closed_reading_no_key(dial, monkeypatch):
    dial.era.write_text("broker-only\n")
    read = []

    class Env(dict):
        def get(self, k, default=None):
            read.append(k)
            return super().get(k, default)

        def __getitem__(self, k):
            read.append(k)
            return super().__getitem__(k)

    monkeypatch.setattr(os, "environ", Env(os.environ))
    # A long read budget must not matter: no socket is no reload (§2.6).
    monkeypatch.setattr(server, "_BROKER_REGISTER_BUDGET_S", 30.0)
    t0 = time.monotonic()
    with pytest.raises(server._BrokerUnavailable):
        dial.run()
    assert time.monotonic() - t0 < 3, "the era's verdict after the short retry only"
    assert dial.calls == [], "no ssh dial"
    assert dial.keyring_calls == []
    assert not set(read) & set(KEY_ENV), f"keyed env read on the closed path: {read}"
    assert "mode=closed reason=broker-absent era=broker-only" in dial.mode_line()


def test_broker_only_rides_out_a_socket_unit_restart(dial):
    """The socket path reappears within the short retry: broker mode, no error."""
    dial.era.write_text("broker-only\n")
    b = StubBroker(dial.admin, bind_and_activate=False)

    def bring_up():
        time.sleep(0.2)
        b.server_bind()
        b.server_activate()
        b.serve()

    t = threading.Thread(target=bring_up, daemon=True)
    t.start()
    try:
        rc, _ = dial.run()
    finally:
        t.join(5)
        b.shutdown()
    assert rc == 0 and dial.fields()[0] == "broker-v1"
    assert "mode=broker" in dial.mode_line()


def test_broker_only_with_a_pre_broker_guest_fails_closed_never_legacy(dial):
    """code⁻¹ before B⁻¹, seen from the guest: the designed loud failure.
    Legacy is impossible in this era, and broker fields to a guest that
    cannot use them would run it ungated — so neither is dialled."""
    dial.era.write_text("broker-only\n")
    dial.guest = ""
    b = dial.broker()
    try:
        with pytest.raises(server._BrokerUnavailable):
            dial.run()
    finally:
        b.shutdown()
    assert dial.calls == [] and b.requests == [] and dial.keyring_calls == []
    assert len(dial.probes) == 1
    assert "mode=closed reason=guest-pre-broker era=broker-only" in dial.mode_line()


def test_broker_only_with_broker_up_is_broker_mode(dial):
    dial.era.write_text("broker-only\n")
    b = dial.broker()
    try:
        dial.run()
    finally:
        b.shutdown()
    assert dial.fields()[0] == "broker-v1"
    assert "mode=broker" in dial.mode_line()


@pytest.mark.parametrize("value", ["legacy", "", "broker-only legacy-ok", "LEGACY-OK"])
def test_unrecognised_era_fails_closed(dial, value):
    dial.era.write_text(value)
    with pytest.raises(server._BrokerUnavailable):
        dial.run()
    assert dial.calls == [] and dial.keyring_calls == []
    assert "mode=closed reason=era-unrecognised era=unrecognised" in dial.mode_line()


def test_research_reports_broker_unavailable(dial, monkeypatch, tmp_path):
    """The fail-closed exception surfaces as a readable infra error."""
    dial.era.write_text("broker-only\n")
    monkeypatch.setattr(server, "REPORTS_DIR", tmp_path)

    class _Lock:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(server, "_vm_lock", lambda *a, **k: _Lock())
    monkeypatch.setattr(server, "_scanner_health_gate", lambda: (True, ""))
    out = server.research("a question", depth="normal")
    assert out["status"] == "error" and out["error"] == "research-broker unavailable"
    assert not list(tmp_path.glob("*.md"))


# --- the registration client ------------------------------------------------------

def test_registration_budgets_split_by_phase():
    """§2.6: a reload never fails connect() (systemd holds the listener), so
    the long budget belongs to the read; ENOENT/ECONNREFUSED mean the socket
    unit is not running and get a short retry only."""
    assert server._BROKER_REGISTER_BUDGET_S >= 240  # a reload's drain (<=170 s + writes) + start
    assert server._BROKER_CONNECT_RETRY_S <= 30
    assert server._BROKER_DEREGISTER_TIMEOUT_S <= 10


def test_slow_reply_is_the_reload_window_and_gets_the_read_budget(dial, monkeypatch):
    """Connected, then the reply takes longer than the whole connect retry:
    a queued connection waiting out a drain. It must succeed."""
    monkeypatch.setattr(server, "_BROKER_CONNECT_RETRY_S", 0.2)
    monkeypatch.setattr(server, "_BROKER_REGISTER_BUDGET_S", 5.0)
    b = StubBroker(dial.admin, delay=1.0).serve()
    try:
        assert server._broker_register(REPORT_ID, "normal", "claude", []) == "TOKEN-1"
    finally:
        b.shutdown()


def test_registration_retries_through_a_socket_that_appears_late(dial, monkeypatch):
    """ENOENT (socket unit restarting), then ECONNREFUSED (bound, not yet
    listening), then served within the short connect retry — one
    registration, no error."""
    monkeypatch.setattr(server, "_BROKER_CONNECT_RETRY_S", 5.0)
    b = StubBroker(dial.admin, bind_and_activate=False)

    def bring_up():
        time.sleep(0.4)
        b.server_bind()  # path exists, nobody listening: ECONNREFUSED
        time.sleep(0.4)
        b.server_activate()
        b.serve()

    t = threading.Thread(target=bring_up, daemon=True)
    t.start()
    try:
        token = server._broker_register(REPORT_ID, "normal", "claude", [])
    finally:
        t.join(5)
        b.shutdown()
    assert token == "TOKEN-1"
    assert [(m, p) for m, p, _ in b.requests] == [("POST", "/admin/runs")]


def test_absent_socket_gives_up_after_the_short_retry_not_the_read_budget(dial, monkeypatch):
    monkeypatch.setattr(server, "_BROKER_CONNECT_RETRY_S", 0.5)
    monkeypatch.setattr(server, "_BROKER_REGISTER_BUDGET_S", 30.0)
    t0 = time.monotonic()
    with pytest.raises(server._BrokerUnavailable):
        server._broker_register(REPORT_ID, "normal", "claude", [])
    assert 0.4 < time.monotonic() - t0 < 3


def test_deregistration_never_waits_out_a_drain(dial, monkeypatch):
    """Cleanup on a short timeout: a finished result must not sit behind a
    reload. Failure is logged, not raised (the TTL is the backstop)."""
    monkeypatch.setattr(server, "_BROKER_DEREGISTER_TIMEOUT_S", 0.3)
    monkeypatch.setattr(server, "_BROKER_REGISTER_BUDGET_S", 30.0)
    b = StubBroker(dial.admin, delay=3.0).serve()
    t0 = time.monotonic()
    try:
        server._broker_deregister(REPORT_ID)
    finally:
        b.shutdown()
    assert time.monotonic() - t0 < 1.5
    assert any("deregister failed" in r.getMessage() for r in dial.caplog.records)


def test_src_ships_the_protocol_marker_the_guest_probe_reads():
    """The guest mounts this src at /workspace, so `scripts/.guest-protocol`
    here is what the probe reads there, and must say what this src's
    run-agent.sh speaks. A rename on any side would keep every dial in
    legacy mode without a sound."""
    repo = Path(server.__file__).resolve().parent.parent
    marker = (repo / "scripts" / ".guest-protocol").read_text().strip()
    assert marker == server._GUEST_PROTOCOL_BROKER
    assert server._GUEST_PROTOCOL_GUEST_PATH == "/workspace/scripts/.guest-protocol"
    assert server._GUEST_PROTOCOL_GUEST_PATH in server._GUEST_PROBE_CMD
    assert server._GUEST_PROTOCOL_GUEST_PATH in server._GUEST_SCRIPT_BROKER
    run_agent = (repo / "scripts" / "run-agent.sh").read_text()
    assert f'"{server._GUEST_PROTOCOL_BROKER}"' in run_agent


@pytest.mark.parametrize("marker", [None, "", "legacy\n", "broker-v1\n"])
def test_the_broker_guest_script_refuses_a_pre_broker_guest(tmp_path, marker):
    """Inside the slot the probe and the dial are two ssh connections; an
    undrained guest restart between them could swap the guest. Broker fields
    reaching a pre-broker run-agent.sh would run it with no keys and no
    gate, so the broker script itself refuses (exit 14) before reading a
    field. Run for real in bash, with /workspace relocated."""
    ws = tmp_path / "workspace"
    (ws / "scripts").mkdir(parents=True)
    if marker is not None:
        (ws / "scripts" / ".guest-protocol").write_text(marker)
    ran = tmp_path / "ran"
    agent = ws / "scripts" / "run-agent.sh"
    agent.write_text('#!/bin/sh\nprintf %s "$RESEARCH_BROKER_TOKEN" >"$RAN"\n')
    agent.chmod(0o755)
    script = server._GUEST_SCRIPT_BROKER.replace("/workspace/", f"{ws}/")
    assert script != server._GUEST_SCRIPT_BROKER
    payload = "".join(f + "\0" for f in ("broker-v1", "claude", "", "TOKEN", "prompt"))
    r = subprocess.run(["bash", "-c", script, "bash", REPORT_ID], input=payload,
                       capture_output=True, text=True, timeout=30,
                       env={"PATH": os.environ["PATH"], "HOME": str(tmp_path),
                            "RAN": str(ran)})
    if marker == "broker-v1\n":
        assert r.returncode == 0, r.stderr
        assert ran.read_text() == "TOKEN"
    else:
        assert r.returncode == 14, (r.returncode, r.stderr)
        assert not ran.exists(), "run-agent.sh must not run on a pre-broker guest"


# --- a broker that is not serving (terminal serve-out, code⁻¹) ----------------------
#
# On SIGTERM the broker keeps listening for up to DRAIN_RUNS_BUDGET_S to serve
# its registered runs out, and refuses new registrations with
# `503 {"error": "stopping"}`; then it exits and the socket goes away. To a
# dial the socket is reachable, so the host side picks broker. In the
# transition era that broker is simply not serving — the state `no-broker`
# already covers — and the attempt must take legacy, not fail (vm-egress-
# switchover T6b: 40-148 failed dials per run). In `broker-only` legacy stays
# impossible: wait the restart grace for a successor, else closed.

STOPPING = (503, {"status": "error", "error": "stopping"})


def _post_stopping(method):
    return STOPPING if method == "POST" else None


def _legacy_fields_shipped(dial):
    fields = dial.fields()
    assert len(fields) == 11, fields
    assert fields[0] == "CANARY-claude"
    assert fields[2:10] == list(KEY_ENV.values())
    assert shlex.quote(server._GUEST_SCRIPT_LEGACY) in dial.calls[-1][0][-1]


@pytest.mark.parametrize("era", ["legacy-ok", None])
def test_transition_era_takes_legacy_from_a_stopping_broker(dial, era):
    if era:
        dial.era.write_text(era + "\n")
    b = dial.broker(respond=_post_stopping)
    try:
        rc, _ = dial.run()
    finally:
        b.shutdown()
    assert rc == 0
    assert len(dial.calls) == 1
    _legacy_fields_shipped(dial)
    assert [(m, p) for m, p, _ in b.requests] == [("POST", "/admin/runs")]
    assert f"mode=legacy reason=broker-stopping era={era or 'absent'}" in dial.mode_line()


SCRAPER_PRE_BROKER = (503, {"status": "error", "error": "scraper-pre-broker"})


@pytest.mark.parametrize("era", ["legacy-ok", None])
def test_transition_era_takes_legacy_from_a_broker_whose_scraper_is_pre_broker(dial, era):
    """The broker refuses a run while its scraper has no nav gate (skew:
    new guest, scraper not rolled yet). Same fallback as `stopping`."""
    if era:
        dial.era.write_text(era + "\n")
    b = dial.broker(respond=lambda m: SCRAPER_PRE_BROKER if m == "POST" else None)
    try:
        rc, _ = dial.run()
    finally:
        b.shutdown()
    assert rc == 0 and len(dial.calls) == 1
    _legacy_fields_shipped(dial)
    assert f"mode=legacy reason=scraper-pre-broker era={era or 'absent'}" in dial.mode_line()


def test_broker_only_with_a_pre_broker_scraper_fails_closed(dial):
    dial.era.write_text("broker-only\n")
    b = dial.broker(respond=lambda m: SCRAPER_PRE_BROKER if m == "POST" else None)
    try:
        with pytest.raises(server._BrokerUnavailable, match="^scraper-pre-broker$"):
            dial.run()
    finally:
        b.shutdown()
    assert dial.calls == [] and dial.keyring_calls == []
    assert "mode=closed reason=scraper-pre-broker era=broker-only" in dial.mode_line()


def test_transition_era_stopping_broker_with_no_keys_fails_closed(dial, monkeypatch):
    dial.era.write_text("legacy-ok\n")
    for k in KEY_ENV:
        monkeypatch.delenv(k)
    b = dial.broker(respond=_post_stopping)
    try:
        with pytest.raises(server._BrokerUnavailable, match="^legacy-no-keys$"):
            dial.run()
    finally:
        b.shutdown()
    assert dial.calls == []
    assert "mode=closed reason=legacy-no-keys era=legacy-ok" in dial.mode_line()


def test_transition_era_takes_legacy_when_the_broker_drops_the_registration(dial):
    """`io`: the stopping broker exits with our request queued, or cuts it."""
    dial.era.write_text("legacy-ok\n")
    b = dial.broker(respond=lambda m: "drop" if m == "POST" else None)
    try:
        rc, _ = dial.run()
    finally:
        b.shutdown()
    assert rc == 0 and len(dial.calls) == 1
    _legacy_fields_shipped(dial)
    assert "mode=legacy reason=broker-stopping era=legacy-ok" in dial.mode_line()


def test_transition_era_takes_legacy_when_the_broker_vanishes_before_registering(
        dial, monkeypatch):
    """`unreachable`: listening when the era was read, gone by registration."""
    dial.era.write_text("legacy-ok\n")
    monkeypatch.setattr(server, "_broker_reachable", lambda path: True)
    rc, _ = dial.run()
    assert rc == 0 and len(dial.calls) == 1
    _legacy_fields_shipped(dial)
    assert "mode=legacy reason=broker-stopping era=legacy-ok" in dial.mode_line()


@pytest.mark.parametrize("reply", [
    {"status": "error", "error": "busy"},
    {"status": "error", "error": "stopping soon"},
    {"status": "error", "error": ["stopping"]},
    {"status": "error"},
])
def test_a_503_that_is_not_exactly_stopping_stays_a_failure(dial, reply):
    """Closed vocabulary: the body is matched against one token, never
    passed on; anything else is `status-503`, which fails closed."""
    dial.era.write_text("legacy-ok\n")
    b = dial.broker(respond=lambda m: (503, reply) if m == "POST" else None)
    try:
        with pytest.raises(server._BrokerUnavailable, match="^status-503$"):
            dial.run()
    finally:
        b.shutdown()
    assert dial.calls == []


def test_a_stopping_broker_after_the_guest_ran_never_redials(dial):
    """Fallback is decided before the ssh attempt only. A broker that stops
    while the guest runs (DELETE answered 503 stopping) must not turn one
    research call into a second, legacy run."""
    dial.era.write_text("legacy-ok\n")
    b = dial.broker(respond=lambda m: STOPPING if m == "DELETE" else None)
    try:
        rc, _ = dial.run()
    finally:
        b.shutdown()
    assert rc == 0
    assert len(dial.calls) == 1 and dial.fields()[0] == "broker-v1"
    assert "mode=broker reason=broker-present era=legacy-ok" in dial.mode_line()


def test_broker_only_stopping_broker_fails_closed_after_the_grace(dial):
    dial.era.write_text("broker-only\n")
    b = dial.broker(respond=_post_stopping)
    t0 = time.monotonic()
    try:
        with pytest.raises(server._BrokerUnavailable, match="^broker-stopping$"):
            dial.run()
    finally:
        b.shutdown()
    took = time.monotonic() - t0
    assert server._BROKER_CONNECT_RETRY_S <= took < 3, took
    assert len(b.requests) > 1, "the grace retried the registration"
    assert dial.calls == [] and dial.keyring_calls == []
    assert "mode=closed reason=broker-stopping era=broker-only" in dial.mode_line()


def test_broker_only_registers_with_a_successor_that_appears_within_the_grace(
        dial, monkeypatch):
    """The stopping broker exits and a successor takes the socket: the dial
    rides it out in broker mode."""
    monkeypatch.setattr(server, "_BROKER_CONNECT_RETRY_S", 3.0)
    dial.era.write_text("broker-only\n")
    old = dial.broker(respond=_post_stopping)
    new = StubBroker(dial.admin, bind_and_activate=False)

    def hand_over():
        time.sleep(0.3)
        old.shutdown()
        old.server_close()
        os.unlink(dial.admin)
        time.sleep(0.2)
        new.server_bind()
        new.server_activate()
        new.serve()

    t = threading.Thread(target=hand_over, daemon=True)
    t.start()
    try:
        rc, _ = dial.run()
    finally:
        t.join(5)
        new.shutdown()
    assert rc == 0
    assert dial.fields()[0] == "broker-v1" and dial.fields()[3] == "TOKEN-1"
    assert [(m, p) for m, p, _ in new.requests] == [
        ("POST", "/admin/runs"), ("DELETE", f"/admin/runs/{REPORT_ID}")]
    assert "mode=broker reason=broker-present era=broker-only" in dial.mode_line()


# --- every attempt reads its own era (F1) ------------------------------------------
#
# An rc=255 re-dial is a new attempt, possibly much later (it waits for sshd
# first). The era is deploy state and can move in that wait: nixos-B flips
# `legacy-ok` to `broker-only`. An attempt made under `broker-only` must never
# ship the 8 legacy keys, so the host-side mode is decided per attempt, and
# the dial line names that attempt's era.

def _mode_lines(dial):
    return [r.getMessage() for r in dial.caplog.records if " mode=" in r.getMessage()]


def _flip_to_broker_only_while_waiting(dial, monkeypatch, guest_after):
    def wait(*a, **k):
        dial.era.write_text("broker-only\n")
        dial.guest = guest_after
    monkeypatch.setattr(server, "_wait_for_sshd", wait)


def test_a_broker_attempts_retry_rereads_the_era(dial, monkeypatch):
    """Attempt 1: legacy-ok, broker. rc=255; meanwhile the era becomes
    broker-only and the restarted guest answers pre-broker. Attempt 2 is
    closed — before this fix it took legacy and shipped the keys."""
    dial.era.write_text("legacy-ok\n")
    dial.rc = [255, 0]
    _flip_to_broker_only_while_waiting(dial, monkeypatch, "")
    b = dial.broker()
    try:
        with pytest.raises(server._BrokerUnavailable, match="^guest-pre-broker$"):
            dial.run()
    finally:
        b.shutdown()
    assert len(dial.calls) == 1, "no second dial"
    assert not any(v in dial.calls[0][1] for v in KEY_ENV.values())
    lines = _mode_lines(dial)
    assert "mode=broker reason=broker-present era=legacy-ok" in lines[0], lines
    assert "mode=closed reason=guest-pre-broker era=broker-only" in lines[1], lines


def test_a_legacy_attempts_retry_rereads_the_era(dial, monkeypatch):
    """Attempt 1: legacy-ok, no broker, legacy. rc=255; the era becomes
    broker-only. Attempt 2 is the era's verdict (closed), not legacy again."""
    dial.era.write_text("legacy-ok\n")
    dial.rc = [255, 0]
    _flip_to_broker_only_while_waiting(dial, monkeypatch, "")
    with pytest.raises(server._BrokerUnavailable, match="^broker-absent$"):
        dial.run()
    assert len(dial.calls) == 1, "no second dial"
    lines = _mode_lines(dial)
    assert "mode=legacy reason=no-broker era=legacy-ok" in lines[0], lines
    assert "mode=closed reason=broker-absent era=broker-only" in lines[1], lines


def test_a_retry_reads_a_broker_that_came_up_in_the_wait(dial, monkeypatch):
    """The other direction, also from the per-attempt read: attempt 1 is
    legacy (no broker), attempt 2 finds a listener and registers."""
    dial.era.write_text("legacy-ok\n")
    dial.rc = [255, 0]
    brokers = []
    monkeypatch.setattr(server, "_wait_for_sshd",
                        lambda *a, **k: brokers.append(dial.broker()))
    try:
        rc, _ = dial.run()
    finally:
        for b in brokers:
            b.shutdown()
    assert rc == 0 and len(dial.calls) == 2
    assert len(dial.fields(0)) == 11 and dial.fields(1)[0] == "broker-v1"
    lines = _mode_lines(dial)
    assert "mode=legacy reason=no-broker" in lines[0] and "mode=broker" in lines[1], lines


# --- the guest scripts leave no prompt file behind (F5 class) ----------------------
#
# Both inline guest scripts used to write the prompt to $HOME/research-prompt.*,
# set `trap 'rm -f "$TMP"' EXIT`, then `exec run-agent.sh`. exec replaces the
# shell, so the trap never ran: every call left the user's prompt on the
# guest's disk. Run each script for real in bash, /workspace relocated.

def _run_guest_script(tmp_path, script_src, fields):
    ws = tmp_path / "workspace"
    (ws / "scripts").mkdir(parents=True)
    (ws / "scripts" / ".guest-protocol").write_text("broker-v1\n")
    home = tmp_path / "home"
    home.mkdir()
    seen = tmp_path / "seen"
    agent = ws / "scripts" / "run-agent.sh"
    # Reads its prompt exactly as every run-agent.sh generation does: one cat.
    agent.write_text('#!/bin/sh\ncat "$2" >"$SEEN"\n')
    agent.chmod(0o755)
    script = script_src.replace("/workspace/", f"{ws}/")
    assert script != script_src
    payload = "".join(f + "\0" for f in fields)
    r = subprocess.run(["bash", "-c", script, "bash", REPORT_ID], input=payload,
                       capture_output=True, text=True, timeout=30,
                       env={"PATH": os.environ["PATH"], "HOME": str(home),
                            "SEEN": str(seen)})
    return r, home, seen


@pytest.mark.parametrize("protocol", ["legacy", "broker-v1"])
def test_the_guest_script_hands_over_the_prompt_and_leaves_no_file(tmp_path, protocol):
    prompt = "a prompt with 'quotes', $dollars and\nnewlines"
    if protocol == "legacy":
        script = server._GUEST_SCRIPT_LEGACY
        fields = ["claude", "", *KEY_ENV.values(), prompt]
    else:
        script = server._GUEST_SCRIPT_BROKER
        fields = ["broker-v1", "claude", "", "TOKEN", prompt]
    r, home, seen = _run_guest_script(tmp_path, script, fields)
    assert r.returncode == 0, r.stderr
    assert seen.read_text() == prompt
    assert sorted(os.listdir(home)) == [], "the prompt was left on the guest's disk"


# --- one decision per attempt, from fresh state (F1 root cause) --------------------
#
# Twice the permission to ship the 8 keys was decided from an era read made
# long before they left: once per dial (F1), then once per attempt, ahead of a
# guest probe (up to 60 s) and a registration (up to 255 s). `_decide_attempt`
# now re-reads the era after the probe and the registration; if it moved, the
# attempt is decided again from the fresh state, and the dial line names the
# era of the FINAL decision. Secrets are read only after that, for that mode.

def _closed_after_redecide(dial, reason, era="broker-only"):
    assert dial.calls == [], "nothing may be dialled"
    assert f"mode=closed reason={reason} era={era}" in dial.mode_line()
    assert any("egress redecide" in r.getMessage() for r in dial.caplog.records)


@pytest.mark.parametrize("cause", ["io", "stopping", "unreachable"])
def test_the_era_flipping_during_registration_ships_no_key(dial, monkeypatch, cause):
    """The verifier's repro: legacy-ok when the attempt began, broker-only by
    the time registration fails not-serving."""
    dial.era.write_text("legacy-ok\n")

    def register(*a, **k):
        dial.era.write_text("broker-only\n")
        raise server._BrokerUnavailable(cause)

    monkeypatch.setattr(server, "_broker_register", register)
    monkeypatch.setattr(server, "_broker_register_within_grace", register)
    b = dial.broker()
    try:
        with pytest.raises(server._BrokerUnavailable, match="^broker-stopping$"):
            dial.run()
    finally:
        b.shutdown()
    _closed_after_redecide(dial, "broker-stopping")


def test_the_era_flipping_during_the_guest_probe_ships_no_key(dial, monkeypatch):
    """legacy-ok at the top of the attempt; the probe answers pre-broker after
    the era became broker-only."""
    dial.era.write_text("legacy-ok\n")

    def probe(ssh_base):
        dial.era.write_text("broker-only\n")
        return "pre-broker"

    monkeypatch.setattr(server, "_guest_protocol", probe)
    b = dial.broker()
    try:
        with pytest.raises(server._BrokerUnavailable, match="^guest-pre-broker$"):
            dial.run()
    finally:
        b.shutdown()
    _closed_after_redecide(dial, "guest-pre-broker")


def test_the_era_flipping_after_a_plain_legacy_pick_ships_no_key(dial, monkeypatch):
    """No broker: `_egress_mode` picks legacy, and the era moves after it
    was read (inside the socket check, the last thing it does)."""
    dial.era.write_text("legacy-ok\n")

    def reachable(path):
        dial.era.write_text("broker-only\n")
        return False

    monkeypatch.setattr(server, "_broker_reachable", reachable)
    with pytest.raises(server._BrokerUnavailable, match="^broker-absent$"):
        dial.run()
    _closed_after_redecide(dial, "broker-absent")


def test_an_unrecognised_era_at_the_gate_ships_no_key(dial, monkeypatch):
    dial.era.write_text("legacy-ok\n")

    def probe(ssh_base):
        dial.era.write_text("legacy-ok broker-only\n")
        return "pre-broker"

    monkeypatch.setattr(server, "_guest_protocol", probe)
    b = dial.broker()
    try:
        with pytest.raises(server._BrokerUnavailable, match="^era-unrecognised$"):
            dial.run()
    finally:
        b.shutdown()
    _closed_after_redecide(dial, "era-unrecognised", era="unrecognised")


def test_a_legacy_dial_names_the_era_the_gate_read(dial):
    """absent → legacy: the line carries the era of the final decision."""
    rc, _ = dial.run()
    assert rc == 0 and len(dial.fields()) == 11
    assert "mode=legacy reason=no-broker era=absent" in dial.mode_line()


def test_an_era_flip_at_decision_time_is_redecided_and_served_by_the_broker(
        dial, monkeypatch):
    """nixos-B flips the era while an attempt is being decided: legacy-ok and
    no broker when it began, broker-only with a serving broker by the end.
    The attempt is decided again and dialled in broker mode — not failed
    (round-3 finding: the gate used to close with `era-changed`)."""
    dial.era.write_text("legacy-ok\n")
    b = dial.broker()
    real = server._broker_reachable
    first = []

    def reachable(path):
        if not first:
            first.append(1)
            dial.era.write_text("broker-only\n")
            return False  # this read: not serving yet, so legacy/no-broker
        return real(path)

    monkeypatch.setattr(server, "_broker_reachable", reachable)
    try:
        rc, _ = dial.run()
    finally:
        b.shutdown()
    assert rc == 0 and len(dial.calls) == 1
    assert dial.fields()[0] == "broker-v1"
    assert not any(v in dial.calls[0][1] for v in KEY_ENV.values())
    assert "mode=broker reason=broker-present era=broker-only" in dial.mode_line()
    assert any("egress redecide" in r.getMessage() and "legacy-ok->broker-only"
               in r.getMessage() for r in dial.caplog.records)


def test_an_era_that_keeps_moving_closes_after_the_bound(dial, monkeypatch):
    """Re-decision is bounded: an era that changes on every read ends the
    attempt `era-changed`, with nothing dialled."""
    flips = []

    def reachable(path):
        flips.append(1)
        if dial.era.exists():
            dial.era.unlink()
        else:
            dial.era.write_text("legacy-ok\n")
        return False

    monkeypatch.setattr(server, "_broker_reachable", reachable)
    with pytest.raises(server._BrokerUnavailable, match="^era-changed$"):
        dial.run()
    assert dial.calls == []
    assert len(flips) == server._DECIDE_ROUNDS
    assert "mode=closed reason=era-changed" in dial.mode_line()


class _Reads:
    """Every secret read the dial could make, recorded."""

    def __init__(self, dial, monkeypatch):
        self.names = []
        real_resolve, real_codex = server._resolve_secret, server._load_codex_auth_json

        def resolve(name):
            self.names.append(name)
            return real_resolve(name)

        def codex():
            self.names.append("codex-auth-json")
            return real_codex()

        monkeypatch.setattr(server, "_resolve_secret", resolve)
        monkeypatch.setattr(server, "_load_codex_auth_json", codex)
        watched = set(KEY_ENV) | {"CLAUDE_CODE_OAUTH_TOKEN"}
        outer = self

        class Env(dict):
            def get(self, k, default=None):
                if k in watched:
                    outer.names.append(k)
                return super().get(k, default)

            def __getitem__(self, k):
                if k in watched:
                    outer.names.append(k)
                return super().__getitem__(k)

        monkeypatch.setattr(os, "environ", Env(os.environ))
        self.keyring = dial.keyring_calls


@pytest.mark.parametrize("case", [
    "broker-only-no-socket", "broker-only-pre-broker-guest", "broker-only-stopping",
    "transition-registration-refused", "unrecognised-era", "legacy-no-keys",
    "redecided-to-closed",
])
def test_a_closed_attempt_reads_no_secret(dial, monkeypatch, case):
    """Round-3 finding: provider auth (which can reach the keyring) was read
    before the legacy gate, so a dial the gate then closed had touched it.
    Secrets are read only for the FINAL mode: closed reads nothing (except,
    for `legacy-no-keys`, the empty legacy env names that make it closed)."""
    broker = None
    if case == "broker-only-no-socket":
        dial.era.write_text("broker-only\n")
    elif case == "broker-only-pre-broker-guest":
        dial.era.write_text("broker-only\n")
        dial.guest = ""
        broker = dial.broker()
    elif case == "broker-only-stopping":
        dial.era.write_text("broker-only\n")
        broker = dial.broker(respond=_post_stopping)
    elif case == "transition-registration-refused":
        dial.era.write_text("legacy-ok\n")
        broker = dial.broker(status=500)
    elif case == "unrecognised-era":
        dial.era.write_text("LEGACY-OK\n")
    elif case == "legacy-no-keys":
        for name in KEY_ENV:
            monkeypatch.delenv(name)
    elif case == "redecided-to-closed":
        dial.era.write_text("legacy-ok\n")

        def reachable(path):
            dial.era.write_text("broker-only\n")
            return False

        monkeypatch.setattr(server, "_broker_reachable", reachable)
    reads = _Reads(dial, monkeypatch)
    try:
        with pytest.raises(server._BrokerUnavailable):
            dial.run()
    finally:
        if broker:
            broker.shutdown()
    assert dial.calls == []
    assert reads.keyring == []
    allowed = set(KEY_ENV) if case == "legacy-no-keys" else set()
    assert set(reads.names) <= allowed, reads.names


def test_a_broker_attempt_reads_provider_auth_and_no_legacy_key(dial, monkeypatch):
    dial.era.write_text("legacy-ok\n")
    b = dial.broker()
    reads = _Reads(dial, monkeypatch)
    try:
        assert dial.run()[0] == 0
    finally:
        b.shutdown()
    assert "claude-token" in reads.names
    assert not set(reads.names) & set(KEY_ENV), reads.names


# --- the single exit for secrets, enforced on the source ----------------------------

_SECRET_SYMBOLS = {
    # symbol: the only top-level functions that may reference it
    "_SECRET_ENV": {"_resolve_secret", "_attempt_payload"},
    "SECRETS_CACHE": {"_secrets"},
    "_secrets": {"_direct_exa"},
    "_resolve_secret": {"_secrets", "_attempt_payload"},
    "_keyring_lookup": {"_resolve_secret"},
    "_keyring_env": {"_keyring_lookup"},
    "_load_claude_credentials_token": {"_resolve_secret"},
    "_load_codex_auth_json": {"_secrets", "_attempt_payload"},
    # The builder returns the keys: only the one decision point may call it.
    "_attempt_payload": {"_decide_attempt"},
}
# Functions that may read os.environ with a non-constant key (they resolve a
# name they were handed, or copy the environment for a child process).
_ENVIRON_FREE = {"_resolve_secret", "_attempt_payload", "_keyring_env"}


def _secret_guard_violations(src: str) -> list[str]:
    import ast
    tree = ast.parse(src)
    owner: dict[int, str] = {}
    for top in tree.body:
        if isinstance(top, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            name = top.name
        else:
            # Module scope may touch a secret symbol only in its own
            # definition: `X = derive(_SECRET_ENV)` up here is a second door.
            targets = (top.targets if isinstance(top, ast.Assign) else
                       [top.target] if isinstance(top, ast.AnnAssign) else [])
            defined = [t.id for t in targets if isinstance(t, ast.Name)
                       and t.id in _SECRET_SYMBOLS]
            name = f"<def {defined[0]}>" if defined else "<module>"
        for n in ast.walk(top):
            owner[id(n)] = name
    key_names = set(KEY_ENV)
    bad = []
    for n in ast.walk(tree):
        where = owner.get(id(n), "<module>")
        # 1. secret-bearing symbols, referenced only by their allowed users
        sym = n.id if isinstance(n, ast.Name) else (
            n.attr if isinstance(n, ast.Attribute) else None)
        if sym in _SECRET_SYMBOLS and where not in _SECRET_SYMBOLS[sym] | {f"<def {sym}>"}:
            bad.append(f"{sym} used in {where}")
        # 2. a legacy key's env NAME as a literal: only in the _SECRET_ENV table
        if isinstance(n, ast.Constant) and n.value in key_names:
            bad.append(f"key name {n.value!r} spelled out in {where}")
        # 3. os.environ: a constant, non-key name everywhere but the resolvers
        if (isinstance(n, ast.Attribute) and n.attr == "environ"
                and getattr(n.value, "id", None) == "os" and where not in _ENVIRON_FREE):
            bad.append(f"os.environ in {where}")  # cleared below if it is a plain get
        if isinstance(n, ast.Attribute) and n.attr in ("getenv", "environb"):
            bad.append(f"os.{n.attr} in {where}")
        if isinstance(n, ast.ImportFrom) and n.module == "os":
            bad.append(f"from os import ... in {where}")
    # Plain `os.environ.get("<CONST>", ...)` / `os.environ["<CONST>"]` with a
    # non-key constant are configuration reads; allow exactly those.
    for n in ast.walk(tree):
        where = owner.get(id(n), "<module>")
        env = None
        if (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                and n.func.attr == "get" and n.args):
            env, arg = n.func.value, n.args[0]
        elif isinstance(n, ast.Subscript):
            env, arg = n.value, n.slice
        if (env is not None and isinstance(env, ast.Attribute) and env.attr == "environ"
                and getattr(env.value, "id", None) == "os"
                and isinstance(arg, ast.Constant) and isinstance(arg.value, str)
                and arg.value not in key_names and f"os.environ in {where}" in bad):
            bad.remove(f"os.environ in {where}")
    # The _SECRET_ENV literal is the one place the names are spelled out.
    for n in tree.body:
        if isinstance(n, ast.Assign) and any(getattr(t, "id", None) == "_SECRET_ENV"
                                             for t in n.targets):
            for c in ast.walk(n.value):
                if isinstance(c, ast.Constant) and c.value in key_names:
                    bad.remove(f"key name {c.value!r} spelled out in <def _SECRET_ENV>")
    return bad


def test_secrets_reach_a_dial_only_through_the_payload_builder():
    """Round-3 finding: the old guard only caught direct `_legacy_keys()`
    calls, so rebuilding the keys from os.environ or `_secrets()` anywhere
    else stayed green. Every secret source has a closed set of users, the key
    names are spelled out only in `_SECRET_ENV`, and os.environ is read with
    a constant, non-key name everywhere except the resolvers."""
    assert _secret_guard_violations(Path(server.__file__).read_text()) == []


@pytest.mark.parametrize("injected", [
    'k = {v: os.environ.get(v) for v in ("EXA_API_KEY", "TAVILY_API_KEY")}',
    'k = {n: v for n, v in os.environ.items() if n.endswith("_KEY")}',
    'k = dict(os.environ)',
    'k = _secrets()',
    'k = [_resolve_secret(n) for n in ("exa-api-key",)]',
    'k = {v: os.environ.get(v) for v in _SECRET_ENV.values()}',
    'k = os.getenv("EXA" + "_API_KEY")',
    'MODULE:_LEGACY = {k: v for k, v in _SECRET_ENV.items() if k != "claude-token"}',
    'k = _attempt_payload("legacy", "", provider, "x")',
])
def test_the_secret_guard_catches_a_key_built_elsewhere(injected):
    """Mutation proof for the guard itself: each line, injected into the dial
    function (or at module scope), is a way to put a key into a dial without
    the builder."""
    src = Path(server.__file__).read_text()
    if injected.startswith("MODULE:"):
        mutated = src + "\n" + injected[len("MODULE:"):] + "\n"
    else:
        anchor = "    if provider not in (\"claude\", \"codex\"):\n        raise ValueError"
        assert src.count(anchor) == 1
        mutated = src.replace(anchor, f"    {injected}\n{anchor}")
    assert _secret_guard_violations(mutated), injected


# --- a registration is never left behind (round 6) ----------------------------------

class _PayloadBoom(RuntimeError):
    pass


def _payload_boom(*_a, **_k):
    raise _PayloadBoom("payload-boom detail that must not surface")


def test_a_payload_failure_after_registration_deregisters(dial, monkeypatch, tmp_path):
    """The payload is built after the broker issued a token. If building it
    raises (here: the secret resolver fails unexpectedly), the run must still
    be deregistered — not held at the broker for its TTL — and the error must
    propagate unchanged."""
    monkeypatch.setattr(server, "_resolve_secret", _payload_boom)
    dial.era.write_text("legacy-ok\n")
    b = dial.broker()
    try:
        with pytest.raises(_PayloadBoom):
            dial.run()
    finally:
        b.shutdown()
    assert dial.calls == [], "nothing dialled"
    assert [(m, p) for m, p, _ in b.requests] == [
        ("POST", "/admin/runs"), ("DELETE", f"/admin/runs/{REPORT_ID}")]


@pytest.mark.parametrize("ends", ["closed", "legacy"])
def test_a_registration_discarded_by_a_redecision_is_deregistered(dial, monkeypatch, ends):
    """Registration succeeds, then the era moves before the attempt is final:
    the attempt is decided again, and the token it no longer uses must be
    deregistered — exactly once — whatever the re-decision ends in."""
    dial.era.write_text("legacy-ok\n")
    real = server._broker_register

    def register(*a, **k):
        token = real(*a, **k)
        if ends == "closed":
            dial.era.write_text("LEGACY-OK\n")  # unrecognised: closed
        else:
            dial.era.unlink()  # absent; the restarted guest is pre-broker
            dial.guest = ""
        return token

    monkeypatch.setattr(server, "_broker_register", register)
    b = dial.broker()
    try:
        if ends == "closed":
            with pytest.raises(server._BrokerUnavailable, match="^era-unrecognised$"):
                dial.run()
        else:
            assert dial.run()[0] == 0
    finally:
        b.shutdown()
    assert [(m, p) for m, p, _ in b.requests] == [
        ("POST", "/admin/runs"), ("DELETE", f"/admin/runs/{REPORT_ID}")]
    if ends == "legacy":
        assert len(dial.calls) == 1 and len(dial.fields()) == 11
    else:
        assert dial.calls == []


def test_research_reports_a_payload_failure_opaquely_and_deregisters(dial, monkeypatch,
                                                                    tmp_path):
    """The same failure seen from the tool: the opaque invocation error, no
    exception text, and the broker run already released."""
    monkeypatch.setattr(server, "_resolve_secret", _payload_boom)
    monkeypatch.setattr(server, "REPORTS_DIR", tmp_path / "reports")
    (tmp_path / "reports").mkdir()

    class _Lock:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(server, "_vm_lock", lambda *a, **k: _Lock())
    monkeypatch.setattr(server, "_scanner_health_gate", lambda: (True, ""))
    monkeypatch.setattr(server, "_log_agent_failure", lambda *a, **k: None)
    dial.era.write_text("legacy-ok\n")
    b = dial.broker()
    try:
        out = server.research("a question", depth="normal")
    finally:
        b.shutdown()
    assert out["status"] == "error" and out["error"] == "agent invocation failed", out
    assert "payload-boom" not in json.dumps(out).lower()
    posts = [p for m, p, _ in b.requests if m == "POST"]
    deletes = [p for m, p, _ in b.requests if m == "DELETE"]
    assert posts and len(deletes) == len(posts), b.requests
