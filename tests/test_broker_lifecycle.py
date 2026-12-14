"""The real broker process: socket activation, reload handover, SIGTERM stop.

Runs broker/server.py exactly as systemd does (`python3 -I -B server.py`,
listeners inherited as fds 3.. named by $LISTEN_FDNAMES, keys from
$CREDENTIALS_DIRECTORY, state in $STATE_DIRECTORY) and checks:
  * fds are mapped by name, not order (admin first, as systemd sends them);
  * a drain finishes an in-flight scraper call before exiting 0;
  * a code-change SIGHUP hands over: a connection made while the old
    process drains is served by the next, which loads the runs, so the old
    token keeps working; under store-pinned code "changed" means the stable
    link no longer names the src the process was started from;
  * SIGTERM is a stop: registered runs are served out first.
Hermetic: the scraper is a local stub; no keyed route is called.
"""
from __future__ import annotations

import http.client
import http.server
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
RUN_ID = "c" * 32

LAUNCHER = r"""
import fcntl, os, sys
vm, admin = int(os.environ.pop("T_VM_FD")), int(os.environ.pop("T_ADMIN_FD"))
# Park both above 4 first: a plain dup() takes the lowest free fd, which is
# 3, and the dup2 onto 3 below would then clobber the parked vm listener.
hi_vm = fcntl.fcntl(vm, fcntl.F_DUPFD, 10)
hi_admin = fcntl.fcntl(admin, fcntl.F_DUPFD, 10)
os.dup2(hi_admin, 3); os.dup2(hi_vm, 4)
for fd in (vm, admin, hi_vm, hi_admin):
    if fd not in (3, 4):
        os.close(fd)
os.set_inheritable(3, True); os.set_inheritable(4, True)
os.environ["LISTEN_PID"] = str(os.getpid())
os.environ["LISTEN_FDS"] = "2"
os.environ["LISTEN_FDNAMES"] = "admin:vm"
os.execv(sys.executable, [sys.executable, "-I", "-B", sys.argv[1]])
"""


class SlowScraper(http.server.ThreadingHTTPServer):
    def __init__(self, delay):
        self.hits = []
        self.health_gets = 0

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(h):
                # Every registration reads the capability (§12.4): 404 is
                # "unknown", which admits the run.
                self.health_gets += 1
                h.send_response(404)
                h.send_header("Content-Length", "0")
                h.end_headers()

            def do_POST(h):
                n = int(h.headers.get("Content-Length", "0"))
                body = json.loads(h.rfile.read(n))
                self.hits.append(body["url"])
                time.sleep(delay)
                url = body["url"]
                data = json.dumps({"status": "ok", "requested_url": url, "final_url": url,
                                   "http_status": 200, "title": "t", "html": "", "text": "",
                                   "links": ["https://next.example/page"]}).encode()
                h.send_response(200)
                h.send_header("Content-Length", str(len(data)))
                h.end_headers()
                h.wfile.write(data)

            def log_message(h, *a):
                pass

        super().__init__(("127.0.0.1", 0), H)
        threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.02},
                         daemon=True).start()


def _unix(path):
    class C(http.client.HTTPConnection):
        def connect(self):
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            # Overriding connect() drops HTTPConnection's own timeout handling.
            # The rig holds the listener, so once the broker exits a connect
            # still succeeds into the backlog and the read would block forever:
            # a regression must fail, not hang the run.
            self.sock.settimeout(self.timeout)
            self.sock.connect(path)
    return C("localhost", timeout=20)


class Rig:
    """A copy of the broker code wired to a stub scraper, plus the two
    listeners systemd would hold. `start()` is one socket activation."""

    def __init__(self, tmp_path, delay, config=None):
        self.scraper = SlowScraper(delay=delay)
        # The broker reads its scraper base from config; point a copy of the
        # code at the stub (config is code, not env, by design).
        self.code = code = tmp_path / "rb"
        (code / "broker").mkdir(parents=True)
        (code / "scraper").mkdir()
        for f in (REPO / "broker").glob("*.py"):
            text = f.read_text()
            if f.name == "config.py":
                text = text.replace('SCRAPER_BASE = "http://127.0.0.1:8123"',
                                    f'SCRAPER_BASE = "http://127.0.0.1:{self.scraper.server_port}"')
                text = text.replace('SCRAPER_TOKEN_FILE = "/var/lib/scraper-bearer/token"',
                                    f'SCRAPER_TOKEN_FILE = "{tmp_path / "bearer"}"')
                for name, value in (config or {}).items():
                    line = next(ln for ln in text.splitlines() if ln.startswith(f"{name} = "))
                    text = text.replace(line, f"{name} = {value!r}")
            (code / "broker" / f.name).write_text(text)
        for name in ("digest.py", "urlpolicy.py"):  # the scraper/ modules it imports
            (code / "scraper" / name).write_text((REPO / "scraper" / name).read_text())
        (tmp_path / "bearer").write_text("bearer\n")
        self.creds = tmp_path / "creds"
        self.creds.mkdir()
        (self.creds / "exa-api-key").write_text("FAKE-exa-KEY\n")
        self.state = tmp_path / "state"
        self.state.mkdir()
        self.vm = socket.create_server(("127.0.0.1", 0), backlog=16)
        self.admin_path = str(tmp_path / "admin.sock")
        self.admin = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.admin.bind(self.admin_path)
        self.admin.listen(16)
        self.port = self.vm.getsockname()[1]
        self.procs = []

    def start(self, root=None):
        """`root`: start as the store-pinned unit does — RESEARCH_BROKER_CODE_ROOT
        names the src this process was started from, RESEARCH_BROKER_CODE_LINK
        the stable path the switch re-points (§12.2). The code itself still
        runs from `self.code`, as production runs it from the /run/rb binds,
        so the identity can never be read off the running tree's path."""
        env = {"PATH": os.environ.get("PATH", ""), "CREDENTIALS_DIRECTORY": str(self.creds),
               "STATE_DIRECTORY": str(self.state), "T_VM_FD": str(self.vm.fileno()),
               "T_ADMIN_FD": str(self.admin.fileno())}
        if root is not None:
            env["RESEARCH_BROKER_CODE_ROOT"] = str(root)
            env["RESEARCH_BROKER_CODE_LINK"] = str(self.link)
        p = subprocess.Popen(
            [sys.executable, "-c", LAUNCHER, str(self.code / "broker" / "server.py")],
            env=env, pass_fds=(self.vm.fileno(), self.admin.fileno()),
            stderr=subprocess.PIPE, text=True)
        self.procs.append(p)
        return p

    def admin_call(self, method, path, body=None):
        c = _unix(self.admin_path)
        c.request(method, path, json.dumps(body) if body is not None else None,
                  {"Content-Type": "application/json"})
        r = c.getresponse()
        return r.status, json.loads(r.read())

    def register(self):
        status, reply = self.admin_call("POST", "/admin/runs", {
            "run_id": RUN_ID, "depth": "normal", "provider": "claude",
            "prompt_urls": ["https://start.example/"], "ttl_s": 600})
        assert status == 200, reply
        return reply["token"]

    def connect(self):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        c.connect()
        return c

    def post(self, path, body, token, conn=None):
        c = conn or http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        c.request("POST", path, json.dumps(body), {"Authorization": f"Bearer {token}",
                                                   "Content-Type": "application/json"})
        r = c.getresponse()
        return r.status, json.loads(r.read())

    def wait_for_hit(self, alive):
        deadline = time.monotonic() + 10
        while not self.scraper.hits and time.monotonic() < deadline and alive():
            time.sleep(0.02)
        assert self.scraper.hits

    @property
    def link(self):
        return self.code.parent / "etc-research-broker-code"

    def pin(self, name):
        """What a pin bump's switch does: a new src store path, and the
        stable link re-pointed at it (atomically, as /etc is)."""
        src = self.code.parent / "store" / name
        src.mkdir(parents=True, exist_ok=True)
        tmp = self.link.with_name(self.link.name + ".tmp")
        tmp.symlink_to(src)
        tmp.replace(self.link)
        return src

    def change_code(self):
        """What a pull does: a real change to a file the digest covers."""
        cfg = self.code / "broker" / "config.py"
        cfg.write_text(cfg.read_text() + "\n# pulled\n")

    def close(self):
        for p in self.procs:
            if p.poll() is None:
                p.kill()
                p.wait(5)
        self.scraper.shutdown()


@pytest.fixture
def rig(tmp_path):
    r = Rig(tmp_path, delay=1.5)
    yield r
    r.close()


def test_socket_activation_reload_hands_over_to_the_next_process(rig):
    """A code-change SIGHUP is the handover: in-flight work finishes, a
    connection made during the drain queues on the held socket, and the next
    process serves it with the old process's registry."""
    state = rig.state
    p1 = rig.start()
    token = rig.register()

    results = {}
    t = threading.Thread(target=lambda: results.update(
        first=rig.post("/v1/scraper/render", {"url": "https://start.example/"}, token)))
    t.start()
    rig.wait_for_hit(t.is_alive)
    rig.change_code()
    p1.send_signal(signal.SIGHUP)  # mid-flight
    time.sleep(0.2)
    # Made during the drain, here, before the first request finishes and
    # p1 exits: it queues on the held socket.
    conn = rig.connect()
    assert t.is_alive() and p1.poll() is None, "the drain ended before the connection was made"
    t2 = threading.Thread(target=lambda: results.update(
        queued=rig.post("/v1/scraper/render", {"url": "https://next.example/page"}, token,
                        conn=conn)))
    t2.start()
    t.join(10)
    assert results["first"][0] == 200, results
    assert p1.wait(10) == 0
    err1 = p1.stderr.read()
    assert "draining" in err1 and "state saved: 1 run(s)" in err1, err1
    assert (state / "runs.json").exists()
    assert t2.is_alive() and "queued" not in results, "the queued request was answered by p1"

    p2 = rig.start()  # what socket activation does on the queued connection
    t2.join(15)
    # Served by the new process, with the ledger from the old one
    # (next.example/page came from the first render's links[]).
    assert results["queued"][0] == 200, results
    rig.admin_call("DELETE", f"/admin/runs/{RUN_ID}")  # SIGTERM serves runs out
    p2.send_signal(signal.SIGTERM)
    assert p2.wait(10) == 0
    assert "state loaded: 1 run(s)" in p2.stderr.read()
    assert "FAKE-exa-KEY" not in err1


@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGHUP])
def test_a_drain_saves_state_once_after_the_in_flight_join(tmp_path, sig):
    """§12.2: the drain writes runs.json exactly once, after the join, when
    no request can change a run any more. So nothing is on disk while a
    request is in flight, and the one save carries what that request added
    (the render's links fed the ledger during the drain)."""
    rig = Rig(tmp_path, delay=1.5, config={"DRAIN_RUNS_BUDGET_S": 0.3})
    try:
        p1 = rig.start()
        token = rig.register()  # never deregistered: SIGTERM's serve-out drops it
        out = {}
        t = threading.Thread(target=lambda: out.update(reply=rig.post(
            "/v1/scraper/render", {"url": "https://start.example/"}, token)), daemon=True)
        t.start()
        rig.wait_for_hit(t.is_alive)
        if sig == signal.SIGHUP:
            rig.change_code()  # an unchanged-code SIGHUP is a no-op (§12.2)
        p1.send_signal(sig)
        time.sleep(0.6)
        saved = rig.state / "runs.json"
        assert t.is_alive(), "the in-flight request must still be running"
        assert not saved.exists(), "the drain saved state before its join"
        t.join(10)
        assert out["reply"][0] == 200, out
        assert p1.wait(10) == 0
        err = p1.stderr.read()
        assert err.count("state saved") == 1, err
        assert err.index("state saved: 1 run(s)") < err.index("drained, exiting"), err
        runs = json.loads(saved.read_text())["runs"]
        assert [r["run_id"] for r in runs] == [RUN_ID]
        assert "https://next.example/page" in runs[0]["ledger"], runs[0]["ledger"]
    finally:
        rig.close()


def test_a_broker_killed_before_its_final_save_restarts_with_no_runs(tmp_path):
    """The accepted cost of saving once (§12.2): a SIGKILL before the final
    save (TimeoutStopSec, an OOM kill) leaves no runs.json, so the successor
    starts empty and the run's token fails closed with 401."""
    rig = Rig(tmp_path, delay=8)  # in flight far longer than this test waits
    try:
        p1 = rig.start()
        token = rig.register()
        t = threading.Thread(target=lambda: _quietly(lambda: rig.post(
            "/v1/scraper/render", {"url": "https://start.example/"}, token)), daemon=True)
        t.start()
        rig.wait_for_hit(t.is_alive)
        rig.change_code()
        p1.send_signal(signal.SIGHUP)
        time.sleep(0.6)
        assert t.is_alive() and p1.poll() is None, "the drain must still be joining"
        p1.kill()  # what TimeoutStopSec does
        p1.wait(5)
        assert not (rig.state / "runs.json").exists()

        p2 = rig.start()
        status, reply = rig.post("/v1/scraper/render", {"url": "https://start.example/"}, token)
        assert status == 401, reply
        p2.send_signal(signal.SIGTERM)
        assert p2.wait(10) == 0
        assert "state loaded" not in p2.stderr.read()
    finally:
        rig.close()


def _quietly(fn):
    try:
        fn()
    except (http.client.HTTPException, OSError):
        pass  # killed mid-request, as at TimeoutStopSec


def test_a_terminal_stop_serves_registered_runs_out_before_exiting(rig):
    """SIGTERM is a stop, never a handover, and it must not orphan a run that
    is merely between calls.

    A registered run is idle most of its life — a 60 s browse session polls
    with 10 s waits — so joining in-flight REQUESTS says nothing about
    whether it still needs the broker. b16's T6b measured the consequence:
    the drain finished in 4.9 s, saved state for 2 runs, exited, and every
    later `browse_wait` got `broker unavailable (infra)` with ~55 s of the
    session still to go.

    `broker/server.py` stays on disk here on purpose. Under store-pinned
    code (§12.0) it always does — the running process's tree is an immutable
    store path — so the earlier "is server.py gone?" test for a terminal
    stop was always false and this drain never ran. A code change now
    arrives as SIGHUP (`reloadIfChanged`), so SIGTERM needs no such test.
    """
    p = rig.start()
    token = rig.register()
    assert (rig.code / "broker" / "server.py").exists()
    p.send_signal(signal.SIGTERM)

    time.sleep(0.5)
    status, reply = rig.post("/v1/scraper/render", {"url": "https://start.example/"}, token)
    assert status == 200, f"a registered run must keep being served: {reply}"
    assert p.poll() is None, "the drain must still be serving, not exited"

    # Arrivals must not be able to hold the drain open indefinitely.
    status, reply = rig.admin_call("POST", "/admin/runs", {
        "run_id": "d" * 32, "depth": "normal", "provider": "claude",
        "prompt_urls": ["https://start.example/"], "ttl_s": 600})
    assert (status, reply.get("error")) == (503, "stopping"), reply

    # Deregistering is what releases it — not a timeout.
    t0 = time.monotonic()
    status, _ = rig.admin_call("DELETE", f"/admin/runs/{RUN_ID}")
    assert status == 200
    p.wait(20)
    assert p.returncode == 0
    assert time.monotonic() - t0 < 15, "exit must follow deregistration, not the budget"
    err = p.stderr.read()
    assert "terminal stop: serving 1 registered run(s) out" in err, err
    assert "terminal stop: runs drained" in err and "DROPPING" not in err, err
    # Saved once, after the wait: the DELETE that released it is in it.
    assert err.count("state saved") == 1, err
    assert err.index("terminal stop: runs drained") < err.index("state saved: 0 run(s)"), err


def test_a_terminal_stop_past_its_budget_says_how_many_runs_it_dropped(tmp_path):
    """The bound is a bound: a run that outlives DRAIN_RUNS_BUDGET_S is
    dropped, and the drop is logged with its count — never left to be
    inferred from a user's later error (§12.6 G2⁻¹ watches for it)."""
    rig = Rig(tmp_path, delay=0.1, config={"DRAIN_RUNS_BUDGET_S": 1.0})
    try:
        p = rig.start()
        rig.register()  # and never deregistered
        p.send_signal(signal.SIGTERM)
        assert p.wait(15) == 0
        err = p.stderr.read()
        assert "terminal stop: DROPPING 1 run(s)" in err, err
        assert "runs drained" not in err, err
    finally:
        rig.close()


def test_a_stop_ends_service_not_authority_and_says_so(tmp_path):
    """A stop never revokes (DELETE and TTL do): a run left unserved at a
    terminal stop is saved, the log says it is kept, and a successor started
    within its TTL serves the same bearer. CodeRabbit #54 round 11 read the
    old `DROPPING` line as a revocation; the line now states the contract."""
    rig = Rig(tmp_path, delay=0.05, config={
        "STOP_BUDGET_S": 2.0, "STOP_REPLY_GRACE_S": 0.2, "DRAIN_RUNS_BUDGET_S": 0.5})
    try:
        p1 = rig.start()
        token = rig.register()
        p1.send_signal(signal.SIGTERM)
        assert p1.wait(15) == 0
        err = p1.stderr.read()
        assert "DROPPING 1 run(s) from service" in err, err
        assert "a stop does not revoke" in err, err
        assert "state saved: 1 run(s)" in err, err
        p2 = rig.start()
        status, _ = rig.post("/v1/scraper/render", {"url": "https://start.example/"}, token)
        assert status == 200
    finally:
        rig.close()


def test_a_reload_handover_does_not_wait_for_runs_the_successor_will_inherit(rig):
    """The handover must stay fast: on a code-change SIGHUP the state file is
    a handover and systemd queues the run's next call for the next process,
    so waiting out the registry would delay every code bump for no gain.
    This is the guard against the terminal drain leaking into reloads."""
    p = rig.start()
    rig.register()  # registered, and deliberately never deregistered
    rig.change_code()
    t0 = time.monotonic()
    p.send_signal(signal.SIGHUP)
    p.wait(20)
    assert p.returncode == 0
    assert time.monotonic() - t0 < 10, (
        "a drain with a successor must not wait for registered runs")
    err = p.stderr.read()
    assert "terminal stop" not in err, err
    assert "state saved: 1 run(s)" in err, err


def test_checkout_sighup_with_unchanged_code_keeps_the_same_process_serving(rig):
    """A broker run from a checkout (no stable link): an unchanged-digest
    SIGHUP is a no-op — no drain, no re-exec, no state write. Store-pinned
    units always hand over instead (next test)."""
    p = rig.start()
    token = rig.register()
    p.send_signal(signal.SIGHUP)
    time.sleep(1.0)  # a drain with nothing in flight exits well inside this
    assert p.poll() is None, "an unchanged-code SIGHUP must not drain"
    assert not (rig.state / "runs.json").exists(), "no state write on a no-op"
    # The same process, with its in-memory registry, still serves the run.
    status, reply = rig.post("/v1/scraper/render", {"url": "https://start.example/"}, token)
    assert status == 200, reply
    p.send_signal(signal.SIGHUP)  # repeated events stay no-ops
    time.sleep(0.5)
    assert p.poll() is None
    p.send_signal(signal.SIGTERM)  # SIGTERM always drains
    time.sleep(0.3)
    rig.admin_call("DELETE", f"/admin/runs/{RUN_ID}")  # ... and serves the run out
    assert p.wait(10) == 0
    err = p.stderr.read()
    assert err.count("code unchanged") == 2, err
    assert err.count("draining") == 1, err
    assert err.count("state saved") == 1 and "state saved: 0 run(s)" in err, err


def test_store_pinned_sighup_hands_over_even_when_the_pin_did_not_move(rig):
    """Under `reloadIfChanged` systemd sends SIGHUP only when the UNIT
    changed, and the successor is socket-activated from the NEW unit (its
    ExecStart, Environment, credentials). A unit change that leaves the src
    pin alone — a python/nixpkgs bump, an Environment, hardening or
    LoadCredential change, a credential reload trigger — used to be logged
    and ignored, so the old process kept its old configuration for ever
    (close-out review F2). Store-pinned, every SIGHUP is a handover."""
    (rig.creds / "exa-api-key").write_text("")  # not configured at start
    a = rig.pin("aaaa-source")
    p1 = rig.start(a)
    token = rig.register()
    (rig.creds / "exa-api-key").write_text("ROTATED-exa-KEY\n")  # the unit's new credential
    p1.send_signal(signal.SIGHUP)  # ExecReload, link still names our src
    try:
        assert p1.wait(10) == 0
    except subprocess.TimeoutExpired:
        raise AssertionError("a store-pinned SIGHUP must hand over: the old "
                             "process keeps its old unit's config") from None
    err1 = p1.stderr.read()
    assert "credentials=[]" in err1, err1
    assert f"signal {int(signal.SIGHUP)}: reload, handing over (code same)" in err1, err1
    assert "state saved: 1 run(s)" in err1 and "terminal stop" not in err1, err1

    p2 = rig.start(a)  # socket activation from the new unit
    status, reply = rig.post("/v1/scraper/render", {"url": "https://start.example/"}, token)
    assert status == 200, reply  # the run survived the handover
    rig.admin_call("DELETE", f"/admin/runs/{RUN_ID}")
    p2.send_signal(signal.SIGTERM)
    assert p2.wait(10) == 0
    err2 = p2.stderr.read()
    assert "credentials=['exa-api-key']" in err2, err2
    assert "ROTATED-exa-KEY" not in err1 + err2


def test_sighup_after_a_real_change_drains_and_the_next_process_has_the_new_code(rig):
    p1 = rig.start()
    token = rig.register()
    rig.change_code()
    p1.send_signal(signal.SIGHUP)
    assert p1.wait(10) == 0
    err1 = p1.stderr.read()
    assert "code changed" in err1 and "state saved: 1 run(s)" in err1, err1
    assert (rig.state / "runs.json").exists()

    p2 = rig.start()  # socket activation on the next connection
    status, reply = rig.admin_call("GET", "/admin/health")
    assert status == 200
    sys.path.insert(0, str(REPO))
    try:
        from broker.digest import code_digest
    finally:
        sys.path.remove(str(REPO))
    assert reply["code"] == code_digest(str(rig.code)), "the new process loaded the new code"
    status, reply = rig.post("/v1/scraper/render", {"url": "https://start.example/"}, token)
    assert status == 200, reply  # the run survived the reload
    rig.admin_call("DELETE", f"/admin/runs/{RUN_ID}")  # SIGTERM serves runs out
    p2.send_signal(signal.SIGTERM)
    assert p2.wait(10) == 0


def test_sighup_after_a_pin_bump_hands_over_to_the_new_store_path(rig):
    """§12.2 under store-pinned code: the running tree is an immutable store
    path, so its digest never changes and a digest self-check would answer
    "unchanged" to every reload — the broker would serve the old pin
    forever. The question is instead whether the stable link still names
    the src this process was started from."""
    a = rig.pin("aaaa-source")
    p1 = rig.start(a)
    token = rig.register()

    b = rig.pin("bbbb-source")  # the switch: new src, link re-pointed, then reload
    p1.send_signal(signal.SIGHUP)
    try:
        assert p1.wait(10) == 0
    except subprocess.TimeoutExpired:
        raise AssertionError("a SIGHUP after the link moved must hand over: "
                             "the old process is still serving the old pin") from None
    err1 = p1.stderr.read()
    assert f"signal {int(signal.SIGHUP)}: reload, handing over (code changed)" in err1, err1
    assert "state saved: 1 run(s)" in err1 and "terminal stop" not in err1, err1

    p2 = rig.start(b)  # socket activation, from the unit that names the new src
    status, reply = rig.admin_call("GET", "/admin/health")
    assert status == 200
    assert reply["code_root"] == os.path.realpath(b), reply
    status, reply = rig.post("/v1/scraper/render", {"url": "https://start.example/"}, token)
    assert status == 200, reply  # the run survived the handover
    rig.admin_call("DELETE", f"/admin/runs/{RUN_ID}")
    p2.send_signal(signal.SIGTERM)
    assert p2.wait(10) == 0


def test_sighup_with_the_link_gone_hands_over_rather_than_guess(rig):
    """An unresolvable link is not evidence the code is current: hand over
    (the successor starts from whatever the unit now names), as an
    unreadable tree always did."""
    p = rig.start(rig.pin("aaaa-source"))
    assert rig.admin_call("GET", "/admin/health")[0] == 200  # serving: handlers are up
    rig.link.unlink()
    p.send_signal(signal.SIGHUP)
    assert p.wait(10) == 0
    assert "reload, handing over (code changed)" in p.stderr.read()


def test_no_connection_is_kept_alive_after_its_reply(rig):
    """Every reply closes its connection (HTTP/1.0 semantics), so an idle
    keep-alive client never parks a handler thread the drain would join."""
    p = rig.start()
    c = socket.create_connection(("127.0.0.1", rig.port), timeout=5)
    try:
        c.sendall(b"GET /v1/health HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n\r\n")
        got = b""
        while chunk := c.recv(4096):  # b"" = the broker closed its side
            got += chunk
        assert got.startswith(b"HTTP/1.0 200"), got
    finally:
        c.close()
    p.send_signal(signal.SIGTERM)
    assert p.wait(10) == 0


@pytest.mark.parametrize("client", ["silent", "trickle"])
def test_drain_does_not_wait_for_a_client_that_never_finishes_its_request(rig, client):
    """§12.2 step 4 joins requests IN FLIGHT. A connection that has not sent
    a whole request is not one: waiting on it would let any VM process stall
    every reload — a silent one by the 15 s read timeout, one trickling a
    byte per 10 s indefinitely, until TimeoutStopSec SIGKILLs the drain and
    every genuinely in-flight request with it."""
    p = rig.start()
    c = socket.create_connection(("127.0.0.1", rig.port), timeout=30)
    stop = threading.Event()
    if client == "trickle":
        c.sendall(b"POST /v1/scraper/render HTTP/1.1\r\n")

        def trickle():
            while not stop.wait(10.0):
                try:
                    c.sendall(b"X")
                except OSError:
                    return
        threading.Thread(target=trickle, daemon=True).start()
    try:
        time.sleep(1.0)  # accepted: a handler thread is now reading it
        t0 = time.monotonic()
        p.send_signal(signal.SIGTERM)
        try:
            p.wait(30)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(5)
            raise AssertionError(f"drain held >30 s by a {client} client") from None
        took = time.monotonic() - t0
        assert p.returncode == 0
        assert took < 5, f"drain waited {took:.1f}s on a {client} client"
        err = p.stderr.read()
        assert "cut 1 connection(s)" in err and "drained, exiting" in err, err
        assert rig.scraper.hits == [], "a cut request must never be dispatched"
    finally:
        stop.set()
        c.close()


def test_admin_health_reports_location_independent_code_hash(rig, tmp_path):
    """`code` is the digest of what this process loaded (§12.2 step 4); the
    broker runs from /run/rb, an operator hashes the checkout: the value must
    not depend on where the tree is mounted."""
    sys.path.insert(0, str(REPO))
    try:
        from broker.digest import code_digest
    finally:
        sys.path.remove(str(REPO))
    p = rig.start()
    status, reply = rig.admin_call("GET", "/admin/health")
    assert status == 200
    assert reply["code"] == code_digest(str(rig.code))
    # The operator's comparison: the same implementation, run from the
    # checkout root, prints what the broker reports.
    cli = subprocess.run([sys.executable, "-m", "broker.digest"], cwd=rig.code,
                         capture_output=True, text=True, timeout=30)
    assert cli.returncode == 0, cli.stderr
    assert cli.stdout.strip() == reply["code"]
    # The same tree mounted elsewhere hashes the same.
    copy = tmp_path / "elsewhere"
    (copy / "broker").mkdir(parents=True)
    (copy / "scraper").mkdir()
    for f in (REPO / "broker").glob("*.py"):
        (copy / "broker" / f.name).write_bytes(f.read_bytes())
    for name in ("digest.py", "urlpolicy.py"):
        (copy / "scraper" / name).write_bytes((REPO / "scraper" / name).read_bytes())
    assert code_digest(str(copy)) == code_digest(str(REPO))
    p.send_signal(signal.SIGTERM)
    assert p.wait(10) == 0


def test_a_terminal_stop_with_every_wait_stalled_ends_by_its_deadline(tmp_path):
    """Round 4 (PR 54): the stop is bounded by ONE deadline the broker
    enforces, not by a sum of timeouts kept by hand. The run never
    deregisters, so the serve-out runs its full budget, and during it the
    run makes requests whose every wait stalls far past the deadline: four
    renders at the scraper, a fifth for their slot, an open at the scraper.
    The process still exits 0 by STOP_BUDGET_S, every
    request gets a clean `503 broker stopping` reply rather than a reset,
    and the state is saved once, after the join."""
    budget, grace = 4.0, 0.5
    rig = Rig(tmp_path, delay=60, config={
        "STOP_BUDGET_S": budget, "STOP_REPLY_GRACE_S": grace, "DRAIN_RUNS_BUDGET_S": 1.5,
        "SCRAPER_HEALTH_TIMEOUT_S": 60.0, "ROUTE_SLOT_WAIT_S": 60.0})
    try:
        p = rig.start()
        token = rig.register()  # never deregistered: the serve-out runs its budget
        # Serving. Health reads the scraper capability too (404: unknown).
        assert rig.admin_call("GET", "/admin/health")[0] == 200
        t0 = time.monotonic()
        p.send_signal(signal.SIGTERM)
        time.sleep(0.2)
        out = {}

        def call(name, path, body):
            try:
                out[name] = rig.post(path, body, token)
            except (http.client.HTTPException, OSError) as e:
                out[name] = e

        jobs = [(f"render{i}", "/v1/scraper/render", {"url": "https://start.example/"})
                for i in range(5)]
        jobs.append(("open", "/v1/scraper/session/open", {"url": "https://start.example/"}))
        threads = [threading.Thread(target=call, args=job, daemon=True) for job in jobs]
        for t in threads:
            t.start()
        settle = time.monotonic() + 1.0
        while len(rig.scraper.hits) < 5 and time.monotonic() < settle:
            time.sleep(0.02)
        # Four renders and the open at the scraper; the fifth render waits for
        # a slot. One /health read by the registration, one by health.
        assert len(rig.scraper.hits) == 5 and rig.scraper.health_gets == 2
        assert p.poll() is None, "the serve-out must still be serving"
        try:
            p.wait(budget + 10)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(5)
            raise AssertionError(f"stop took over {budget + 10}s: {p.stderr.read()!r}") from None
        took = time.monotonic() - t0
        for t in threads:
            t.join(5)
        err = p.stderr.read()
        assert p.returncode == 0, err
        assert took <= budget + 1.0, f"stop took {took:.1f}s against a {budget}s deadline: {err}"
        for name, _path, _body in jobs:
            reply = out.get(name)
            assert isinstance(reply, tuple) and reply[0] == 503, (name, reply, err)
            assert reply[1]["error"].startswith("broker stopping"), (name, reply)
        assert "terminal stop: DROPPING 1 run(s)" in err, err
        assert err.count("state saved") == 1, err
        assert err.index("DROPPING") < err.index("state saved: 1 run(s)") < err.index("drained, exiting")
        assert "abandon" not in err, err
    finally:
        rig.close()


def test_a_stalled_state_save_does_not_hold_the_stop_past_its_reserve(tmp_path):
    """Storage stalled in the drain's one state write (a write or fsync
    that hangs) must not hold the exit: the save is waited for no longer
    than STOP_RESERVE_S, which TimeoutStopSec covers. A scratch copy of the
    code stalls the save."""
    reserve, stall = 1.0, 4.0
    rig = Rig(tmp_path, delay=0.1, config={
        "STOP_BUDGET_S": 1.0, "STOP_REPLY_GRACE_S": 0.2, "DRAIN_RUNS_BUDGET_S": 0.5,
        "STOP_RESERVE_S": reserve})
    srv = rig.code / "broker" / "server.py"
    text = srv.read_text()
    anchor = "        fd, tmp = tempfile.mkstemp(dir=self.state_dir, prefix=\".runs.\")  # 0600\n"
    assert anchor in text
    srv.write_text(text.replace(anchor, f"        time.sleep({stall})\n" + anchor))
    try:
        p = rig.start()
        assert rig.admin_call("GET", "/admin/health")[0] == 200
        t0 = time.monotonic()
        p.send_signal(signal.SIGTERM)
        try:
            p.wait(stall + 10)
        except subprocess.TimeoutExpired:
            p.kill()
            raise
        took = time.monotonic() - t0
        err = p.stderr.read()
        assert p.returncode == 1, err       # the state may be lost: a failed stop
        assert took <= reserve + 1.0, f"stop took {took:.1f}s against a {reserve}s reserve: {err}"
        assert "state save not finished by its deadline" in err, err
    finally:
        rig.close()


def test_a_reload_whose_state_save_fails_exits_non_zero(tmp_path):
    """Arch 20 (review round 8). The handover is the one save; when it fails
    the successor starts without the runs, so the exit says so and systemd
    records the unit failed, instead of a clean 0 over a stranded registry."""
    rig = Rig(tmp_path, delay=0.05, config={
        "STOP_BUDGET_S": 2.0, "STOP_REPLY_GRACE_S": 0.2, "STOP_RESERVE_S": 1.0})
    srv = rig.code / "broker" / "server.py"
    text = srv.read_text()
    anchor = "        fd, tmp = tempfile.mkstemp(dir=self.state_dir, prefix=\".runs.\")  # 0600\n"
    assert anchor in text
    srv.write_text(text.replace(anchor, "        raise OSError(28, 'No space left on device')\n"
                                + anchor))
    try:
        p = rig.start()
        rig.register()
        rig.change_code()
        p.send_signal(signal.SIGHUP)
        rc = p.wait(10)
        err = p.stderr.read()
        assert "state save failed: OSError" in err, err
        assert rc == 1, (rc, err)
    finally:
        rig.close()
